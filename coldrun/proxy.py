"""Loopback-only HTTP proxy for the cold run.

It records host, port, method and the allow/deny decision. It never stores
request headers, bodies, URLs with paths, or TLS contents. Binding to
127.0.0.1 keeps remote hosts out. Any process on this machine can reach the
proxy, so it is NOT an authentication boundary. CONNECT tunnels are denied
by default.
"""

from __future__ import annotations

import http.client
import ipaddress
import re
import selectors
import socket
import threading
from typing import Callable

from .config import Limits
from .util import sanitize_display, utc_now

_HOST_OK = re.compile(r"^[A-Za-z0-9._:-]{1,253}$")
# A CONNECT authority is host:port. Any further colon is an injection attempt.
_CONNECT_HOST_OK = re.compile(r"^[A-Za-z0-9._-]{1,253}$")
_REQUEST_CAP = 16 * 384


def _clean_host(host: str) -> str:
    host = sanitize_display(host).strip()
    return host if _HOST_OK.match(host) else "<invalid-host>"


class LoopbackProxy:
    def __init__(self, limits: Limits, allow_hosts: tuple[str, ...] = (), allow_connect: bool = False) -> None:
        self.limits = limits
        self.allow_hosts = {h.lower() for h in allow_hosts}
        self.allow_connect = allow_connect
        self.url = ""
        self.port = 0
        self._events: list[dict] = []
        self._lock = threading.Lock()
        self._listener: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._clients: set[socket.socket] = set()

    def start(self) -> str:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(64)
        listener.settimeout(0.4)
        self._listener = listener
        self.port = int(listener.getsockname()[1])
        self.url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._accept_loop, name="coldrun-proxy", daemon=True)
        self._thread.start()
        return self.url

    def _record(self, event: dict) -> None:
        with self._lock:
            if len(self._events) < self.limits.max_proxy_events:
                self._events.append(event)

    def drain(self) -> list[dict]:
        with self._lock:
            events = list(self._events)
            self._events.clear()
        return events

    def _add_client(self, conn: socket.socket) -> None:
        with self._lock:
            self._clients.add(conn)

    def _drop_client(self, conn: socket.socket) -> None:
        with self._lock:
            self._clients.discard(conn)

    def _accept_loop(self) -> None:
        assert self._listener is not None
        while not self._stop.is_set():
            try:
                conn, addr = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                local = ipaddress.ip_address(addr[0]).is_loopback
            except ValueError:
                local = False
            if not local:
                conn.close()
                continue
            self._add_client(conn)
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _parse(self, head: bytes) -> tuple[str, str, int, str]:
        line = head.split(b"\r\n", 1)[0].decode("iso-8859-1", errors="replace")
        parts = line.split()
        if len(parts) < 2:
            return "", "", 0, ""
        method, target = parts[0].upper(), parts[1]
        if method == "CONNECT":
            host, _, port = target.rpartition(":")
            cleaned = sanitize_display(host).strip()
            if not _CONNECT_HOST_OK.match(cleaned):
                cleaned = "<invalid-host>"
            try:
                return method, cleaned, int(port or "443"), ""
            except ValueError:
                return method, cleaned, 443, ""
        if target.startswith("/"):
            return method, "", 0, target
        try:
            from urllib.parse import urlsplit

            parsed = urlsplit(target)
            return method, _clean_host(parsed.hostname or ""), parsed.port or 80, parsed.path or "/"
        except ValueError:
            return method, "", 0, ""

    def _allowed(self, host: str) -> bool:
        return bool(host) and host.lower() in self.allow_hosts

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(self.limits.proxy_timeout_s)
            data = b""
            while b"\r\n\r\n" not in data and len(data) < _REQUEST_CAP:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
            method, host, port, _path = self._parse(data)
            if not method:
                return
            allowed = self._allowed(host)
            self._record(
                {
                    "type": "network",
                    "ts": utc_now(),
                    "method": method[:16],
                    "host": host,
                    "port": port,
                    "allowed": allowed,
                    "coverage": "HTTP(S) clients that honour the injected proxy variables; any local process can reach the loopback proxy",
                }
            )
            if method == "CONNECT":
                if allowed and self.allow_connect:
                    self._tunnel(conn, host, port)
                else:
                    conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            elif allowed and host:
                self._forward(conn, data, host, port, method)
            else:
                conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        except (OSError, ValueError):
            pass
        finally:
            self._drop_client(conn)
            try:
                conn.close()
            except OSError:
                pass

    def _tunnel(self, client: socket.socket, host: str, port: int) -> None:
        upstream: socket.socket | None = None
        try:
            upstream = socket.create_connection((host, port), timeout=self.limits.proxy_timeout_s)
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            sel = selectors.DefaultSelector()
            sel.register(client, selectors.EVENT_READ, client)
            sel.register(upstream, selectors.EVENT_READ, upstream)
            while not self._stop.is_set():
                events = sel.select(1.0)
                if not events:
                    continue
                for key, _ in events:
                    payload = key.fileobj.recv(8192)
                    if not payload:
                        return
                    other = upstream if key.fileobj is client else client
                    other.sendall(payload)
        except OSError:
            return
        finally:
            if upstream is not None:
                upstream.close()

    def _forward(self, client: socket.socket, head: bytes, host: str, port: int, method: str) -> None:
        """Best-effort forwarding for explicitly allowed hosts. Headers are not logged."""
        try:
            lines = head.split(b"\r\n")
            request_line = lines[0].decode("iso-8859-1", errors="replace")
            target = request_line.split()[1]
            from urllib.parse import urlsplit

            parsed = urlsplit(target)
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            connection = http.client.HTTPConnection(host, port, timeout=self.limits.proxy_timeout_s)
            headers = {}
            for raw in lines[1:]:
                if b":" in raw:
                    key, value = raw.split(b":", 1)
                    name = key.decode("iso-8859-1").strip()
                    if name.lower() in ("proxy-connection", "connection", "proxy-authorization"):
                        continue
                    headers[name] = value.decode("iso-8859-1").strip()[:1024]
            connection.request(method, path, body=None, headers=headers)
            response = connection.getresponse()
            body = response.read(65536)
            status = b"HTTP/1.1 " + str(response.status).encode() + b" " + response.reason.encode("iso-8859-1") + b"\r\n"
            status += b"Content-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n"
            client.sendall(status + body)
            connection.close()
        except (OSError, ValueError, IndexError, http.client.HTTPException):
            try:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            except OSError:
                pass

    def stop(self) -> None:
        self._stop.set()
        if self._listener is not None:
            try:
                self._listener.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        with self._lock:
            clients = list(self._clients)
            self._clients.clear()
        for conn in clients:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass


def proxy_env(base: dict[str, str], url: str) -> dict[str, str]:
    """Inject proxy variables into a child environment without logging values."""
    env = dict(base)
    for name in (
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
        "http_proxy", "https_proxy", "all_proxy",
    ):
        env[name] = url
    # Empty NO_PROXY means nothing bypasses the loopback proxy.
    env["NO_PROXY"] = ""
    env["no_proxy"] = ""
    return env


def proxy_event_callback(proxy: "LoopbackProxy", ledger: object) -> Callable[[], None]:
    def flush() -> None:
        events = proxy.drain()
        for event in events:
            ledger.append(event)  # type: ignore[attr-defined]
    return flush
