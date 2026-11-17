"""Small, dependency-free helpers.

Two rules govern this module: canonical bytes in, safe text out. Anything that
came from the wrapped command is untrusted input, including its filenames.
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import re
import stat
from datetime import datetime, timezone


_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069\u200b-\u200f\u2060\ufeff]")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def canonical_json(value: object) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
    )


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8", errors="replace"))


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def is_env_name(name: str) -> bool:
    return bool(_ENV_NAME.match(name))


def sanitize_bytes(data: bytes, cap: int, max_line_chars: int = 4096) -> tuple[str, bool]:
    """Bound, decode and strip terminal control sequences from a stream."""
    truncated = len(data) > cap
    view = data[:cap]
    text = view.decode("utf-8", errors="replace")
    text = _ANSI.sub("", text)
    text = _BIDI.sub("", text)
    # Carriage returns let a child overwrite a line in a terminal log.
    text = text.replace("\r", "")
    text = _CONTROL.sub("\ufffd", text)
    lines = []
    for line in text.split("\n"):
        if len(line) > max_line_chars:
            line = line[:max_line_chars] + "\u2026"
        lines.append(line)
    text = "\n".join(lines)
    if truncated:
        text += "\n[coldrun: output truncated]\n"
    return text, truncated


def sanitize_display(text: str) -> str:
    """Strip controls from a short string before it goes into any report."""
    out = _ANSI.sub("", text)
    out = _BIDI.sub("", out)
    out = out.replace("\r", "")
    return _CONTROL.sub("\ufffd", out)


def html_text(value: object) -> str:
    """Contextual escaping for HTML text nodes. No attribute or URL contexts."""
    return html.escape(sanitize_display(str(value)), quote=True)


def lexical_contains(root: str, candidate: str) -> bool:
    """Check containment without resolving symlinks."""
    root = os.path.normcase(os.path.abspath(root))
    candidate = os.path.normcase(os.path.abspath(candidate))
    if root == candidate:
        return True
    return candidate.startswith(root + os.sep)


def relative_path(root: str, path: str) -> str | None:
    if not lexical_contains(root, path):
        return None
    rel = os.path.relpath(path, root)
    if rel == ".." or rel.startswith(".." + os.sep):
        return None
    return rel.replace(os.sep, "/")


def regular_fd(path: str) -> int:
    """Open a file without following a symlink and confirm it is regular."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError("not a regular file")
        try:
            import fcntl

            fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) & ~os.O_NONBLOCK)
        except (ImportError, OSError):
            pass
        return fd
    except Exception:
        os.close(fd)
        raise


def hash_stream(fd: object, cap: int) -> tuple[str, int]:
    """Hash up to cap bytes from an open binary stream, then stop."""
    digest = hashlib.sha256()
    size = 0
    while size < cap:
        chunk = fd.read(min(65536, cap - size))  # type: ignore[attr-defined]
        if not chunk:
            break
        digest.update(chunk)
        size += len(chunk)
    return digest.hexdigest(), size
