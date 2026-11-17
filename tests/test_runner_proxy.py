import os
import socket
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from coldrun.config import Limits  # noqa: E402
from coldrun.hermetic import probe_candidates  # noqa: E402
from coldrun.proxy import LoopbackProxy, proxy_env  # noqa: E402
from coldrun.runner import run_command  # noqa: E402
from coldrun.util import canonical_json  # noqa: E402


class ProxyTests(unittest.TestCase):
    def setUp(self):
        self.limits = Limits(proxy_timeout_s=2.0, max_output_bytes=4096)
        self.proxy = LoopbackProxy(self.limits)

    def tearDown(self):
        self.proxy.stop()

    def test_connect_denied_and_headers_not_recorded(self):
        self.proxy.start()
        conn = socket.create_connection(("127.0.0.1", self.proxy.port), timeout=3)
        conn.sendall(
            b"CONNECT api.example.com:443 HTTP/1.1\r\n"
            b"Host: api.example.com:443\r\n"
            b"Authorization: Bearer TOPSECRETVALUE\r\n\r\n"
        )
        response = conn.recv(4096)
        conn.close()
        self.assertIn(b"403", response)
        events = self.proxy.drain()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["host"], "api.example.com")
        self.assertEqual(events[0]["port"], 443)
        self.assertFalse(events[0]["allowed"])
        self.assertNotIn("TOPSECRETVALUE", canonical_json(events))

    def test_absolute_get_denied_without_allowlist(self):
        self.proxy.start()
        conn = socket.create_connection(("127.0.0.1", self.proxy.port), timeout=3)
        conn.sendall(b"GET http://example.com/secret?token=TOPSECRETVALUE HTTP/1.1\r\nHost: example.com\r\n\r\n")
        response = conn.recv(4096)
        conn.close()
        self.assertIn(b"403", response)
        events = self.proxy.drain()
        self.assertEqual(events[0]["host"], "example.com")
        self.assertNotIn("TOPSECRETVALUE", canonical_json(events))
        self.assertNotIn("/secret", canonical_json(events))

    def test_binds_loopback_only(self):
        self.proxy.start()
        self.assertTrue(self.proxy.url.startswith("http://127.0.0.1:"))
        conn = socket.create_connection(("127.0.0.1", self.proxy.port), timeout=3)
        conn.close()

    def test_proxy_env_forces_no_bypass(self):
        env = proxy_env({"PATH": "/bin"}, "http://127.0.0.1:1234")
        self.assertEqual(env["HTTP_PROXY"], "http://127.0.0.1:1234")
        self.assertEqual(env["NO_PROXY"], "")


class RunnerTests(unittest.TestCase):
    def test_output_is_capped_and_ansi_free(self):
        with tempfile.TemporaryDirectory() as tmp:
            limits = Limits(max_output_bytes=2048, timeout_s=20, sample_interval_s=0.05)
            code = "import sys;sys.stdout.write('\\x1b[31m' + 'A'*20000 + '\\x1b[0m')"
            result = run_command([sys.executable, "-c", code], tmp, limits, "observed")
            self.assertEqual(result.exit_code, 0)
            self.assertTrue(result.stdout_truncated)
            self.assertNotIn("\x1b", result.stdout)
            self.assertLessEqual(len(result.stdout.encode()), 2200)

    def test_secret_in_output_is_redacted(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run_command(
                [sys.executable, "-c", "print('sk-abcdefghijklmnopqrstuvwxyz012345')"],
                tmp, Limits(timeout_s=20), "observed",
            )
            self.assertNotIn("sk-abcdefghijklmnopqrstuvwxyz012345", result.stdout)
            self.assertTrue(result.secret_markers_seen)

    def test_timeout_kills_the_child(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run_command(
                [sys.executable, "-c", "import time;time.sleep(30)"],
                tmp, Limits(timeout_s=0.4, sample_interval_s=0.05), "observed",
            )
            self.assertTrue(result.timed_out)
            self.assertNotEqual(result.exit_code, 0)

    def test_probe_denylist_never_restores_home(self):
        self.assertEqual(probe_candidates(["HOME", "AAA_TEST", "XDG_CACHE_HOME", "TMPDIR"], 8), ["AAA_TEST"])


if __name__ == "__main__":
    unittest.main()
