"""Regressions for defects found in examination rounds R4 and R9."""

import json
import socket
import sys
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from coldrun.config import Limits  # noqa: E402
from coldrun.proxy import LoopbackProxy  # noqa: E402
from coldrun.report import render_markdown  # noqa: E402
from coldrun.util import canonical_json  # noqa: E402


class Round4ProxyTests(unittest.TestCase):
    def test_connect_authority_with_injected_colon_is_rejected(self):
        proxy = LoopbackProxy(Limits(proxy_timeout_s=2.0))
        try:
            proxy.start()
            conn = socket.create_connection(("127.0.0.1", proxy.port), timeout=3)
            conn.sendall(b"CONNECT api.example.com:443:evil HTTP/1.1\r\n\r\n")
            response = conn.recv(4096)
            conn.close()
            self.assertIn(b"403", response)
            events = proxy.drain()
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["host"], "<invalid-host>")
            self.assertFalse(events[0]["allowed"])
            self.assertNotIn("api.example.com:443", canonical_json(events))
        finally:
            proxy.stop()

    def test_loopback_alias_is_accepted(self):
        import ipaddress

        proxy = LoopbackProxy(Limits(proxy_timeout_s=2.0))
        try:
            proxy.start()
            self.assertTrue(ipaddress.ip_address("127.0.0.2").is_loopback)
            conn = socket.create_connection(("127.0.0.1", proxy.port), timeout=3)
            conn.sendall(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
            self.assertIn(b"403", conn.recv(4096))
            conn.close()
            self.assertEqual(len(proxy.drain()), 1)
        finally:
            proxy.stop()


class Round9ReportTests(unittest.TestCase):
    def _payload(self, nasty):
        return {
            "schema": "coldrun.receipt.v1",
            "run": {"version": "0.1.0", "started": "now", "argv": ["echo"], "config_sha256": "abc"},
            "comparison": {
                "converged": False,
                "status": "COMPLETE",
                "divergences": [{"kind": "stdout", "observed": nasty, "cold": "other", "detail": nasty}],
                "ambient_candidates": [{"kind": "env_var", "name": nasty, "evidence": nasty}],
                "probe": {},
                "coverage_gaps": [nasty],
                "normalizations": [],
            },
            "claims": [{"name": nasty, "state": "FAIL", "reason": nasty, "coverage": [nasty]}],
            "claim_summary": {"total": 1, "counts": {"PASS": 0, "FAIL": 1, "INCOMPLETE": 0, "UNVERIFIABLE": 0}},
            "coverage_gaps": [nasty],
            "cannot_prove": [nasty],
            "ledger": {"head": "deadbeef", "integrity": "verified", "authenticity": "none"},
            "exit_code": 1,
        }

    def test_markdown_escapes_html_significant_characters(self):
        nasty = '<script>alert(1)</script> " onload="x" | pipe'
        md = render_markdown(self._payload(nasty))
        self.assertNotIn("<script>", md)
        self.assertNotIn("<script", md)
        self.assertIn("&lt;script&gt;", md)
        self.assertIn(r"\| pipe", md)

    def test_html_has_no_live_tags_or_event_attributes(self):
        from coldrun.report import render_html

        nasty = '<script>alert(1)</script> javascript:alert(1) " onload="x"'
        html = render_html(self._payload(nasty))

        class Audit(HTMLParser):
            bad = False

            def handle_starttag(self, tag, attrs):
                # The report ships one static <style> block with no user data.
                if tag.lower() in ("script", "iframe", "object", "embed"):
                    self.bad = True
                for key, value in attrs:
                    if (key or "").lower().startswith("on"):
                        self.bad = True
                    if (key or "").lower() in ("href", "src", "action") and str(value or "").lower().startswith(("javascript:", "data:")):
                        self.bad = True

        audit = Audit()
        audit.feed(html)
        audit.close()
        self.assertFalse(audit.bad)
        self.assertIn("&lt;script&gt;", html)


if __name__ == "__main__":
    unittest.main()
