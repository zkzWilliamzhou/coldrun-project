import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from coldrun.claims import (  # noqa: E402
    Evidence, evaluate_all, parse_claims, PASS, FAIL, INCOMPLETE, UNVERIFIABLE,
)
from coldrun.config import Limits  # noqa: E402
from coldrun.errors import ConfigError, UsageError  # noqa: E402
from coldrun.ledger import Ledger, head_of, read_records, verify_chain  # noqa: E402
from coldrun.redact import redact_text, redact_url, redact_value  # noqa: E402
from coldrun.report import render_html, render_json, render_markdown  # noqa: E402
from coldrun.snapshot import copy_workspace, take_snapshot  # noqa: E402
from coldrun.util import canonical_json, html_text, lexical_contains, relative_path, sanitize_bytes  # noqa: E402


class UtilTests(unittest.TestCase):
    def test_sanitize_strips_ansi_cr_and_bidi_and_caps(self):
        raw = b"\x1b[31mRED\x1b[0m\rFAKE\n\u202eRLO\n" + b"A" * 50
        text, truncated = sanitize_bytes(raw, 20)
        self.assertTrue(truncated)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\r", text)
        self.assertNotIn("\u202e", text)
        self.assertIn("RED", text)
        self.assertIn("truncated", text)

    def test_html_text_escapes_script(self):
        self.assertNotIn("<script>", html_text("<script>alert(1)</script>"))
        self.assertIn("&lt;script&gt;", html_text("<script>alert(1)</script>"))

    def test_path_containment(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertTrue(lexical_contains(tmp, os.path.join(tmp, "a", "b")))
            self.assertFalse(lexical_contains(tmp, tmp + "-evil"))
            self.assertIsNone(relative_path(tmp, "/etc/passwd"))

    def test_canonical_json_is_stable(self):
        self.assertEqual(canonical_json({"b": 1, "a": [2, 3]}), '{"a":[2,3],"b":1}')


class RedactTests(unittest.TestCase):
    SECRETS = [
        "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        "sk-abcdefghijklmnopqrstuvwxyz012345",
        "AKIAIOSFODNN7EXAMPLE",
        "Authorization: Bearer supersecrettoken123",
        "api_key = 'hunter2value'",
        "https://api.example.com/x?token=TOPSECRETVALUE&a=1",
        "-----BEGIN RSA PRIVATE KEY-----AAAA-----END RSA PRIVATE KEY-----",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop",
    ]

    def test_values_never_survive(self):
        for secret in self.SECRETS:
            with self.subTest(secret=secret[:24]):
                out = redact_text("prefix " + secret + " suffix")
                self.assertIn("prefix", out)
                for needle in ("supersecrettoken123", "hunter2value", "TOPSECRETVALUE", "AAAA"):
                    self.assertNotIn(needle, out)

    def test_recursive_redaction(self):
        event = {"nested": [{"token": "sk-abcdefghijklmnopqrstuvwxyz012345"}], "safe": 1}
        out = redact_value(event)
        self.assertNotIn("sk-abcdefghijklmnopqrstuvwxyz012345", canonical_json(out))
        self.assertEqual(out["safe"], 1)

    def test_url_redaction_keeps_host_only(self):
        self.assertEqual(redact_url("https://api.example.com:8443/a/b?token=X"), "https://api.example.com:8443/")

    def test_control_characters_removed(self):
        self.assertNotIn("\x00", redact_text("hello\x00world"))


class LedgerTests(unittest.TestCase):
    def test_chain_verifies_and_detects_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "l.jsonl")
            ledger = Ledger(path)
            ledger.append({"type": "x", "n": 1})
            ledger.append({"type": "x", "n": 2})
            self.assertTrue(verify_chain(path)[0])
            lines = Path(path).read_text().splitlines()
            obj = json.loads(lines[0])
            obj["record"]["event"]["n"] = 999
            lines[0] = json.dumps(obj, separators=(",", ":"))
            Path(path).write_text("\n".join(lines) + "\n")
            ok, errors = verify_chain(path)
            self.assertFalse(ok)
            self.assertTrue(any("hash mismatch" in e for e in errors))

    def test_expected_head_detects_truncation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "l.jsonl")
            ledger = Ledger(path)
            ledger.append({"a": 1})
            ledger.append({"a": 2})
            head = head_of(path)
            lines = Path(path).read_text().splitlines()
            Path(path).write_text(lines[0] + "\n")
            ok, errors = verify_chain(path, expected_head=head)
            self.assertFalse(ok)
            self.assertTrue(any("head mismatch" in e for e in errors))

    def test_events_are_redacted_before_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "l.jsonl")
            Ledger(path).append({"token": "sk-abcdefghijklmnopqrstuvwxyz012345"})
            self.assertNotIn("sk-abcdefghijklmnopqrstuvwxyz012345", Path(path).read_text())

    def test_append_to_broken_ledger_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "l.jsonl")
            Ledger(path).append({"a": 1})
            Path(path).write_text("not json\n")
            with self.assertRaises(Exception):
                Ledger(path)


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.limits = Limits(max_files=100, max_total_bytes=1_000_000, max_file_bytes=100_000)

    def test_hashes_and_diff(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "a.txt").write_text("one")
            before = take_snapshot(tmp, self.limits)
            Path(tmp, "a.txt").write_text("two")
            Path(tmp, "b.txt").write_text("new")
            os.mkdir(os.path.join(tmp, "sub"))
            after = take_snapshot(tmp, self.limits)
            diff = before.diff(after)
            self.assertEqual(diff["modified"], ["a.txt"])
            self.assertEqual(diff["added"], ["b.txt"])
            self.assertEqual(diff["dirs_added"], ["sub"])
            self.assertNotEqual(before.digest(), after.digest())

    def test_symlink_is_not_followed(self):
        with tempfile.TemporaryDirectory() as tmp:
            outside = tempfile.NamedTemporaryFile(delete=False)
            outside.write(b"SECRET-OUTSIDE")
            outside.close()
            os.symlink(outside.name, os.path.join(tmp, "link"))
            snap = take_snapshot(tmp, self.limits)
            self.assertEqual(snap.files["link"]["kind"], "symlink")
            self.assertNotIn("SECRET-OUTSIDE", canonical_json(snap.files))
            os.unlink(outside.name)

    def test_special_files_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.mkfifo(os.path.join(tmp, "pipe"))
            snap = take_snapshot(tmp, self.limits)
            self.assertEqual(snap.files["pipe"]["kind"], "special")
            self.assertTrue(any("skipped_special" in r for r in snap.incomplete))

    def test_caps_truncate(self):
        with tempfile.TemporaryDirectory() as tmp:
            for i in range(10):
                Path(tmp, f"f{i}").write_text("x")
            snap = take_snapshot(tmp, Limits(max_files=3))
            self.assertTrue(snap.truncated)
            self.assertLessEqual(len(snap.files), 4)

    def test_copy_preserves_symlink_and_skips_fifo(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, dest = os.path.join(tmp, "src"), os.path.join(tmp, "dest")
            os.mkdir(src)
            Path(src, "f").write_text("data")
            os.symlink("../elsewhere", os.path.join(src, "link"))
            os.mkfifo(os.path.join(src, "pipe"))
            stats = copy_workspace(src, dest, self.limits)
            self.assertEqual(Path(dest, "f").read_text(), "data")
            self.assertTrue(os.path.islink(os.path.join(dest, "link")))
            self.assertFalse(os.path.exists(os.path.join(dest, "pipe")))
            self.assertFalse(any("SECRET" in str(v) for v in stats.values()))

    def test_config_rejects_bad_values(self):
        for kwargs in ({"max_files": 0}, {"timeout_s": -1}, {"max_depth": 9999}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ConfigError):
                Limits(**kwargs)


class ClaimTests(unittest.TestCase):
    def _evidence(self, events):
        return Evidence(events=[dict(e, ref=f"ledger:seq={i}") for i, e in enumerate(events)])

    def test_no_network_never_passes_without_events(self):
        verdicts = evaluate_all([("no_network", True)], self._evidence([]))
        self.assertEqual(verdicts[0].state, UNVERIFIABLE)
        self.assertIn("negative", verdicts[0].reason.lower() + " " + " ".join(verdicts[0].coverage))

    def test_no_network_fails_on_observed_event(self):
        events = [{"type": "network", "run": "observed", "host": "api.example.com", "port": 443}]
        self.assertEqual(evaluate_all([("no_network", True)], self._evidence(events))[0].state, FAIL)

    def test_tests_passed_requires_explicit_event(self):
        self.assertEqual(evaluate_all([("tests_passed", True)], self._evidence([]))[0].state, UNVERIFIABLE)
        events = [
            {"type": "run_started", "run": "observed", "run_id": "r1"},
            {"type": "test_event", "run": "observed", "exit_code": 0, "target": "pytest -q",
             "run_id": "r1", "source": "coldrun.runner"},
        ]
        self.assertEqual(evaluate_all([("tests_passed", True)], self._evidence(events))[0].state, PASS)
        forged = [
            {"type": "run_started", "run": "observed", "run_id": "r1"},
            {"type": "test_event", "run": "observed", "exit_code": 0, "target": "pytest -q",
             "run_id": "r2", "source": "someone-else"},
        ]
        self.assertEqual(evaluate_all([("tests_passed", True)], self._evidence(forged))[0].state, UNVERIFIABLE)

    def test_files_changed(self):
        before = {"files": {"a.py": {"sha256": "1", "kind": "file"}}, "dirs": []}
        after = {"files": {"a.py": {"sha256": "2", "kind": "file"}}, "dirs": []}
        events = [
            {"type": "snapshot", "run": "before", "state": before},
            {"type": "snapshot", "run": "observed_after", "state": after},
        ]
        self.assertEqual(evaluate_all([("files_changed", ["a.py"])], self._evidence(events))[0].state, PASS)
        self.assertEqual(evaluate_all([("files_changed", ["b.py"])], self._evidence(events))[0].state, FAIL)

    def test_incomplete_snapshot_downgrades(self):
        events = [
            {"type": "snapshot", "run": "before", "state": {"files": {}, "dirs": []}, "truncated": True},
            {"type": "snapshot", "run": "observed_after", "state": {"files": {}, "dirs": []}},
        ]
        self.assertEqual(evaluate_all([("files_changed", [])], self._evidence(events))[0].state, INCOMPLETE)

    def test_exit_code_and_unknown(self):
        events = [{"type": "run_finished", "run": "observed", "exit_code": 0}]
        self.assertEqual(evaluate_all([("exit_code", 0)], self._evidence(events))[0].state, PASS)
        self.assertEqual(evaluate_all([("exit_code", 1)], self._evidence(events))[0].state, FAIL)
        self.assertEqual(evaluate_all([("made_up", True)], self._evidence([]))[0].state, UNVERIFIABLE)

    def test_parse_claims(self):
        self.assertEqual(parse_claims({"claims": [{"name": "exit_code", "value": 0}]}), [("exit_code", 0)])
        self.assertEqual(parse_claims({"exit_code": 0}), [("exit_code", 0)])
        with self.assertRaises(UsageError):
            parse_claims({"claims": [{"name": "exit_code"}]})


class ReportTests(unittest.TestCase):
    def _result(self, nasty):
        return {
            "schema": "coldrun.receipt.v1",
            "run": {"version": "0.1.0", "started": "now", "argv": ["echo"], "config_sha256": "abc"},
            "comparison": {
                "converged": False,
                "divergences": [{"kind": "stdout", "observed": nasty, "cold": "other", "detail": nasty}],
                "ambient_candidates": [{"kind": "env_var", "name": nasty, "evidence": nasty}],
                "probe": {},
                "coverage_gaps": [nasty],
            },
            "claims": [{"name": nasty, "state": "FAIL", "reason": nasty, "coverage": [nasty]}],
            "claim_summary": {"total": 1, "counts": {"PASS": 0, "FAIL": 1, "INCOMPLETE": 0, "UNVERIFIABLE": 0}},
            "coverage_gaps": [nasty],
            "cannot_prove": [nasty],
            "ledger": {"head": "deadbeef", "integrity": "verified", "authenticity": "none"},
            "exit_code": 1,
        }

    def test_html_escapes_all_untrusted_fields(self):
        nasty = '<script>alert(1)</script> javascript:alert(1) </style>'
        html = render_html(self._result(nasty))
        self.assertNotIn("<script>", html)
        self.assertNotIn("</style><script", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("<script", html.lower().replace("&lt;script&gt;", ""))
        self.assertNotIn("cdn", html.lower())
        self.assertNotIn("http://", html.lower())

    def test_json_and_markdown_render(self):
        data = self._result("plain | pipe\nnewline")
        self.assertEqual(json.loads(render_json(data))["exit_code"], 1)
        md = render_markdown(data)
        self.assertIn("plain \\| pipe", md)


if __name__ == "__main__":
    unittest.main()
