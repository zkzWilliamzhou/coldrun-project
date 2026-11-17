"""Fixed behaviour contract.

The architecture deepening added `NormalizationPolicy` in front of `normalize`,
an event vocabulary in `ledger.py`, and conformance tests. The manager's rule
was: no function's behaviour may change. These constants pin the pre-deepening
outputs of the public functions the deepening touched. If a refactor changes
any observable result, one of these assertions fails.
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from coldrun.claims import Evidence, evaluate_all, parse_claims  # noqa: E402
from coldrun.compare import NormalizationPolicy, normalize  # noqa: E402
from coldrun.config import Limits  # noqa: E402
from coldrun.errors import EXIT_CLAIM_FAILED, EXIT_DIVERGENCE, EXIT_INTERNAL, EXIT_OK, EXIT_UNVERIFIED, EXIT_USAGE  # noqa: E402
from coldrun.ledger import GENESIS, EVENT_TYPES, conformance_errors  # noqa: E402
from coldrun.proxy import proxy_env  # noqa: E402
from coldrun.redact import redact_text, redact_url  # noqa: E402
from coldrun.snapshot import take_snapshot  # noqa: E402
from coldrun.util import canonical_json, html_text, sanitize_bytes  # noqa: E402


class ContractTests(unittest.TestCase):
    def test_normalize_adapter_matches_pinned_output(self):
        text = (
            "root=/repo/a.txt cold=/tmp/coldrun-XYZ/work/a.txt "
            "home=/tmp/coldrun-XYZ/home took 1.23 s /tmp/coldrun-ABC/work/x.py"
        )
        expected = (
            "root=<WORKSPACE>/a.txt cold=<WORKSPACE>/a.txt "
            "home=<WORKSPACE> took <DURATION> <WORKSPACE>"
        )
        got = normalize(text, "/repo", "/tmp/coldrun-XYZ/work", "/tmp/coldrun-XYZ/home")
        self.assertEqual(got, expected)
        # The deep interface must agree with its adapter on the same input.
        policy = NormalizationPolicy(
            observed_root="/repo", cold_root="/tmp/coldrun-XYZ/work",
            cold_home="/tmp/coldrun-XYZ/home",
        )
        self.assertEqual(policy.apply(text), got)

    def test_normalize_strict_output_keeps_durations(self):
        got = normalize("took 1.23 s", "", "", "", normalize_durations=False)
        self.assertEqual(got, "took 1.23 s")

    def test_normalize_ignore_regex_and_invalid_regex(self):
        got = normalize("v1 v2", "", "", (), (r"v\d", "["), False)
        self.assertEqual(got, "<IGNORED> <IGNORED>")

    def test_redaction_pinned_outputs(self):
        self.assertEqual(redact_text("Authorization: Bearer abcdefghijklmnop12345"),
                         "Authorization: <redacted> <redacted>")
        self.assertEqual(redact_url("https://api.example.com:8443/a/b?token=X"),
                         "https://api.example.com:8443/")
        self.assertNotIn("sk-", redact_text("sk-abcdefghijklmnopqrstuvwxyz012345"))

    def test_canonical_json_and_html_text_pinned(self):
        self.assertEqual(canonical_json({"b": 1, "a": [2, 3]}), '{"a":[2,3],"b":1}')
        self.assertEqual(html_text("<b>&</b>"), "&lt;b&gt;&amp;&lt;/b&gt;")
        clean, truncated = sanitize_bytes(b"\x1b[31mX\x1b[0m" + b"A" * 100, 32)
        self.assertTrue(truncated)
        self.assertIn("X", clean)
        self.assertNotIn("\x1b", clean)

    def test_claim_verdict_states_pinned(self):
        events = [{"type": "run_finished", "run": "observed", "exit_code": 0, "ref": "ledger:seq=1"}]
        self.assertEqual(evaluate_all([("exit_code", 0)], Evidence(events))[0].state, "PASS")
        self.assertEqual(evaluate_all([("exit_code", 1)], Evidence(events))[0].state, "FAIL")
        self.assertEqual(evaluate_all([("no_network", True)], Evidence([]))[0].state, "UNVERIFIABLE")
        self.assertEqual(evaluate_all([("unknown", True)], Evidence([]))[0].state, "UNVERIFIABLE")
        self.assertEqual(parse_claims({"exit_code": 0}), [("exit_code", 0)])

    def test_exit_codes_pinned(self):
        self.assertEqual((EXIT_OK, EXIT_CLAIM_FAILED, EXIT_USAGE, EXIT_INTERNAL,
                          EXIT_DIVERGENCE, EXIT_UNVERIFIED), (0, 1, 2, 3, 4, 5))

    def test_ledger_vocabulary_pinned(self):
        self.assertEqual(GENESIS, "0" * 64)
        self.assertIn("snapshot", EVENT_TYPES)
        self.assertEqual(conformance_errors([{"record": {"event": {"type": "snapshot"}}, "hash": "x"}]), [])

    def test_proxy_env_pinned(self):
        env = proxy_env({"PATH": "/bin", "NO_PROXY": "example.com"}, "http://127.0.0.1:1234")
        self.assertEqual(env["HTTP_PROXY"], "http://127.0.0.1:1234")
        self.assertEqual(env["NO_PROXY"], "")
        self.assertEqual(env["PATH"], "/bin")

    def test_snapshot_diff_pinned(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "a").write_text("one")
            before = take_snapshot(root, Limits())
            Path(root, "a").write_text("two")
            Path(root, "b").write_text("new")
            after = take_snapshot(root, Limits())
            diff = before.diff(after)
            self.assertEqual(diff["added"], ["b"])
            self.assertEqual(diff["modified"], ["a"])
            self.assertEqual(diff["removed"], [])
            self.assertEqual(diff["dirs_added"], [])
            self.assertNotEqual(before.digest(), after.digest())


if __name__ == "__main__":
    unittest.main()
