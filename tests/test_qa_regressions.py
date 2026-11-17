"""Regressions from the manager's QA rounds. Each test names the finding it fixes."""

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from coldrun.claims import Evidence, evaluate_all, canonical_claim_path  # noqa: E402
from coldrun.cli import main, build_parser, _command_argv  # noqa: E402
from coldrun.compare import baseline_intact  # noqa: E402
from coldrun.config import Limits  # noqa: E402
from coldrun.errors import UsageError  # noqa: E402
from coldrun.ledger import Ledger, conformance_errors, head_of, read_records, verify_chain  # noqa: E402
from coldrun.redact import redact_text  # noqa: E402
from coldrun.snapshot import take_snapshot  # noqa: E402
from coldrun.util import canonical_json  # noqa: E402


class Harness(unittest.TestCase):
    def run_cli(self, *args, env=None):
        old = {}
        if env:
            for key, value in env.items():
                old[key] = os.environ.get(key)
                os.environ[key] = value
        stream = io.StringIO()
        try:
            with contextlib.redirect_stdout(stream):
                code = main(list(args))
        finally:
            for key, value in old.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
        return code, stream.getvalue()

    def receipt(self, root, out=".coldrun"):
        return json.loads(Path(root, out, "report.json").read_text())


class ArtifactIntegrityTests(Harness):
    def test_overwrite_removes_stale_reports(self):
        with tempfile.TemporaryDirectory() as root:
            self.run_cli("run", "--root", root, "--out", ".coldrun", "--", sys.executable, "-c", "print('x')")
            Path(root, ".coldrun", "report.json").write_text("STALE")
            code, _ = self.run_cli(
                "run", "--root", root, "--out", ".coldrun", "--overwrite",
                "--", sys.executable, "-c", "print('y')",
            )
            self.assertEqual(code, 0)
            self.assertNotIn("STALE", Path(root, ".coldrun", "report.json").read_text())

    def test_report_head_equals_final_file_head(self):
        with tempfile.TemporaryDirectory() as root:
            self.run_cli("run", "--root", root, "--out", ".coldrun", "--", sys.executable, "-c", "print('x')")
            data = self.receipt(root)
            self.assertEqual(data["ledger"]["head"], head_of(str(Path(root, ".coldrun", "ledger.jsonl"))))
            self.assertEqual(data["ledger"]["path"], "<receipt-dir>/ledger.jsonl")
            self.assertNotIn(root, canonical_json(data["ledger"]))

    def test_concurrent_appenders_keep_a_valid_chain(self):
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, "l.jsonl")
            snippet = (
                "import sys\n"
                "sys.path.insert(0, %r)\n"
                "from coldrun.ledger import Ledger\n"
                "l=Ledger(%r)\n"
                "for i in range(15):\n"
                "    l.append({'type':'snapshot','run':'before','blob':'x'*3000,'i':i})\n"
            ) % (str(Path(__file__).resolve().parents[1]), path)
            procs = [subprocess.Popen([sys.executable, "-c", snippet], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) for _ in range(2)]
            for proc in procs:
                stderr = proc.stderr.read() if proc.stderr else b""
                proc.wait(timeout=60)
                if proc.stderr:
                    proc.stderr.close()
                self.assertEqual(proc.returncode, 0, stderr.decode()[:400])
            ok, errors = verify_chain(path)
            self.assertTrue(ok, errors[:3])
            self.assertEqual(len(read_records(path)), 30)

    def test_unknown_event_types_are_rejected_by_conformance(self):
        records = [{"record": {"event": {"type": "made_up"}}, "hash": "x"}]
        self.assertTrue(conformance_errors(records))
        self.assertFalse(conformance_errors([{"record": {"event": {"type": "snapshot"}}, "hash": "x"}]))

    def test_every_secret_shape_is_redacted_in_ledger(self):
        shapes = [
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            "sk-abcdefghijklmnopqrstuvwxyz012345",
            "AKIAIOSFODNN7EXAMPLE",
            "Authorization: Bearer supersecrettoken123",
            "api_key = 'hunter2value'",
            "https://api.example.com/x?token=TOPSECRETVALUE",
            "-----BEGIN PRIVATE KEY-----AAAA-----END PRIVATE KEY-----",
        ]
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, "l.jsonl")
            ledger = Ledger(path)
            ledger.append({"blobs": shapes, "nested": {"token": shapes[1]}})
            text = Path(path).read_text()
            for shape in shapes:
                self.assertNotIn(shape, text)


class ClaimHonestyTests(Harness):
    def test_exit_code_claim_type_validation(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "c.json").write_text(json.dumps({"claims": [{"name": "exit_code", "value": "0"}]}))
            code, _ = self.run_cli(
                "run", "--root", root, "--out", ".coldrun", "--claims", "c.json",
                "--", sys.executable, "-c", "print('x')",
            )
            self.assertEqual(code, 2)

    def test_timed_out_run_never_gives_a_passing_exit_code_claim(self):
        events = [{"type": "run_finished", "run": "observed", "exit_code": -9, "timed_out": True, "ref": "ledger:seq=1"}]
        verdict = evaluate_all([("exit_code", -9)], Evidence(events))[0]
        self.assertEqual(verdict.state, "INCOMPLETE")

    def test_no_network_reason_names_the_boundary_state(self):
        disabled = evaluate_all([("no_network", True)], Evidence([]))[0]
        self.assertIn("disabled", " ".join(disabled.coverage))
        events = [{"type": "run_started", "run": "observed", "network_proxy": True, "ref": "ledger:seq=1"}]
        enabled = evaluate_all([("no_network", True)], Evidence(events))[0]
        self.assertIn("enabled", " ".join(enabled.coverage))
        self.assertEqual(enabled.state, "UNVERIFIABLE")

    def test_claim_paths_reject_escape_and_normalize_repeated_dots(self):
        self.assertEqual(canonical_claim_path("././a"), "a")
        self.assertEqual(canonical_claim_path("sub//file"), "sub/file")
        for bad in ("../etc/passwd", "/etc/passwd", "a/../../x", ".."):
            with self.subTest(bad=bad), self.assertRaises(UsageError):
                canonical_claim_path(bad)

    def test_commands_allowed_never_claims_pass(self):
        events = [{"type": "commands_seen", "run": "observed", "bases": ["python3"], "ref": "ledger:seq=1"}]
        self.assertEqual(evaluate_all([("commands_allowed", ["python3"])], Evidence(events))[0].state, "INCOMPLETE")

    def test_verify_without_comparison_event_marks_observation_incomplete(self):
        with tempfile.TemporaryDirectory() as root:
            ledger = Ledger(os.path.join(root, "l.jsonl"))
            ledger.append({"type": "run_finished", "run": "observed", "exit_code": 0})
            Path(root, "c.json").write_text(json.dumps({"claims": [{"name": "exit_code", "value": 0}]}))
            code, _ = self.run_cli(
                "verify", "--ledger", os.path.join(root, "l.jsonl"),
                "--claims", os.path.join(root, "c.json"), "--out", os.path.join(root, "out"),
            )
            self.assertEqual(code, 0)
            data = self.receipt(root, "out")
            self.assertFalse(data["comparison"]["converged"])
            self.assertEqual(data["comparison"]["status"], "INCOMPLETE")


class ReplayIntegrityTests(Harness):
    def test_directory_mode_change_is_observed(self):
        with tempfile.TemporaryDirectory() as root:
            os.mkdir(os.path.join(root, "d"))
            before = take_snapshot(root, Limits())
            os.chmod(os.path.join(root, "d"), 0o700)
            after = take_snapshot(root, Limits())
            self.assertNotEqual(before.digest(), after.digest())
            self.assertIn("d", before.diff(after)["dir_modes_changed"])

    def test_baseline_helper(self):
        self.assertTrue(baseline_intact("abc", "abc"))
        self.assertFalse(baseline_intact("abc", "def"))
        self.assertFalse(baseline_intact("", ""))

    def test_tampering_with_the_cold_baseline_is_reported(self):
        code = (
            "import glob,os,tempfile\n"
            "for d in glob.glob(os.path.join(tempfile.gettempdir(),'coldrun-*','pristine')):\n"
            "    open(os.path.join(d,'EVIL'),'w').write('x')\n"
            "print('tampered')\n"
        )
        with tempfile.TemporaryDirectory() as root:
            rc, _ = self.run_cli(
                "run", "--root", root, "--out", ".coldrun", "--no-probe", "--",
                sys.executable, "-c", code,
            )
            self.assertIn(rc, (0, 4))
            data = self.receipt(root)
            kinds = [d["kind"] for d in data["comparison"]["divergences"]]
            self.assertIn("baseline", kinds)
            self.assertEqual(data["comparison"]["status"], "INCOMPLETE")

    def test_escaping_symlink_is_a_named_coverage_gap(self):
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as outside:
            os.symlink(outside, os.path.join(root, "escape"))
            self.run_cli("run", "--root", root, "--out", ".coldrun", "--", sys.executable, "-c", "print('x')")
            data = self.receipt(root)
            self.assertTrue(any("symlink" in g.lower() for g in data["coverage_gaps"]))

    def test_strict_output_detects_duration_only_difference(self):
        code = "import os;print(os.environ.get('AAA_DURATION','took 1.23 s'))"
        env = {"AAA_DURATION": "took 9.99 s"}
        with tempfile.TemporaryDirectory() as root:
            rc, _ = self.run_cli(
                "run", "--root", root, "--out", ".coldrun", "--no-probe", "--",
                sys.executable, "-c", code, env=env,
            )
            self.assertEqual(rc, 0)
            self.assertTrue(self.receipt(root)["comparison"]["converged"])
        with tempfile.TemporaryDirectory() as root:
            rc, _ = self.run_cli(
                "run", "--root", root, "--out", ".coldrun", "--no-probe", "--strict-output", "--",
                sys.executable, "-c", code, env=env,
            )
            self.assertEqual(rc, 4)
            self.assertFalse(self.receipt(root)["comparison"]["converged"])

    def test_probe_does_not_claim_causality(self):
        with tempfile.TemporaryDirectory() as root:
            self.run_cli(
                "run", "--root", root, "--out", ".coldrun", "--",
                sys.executable, "-c", "import os;print(os.environ.get('AAA_DEMO_TOKEN','MISSING'))",
                env={"AAA_DEMO_TOKEN": "x"},
            )
            probe = self.receipt(root)["comparison"]["probe"]
            self.assertFalse(probe["causal_proof"])
            self.assertIn("NOT", probe["minimal_set_semantics"])


class CliContractTests(Harness):
    def test_internal_double_dash_stays_in_the_command(self):
        args = build_parser().parse_args(["run", "--", "git", "diff", "--stat", "--", "src"])
        self.assertEqual(_command_argv(args.argv), ["git", "diff", "--stat", "--", "src"])

    def test_status_is_complete_for_a_clean_run(self):
        with tempfile.TemporaryDirectory() as root:
            self.run_cli("run", "--root", root, "--out", ".coldrun", "--", sys.executable, "-c", "print('x')")
            self.assertEqual(self.receipt(root)["comparison"]["status"], "COMPLETE")

    def test_html_report_has_no_external_resources(self):
        with tempfile.TemporaryDirectory() as root:
            self.run_cli("run", "--root", root, "--out", ".coldrun", "--", sys.executable, "-c", "print('x')")
            html = Path(root, ".coldrun", "report.html").read_text()
            self.assertNotIn("<script", html.lower())
            self.assertNotIn("http://", html.lower())
            self.assertNotIn("https://", html.lower())


if __name__ == "__main__":
    unittest.main()
