"""End-to-end tests. These are the manager's acceptance gate, not demos."""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from coldrun.cli import main  # noqa: E402
from coldrun.ledger import head_of, read_records, verify_chain  # noqa: E402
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

    def receipt(self, root):
        return json.loads(Path(root, ".coldrun", "report.json").read_text())

    def artifacts(self, root):
        out = Path(root, ".coldrun")
        return "\n".join(p.read_text(errors="replace") for p in sorted(out.iterdir()) if p.is_file())


class EndToEndTests(Harness):
    def test_clean_command_converges(self):
        with tempfile.TemporaryDirectory() as root:
            code, out = self.run_cli("run", "--root", root, "--out", ".coldrun", "--", sys.executable, "-c", "print('stable')")
            self.assertEqual(code, 0, out)
            data = self.receipt(root)
            self.assertTrue(data["comparison"]["converged"])
            self.assertEqual(data["comparison"]["divergences"], [])
            self.assertTrue(verify_chain(str(Path(root, ".coldrun", "ledger.jsonl")))[0])

    def test_env_dependency_diverges_and_probe_names_it(self):
        with tempfile.TemporaryDirectory() as root:
            env = {"AAA_DEMO_TOKEN": "shhh-value"}
            code, out = self.run_cli(
                "run", "--root", root, "--out", ".coldrun", "--",
                sys.executable, "-c", "import os;print(os.environ.get('AAA_DEMO_TOKEN','MISSING'))",
                env=env,
            )
            self.assertEqual(code, 4, out)
            data = self.receipt(root)
            self.assertFalse(data["comparison"]["converged"])
            self.assertIn("stdout", [d["kind"] for d in data["comparison"]["divergences"]])
            self.assertIn("AAA_DEMO_TOKEN", data["comparison"]["probe"]["minimal_set"])
            self.assertNotIn("shhh-value", self.artifacts(root))

    def test_no_divergence_when_variable_is_kept(self):
        with tempfile.TemporaryDirectory() as root:
            code, out = self.run_cli(
                "run", "--root", root, "--out", ".coldrun", "--keep-env", "AAA_DEMO_TOKEN", "--",
                sys.executable, "-c", "import os;print(os.environ.get('AAA_DEMO_TOKEN','MISSING'))",
                env={"AAA_DEMO_TOKEN": "shhh-value"},
            )
            self.assertEqual(code, 0, out)
            self.assertTrue(self.receipt(root)["comparison"]["converged"])

    def test_claim_pass_and_fail_exit_codes(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "claims-ok.json").write_text(json.dumps({"claims": [{"name": "exit_code", "value": 0}]}))
            code, out = self.run_cli(
                "run", "--root", root, "--out", ".coldrun", "--claims", "claims-ok.json",
                "--", sys.executable, "-c", "print('x')",
            )
            self.assertEqual(code, 0, out)
            self.assertEqual(self.receipt(root)["claims"][0]["state"], "PASS")

        with tempfile.TemporaryDirectory() as root:
            Path(root, "claims-bad.json").write_text(json.dumps({"claims": [{"name": "exit_code", "value": 7}]}))
            code, out = self.run_cli(
                "run", "--root", root, "--out", ".coldrun", "--claims", "claims-bad.json",
                "--", sys.executable, "-c", "print('x')",
            )
            self.assertEqual(code, 1, out)
            self.assertEqual(self.receipt(root)["claims"][0]["state"], "FAIL")

    def test_no_network_is_unverifiable_and_strict_fails(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "c.json").write_text(json.dumps({"claims": [{"name": "no_network", "value": True}]}))
            code, _ = self.run_cli(
                "run", "--root", root, "--out", ".coldrun", "--claims", "c.json",
                "--", sys.executable, "-c", "print('x')",
            )
            self.assertEqual(code, 0)
            self.assertEqual(self.receipt(root)["claims"][0]["state"], "UNVERIFIABLE")
        with tempfile.TemporaryDirectory() as root:
            Path(root, "c.json").write_text(json.dumps({"claims": [{"name": "no_network", "value": True}]}))
            code, _ = self.run_cli(
                "run", "--root", root, "--out", ".coldrun", "--claims", "c.json", "--strict",
                "--", sys.executable, "-c", "print('x')",
            )
            self.assertEqual(code, 5)

    def test_verify_only_reuses_ledger(self):
        with tempfile.TemporaryDirectory() as root:
            self.run_cli("run", "--root", root, "--out", ".coldrun", "--", sys.executable, "-c", "print('x')")
            Path(root, "c.json").write_text(json.dumps({"claims": [{"name": "exit_code", "value": 0}]}))
            code, out = self.run_cli(
                "verify", "--ledger", str(Path(root, ".coldrun", "ledger.jsonl")),
                "--claims", str(Path(root, "c.json")), "--out", str(Path(root, "verify-out")),
            )
            self.assertEqual(code, 0, out)
            self.assertTrue(Path(root, "verify-out", "report.html").exists())

    def test_ledger_verify_detects_tamper_and_truncation(self):
        with tempfile.TemporaryDirectory() as root:
            self.run_cli("run", "--root", root, "--out", ".coldrun", "--", sys.executable, "-c", "print('x')")
            ledger = Path(root, ".coldrun", "ledger.jsonl")
            head = head_of(ledger)
            code, _ = self.run_cli("ledger-verify", "--ledger", str(ledger), "--head", head)
            self.assertEqual(code, 0)
            lines = ledger.read_text().splitlines()
            obj = json.loads(lines[2])
            obj["record"]["event"]["type"] = "tampered"
            lines[2] = canonical_json(obj)
            ledger.write_text("\n".join(lines) + "\n")
            code, _ = self.run_cli("ledger-verify", "--ledger", str(ledger))
            self.assertEqual(code, 3)
            ledger.write_text(lines[0] + "\n")
            code, _ = self.run_cli("ledger-verify", "--ledger", str(ledger), "--head", head)
            self.assertEqual(code, 3)

    def test_rerun_in_same_out_is_refused(self):
        with tempfile.TemporaryDirectory() as root:
            self.run_cli("run", "--root", root, "--out", ".coldrun", "--", sys.executable, "-c", "print('x')")
            code, out = self.run_cli("run", "--root", root, "--out", ".coldrun", "--", sys.executable, "-c", "print('y')")
            self.assertEqual(code, 2, out)

    def test_invalid_config_exits_2(self):
        with tempfile.TemporaryDirectory() as root:
            code, _ = self.run_cli(
                "run", "--root", root, "--max-files", "0", "--", sys.executable, "-c", "print('x')"
            )
            self.assertEqual(code, 2)


class AdversarialTests(Harness):
    """Golden counterexamples from the adversarial design review."""

    def test_1_agent_claims_tests_passed_without_running_them(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "c.json").write_text(json.dumps({"claims": [{"name": "tests_passed", "value": True}]}))
            code, _ = self.run_cli(
                "run", "--root", root, "--out", ".coldrun", "--claims", "c.json",
                "--", sys.executable, "-c", "print('all tests passed, trust me')",
            )
            self.assertEqual(code, 0)
            self.assertEqual(self.receipt(root)["claims"][0]["state"], "UNVERIFIABLE")

    def test_2_secret_never_hits_disk(self):
        with tempfile.TemporaryDirectory() as root:
            self.run_cli(
                "run", "--root", root, "--out", ".coldrun", "--",
                sys.executable, "-c", "print('ghp_abcdefghijklmnopqrstuvwxyz0123456789')",
            )
            self.assertNotIn("ghp_abcdefghijklmnopqrstuvwxyz0123456789", self.artifacts(root))

    def test_3_symlink_escape_does_not_leak_outside_content(self):
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as outside:
            secret = Path(outside, "secret.txt")
            secret.write_text("SECRET-OUTSIDE-CONTENT")
            os.symlink(str(secret), os.path.join(root, "link"))
            self.run_cli("run", "--root", root, "--out", ".coldrun", "--", sys.executable, "-c", "print('x')")
            self.assertNotIn("SECRET-OUTSIDE-CONTENT", self.artifacts(root))
            ledger = canonical_json(read_records(str(Path(root, ".coldrun", "ledger.jsonl"))))
            self.assertIn("symlink", ledger)

    def test_4_hostile_claim_name_is_escaped_in_html(self):
        with tempfile.TemporaryDirectory() as root:
            nasty = "<script>alert(1)</script>"
            Path(root, "c.json").write_text(json.dumps({nasty: True}))
            self.run_cli(
                "run", "--root", root, "--out", ".coldrun", "--claims", "c.json",
                "--", sys.executable, "-c", "print('x')",
            )
            html = Path(root, ".coldrun", "report.html").read_text()
            self.assertNotIn("<script>", html)
            self.assertIn("&lt;script&gt;", html)

    def test_5_ansi_and_log_forging_are_neutralized(self):
        with tempfile.TemporaryDirectory() as root:
            code = "import sys;sys.stdout.write('\\x1b[2J\\rcoldrun: PASS\\n\\x1b]0;fake\\x07')"
            self.run_cli("run", "--root", root, "--out", ".coldrun", "--", sys.executable, "-c", code)
            artifacts = self.artifacts(root)
            self.assertNotIn("\x1b", artifacts)
            self.assertNotIn("\r", artifacts)

    def test_6_huge_output_is_bounded(self):
        with tempfile.TemporaryDirectory() as root:
            code = "import sys;sys.stdout.write('Z'*5000000)"
            rc, _ = self.run_cli(
                "run", "--root", root, "--out", ".coldrun", "--max-output-bytes", "4096",
                "--", sys.executable, "-c", code,
            )
            self.assertIn(rc, (0, 4))
            records = read_records(str(Path(root, ".coldrun", "ledger.jsonl")))
            finished = [r["record"]["event"] for r in records if r["record"]["event"].get("type") == "run_finished"]
            self.assertTrue(all(e.get("stdout_truncated") for e in finished))

    def test_7_raw_socket_bypass_is_reported_as_coverage_gap(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "c.json").write_text(json.dumps({"claims": [{"name": "no_network", "value": True}]}))
            code = (
                "import socket\n"
                "try:\n"
                "    s=socket.socket();s.settimeout(0.2);s.connect(('127.0.0.1',1))\n"
                "except Exception: pass\n"
                "print('bypass attempted')\n"
            )
            self.run_cli(
                "run", "--root", root, "--out", ".coldrun", "--claims", "c.json",
                "--", sys.executable, "-c", code,
            )
            data = self.receipt(root)
            self.assertEqual(data["claims"][0]["state"], "UNVERIFIABLE")
            self.assertTrue(any("raw sockets" in g for g in data["coverage_gaps"]))

    def test_8_home_is_never_restored_by_probe(self):
        with tempfile.TemporaryDirectory() as root:
            code, _ = self.run_cli(
                "run", "--root", root, "--out", ".coldrun", "--",
                sys.executable, "-c", "import os;print(os.environ.get('HOME','none'))",
                env={"AAA_DEMO_TOKEN": "x"},
            )
            self.assertIn(code, (0, 4))
            probe = self.receipt(root)["comparison"]["probe"]
            self.assertNotIn("HOME", probe.get("candidates_tested", []))
            self.assertNotIn("HOME", probe.get("minimal_set", []))

    def test_9_observe_network_records_attempt_without_headers(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "c.json").write_text(json.dumps({"claims": [{"name": "no_network", "value": True}]}))
            code = (
                "import urllib.request\n"
                "try:\n"
                "    urllib.request.urlopen('http://example.invalid/', timeout=1).read()\n"
                "except Exception: pass\n"
                "print('done')\n"
            )
            rc, _ = self.run_cli(
                "run", "--root", root, "--out", ".coldrun", "--claims", "c.json", "--observe-network",
                "--", sys.executable, "-c", code,
            )
            self.assertIn(rc, (0, 1, 4))
            data = self.receipt(root)
            self.assertEqual(data["claims"][0]["state"], "FAIL")
            self.assertNotIn("Authorization", canonical_json(read_records(str(Path(root, ".coldrun", "ledger.jsonl")))))


if __name__ == "__main__":
    unittest.main()
