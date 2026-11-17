#!/usr/bin/env python3
"""coldrun adversarial selfcheck.

Ten independent examination rounds. Each round attacks a different failure
class and returns PASS/FAIL with evidence. Running this file does not modify
the product; it writes a JSON result when --out is given.

Usage: python3 tools/selfcheck.py [--out docs/qa/selfcheck-results.json]
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import re
import socket
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from coldrun.claims import Evidence, evaluate_all  # noqa: E402
from coldrun.cli import main as cli_main  # noqa: E402
from coldrun.ledger import Ledger, conformance_errors, head_of, read_records, verify_chain  # noqa: E402
from coldrun.proxy import LoopbackProxy  # noqa: E402
from coldrun.redact import redact_text  # noqa: E402
from coldrun.util import canonical_json, html_text  # noqa: E402

SECRET = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"


@contextlib.contextmanager
def env(**kwargs):
    old = {k: os.environ.get(k) for k in kwargs}
    for k, v in kwargs.items():
        os.environ[k] = v
    try:
        yield
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def run_cli(*args):
    stream, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(err):
        code = cli_main(list(args))
    return code, stream.getvalue(), err.getvalue()


def artifacts(root: str, out: str = ".coldrun") -> str:
    d = Path(root, out)
    return "\n".join(p.read_text(errors="replace") for p in sorted(d.iterdir()) if p.is_file())


def has_scripts(html: str) -> bool:
    """Parse the document. A tag, event attribute or javascript: URL is a failure.

    Plain text such as `javascript:alert(1)` inside an escaped text node is
    harmless, so a regex over raw source would report false positives.
    """
    from html.parser import HTMLParser

    class _Audit(HTMLParser):
        bad = False

        def handle_starttag(self, tag, attrs):
            # One static <style> block is emitted by the renderer; its CSS is a
            # module constant with no user-controlled text in it.
            if tag.lower() in ("script", "iframe", "object", "embed"):
                self.bad = True
            for key, value in attrs:
                key = (key or "").lower()
                if key.startswith("on") or (key in ("href", "src", "action") and
                                            str(value or "").lower().startswith(("javascript:", "data:"))):
                    self.bad = True

    audit = _Audit()
    try:
        audit.feed(html)
        audit.close()
    except Exception:
        return True
    return audit.bad


ROUNDS: list[tuple[str, object]] = []


def round_no(n: int, name: str):
    def deco(fn):
        ROUNDS.append((f"R{n}: {name}", fn))
        return fn
    return deco


@round_no(1, "baseline suite and byte-compile")
def r1():
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests"],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300,
    )
    text = proc.stdout.decode(errors="replace")
    compile_proc = subprocess.run(
        [sys.executable, "-m", "compileall", "-q", "coldrun"], cwd=ROOT,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120,
    )
    match = re.search(r"Ran (\d+) tests", text)
    return {
        "pass": proc.returncode == 0 and compile_proc.returncode == 0,
        "tests": int(match.group(1)) if match else 0,
        "tail": text.strip().splitlines()[-1] if text.strip() else "",
    }


@round_no(2, "secrets never cross the artifact boundary")
def r2():
    leaks = []
    with tempfile.TemporaryDirectory() as root:
        with env(AAA_SECRET=SECRET, AAA_PW="hunter2value"):
            code = (
                "import os,sys;"
                f"print('{SECRET}');"
                "print('api_key = hunter2value');"
                "print(os.environ['AAA_SECRET'])"
            )
            rc, _, _ = run_cli("run", "--root", root, "--out", ".coldrun", "--",
                               sys.executable, "-c", code)
            leaks.append(("env+stdout", rc, SECRET in artifacts(root) or "hunter2value" in artifacts(root)))
        # secret-shaped filename and claim name
        with tempfile.TemporaryDirectory() as root:
            Path(root, SECRET[:24]).write_text("x")
            Path(root, "c.json").write_text(json.dumps({"claims": [{"name": "exit_code", "value": 0}]}))
            run_cli("run", "--root", root, "--out", ".coldrun", "--claims", "c.json", "--",
                    sys.executable, "-c", "print('x')")
            leaks.append(("filename", 0, SECRET in artifacts(root)))
    return {"pass": not any(x[2] for x in leaks), "checks": [{"case": a, "exit": b, "leaked": c} for a, b, c in leaks]}


@round_no(3, "filesystem traversal attacks")
def r3():
    findings = []
    with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as outside:
        Path(outside, "secret.txt").write_text("OUTSIDE-CONTENT-MARKER")
        os.symlink(str(Path(outside, "secret.txt")), os.path.join(root, "link"))
        os.symlink(outside, os.path.join(root, "dirlink"))
        os.mkfifo(os.path.join(root, "pipe"))
        Path(root, "bidi\u202efile").write_text("x")
        Path(root, "a" * 250).write_text("x")
        deep = Path(root, "d")
        for i in range(30):
            deep = deep / f"l{i}"
        deep.mkdir(parents=True)
        Path(root, "big").write_bytes(b"Q" * 200_000)
        rc, _, _ = run_cli(
            "run", "--root", root, "--out", ".coldrun", "--max-file-bytes", "4096",
            "--max-depth", "8", "--", sys.executable, "-c", "print('x')",
        )
        art = artifacts(root)
        findings.append({"case": "outside_file_content_absent", "bad": "OUTSIDE-CONTENT-MARKER" in art})
        findings.append({"case": "no_symlink_follow", "bad": "OUTSIDE-CONTENT-MARKER" in art})
        html = Path(root, ".coldrun", "report.html").read_text()
        findings.append({"case": "bidi_filename_stripped_or_escaped", "bad": "\u202e" in html})
        findings.append({"case": "html_no_scripts", "bad": has_scripts(html)})
        findings.append({"case": "run_completed", "bad": rc not in (0, 4)})
        data = json.loads(Path(root, ".coldrun", "report.json").read_text())
        findings.append({"case": "incomplete_status_on_caps", "bad": data["comparison"]["status"] != "INCOMPLETE"})
    return {"pass": not any(f["bad"] for f in findings), "checks": findings}


@round_no(4, "proxy parsing and header handling")
def r4():
    from coldrun.config import Limits
    proxy = LoopbackProxy(Limits(proxy_timeout_s=2.0))
    results = []
    try:
        proxy.start()
        attacks = [
            b"CONNECT api.example.com:443:evil HTTP/1.1\r\nAuthorization: Bearer TOPSECRET\r\n\r\n",
            b"CONNECT 127.0.0.1:22 HTTP/1.1\r\nProxy-Authorization: Basic TOPSECRET\r\n\r\n",
            b"GET http://example.invalid/a?token=TOPSECRET HTTP/1.1\r\nCookie: TOPSECRET\r\n\r\n",
            b"GET /relative HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b"POST http://example.invalid/ HTTP/1.1\r\nContent-Length: 5\r\nX-Api-Key: TOPSECRET\r\n\r\nabcde",
            b"GARBAGE\r\n\r\n",
        ]
        for raw in attacks:
            try:
                conn = socket.create_connection(("127.0.0.1", proxy.port), timeout=3)
                conn.sendall(raw)
                conn.recv(4096)
                conn.close()
            except OSError:
                pass
        events = proxy.drain()
        blob = canonical_json(events)
        results.append({"case": "no_header_values_logged", "bad": "TOPSECRET" in blob})
        results.append({"case": "no_query_paths_logged", "bad": "token=" in blob or "/a?" in blob})
        results.append({"case": "invalid_host_rejected", "bad": any(":" in str(e.get("host", "")) for e in events)})
        results.append({"case": "all_denied_without_allowlist", "bad": any(e.get("allowed") for e in events)})
        results.append({"case": "no_crash", "bad": len(events) < 1})
    finally:
        proxy.stop()
    return {"pass": not any(r["bad"] for r in results), "events": len(events), "checks": results}


@round_no(5, "claim honesty and forged evidence")
def r5():
    checks = []
    # forged test event
    forged = [
        {"type": "run_started", "run": "observed", "run_id": "r1", "ref": "ledger:seq=1"},
        {"type": "test_event", "run": "observed", "exit_code": 0, "target": "pytest", "run_id": "r2", "ref": "ledger:seq=2"},
    ]
    checks.append({"case": "forged_test_event_rejected",
                   "bad": evaluate_all([("tests_passed", True)], Evidence(forged))[0].state != "UNVERIFIABLE"})
    # negative claim cannot PASS even with a positive-looking event
    ev = Evidence([{"type": "network", "run": "cold", "host": "x", "allowed": True, "ref": "ledger:seq=1"}])
    checks.append({"case": "no_network_never_pass",
                   "bad": evaluate_all([("no_network", True)], ev)[0].state == "PASS"})
    # exit code claim on timed out run
    ev2 = Evidence([{"type": "run_finished", "run": "observed", "exit_code": -9, "timed_out": True, "ref": "ledger:seq=1"}])
    checks.append({"case": "timeout_not_a_pass",
                   "bad": evaluate_all([("exit_code", -9)], ev2)[0].state == "PASS"})
    # unknown claim
    checks.append({"case": "unknown_claim_unverifiable",
                   "bad": evaluate_all([("made_up", True)], Evidence([]))[0].state != "UNVERIFIABLE"})
    # path escape claims
    with tempfile.TemporaryDirectory() as root:
        Path(root, "c.json").write_text(json.dumps({"claims": [{"name": "files_changed", "value": ["../etc/passwd"]}]}))
        rc, _, _ = run_cli("run", "--root", root, "--out", ".coldrun", "--claims", "c.json", "--",
                           sys.executable, "-c", "print('x')")
        checks.append({"case": "path_escape_claim_rejected", "bad": rc != 2})
    return {"pass": not any(c["bad"] for c in checks), "checks": checks}


@round_no(6, "ledger integrity, tamper, rewind and conformance")
def r6():
    checks = []
    with tempfile.TemporaryDirectory() as root:
        path = str(Path(root, "l.jsonl"))
        ledger = Ledger(path)
        for i in range(5):
            ledger.append({"type": "snapshot", "run": "before", "i": i})
        head = head_of(path)
        checks.append({"case": "chain_valid", "bad": not verify_chain(path, head)[0]})
        lines = Path(path).read_text().splitlines()
        obj = json.loads(lines[3]); obj["record"]["event"]["i"] = 999
        lines[3] = canonical_json(obj)
        Path(path).write_text("\n".join(lines) + "\n")
        checks.append({"case": "tamper_detected", "bad": verify_chain(path, head)[0]})
        Path(path).write_text("\n".join(lines[:2]) + "\n")
        checks.append({"case": "truncation_detected", "bad": verify_chain(path, head)[0]})
        # A truncated-to-valid-prefix ledger is still internally consistent;
        # only the external head detects it. Corrupt a byte to test refusal.
        Path(path).write_text("not json\n")
        checks.append({"case": "broken_ledger_refused", "bad": not _raises(lambda: Ledger(path))})
        good = Ledger(str(Path(root, "good.jsonl")))
        good.append({"type": "made_up_event"})
        checks.append({"case": "unknown_event_type_flagged", "bad": not conformance_errors(read_records(good.path))})
    return {"pass": not any(c["bad"] for c in checks), "checks": checks}


def _raises(fn) -> bool:
    try:
        fn()
        return False
    except Exception:
        return True


@round_no(7, "resource limits, timeout and output caps")
def r7():
    checks = []
    with tempfile.TemporaryDirectory() as root:
        rc, _, _ = run_cli("run", "--root", root, "--out", ".coldrun", "--max-output-bytes", "1024",
                           "--", sys.executable, "-c", "import sys;sys.stdout.write('Z'*3000000)")
        records = read_records(str(Path(root, ".coldrun", "ledger.jsonl")))
        fin = [r["record"]["event"] for r in records if r["record"]["event"].get("type") == "run_finished"]
        checks.append({"case": "huge_output_truncated", "bad": not all(e.get("stdout_truncated") for e in fin)})
        checks.append({"case": "no_crash", "bad": rc not in (0, 4)})
    with tempfile.TemporaryDirectory() as root:
        rc, _, _ = run_cli("run", "--root", root, "--out", ".coldrun", "--timeout", "0.5", "--no-probe",
                           "--", sys.executable, "-c", "import time;time.sleep(20)")
        records = read_records(str(Path(root, ".coldrun", "ledger.jsonl")))
        fin = [r["record"]["event"] for r in records if r["record"]["event"].get("type") == "run_finished"]
        checks.append({"case": "timeout_kills", "bad": not any(e.get("timed_out") for e in fin)})
    with tempfile.TemporaryDirectory() as root:
        for i in range(40):
            Path(root, f"f{i}").write_text("x")
        rc, _, _ = run_cli("run", "--root", root, "--out", ".coldrun", "--max-files", "5",
                           "--", sys.executable, "-c", "print('x')")
        data = json.loads(Path(root, ".coldrun", "report.json").read_text())
        checks.append({"case": "cap_marks_incomplete", "bad": data["comparison"]["status"] != "INCOMPLETE"})
    return {"pass": not any(c["bad"] for c in checks), "checks": checks}


@round_no(8, "concurrent writers and receipt locking")
def r8():
    checks = []
    with tempfile.TemporaryDirectory() as root:
        path = str(Path(root, "l.jsonl"))
        snippet = (
            "import sys;sys.path.insert(0,%r);from coldrun.ledger import Ledger\n"
            "l=Ledger(%r)\n"
            "for i in range(10): l.append({'type':'snapshot','run':'before','blob':'x'*5000,'i':i})\n"
        ) % (str(ROOT), path)
        procs = [subprocess.Popen([sys.executable, "-c", snippet], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) for _ in range(3)]
        for p in procs:
            p.stderr.read(); p.wait(timeout=60)
            if p.stderr: p.stderr.close()
        ok, errors = verify_chain(path)
        checks.append({"case": "concurrent_chain_valid", "bad": not ok})
        checks.append({"case": "no_lost_records", "bad": len(read_records(path)) != 30})
    with tempfile.TemporaryDirectory() as root:
        snippet = (
            "import sys,contextlib,io;sys.path.insert(0,%r);from coldrun.cli import main\n"
            "with contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):\n"
            "    sys.exit(main(['run','--root',%r,'--out','.coldrun','--',sys.executable,'-c','print(1)']))\n"
        ) % (str(ROOT), root)
        procs = [subprocess.Popen([sys.executable, "-c", snippet], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for _ in range(2)]
        codes = [p.wait(timeout=120) for p in procs]
        checks.append({"case": "one_run_wins_lock", "bad": sorted(codes) != [0, 2]})
    return {"pass": not any(c["bad"] for c in checks), "codes": codes, "chain_errors": errors[:2], "checks": checks}


@round_no(9, "report rendering and untrusted text")
def r9():
    nasty = '<script>alert(1)</script> javascript:alert(1) " onload="x'
    checks = []
    with tempfile.TemporaryDirectory() as root:
        Path(root, "c.json").write_text(json.dumps({nasty: True}))
        Path(root, "<img src=x onerror=alert(1)>").write_text("x")
        run_cli("run", "--root", root, "--out", ".coldrun", "--claims", "c.json", "--",
                sys.executable, "-c", "print('plain')")
        html = Path(root, ".coldrun", "report.html").read_text()
        md = Path(root, ".coldrun", "report.md").read_text()
        checks.append({"case": "html_no_script", "bad": has_scripts(html)})
        checks.append({"case": "html_escapes_payload", "bad": "&lt;script&gt;" not in html})
        checks.append({"case": "html_offline_no_cdn", "bad": "http://" in html.lower() or "https://" in html.lower()})
        checks.append({"case": "markdown_angle_brackets_escaped",
                       "bad": "<script>" in md or " onerror=" in md or "&lt;script&gt;" not in md})
        checks.append({"case": "ansi_absent", "bad": "\x1b" in html or "\x1b" in md})
        checks.append({"case": "html_text_escapes_controls", "bad": "\x00" in html_text("a\x00b")})
    return {"pass": not any(c["bad"] for c in checks), "checks": checks}


@round_no(10, "packaging, CLI contract and demos")
def r10():
    checks = []
    # wheel build without network
    with tempfile.TemporaryDirectory() as tmp:
        proc = subprocess.run(
            [sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation", "-w", tmp, "."],
            cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=240,
        )
        wheels = list(Path(tmp).glob("*.whl"))
        checks.append({"case": "wheel_builds", "bad": proc.returncode != 0 or not wheels})
        if wheels:
            import zipfile

            names = zipfile.ZipFile(wheels[0]).namelist()
            checks.append({"case": "wheel_named_coldrun", "bad": not wheels[0].name.startswith("coldrun-0.1.0")})
            checks.append({"case": "wheel_contains_package", "bad": "coldrun/cli.py" not in names})
            checks.append({"case": "wheel_has_entry_point",
                           "bad": not any(n.endswith("entry_points.txt") for n in names) or
                           "coldrun = coldrun.cli:main" not in
                           zipfile.ZipFile(wheels[0]).read(
                               next(n for n in names if n.endswith("entry_points.txt"))).decode()})
    # README demo: env dependency
    with tempfile.TemporaryDirectory() as root:
        with env(AAA_DEMO_TOKEN="shhh-value"):
            rc, _, _ = run_cli("run", "--root", root, "--out", ".coldrun", "--no-probe", "--",
                               sys.executable, "-c", "import os;print(os.environ.get('AAA_DEMO_TOKEN','MISSING'))")
        data = json.loads(Path(root, ".coldrun", "report.json").read_text())
        checks.append({"case": "demo_diverges", "bad": rc != 4 or data["comparison"]["converged"]})
        checks.append({"case": "demo_names_candidate", "bad": "AAA_DEMO_TOKEN" not in canonical_json(data["comparison"]["ambient_candidates"])})
    # CLI exact exit codes
    with tempfile.TemporaryDirectory() as root:
        Path(root, "c.json").write_text(json.dumps({"claims": [{"name": "exit_code", "value": 99}]}))
        rc, _, _ = run_cli("run", "--root", root, "--out", ".coldrun", "--claims", "c.json", "--",
                           sys.executable, "-c", "print('x')")
        checks.append({"case": "claim_fail_exit_1", "bad": rc != 1})
    with tempfile.TemporaryDirectory() as root:
        rc, _, _ = run_cli("run", "--root", root, "--out", ".coldrun", "--max-files", "0", "--",
                           sys.executable, "-c", "print('x')")
        checks.append({"case": "usage_error_exit_2", "bad": rc != 2})
    return {"pass": not any(c["bad"] for c in checks), "checks": checks}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=None)
    args = parser.parse_args()
    results = []
    for name, fn in ROUNDS:
        try:
            payload = fn()
            ok = bool(payload.get("pass"))
        except Exception as exc:  # a crashed round is a failed round
            payload, ok = {"exception": f"{type(exc).__name__}: {exc}"}, False
        results.append({"round": name, "pass": ok, "detail": payload})
        print(f"{'PASS' if ok else 'FAIL'}  {name}")
        if not ok:
            print("       " + canonical_json(payload)[:600])
    summary = {"rounds": len(results), "passed": sum(1 for r in results if r["pass"]),
               "failed": sum(1 for r in results if not r["pass"]), "results": results}
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
        print(f"wrote {out}")
    print(f"{summary['passed']}/{summary['rounds']} rounds passed")
    return 0 if summary["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
