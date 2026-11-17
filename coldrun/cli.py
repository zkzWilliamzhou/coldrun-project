"""coldrun command line interface.

`coldrun run -- <command>` records an observed run, replays it cold from the
same starting tree, and writes a receipt. Exit codes are a stable contract.
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import os
import platform
import sys
from dataclasses import asdict
from typing import Any

from . import __version__
from .claims import Evidence, evaluate_all, load_claims, summary as claim_summary
from .compare import baseline_intact, compare_runs, probe_env_vars
from .config import Limits
from .errors import (
    EXIT_CLAIM_FAILED,
    EXIT_DIVERGENCE,
    EXIT_INTERNAL,
    EXIT_OK,
    EXIT_UNVERIFIED,
    ColdrunError,
    UsageError,
)
from .hermetic import prepare_cold
from .ledger import Ledger, conformance_errors, head_of, read_records, verify_chain
from .observe import test_runner_hints
from .proxy import LoopbackProxy
from .redact import redact_text
from .report import render_html, render_json, render_markdown
from .runner import run_command
from .snapshot import take_snapshot
from .util import utc_now

SCHEMA = "coldrun.receipt.v1"

CANNOT_PROVE = (
    "That code is correct, secure, or reviewed.",
    "That a test suite actually ran and covered what you think it covered.",
    "That no network traffic occurred; network denial is best-effort.",
    "That no secret was read or written; redaction is a heuristic.",
    "That the ledger is authentic. A local hash chain provides integrity only.",
    "That a matching cold run will match again tomorrow.",
)

RECEIPT_FILES = ("ledger.jsonl", "report.json", "report.md", "report.html")


def _add_limit_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--max-files", type=int, default=None)
    parser.add_argument("--max-total-bytes", type=int, default=None)
    parser.add_argument("--max-file-bytes", type=int, default=None)
    parser.add_argument("--max-output-bytes", type=int, default=None)
    parser.add_argument("--max-depth", type=int, default=None)
    parser.add_argument("--timeout", type=float, default=None, dest="timeout_s")
    parser.add_argument("--max-probes", type=int, default=None)


def _limits(args: argparse.Namespace) -> Limits:
    mapping = {
        "max_files": "max_files",
        "max_total_bytes": "max_total_bytes",
        "max_file_bytes": "max_file_bytes",
        "max_output_bytes": "max_output_bytes",
        "max_depth": "max_depth",
        "timeout_s": "timeout_s",
        "max_probes": "max_probe_runs",
    }
    kwargs: dict[str, Any] = {}
    for arg_name, limit_name in mapping.items():
        value = getattr(args, arg_name, None)
        if value is not None:
            kwargs[limit_name] = value
    return Limits(**kwargs)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="coldrun",
        description="Find hidden ambient dependencies in any command by replaying it cold.",
        epilog="Exit codes: 0 ok, 1 claim FAIL, 2 usage/config, 3 internal, 4 divergence, 5 unverifiable under --strict.",
    )
    parser.add_argument("--version", action="version", version=f"coldrun {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="observe one command and replay it cold")
    run.add_argument("--root", default=".", help="workspace root (default: current directory)")
    run.add_argument("--out", default=".coldrun", help="receipt directory (relative to --root)")
    run.add_argument("--claims", default=None, help="JSON claims file (relative to --root)")
    run.add_argument("--overwrite", action="store_true", help="replace an existing receipt in --out")
    run.add_argument("--strict", action="store_true", help="fail on INCOMPLETE or UNVERIFIABLE claims")
    run.add_argument("--fail-on-divergence", action=argparse.BooleanOptionalAction, default=True)
    run.add_argument("--probe", action=argparse.BooleanOptionalAction, default=True)
    run.add_argument("--observe-network", action="store_true", help="also proxy the observed run (changes its environment)")
    run.add_argument("--strict-path", action="store_true", help="restrict cold PATH to /usr/bin:/bin")
    run.add_argument("--strict-output", action="store_true", help="do not normalize duration-like text before comparison")
    run.add_argument("--keep-env", action="append", default=[], metavar="NAME", help="env var name to keep in the cold run")
    run.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="extra snapshot exclude pattern")
    run.add_argument("--ignore-output", action="append", default=[], metavar="REGEX", help="regex stripped from both outputs")
    run.add_argument("--format", choices=("all", "json", "md", "html"), default="all")
    _add_limit_args(run)
    run.add_argument("argv", nargs=argparse.REMAINDER, help="command to run, preceded by --")

    verify = sub.add_parser("verify", help="reconcile claims against an existing ledger")
    verify.add_argument("--ledger", required=True)
    verify.add_argument("--claims", required=True)
    verify.add_argument("--out", default=".coldrun")
    verify.add_argument("--strict", action="store_true")
    verify.add_argument("--format", choices=("all", "json", "md", "html"), default="all")

    chain = sub.add_parser("ledger-verify", help="check the hash chain")
    chain.add_argument("--ledger", required=True)
    chain.add_argument("--head", default=None, help="expected head hash from an external store")
    return parser


def _command_argv(raw: list[str]) -> list[str]:
    argv = list(raw)
    if argv and argv[0] == "--":
        argv.pop(0)
    if not argv:
        raise UsageError("no command given; use: coldrun run -- <command>")
    return argv


def _out_dir(root: str, out: str) -> str:
    return os.path.abspath(out if os.path.isabs(out) else os.path.join(root, out))


def _excludes(root: str, out: str, extra: list[str]) -> tuple[str, ...]:
    patterns = list(extra)
    try:
        rel = os.path.relpath(out, root)
        if rel and not rel.startswith("..") and rel != ".":
            patterns.append(rel.split(os.sep)[0])
    except ValueError:
        pass
    return tuple(patterns)


@contextlib.contextmanager
def _run_lock(out: str):
    """One writer per receipt directory. Stops two runs interleaving artifacts."""
    fd = os.open(os.path.join(out, ".lock"), os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


def _clear_receipt(out: str) -> None:
    for name in RECEIPT_FILES:
        path = os.path.join(out, name)
        if os.path.exists(path):
            os.remove(path)


def _write(path: str, content: str) -> None:
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, content.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def _commands_bases(result) -> list[str]:
    seen = set()
    for sample in result.process_samples:
        for entry in sample.get("processes", []):
            argv = entry.get("argv", [])
            if argv:
                seen.add(os.path.basename(argv[0])[:64])
    return sorted(seen)[:100]


def _build_result(args, limits, comparison, verdicts, ledger_head, started) -> dict:
    return {
        "schema": SCHEMA,
        "run": {
            "version": __version__,
            "started": started,
            "finished": utc_now(),
            "argv": [redact_text(a) for a in getattr(args, "argv", []) if a != "--"],
            "root": "<workspace>",
            "python": platform.python_version(),
            "platform": platform.platform(),
            "config": asdict(limits),
            "config_sha256": limits.digest(),
        },
        "comparison": comparison.state(),
        "claims": [v.state_dict() for v in verdicts],
        "claim_summary": claim_summary(verdicts),
        "coverage_gaps": comparison.coverage_gaps,
        "cannot_prove": list(CANNOT_PROVE),
        "ledger": {
            "path": "<receipt-dir>/ledger.jsonl",
            "head": ledger_head,
            "integrity": "verified",
            "authenticity": "none (local hash chain only)",
        },
        "exit_code": EXIT_OK,
    }


def _write_reports(out: str, result: dict, fmt: str) -> None:
    if fmt in ("all", "json"):
        _write(os.path.join(out, "report.json"), render_json(result))
    if fmt in ("all", "md"):
        _write(os.path.join(out, "report.md"), render_markdown(result))
    if fmt in ("all", "html"):
        _write(os.path.join(out, "report.html"), render_html(result))


def _exit_code(verdicts, comparison, args) -> int:
    states = {v.state for v in verdicts}
    if "FAIL" in states:
        return EXIT_CLAIM_FAILED
    if getattr(args, "fail_on_divergence", False) and not comparison.converged:
        return EXIT_DIVERGENCE
    if getattr(args, "strict", False) and ({"INCOMPLETE", "UNVERIFIABLE"} & states):
        return EXIT_UNVERIFIED
    if getattr(args, "strict", False) and getattr(comparison, "status", "COMPLETE") == "INCOMPLETE":
        return EXIT_UNVERIFIED
    return EXIT_OK


def cmd_run(args: argparse.Namespace) -> int:
    argv = _command_argv(args.argv)
    limits = _limits(args)
    root = os.path.abspath(args.root)
    if not os.path.isdir(root):
        raise UsageError(f"root is not a directory: {root}")
    out = _out_dir(root, args.out)
    os.makedirs(out, mode=0o700, exist_ok=True)
    ledger_path = os.path.join(out, "ledger.jsonl")
    claims_path = args.claims
    if claims_path and not os.path.isabs(claims_path):
        claims_path = os.path.join(root, claims_path)
    excludes = _excludes(root, out, args.exclude)
    started = utc_now()
    with _run_lock(out):
        if any(os.path.exists(os.path.join(out, name)) for name in RECEIPT_FILES):
            if args.overwrite:
                _clear_receipt(out)
            else:
                raise UsageError(
                    "receipt directory already has artifacts; use a fresh --out or pass --overwrite "
                    "(mixing two runs in one ledger makes evidence ambiguous)"
                )
        ledger = Ledger(ledger_path)
        cold_proxy = LoopbackProxy(limits)
        observed_proxy = LoopbackProxy(limits) if args.observe_network else None
        cold = None
        strict_output = bool(getattr(args, "strict_output", False))
        try:
            cold_proxy.start()
            if observed_proxy is not None:
                observed_proxy.start()
            before = take_snapshot(root, limits, excludes)
            cold = prepare_cold(
                dict(os.environ), root, limits,
                keep_env=tuple(args.keep_env),
                strict_path=args.strict_path,
                excludes=excludes,
            )
            baseline_digest = take_snapshot(cold.pristine, limits, excludes).digest()
            ledger.append({"type": "snapshot", "run": "before", "state": before.state(),
                           "truncated": before.truncated, "incomplete": before.incomplete[:20]})
            ledger.append({
                "type": "cold_config",
                "removed_env_names": cold.removed_names,
                "kept_env_names": cold.keep_names,
                "copy_stats": cold.copy_stats,
                "coverage_gaps": cold.coverage_gaps,
            })

            observed = run_command(
                argv, root, limits, "observed", env=dict(os.environ),
                proxy=observed_proxy, ledger=ledger,
            )
            baseline_after = take_snapshot(cold.pristine, limits, excludes).digest()
            intact = baseline_intact(baseline_digest, baseline_after)
            ledger.append({"type": "baseline_check", "intact": intact,
                           "before": baseline_digest, "after": baseline_after})
            after_observed = take_snapshot(root, limits, excludes)
            ledger.append({"type": "snapshot", "run": "observed_after", "state": after_observed.state(),
                           "truncated": after_observed.truncated, "incomplete": after_observed.incomplete[:20]})

            cold_result = run_command(
                argv, cold.work, limits, "cold", env=cold.env,
                proxy=cold_proxy, ledger=ledger,
            )
            after_cold = take_snapshot(cold.work, limits, excludes)
            ledger.append({"type": "snapshot", "run": "cold_after", "state": after_cold.state(),
                           "truncated": after_cold.truncated, "incomplete": after_cold.incomplete[:20]})
            ledger.append({
                "type": "commands_seen",
                "run": "observed",
                "bases": _commands_bases(observed),
                "runner_hints": test_runner_hints(observed.process_samples),
                "sample_count": len(observed.process_samples),
                "coverage": "sampled /proc argv; short-lived children may be missed",
            })

            comparison = compare_runs(
                observed, cold_result, before, after_observed, after_cold, cold,
                observed_root=root, ignore=tuple(args.ignore_output),
                normalize_durations=not strict_output, baseline_intact=intact,
            )
            if args.probe and not comparison.converged and limits.max_probe_runs > 0:
                comparison.probe = probe_env_vars(
                    argv, observed, before, after_observed, cold,
                    dict(os.environ), limits, cold_proxy,
                    observed_root=root, ignore=tuple(args.ignore_output),
                    normalize_durations=not strict_output,
                    max_probes=limits.max_probe_runs,
                )
            ledger.append({"type": "comparison", "state": comparison.state()})

            verdicts = []
            if claims_path:
                verdicts = evaluate_all(load_claims(claims_path), Evidence.from_ledger(ledger.path))
                ledger.append({"type": "claim_verdicts", "verdicts": [v.state_dict() for v in verdicts]})
            head = head_of(ledger.path)

            result = _build_result(args, limits, comparison, verdicts, head, started)
            code = _exit_code(verdicts, comparison, args)
            result["exit_code"] = code
            _write_reports(out, result, args.format)
            _print_summary(result, comparison, verdicts, code, out)
            return code
        finally:
            if observed_proxy is not None:
                observed_proxy.stop()
            cold_proxy.stop()
            if cold is not None:
                cold.cleanup()


def _print_summary(result: dict, comparison, verdicts, code: int, out: str) -> None:
    state = "CONVERGED" if comparison.converged else "DIVERGED"
    print(f"coldrun: {state} ({comparison.status}) · exit {code}")
    for item in comparison.divergences[:5]:
        print(f"  divergence: {item['kind']} - {item['detail']}")
    for item in comparison.ambient_candidates[:5]:
        print(f"  candidate: {item['kind']} {item['name']}")
    if verdicts:
        counts = result["claim_summary"]["counts"]
        print(f"  claims: {counts['PASS']} PASS / {counts['FAIL']} FAIL / "
              f"{counts['INCOMPLETE']} INCOMPLETE / {counts['UNVERIFIABLE']} UNVERIFIABLE")
    print(f"  ledger head: {result['ledger']['head']}")
    print(f"  reports: {out}")


def cmd_verify(args: argparse.Namespace) -> int:
    ok, errors = verify_chain(args.ledger)
    if not ok:
        print("coldrun: ledger chain broken", file=sys.stderr)
        for error in errors[:5]:
            print("  " + error, file=sys.stderr)
        return EXIT_INTERNAL
    records = read_records(args.ledger)
    vocab_errors = conformance_errors(records)
    if vocab_errors:
        print("coldrun: ledger event vocabulary invalid", file=sys.stderr)
        for error in vocab_errors[:5]:
            print("  " + error, file=sys.stderr)
        return EXIT_INTERNAL
    evidence = Evidence.from_ledger(args.ledger)
    verdicts = evaluate_all(load_claims(args.claims), evidence)
    os.makedirs(args.out, mode=0o700, exist_ok=True)
    comparison_state: dict = {
        "converged": False,
        "status": "INCOMPLETE",
        "divergences": [],
        "ambient_candidates": [],
        "probe": {},
        "coverage_gaps": ["no comparison event in this ledger; convergence is unknown"],
        "normalizations": [],
    }
    comparison_events = evidence.of_type("comparison")
    if comparison_events:
        comparison_state.update(comparison_events[-1].get("state", {}))

    class _View:
        converged = comparison_state["converged"]
        status = comparison_state.get("status", "INCOMPLETE")
        divergences = comparison_state["divergences"]
        ambient_candidates = comparison_state["ambient_candidates"]
        coverage_gaps = comparison_state.get("coverage_gaps", [])
        def state(self) -> dict:
            return comparison_state

    view = _View()
    result = {
        "schema": SCHEMA,
        "run": {
            "version": __version__, "started": utc_now(), "finished": utc_now(),
            "argv": ["<verify-only>"], "root": "<workspace>",
            "python": platform.python_version(), "platform": platform.platform(),
            "config": {}, "config_sha256": "",
        },
        "comparison": comparison_state,
        "claims": [v.state_dict() for v in verdicts],
        "claim_summary": claim_summary(verdicts),
        "coverage_gaps": comparison_state.get("coverage_gaps", []),
        "cannot_prove": list(CANNOT_PROVE),
        "ledger": {"path": "<verify-ledger>", "head": head_of(args.ledger),
                   "integrity": "verified", "authenticity": "none (local hash chain only)"},
        "exit_code": EXIT_OK,
    }
    code = _exit_code(verdicts, view, args)
    result["exit_code"] = code
    _write_reports(args.out, result, args.format)
    counts = result["claim_summary"]["counts"]
    print(f"coldrun verify: {counts['PASS']} PASS / {counts['FAIL']} FAIL / "
          f"{counts['INCOMPLETE']} INCOMPLETE / {counts['UNVERIFIABLE']} UNVERIFIABLE · exit {code}")
    return code


def cmd_ledger_verify(args: argparse.Namespace) -> int:
    ok, errors = verify_chain(args.ledger, args.head)
    if ok:
        print(f"coldrun: chain OK · head {head_of(args.ledger)}")
        return EXIT_OK
    print("coldrun: chain BROKEN", file=sys.stderr)
    for error in errors[:10]:
        print("  " + error, file=sys.stderr)
    return EXIT_INTERNAL


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "run":
            return cmd_run(args)
        if args.command == "verify":
            return cmd_verify(args)
        if args.command == "ledger-verify":
            return cmd_ledger_verify(args)
        raise UsageError("unknown command")
    except ColdrunError as exc:
        print(f"coldrun: {type(exc).__name__}: {exc}", file=sys.stderr)
        return exc.exit_code
    except (OSError, ValueError) as exc:
        print(f"coldrun: internal error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_INTERNAL


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
