"""Reconcile the observed run with the cold run.

The comparison is deliberately conservative: a matching cold run never proves
the absence of hidden inputs, it only says no divergence appeared inside the
observation boundary. Divergence produces named ambient-dependency candidates.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .config import Limits
from .hermetic import ColdWorkspace, fresh_probe_workspace, probe_candidates
from .proxy import LoopbackProxy
from .redact import redact_text
from .runner import RunResult, run_command
from .snapshot import Snapshot, take_snapshot
from .util import sha256_text

def baseline_intact(before_digest: str, after_digest: str) -> bool:
    """The counterfactual starting tree must not change during the observed run."""
    return bool(before_digest) and before_digest == after_digest


_TEMP_PATH = re.compile(r"/(?:tmp|var/folders/[\w/+-]+)/coldrun-[\w-]+/[^\s\"'<>]*")
_ABS_PATH = re.compile(r"(?<![\w/])(/(?:home|Users|root|opt|srv)/[^\s\"'<>;,)]*)")
_DURATION = re.compile(r"\b\d+(?:\.\d+)?\s*(?:ms|s|seconds?)\b")


@dataclass
class Comparison:
    converged: bool
    status: str = "COMPLETE"
    divergences: list[dict] = field(default_factory=list)
    ambient_candidates: list[dict] = field(default_factory=list)
    probe: dict = field(default_factory=dict)
    coverage_gaps: list[str] = field(default_factory=list)
    normalizations: list[str] = field(default_factory=list)

    def state(self) -> dict:
        return {
            "converged": self.converged,
            "status": self.status,
            "divergences": self.divergences,
            "ambient_candidates": self.ambient_candidates,
            "probe": self.probe,
            "coverage_gaps": self.coverage_gaps,
            "normalizations": self.normalizations,
        }


@dataclass(frozen=True)
class NormalizationPolicy:
    """The deep comparison module's normalization seam.

    One object owns every rule that turns run-specific text into comparable
    text: the three roots, the temp-path shape, duration text and user-supplied
    ignore patterns. Callers hand it a string and get back both the normalized
    text and an audit description. `normalize()` below keeps its old signature
    as an adapter so no caller or external behaviour changes.
    """

    observed_root: str = ""
    cold_root: str = ""
    cold_home: str = ""
    ignore: tuple[str, ...] = ()
    normalize_durations: bool = True

    def roots(self) -> tuple[str, str, str]:
        return (self.observed_root, self.cold_root, self.cold_home)

    def apply(self, text: str) -> str:
        text = text or ""
        for concrete in self.roots():
            if concrete:
                text = text.replace(concrete, "<WORKSPACE>")
        text = _TEMP_PATH.sub("<WORKSPACE>", text)
        if self.normalize_durations:
            text = _DURATION.sub("<DURATION>", text)
        for pattern in self.ignore:
            try:
                text = re.sub(pattern, "<IGNORED>", text)
            except re.error:
                continue
        return text.strip()

    def describe(self) -> list[str]:
        lines = ["run-specific absolute paths -> <WORKSPACE>", "coldrun temp paths -> <WORKSPACE>"]
        if self.normalize_durations:
            lines.append("duration-like text -> <DURATION> (use --strict-output to disable)")
        else:
            lines.append("duration normalization disabled (--strict-output)")
        if self.ignore:
            lines.append(f"{len(self.ignore)} user-supplied ignore pattern(s) -> <IGNORED>")
        return lines


def normalize(
    text: str,
    observed_root: str,
    cold_root: str,
    cold_home: str,
    ignore: tuple[str, ...] = (),
    normalize_durations: bool = True,
) -> str:
    """Replace run-specific paths and timings so two runs can be compared.

    Adapter for the normalization policy. Timing text is normalized by default
    because replay latency differs; --strict-output turns it off when timing is
    part of the behaviour under test.
    """
    return NormalizationPolicy(
        observed_root=observed_root,
        cold_root=cold_root,
        cold_home=cold_home,
        ignore=ignore,
        normalize_durations=normalize_durations,
    ).apply(text)


def _file_state(snap: Snapshot) -> dict:
    return {"files": snap.files, "dirs": sorted(snap.dirs), "dir_modes": snap.dir_modes}


def compare_runs(
    observed: RunResult,
    cold: RunResult,
    before: Snapshot,
    after_observed: Snapshot,
    after_cold: Snapshot,
    cold_ws: ColdWorkspace,
    ignore: tuple[str, ...] = (),
    observed_root: str = "",
    normalize_durations: bool = True,
    baseline_intact: bool = True,
) -> Comparison:
    policy = NormalizationPolicy(
        observed_root=observed_root,
        cold_root=cold_ws.work,
        cold_home=cold_ws.home,
        ignore=ignore,
        normalize_durations=normalize_durations,
    )
    result = Comparison(converged=True, coverage_gaps=list(cold_ws.coverage_gaps))
    result.normalizations = policy.describe()
    obs_out = policy.apply(observed.stdout)
    cold_out = policy.apply(cold.stdout)
    obs_err = policy.apply(observed.stderr)
    cold_err = policy.apply(cold.stderr)

    def divergence(kind: str, got: object, want: object, detail: str) -> None:
        result.divergences.append(
            {"kind": kind, "observed": got, "cold": want, "detail": detail}
        )

    if observed.exit_code != cold.exit_code:
        divergence("exit_code", observed.exit_code, cold.exit_code, "the cold run exited differently")
    if observed.timed_out != cold.timed_out:
        divergence("timeout", observed.timed_out, cold.timed_out, "only one run hit the timeout")
    if obs_out != cold_out:
        divergence("stdout", sha256_text(obs_out), sha256_text(cold_out), "stdout differs after path/timing normalization")
    if obs_err != cold_err:
        divergence("stderr", sha256_text(obs_err), sha256_text(cold_err), "stderr differs after path/timing normalization")
    if _file_state(after_observed) != _file_state(after_cold):
        divergence(
            "files",
            after_observed.digest(),
            after_cold.digest(),
            "final workspace states differ",
        )
    incomplete_sources = []
    for snap, label in ((before, "before"), (after_observed, "observed_after"), (after_cold, "cold_after")):
        if snap.truncated:
            incomplete_sources.append(f"{label} snapshot hit its file/byte cap")
        if snap.incomplete:
            skipped = [redact_text(str(r))[:160] for r in snap.incomplete[:5]]
            result.coverage_gaps.append(f"{label} snapshot skipped paths: {'; '.join(skipped)}")
            incomplete_sources.append(f"{label} snapshot skipped paths")
    escapes = cold_ws.copy_stats.get("symlink_escapes", [])
    if escapes:
        result.coverage_gaps.append(
            f"{len(escapes)} symlink(s) point outside the copied workspace; a child could follow them: "
            + "; ".join(redact_text(str(p))[:120] for p in escapes[:5])
        )
        incomplete_sources.append("escaping symlinks in the cold workspace")
    if not baseline_intact:
        divergence("baseline", "pre-run copy changed during the observed run", "expected unchanged",
                   "the counterfactual starting tree was modified after it was copied")
        incomplete_sources.append("cold baseline altered after creation")
    if incomplete_sources:
        result.status = "INCOMPLETE"
        result.coverage_gaps.append("observation incomplete: " + "; ".join(incomplete_sources))

    result.converged = not result.divergences
    if not result.converged:
        for name in cold_ws.removed_names[:50]:
            result.ambient_candidates.append(
                {
                    "kind": "env_var",
                    "name": name,
                    "evidence": "present in the observed environment, removed from the cold run",
                    "value_recorded": False,
                }
            )
        hosts = sorted({f"{e.get('host')}:{e.get('port')}" for e in cold.proxy_events})
        for host in hosts[:25]:
            result.ambient_candidates.append(
                {
                    "kind": "network",
                    "name": host,
                    "evidence": "the cold run attempted an HTTP(S) request that the loopback proxy denied",
                    "value_recorded": False,
                }
            )
        for match in _ABS_PATH.findall(cold.stderr)[:25]:
            path = redact_text(match)
            if cold_ws.work in path or cold_ws.home in path:
                continue
            result.ambient_candidates.append(
                {
                    "kind": "path_outside_workspace",
                    "name": path[:256],
                    "evidence": "the cold run referenced an absolute path outside the workspace",
                    "value_recorded": False,
                }
            )
        if len(cold_ws.removed_names) > 50:
            result.coverage_gaps.append(
                f"{len(cold_ws.removed_names) - 50} further removed env var names omitted from candidates"
            )
    return result


def _converged_signature(
    observed: RunResult,
    before: Snapshot,
    after_observed: Snapshot,
    probe: RunResult,
    after_probe: Snapshot,
    cold_ws: ColdWorkspace,
    ignore: tuple[str, ...],
    observed_root: str = "",
    normalize_durations: bool = True,
) -> bool:
    policy = NormalizationPolicy(
        observed_root=observed_root,
        cold_root=cold_ws.work,
        cold_home=cold_ws.home,
        ignore=ignore,
        normalize_durations=normalize_durations,
    )
    obs_out = policy.apply(observed.stdout)
    probe_out = policy.apply(probe.stdout)
    obs_err = policy.apply(observed.stderr)
    probe_err = policy.apply(probe.stderr)
    return (
        observed.exit_code == probe.exit_code
        and observed.timed_out == probe.timed_out
        and obs_out == probe_out
        and obs_err == probe_err
        and _file_state(after_observed) == _file_state(after_probe)
        and not before.truncated
        and not after_observed.truncated
        and not after_probe.truncated
    )


def probe_env_vars(
    argv: list[str],
    observed: RunResult,
    before: Snapshot,
    after_observed: Snapshot,
    cold_ws: ColdWorkspace,
    base_env: dict[str, str],
    limits: Limits,
    proxy: LoopbackProxy,
    ignore: tuple[str, ...] = (),
    observed_root: str = "",
    normalize_durations: bool = True,
    max_probes: int = 8,
) -> dict:
    """Restore single env vars to see which one closes the gap.

    This is a single-variable screen, NOT a causal proof and NOT a minimum-cardinality
    search. Values are passed to the child but never recorded. HOME-like variables
    are excluded because restoring them would give the child write access to the
    real home directory.
    """
    cap = min(max_probes, 20)
    candidates = probe_candidates(cold_ws.removed_names, cap)
    unsearched = probe_candidates(cold_ws.removed_names, 200)[len(candidates):]
    report: dict = {
        "enabled": bool(candidates),
        "probes_run": 0,
        "candidates_tested": candidates,
        "restored_by_single_var": [],
        "minimal_set": [],
        "search_truncated": bool(unsearched),
        "unsearched_candidates": unsearched[:25],
        "excluded": sorted(set(cold_ws.removed_names) - set(probe_candidates(cold_ws.removed_names, 200)))[:25],
        "coverage": "single-variable restoration only; interacting variables need a combined probe",
        "limitations": "values are never logged; HOME/TMPDIR/XDG_* are never restored; a match does not prove causality",
    }
    if not candidates:
        return report
    restored: list[str] = []
    for index, name in enumerate(candidates):
        work = fresh_probe_workspace(cold_ws, limits, index)
        env = dict(cold_ws.env)
        if name in base_env:
            env[name] = base_env[name]
        probe = run_command(argv, work, limits, f"probe-{index}", env=env, proxy=proxy)
        after_probe = take_snapshot(work, limits)
        report["probes_run"] += 1
        if _converged_signature(
            observed, before, after_observed, probe, after_probe, cold_ws,
            ignore, observed_root, normalize_durations,
        ):
            restored.append(name)
    report["restored_by_single_var"] = restored
    report["minimal_set"] = restored
    report["minimal_set_semantics"] = (
        "single-variable matches found so far; NOT a proven minimum and NOT a causal proof"
    )
    report["causal_proof"] = False
    if restored:
        report["verdict"] = (
            f"{len(restored)} tested variable(s) independently restored convergence; "
            "this is a screen for leads, not a causal or minimal explanation"
            + (" (search truncated)" if report["search_truncated"] else "")
        )
    elif report["search_truncated"]:
        report["verdict"] = "no single variable restored convergence within the probe cap; search truncated"
    else:
        report["verdict"] = "no single variable restored convergence; check combined variables or non-env inputs"
    return report
