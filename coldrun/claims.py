"""Claim-versus-evidence reconciliation.

Four states: PASS, FAIL, INCOMPLETE, UNVERIFIABLE. A missing evidence type
never becomes PASS. Negative claims (no_*) cannot PASS without a mandatory
observation boundary, which this tool does not provide.
"""

from __future__ import annotations

import json
import os
import posixpath
from dataclasses import asdict, dataclass, field
from typing import Any

from .errors import UsageError
from .ledger import read_records

PASS = "PASS"
FAIL = "FAIL"
INCOMPLETE = "INCOMPLETE"
UNVERIFIABLE = "UNVERIFIABLE"

KNOWN_CLAIMS = frozenset(
    {"exit_code", "files_changed", "no_network", "tests_passed", "no_secrets", "commands_allowed"}
)


@dataclass
class Verdict:
    name: str
    state: str
    reason: str
    evidence: list[str] = field(default_factory=list)
    coverage: list[str] = field(default_factory=list)

    def state_dict(self) -> dict:
        return asdict(self)


@dataclass
class Evidence:
    """Views over the ledger's recorded events."""

    events: list[dict] = field(default_factory=list)

    @classmethod
    def from_ledger(cls, path: str) -> "Evidence":
        events: list[dict] = []
        for item in read_records(path):
            event = dict(item.get("record", {}).get("event", {}))
            event["ref"] = "ledger:seq=" + str(item.get("record", {}).get("seq", "?"))
            events.append(event)
        return cls(events=events)

    def of_type(self, kind: str) -> list[dict]:
        return [e for e in self.events if e.get("type") == kind]

    def last_run_finished(self, run: str) -> dict | None:
        matches = [e for e in self.of_type("run_finished") if e.get("run") == run]
        return matches[-1] if matches else None

    def snapshot(self, run: str) -> dict | None:
        matches = [e for e in self.of_type("snapshot") if e.get("run") == run]
        return matches[-1].get("state") if matches else None

    def network_events(self, run: str | None = None) -> list[dict]:
        return [
            e
            for e in self.of_type("network")
            if run is None or e.get("run") == run
        ]

    def commands_seen(self, run: str) -> list[str]:
        matches = [e for e in self.of_type("commands_seen") if e.get("run") == run]
        return list(matches[-1].get("bases", [])) if matches else []

    def test_events(self) -> list[dict]:
        return self.of_type("test_event")

    def refs(self, events: list[dict]) -> list[str]:
        return [str(e.get("ref", "")) for e in events if e.get("ref")]


def parse_claims(obj: Any) -> list[tuple[str, Any]]:
    if isinstance(obj, dict) and "claims" in obj:
        raw = obj["claims"]
        if not isinstance(raw, list):
            raise UsageError("claims must be a list")
        items = raw
    elif isinstance(obj, dict):
        items = [{"name": k, "value": v} for k, v in obj.items() if not k.startswith("$")]
    else:
        raise UsageError("claims file must contain a JSON object")
    if len(items) > 100:
        raise UsageError("too many claims (max 100)")
    parsed: list[tuple[str, Any]] = []
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise UsageError("each claim needs a string name")
        name = item["name"]
        if "value" not in item:
            raise UsageError(f"claim {name!r} has no value")
        value = item["value"]
        if name == "exit_code" and (not isinstance(value, int) or isinstance(value, bool)):
            raise UsageError("exit_code expects an integer")
        if name in ("files_changed", "commands_allowed") and (
            not isinstance(value, list) or not all(isinstance(v, str) for v in value)
        ):
            raise UsageError(f"{name} expects a list of strings")
        if name in ("no_network", "tests_passed", "no_secrets") and not isinstance(value, bool):
            raise UsageError(f"{name} expects true or false")
        parsed.append((name, value))
    return parsed


def canonical_claim_path(value: str) -> str:
    """Normalize a declared path without letting '..' escape the workspace."""
    cleaned = str(value).replace(os.sep, "/")
    if cleaned.startswith("/"):
        raise UsageError(f"absolute claim path is not allowed: {value!r}")
    normalized = posixpath.normpath(cleaned)
    if normalized == ".." or normalized.startswith("../") or normalized == ".":
        raise UsageError(f"claim path escapes the workspace: {value!r}")
    return normalized


def load_claims(path: str) -> list[tuple[str, Any]]:
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise UsageError(f"cannot read claims file: {exc}") from exc
    if size > 1024 * 1024:
        raise UsageError("claims file exceeds 1 MiB")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            obj = json.load(handle)
    except (OSError, ValueError) as exc:
        raise UsageError(f"invalid claims JSON: {exc}") from exc
    return parse_claims(obj)


def _changed_paths(before: dict | None, after: dict | None) -> list[str]:
    if not isinstance(before, dict) or not isinstance(after, dict):
        return []
    a = before.get("files", {})
    b = after.get("files", {})
    if not isinstance(a, dict) or not isinstance(b, dict):
        return []
    changed = set()
    for key in set(a) | set(b):
        if key not in a or key not in b:
            changed.add(key)
        elif a[key].get("sha256") != b[key].get("sha256") or a[key].get("kind") != b[key].get("kind"):
            changed.add(key)
    return sorted(changed)


def _snapshot_incomplete(evidence: Evidence) -> bool:
    for event in evidence.of_type("snapshot"):
        if event.get("truncated") or event.get("incomplete"):
            return True
    return False


def evaluate(name: str, value: Any, evidence: Evidence) -> Verdict:
    if name not in KNOWN_CLAIMS:
        return Verdict(
            name=name,
            state=UNVERIFIABLE,
            reason=f"unknown claim type; supported: {', '.join(sorted(KNOWN_CLAIMS))}",
            coverage=["no evaluator for this claim"],
        )

    if name == "exit_code":
        finished = evidence.last_run_finished("observed")
        if finished is None:
            return Verdict(name, UNVERIFIABLE, "no run_finished event for the observed run")
        actual = finished.get("exit_code")
        if finished.get("timed_out"):
            return Verdict(
                name,
                INCOMPLETE,
                "the run was killed before completion; the wait status is not an exit code",
                evidence=evidence.refs([finished]),
                coverage=["direct child wait status after timeout"],
            )
        return Verdict(
            name,
            PASS if actual == value else FAIL,
            f"observed exit code {actual!r}, claimed {value!r}",
            evidence=evidence.refs([finished]),
            coverage=["direct child exit status"],
        )

    if name == "files_changed":
        before = evidence.snapshot("before")
        after = evidence.snapshot("observed_after")
        if before is None or after is None:
            return Verdict(name, UNVERIFIABLE, "missing before/after snapshot events")
        actual = _changed_paths(before, after)
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            return Verdict(name, UNVERIFIABLE, "files_changed expects a list of paths")
        expected = sorted(canonical_claim_path(v) for v in value)
        if _snapshot_incomplete(evidence):
            return Verdict(
                name,
                INCOMPLETE,
                "a snapshot hit a cap or skipped paths; the changed-file set is incomplete",
                evidence=evidence.refs(evidence.of_type("snapshot")),
                coverage=["bounded filesystem snapshot"],
            )
        return Verdict(
            name,
            PASS if actual == expected else FAIL,
            f"observed {actual!r}, claimed {expected!r}",
            evidence=evidence.refs(evidence.of_type("snapshot")),
            coverage=["bounded filesystem snapshot; paths outside root are not observed"],
        )

    if name == "no_network":
        observed_events = evidence.network_events("observed")
        if observed_events:
            return Verdict(
                name,
                FAIL,
                f"{len(observed_events)} proxied network attempt(s) recorded for the observed run",
                evidence=evidence.refs(observed_events),
                coverage=["opt-in loopback HTTP proxy"],
            )
        started = [e for e in evidence.of_type("run_started") if e.get("run") == "observed"]
        boundary = bool(started and started[-1].get("network_proxy"))
        reason = (
            "the observed run had a proxied HTTP(S) boundary and recorded no attempt; that still "
            "cannot prove a negative because raw sockets, DNS, UDP and clients ignoring proxy "
            "variables are unobserved"
            if boundary
            else "no mandatory network boundary; proxy silence cannot prove a negative. Raw sockets, "
            "DNS, UDP and clients ignoring proxy variables are unobserved"
        )
        return Verdict(
            name,
            UNVERIFIABLE,
            reason,
            coverage=[
                "observed-run proxy boundary: " + ("enabled" if boundary else "disabled"),
                "HTTP(S) proxy only when --observe-network is used",
            ],
        )

    if name == "tests_passed":
        valid_run_ids = {
            e.get("run_id")
            for e in evidence.of_type("run_started")
            if e.get("run") == "observed" and e.get("run_id")
        }
        events = [
            e
            for e in evidence.test_events()
            if e.get("exit_code") == 0
            and e.get("target")
            and e.get("run_id") in valid_run_ids
            and e.get("source") == "coldrun.runner"
        ]
        if events:
            return Verdict(
                name,
                PASS,
                f"{len(events)} provenanced test-runner event(s) with exit 0",
                evidence=evidence.refs(events),
                coverage=["explicit machine-readable test event with matching run id"],
            )
        runners = evidence.commands_seen("observed")
        unprovenanced = [e for e in evidence.test_events() if e.get("source") != "coldrun.runner" or e.get("run_id") not in valid_run_ids]
        reason = (
            f"{len(unprovenanced)} test event(s) rejected for missing provenance"
            if unprovenanced
            else "no machine-readable test event; /proc sampling and prose cannot prove a suite ran"
        )
        return Verdict(
            name,
            UNVERIFIABLE,
            reason,
            evidence=evidence.refs(evidence.of_type("commands_seen")),
            coverage=[f"sampled runner names: {', '.join(runners) if runners else 'none'}"],
        )

    if name == "no_secrets":
        finished = evidence.last_run_finished("observed")
        markers = bool(finished and finished.get("secret_markers_seen"))
        return Verdict(
            name,
            INCOMPLETE if markers else UNVERIFIABLE,
            "secret-shaped content was redacted; a regex heuristic cannot prove absence"
            if markers
            else "regex redaction is a heuristic; absence of a marker is not proof",
            evidence=evidence.refs([finished] if finished else []),
            coverage=["output redaction markers only; file contents and memory are unscanned"],
        )

    if name == "commands_allowed":
        if not isinstance(value, list):
            return Verdict(name, UNVERIFIABLE, "commands_allowed expects a list of names")
        allowed = {str(v) for v in value}
        seen = set(evidence.commands_seen("observed"))
        outside = sorted(seen - allowed)
        if outside:
            return Verdict(
                name,
                FAIL,
                f"sampled commands outside the allowlist: {outside!r}",
                evidence=evidence.refs(evidence.of_type("commands_seen")),
                coverage=["sampled /proc argv"],
            )
        return Verdict(
            name,
            INCOMPLETE,
            "sampling can miss short-lived children and there is no pre-execution enforcement",
            evidence=evidence.refs(evidence.of_type("commands_seen")),
            coverage=["sampled /proc argv only"],
        )

    raise AssertionError("unreachable")


def evaluate_all(claims: list[tuple[str, Any]], evidence: Evidence) -> list[Verdict]:
    verdicts = [evaluate(name, value, evidence) for name, value in claims]
    for verdict in verdicts:
        if verdict.name.startswith("no_") and verdict.state == PASS:
            verdict.state = UNVERIFIABLE
            verdict.reason = "negative claim downgraded: no mandatory observation boundary exists"
            verdict.coverage.append("negative-claim rule")
        if verdict.state == PASS and not verdict.evidence:
            verdict.state = UNVERIFIABLE
            verdict.reason = "PASS downgraded: no ledger evidence reference backs this verdict"
            verdict.coverage.append("evidence-reference rule")
    return verdicts


def summary(verdicts: list[Verdict]) -> dict:
    counts = {state: 0 for state in (PASS, FAIL, INCOMPLETE, UNVERIFIABLE)}
    for verdict in verdicts:
        counts[verdict.state] = counts.get(verdict.state, 0) + 1
    return {"total": len(verdicts), "counts": counts}
