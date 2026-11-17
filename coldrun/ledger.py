"""Append-only, hash-chained JSONL evidence ledger.

Honest scope: the chain detects accidental edits to recorded bytes. It does
not prove who wrote them, and it does not stop someone with write access from
replacing the whole file. An externally stored head hash detects truncation.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .errors import InternalError
from .redact import redact_value
from .util import canonical_json, sha256_text, utc_now

GENESIS = "0" * 64

# Event vocabulary. Callers still pass plain dicts; these names are the single
# source of truth for conformance checks and for claim evaluators.
EVENT_TYPES = frozenset(
    {
        "run_started", "run_finished", "snapshot", "cold_config", "commands_seen",
        "network", "comparison", "claim_verdicts", "test_event", "baseline_check",
        "receipt_head",
    }
)


def conformance_errors(records: list[dict[str, Any]]) -> list[str]:
    """Report unknown or malformed event types. Additive: no write-path change."""
    errors: list[str] = []
    for index, item in enumerate(records):
        event = item.get("record", {}).get("event", {})
        kind = event.get("type")
        if kind not in EVENT_TYPES:
            errors.append(f"line {index}: unknown event type {kind!r}")
        if "ref" in event:
            errors.append(f"line {index}: reserved field 'ref'")
    return errors


def read_records(path: str | os.PathLike[str]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            records.append(json.loads(line))
    return records


def _tail_head(path: str | os.PathLike[str]) -> tuple[str, int]:
    """Read the last committed hash/seq. Called under the append lock."""
    with open(path, "rb") as handle:
        handle.seek(0, os.SEEK_END)
        size = handle.tell()
        if size == 0:
            return GENESIS, 0
        back = min(size, 1024 * 1024)
        handle.seek(size - back)
        data = handle.read()
    lines = [line for line in data.split(b"\n") if line.strip()]
    if not lines:
        return GENESIS, 0
    try:
        item = json.loads(lines[-1].decode("utf-8"))
        return str(item["hash"]), int(item["record"]["seq"]) + 1
    except (ValueError, KeyError, TypeError) as exc:
        raise InternalError("corrupt ledger tail") from exc


class Ledger:
    """One writer per run. Events are redacted before serialization."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        ok, errors = verify_chain(self.path) if self.path.exists() else (True, [])
        if not ok:
            raise InternalError("refusing to append to a broken ledger: " + "; ".join(errors[:3]))
        self.head, self.count = _tail_head(self.path) if self.path.exists() else (GENESIS, 0)

    def append(self, event: dict[str, Any]) -> dict[str, Any]:
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            try:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX)
            except (ImportError, OSError):
                pass
            head, seq = _tail_head(self.path)
            record = {
                "seq": seq,
                "ts": utc_now(),
                "prev": head,
                "event": redact_value(event),
            }
            digest = sha256_text(canonical_json(record))
            line = canonical_json({"record": record, "hash": digest}) + "\n"
            os.write(fd, line.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        self.head, self.count = digest, seq + 1
        return {"seq": seq, "hash": digest}

    def append_many(self, events: list[dict[str, Any]]) -> None:
        for event in events:
            self.append(event)


def verify_chain(path: str | os.PathLike[str], expected_head: str | None = None) -> tuple[bool, list[str]]:
    errors: list[str] = []
    head = GENESIS
    seq = 0
    try:
        records = read_records(path)
    except (OSError, ValueError) as exc:
        return False, [f"unreadable ledger: {exc}"]
    for item in records:
        if not isinstance(item, dict) or "record" not in item or "hash" not in item:
            errors.append(f"line {seq}: malformed envelope")
            break
        record, claimed = item["record"], item["hash"]
        if record.get("seq") != seq:
            errors.append(f"line {seq}: sequence gap")
        if record.get("prev") != head:
            errors.append(f"line {seq}: broken prev link")
        if sha256_text(canonical_json(record)) != claimed:
            errors.append(f"line {seq}: hash mismatch")
        head = claimed
        seq += 1
    if expected_head is not None and head != expected_head:
        errors.append("head mismatch: file was truncated, replaced or extended")
    return not errors, errors


def head_of(path: str | os.PathLike[str]) -> str:
    ok, _ = verify_chain(path)
    if not ok:
        raise InternalError("cannot read head of a broken ledger")
    records = read_records(path)
    return records[-1]["hash"] if records else GENESIS
