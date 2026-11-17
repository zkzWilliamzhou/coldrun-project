# ADR 0003: architecture deepening must not change behaviour

Status: accepted, 2026-11-14.

## Context

The user asked for `improve-codebase-architecture` and also required that no
function's behaviour change. The architecture reviewer found that the
highest-leverage deepening, collapsing `runner.py`, `proxy.py` and
`observe.py` into one execution module, necessarily changes implementation
and therefore behaviour. Merging the two filesystem walks does the same.

## Decision

Only additive deepenings land:

- `NormalizationPolicy` owns the three-root normalization table in front of
  the existing `normalize()` adapter.
- `EVENT_TYPES` and `conformance_errors()` own the ledger event vocabulary.
- A secret-shape fixture test strengthens the redaction interface.
- `tests/test_behavior_contract.py` pins the observable outputs of the
  touched public functions.

Rejected: module collapses, walk merges, splitting `cmd_run`, renaming event
or coverage fields, changing `redact_value`, `Ledger.append`,
`Snapshot.digest` or exit codes. A future architecture review may propose
them as a separate, behaviour-changing change with its own test migration.

## Consequences

The deepest available structural change stays undone. Knowledge that used to
leak across seams now has one owner without a rewrite. The manager can verify
preservation by running one test file instead of diffing two implementations.

## Reopening condition

Reopen when a second adapter needs the execution interface. One adapter makes
a hypothetical seam; two make a real one.
