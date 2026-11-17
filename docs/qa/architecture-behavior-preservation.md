# Architecture deepening: behaviour preservation

The user required `improve-codebase-architecture` to be used while no
function's behaviour changed. The architecture reviewer applied the skill's
vocabulary (module, interface, depth, seam, adapter, leverage, locality,
deletion test), ranked candidates, and marked every behaviour-changing
refactor as rejected. See `architecture_review.md`.

## What landed (additive only)

1. **`NormalizationPolicy` in `compare.py`.** The three-root normalization
   table, temp-path regex, duration rule and ignore patterns now live in one
   deep module. `normalize()` keeps its old signature as a thin adapter.
   `compare_runs` and `_converged_signature` call the policy instead of
   repeating four calls.
2. **Event vocabulary in `ledger.py`.** `EVENT_TYPES` and
   `conformance_errors()` give the event names one owner. `Ledger.append`
   keeps its signature; every caller still passes a dict.
3. **Secret-shape fixture at the ledger interface.**
   `test_qa_regressions.py` and the selfcheck feed every credential shape
   through `Ledger.append` and assert the serialized file contains none.

## What was rejected

Collapsing `runner.py`, `proxy.py` and `observe.py`; merging
`take_snapshot` and `copy_workspace`; splitting `cmd_run`; renaming coverage
strings or event fields; changing `redact_value`, `Ledger.append`,
`Snapshot.digest` or the exit-code mapping. Each one changes behaviour.

## Proof

`tests/test_behavior_contract.py` pins the observable outputs of the public
functions the deepening touched. The constants come from the implementation
that existed before the deepening:

- `normalize()` exact output for three roots, a temp path, duration text and
  an ignore regex, plus strict-output and invalid-regex cases.
- `NormalizationPolicy.apply()` must equal `normalize()` on the same input.
- `redact_text`, `redact_url`, `canonical_json`, `html_text`,
  `sanitize_bytes` exact outputs.
- `evaluate_all` verdict states and `parse_claims` output.
- Exit code integers, `GENESIS`, event vocabulary membership.
- `proxy_env` exact dictionary, `Snapshot.diff` exact change sets.

Any refactor that changes one of these results fails a test.

## Verification chain

| Step | Tests | Selfcheck |
| --- | --- | --- |
| Before deepening | 73 pass | not yet written |
| After additive deepening | 87 pass | 10/10 rounds |
| After QA round fixes | 87 pass | 10/10 rounds |
| Final | 87 pass | 10/10 rounds |

The selfcheck reruns the full suite inside R1, so the final selfcheck result
also certifies the suite at the moment of packaging.
