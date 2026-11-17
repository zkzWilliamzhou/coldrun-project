# Implementation plan and workflow

## Stages

| Stage | Owner | Gate |
| --- | --- | --- |
| 1. Fetch and pin skill collections | Manager | Sources manifest with repo, path, tree hash |
| 2. Novelty and adversarial research | Novelty Auditor, Grilling Agent | Both reports written; claims checked |
| 3. Design and approach selection | Manager | Design doc with rejected approaches |
| 4. Core implementation | Implementation Agent | 53 tests pass, clean CLI smoke test |
| 5. Parallel audits | Security, Correctness, Architecture agents | Three reports; findings triaged |
| 6. Fix rounds | Manager and QA agent | Regression test per accepted finding |
| 7. Architecture deepening | Architecture agent + manager | Behaviour contract pinned, suite green |
| 8. Ten adversarial rounds | Selfcheck tool | `tools/selfcheck.py` 10/10 |
| 9. Docs and packaging | Docs agent | README demos verified, wheel builds |
| 10. Final verification | Manager | Full suite, selfcheck, wheel, zip |

## Manager rules

- Every agent gets a written brief with a hard scope. Reports go to
  `docs/qa/`. Agents do not edit product code.
- Findings are triaged by reproduction, not by authority. A finding that a
  probe disproves is rejected with the probe recorded.
- Each accepted finding gets a regression test that would have failed before
  the fix.
- Low-quality work goes back. The selfcheck round failures in R4, R6 and R9
  were triaged this way: two were real product defects (CONNECT host parsing,
  Markdown HTML escaping), one was a bad test expectation (a truncated ledger
  prefix is internally valid). All three were corrected and rerun.
- No refactor that changes a function's behaviour may land. The architecture
  deepening is additive and pinned by `tests/test_behavior_contract.py`.
- No completion claim without a fresh full-suite run and a fresh selfcheck.

## Workflow diagram

```
skills from GitHub ──> novelty audit ──> grilling ──> design doc
                                                       │
                                                       v
                       implementation ──> 53 tests ──> three audits
                                                       │
                            ┌──────────────────────────┼──────────────────────┐
                            v                          v                      v
                     security fixes            correctness fixes     additive deepening
                            └──────────────────────────┼──────────────────────┘
                                                       v
                              10 adversarial rounds ──> fixes ──> final suite
                                                       v
                                          docs, wheel, zip
```

## Verification commands

```bash
python3 -m unittest discover -s tests
python3 tools/selfcheck.py --out docs/qa/selfcheck-results.json
python3 -m compileall -q coldrun tests
python3 -m pip wheel --no-deps --no-build-isolation -w /tmp/wheels .
python3 -m coldrun --help
```
