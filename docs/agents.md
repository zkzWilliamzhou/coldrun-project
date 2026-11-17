# Agent roster and strict-manager log

The manager wrote every brief, read every report, reproduced findings before
accepting them, and sent flawed work back. Agents produced Markdown reports
only. No agent edited product code.

| Agent | Brief | Output | Manager verdict |
| --- | --- | --- | --- |
| Novelty Auditor | Hostile prior-art search for a claim-versus-reality CLI, star-ceiling reality check | `docs/qa/research_novelty.md` | Accepted with correction: several cited packages could not be verified by registry lookup. See `research-notes.md`. Concept A rejected. |
| Grilling Agent | Attack epistemics, secret handling, evasion, adoption, define Done | `docs/qa/research_grilling.md` | Accepted. Its four-state rule, negative-claim rule, redaction rule and 30-second demo became hard requirements. |
| Implementation Agent | Build the CLI, observers, claim evaluation, reports, tests | `coldrun/*.py`, `tests/*.py` | Accepted after 7 failures fixed: overlay st_dev false positives, claims path resolution, stale ledger reuse, snapshot caps. |
| Security Auditor | Find concrete defects, rank by severity, do not edit | `docs/qa/security_audit.md` | Accepted 5 findings: stale reports on `--overwrite`, duplicate head computation, non-atomic appends, hard-coded loopback check, second `wait()` after kill. Rejected the "low port entropy is authentication" framing as a documentation error, then fixed the docstring. |
| Correctness Auditor | Find wrong or misleading answers, name theatrical tests | `docs/qa/correctness_audit.md` | Accepted 12 findings. Rejected 4 after direct probes: the reported head already matched the file, empty directories already diverged, internal `--` stayed in argv correctly, and directory modes were a real gap that needed a fix. |
| Architecture Reviewer | Apply improve-codebase-architecture vocabulary, rank deepening candidates, reject behaviour changes | `docs/qa/architecture_review.md`, `docs/architecture-review.html` | Accepted C1 (additive NormalizationPolicy), C2 (event vocabulary plus conformance), C3 (secret-shape fixture). Rejected C6 and the runner/proxy/observe collapse because they change behaviour. |
| QA Agent | Ten adversarial rounds with evidence | `tools/selfcheck.py`, `docs/qa/selfcheck-results.json` | First run 7/10. R4 and R9 exposed two real defects; R6 exposed a bad test expectation. All three fixed. Second run 10/10. |
| Docs Agent | README, design, glossary, ADRs, packaging | `README.md`, `docs/*` | Accepted after verifying the demo, exit codes and wheel build. |

## Revision log

1. Implementation Agent: 53 tests green after fixing overlay filesystem
   `st_dev` handling, claims path resolution, and stale-ledger refusal.
2. Security Auditor finding: `--overwrite` now clears all four receipt files
   under an exclusive run lock. Ledger appends take an exclusive file lock and
   refresh the head under that lock.
3. Security Auditor finding: proxy accepts any loopback source address and its
   docstring now says loopback is not authentication.
4. Correctness Auditor finding: `tests_passed` needs run-id and provenance;
   timed-out runs cannot satisfy `exit_code`; claim path normalization uses
   `posixpath` and rejects escape; `--observe-network` shows up in coverage.
5. Correctness Auditor finding: directory modes are recorded; escaping
   symlinks become named coverage gaps; the pristine baseline gets verified
   after the observed run; snapshots mark the comparison INCOMPLETE.
6. Correctness Auditor finding: `coldrun verify` starts from INCOMPLETE and
   admits no convergence unless this ledger contains a comparison event.
7. QA round R4: CONNECT authorities with an injected colon now become
   `<invalid-host>` and get denied.
8. QA round R9: Markdown table cells escape `&`, `<`, `>` and backticks so a
   Markdown-to-HTML renderer cannot turn a filename into a live tag.
9. Architecture deepening: `NormalizationPolicy` owns the three-root table.
   `normalize()` remains an adapter. `tests/test_behavior_contract.py` pins
   the pre-deepening outputs.

## Final numbers

87 unit and regression tests. Ten selfcheck rounds. Zero secret values in
artifacts under the adversarial corpus. Wheel builds offline.
