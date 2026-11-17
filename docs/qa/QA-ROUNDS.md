# Examination rounds

The user asked for more than eight rounds of bug and unsafe-part examination.
Twelve rounds ran. Each row names the evidence file and what changed.

| Round | Focus | Evidence | Result and fix |
| --- | --- | --- | --- |
| 1 | Baseline suite | `tests/` | 53 tests passed after 7 failures fixed: overlay `st_dev` false positives, claims path, stale ledger, caps. |
| 2 | Security audit | `security_audit.md` | 5 accepted findings. `--overwrite` clears all artifacts; append locked; proxy loopback check fixed; post-kill `wait` guarded; head computed once. |
| 3 | Correctness audit | `correctness_audit.md` | 12 accepted findings. Baseline integrity check, directory modes, provenance for test events, timeout semantics, claim path validation, explicit normalization metadata, INCOMPLETE status, strict-output flag, honest probe wording. |
| 4 | Architecture review | `architecture_review.md`, `architecture-review.html` | Two Strong candidates. Only additive ones landed. Behaviour-changing merges rejected. |
| 5 | QA regressions | `tests/test_qa_regressions.py` | 20 new tests for accepted findings. 73 tests passed. |
| 6 | Additive deepening | `coldrun/compare.py`, `tests/test_behavior_contract.py` | `NormalizationPolicy` added; event vocabulary and conformance added; 10 pinned behaviour constants. 87 tests pass. |
| 7 | Selfcheck R1 to R3 | `selfcheck-results.json` | Baseline, secret corpus, filesystem attacks. R3 initially failed on a false-positive HTML detector. |
| 8 | Selfcheck R4 to R6 | `selfcheck-results.json` | Proxy parsing, forged claims, ledger tamper. Found one real proxy defect and one bad test expectation. |
| 9 | Selfcheck R7 to R10 | `selfcheck-results.json` | Resource caps, concurrency, report rendering, packaging. Found one real Markdown escaping defect. |
| 10 | Fix and rerun | `tests/test_round_fixes.py` | CONNECT host validation, Markdown entity escaping, corrected detectors. All 10 rounds PASS. |
| 11 | Behaviour preservation | `architecture-behavior-preservation.md` | Pinned public outputs unchanged by the deepening. Full suite and selfcheck green. |
| 12 | Final verification | `selfcheck-results.json`, suite output | 87 tests, 10/10 rounds, compileall, offline wheel, CLI smoke, README demo. |
| 13 | Wheel content audit | wheel file listing, installed module | The PEP 621-only `pyproject.toml` produced `UNKNOWN-0.0.0` with no package files under this environment's setuptools 59.6. Added `setup.cfg` and a `setup.py` shim; R10 now asserts wheel name, `coldrun/cli.py` and the console script. Both isolated and legacy builds produce `coldrun-0.1.0`. |

## Round 7 detail: what each selfcheck round attacks

- **R1**: full unit suite plus byte compile.
- **R2**: secret shapes in env values, stdout, argv, filenames and claim names.
- **R3**: symlink to a file outside the root, symlink to a directory outside,
  FIFO, bidirectional-override filename, 250-character filename, 30-level
  tree, oversized file with a small cap.
- **R4**: CONNECT authority injection, loopback alias, absolute URI with query,
  relative request, POST with headers, malformed request. Checks that no
  header value, query path or invalid host reaches the ledger.
- **R5**: forged test event, negative claim PASS attempt, timed-out exit code
  claim, unknown claim, `..` path in a claim.
- **R6**: chain validity, byte tamper, truncation against an external head,
  corrupt-ledger refusal, unknown event type.
- **R7**: 3 MB stdout with a 1 KiB cap, a 20-second child with a 0.5-second
  timeout, 40 files with a 5-file cap.
- **R8**: three concurrent ledger writers, two concurrent runs into one
  receipt directory.
- **R9**: HTML tag and event-attribute audit via `html.parser`, Markdown
  entity escaping, no external resources, no ANSI, control characters.
- **R10**: offline wheel build, README demo divergence and named candidate,
  exact exit codes for claim FAIL and config error.

## Defects found and fixed

1. Overlay filesystems report different `st_dev` for files and directories.
   Per-entry device checks rejected every file. Removed the check; depth, size
   and count caps still bound traversal.
2. Relative `--claims` resolved against the process cwd. Now resolved against
   `--root`.
3. A second `coldrun run` appended to an old ledger. Now refused unless
   `--overwrite`, which clears all four artifacts.
4. `--overwrite` left stale reports if a run crashed. Fixed plus an exclusive
   run lock.
5. Concurrent ledger writers could interleave long records. Each append takes
   an exclusive lock and refreshes the head under it.
6. Proxy rejected `127.0.0.2`. Now uses `ipaddress.is_loopback` and documents
   that loopback is not authentication.
7. CONNECT `host:port:evil` was recorded with a colon in the host. Now
   `<invalid-host>` and denied.
8. Directory permission changes did not diverge. Directory modes are hashed.
9. Escaping symlinks were copied without a named gap. Now recorded as
   `symlink_escapes` and surface in coverage gaps.
10. The pristine baseline could change during the observed run. A
    `baseline_check` event and a divergence now record that.
11. `tests_passed` accepted any `test_event`. Now needs a matching `run_id`
    and `source == "coldrun.runner"`.
12. `exit_code` compared killed-process wait status. Timed-out runs return
    INCOMPLETE.
13. Claim paths used `lstrip("./")`, which strips more than a `./` prefix. Now
    `posixpath.normpath` with escape rejection.
14. `coldrun verify` defaulted to converged. Now starts INCOMPLETE.
15. Markdown table cells emitted raw `<script>` from a hostile filename. Now
    HTML entities plus pipe escaping.
16. Truncated snapshots still produced a COMPLETE comparison. Now INCOMPLETE
    with named skipped paths.
17. The probe labelled its first match "minimal" and implied causality. Now
    reports `causal_proof: false` and lead semantics.
18. Duration normalization was invisible and mandatory. Now listed in the
    receipt and disableable with `--strict-output`.
19. The report leaked the absolute ledger path. Now `<receipt-dir>/ledger.jsonl`.
20. The reported head came from a stale computation. Now computed once after
    the final append and asserted equal to the file head.
21. Wheel builds produced `UNKNOWN-0.0.0` with no Python package under
    setuptools 59.6 because only PEP 621 metadata was present. `setup.cfg`
    now carries the metadata; `setup.py` is a shim. R10 verifies the wheel
    name, `coldrun/cli.py` and the console script entry point.

## Rejected findings

- "Proxy port entropy defeats authentication." There is no authentication
  claim to defeat. The docstring was wrong; fixed.
- "The reported head does not match the final file." A direct probe showed
  they matched. The duplicate `head_of` call was dead code and removed.
- "Empty directories do not diverge." A direct probe showed `dirs_added`
  already recorded them. Directory modes were the real gap; fixed.
- "Internal `--` corrupts argv." A parser probe showed it stayed intact.
- "A truncated-to-valid-prefix ledger must be refused by `Ledger`." It is a
  valid chain; only an external head detects truncation. The selfcheck
  expectation was corrected.
- "The HTML report contains scripts." The audit regex flagged plain escaped
  text and the report's own static `<style>` block. Replaced with a real
  `html.parser` audit; the Markdown escaping defect it uncovered was real.

## Final state

`python3 -m unittest discover -s tests`: 87 tests, OK.
`python3 tools/selfcheck.py`: 10/10 rounds PASS.
`python3 -m compileall -q coldrun tests`: OK.
`python3 -m pip wheel --no-deps --no-build-isolation`: wheel produced.
