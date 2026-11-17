# coldrun correctness audit: plausible but wrong receipts

## Executive summary
The suite is green, but several checks assert behaviour that is **not the property users will infer**. The main risks are:

1. **The cold baseline is mutable, so “counterfactual” is not a reset.** A cold run that writes outside the copied tree, or that is resumed after an observed run, is compared against a non-identical starting state; the report still calls it a cold replay.
2. **Path normalization can declare convergence for visibly different outputs and can turn real changes into identical snapshots.** It is not identity-preserving and is applied before diffing/hashing.
3. **The probe can label an arbitrary removed environment variable “causal” when the real cause was a filesystem difference, output difference, or timeout.** Its report also uses the word *minimal* without justification.
4. **`coldrun verify` reuses a comparison object that may come from a different ledger, and its exit-code contract is inconsistent about which claims get a verdict.** It can print PASS/FAIL/UNVERIFIABLE without requiring the named claim’s evidence to exist.
5. **The recorded ledger head does not necessarily match the final file.** `head_of()` is called twice, and the report uses a stale value; a late append changes the file but not the receipt.
6. **Several tests are theatrical.** They pass vacuously or do not test the claimed contract.

## 1. Counterfactual replay is not reset semantics

### The cold workspace can be altered after creation
`prepare_cold()` creates `pristine` and then copies it once to `work` (coldrun/hermetic.py:66-71). It does not mark `work` read-only, snapshot it again, nor verify that the observed run did not already modify the source root before the copy. The cold command later executes in `work`. Nothing prevents a command from writing to `TMPDIR`, `/tmp`, a sibling directory, or a symlink target that resolves outside `work`.

`copy_workspace()` only records `outside_dest` for entries whose *name* escapes `ddir`; a copy target whose real path resolves elsewhere via symlinks can still be created (coldrun/snapshot.py:195-198). A symlink at the destination is created with `os.symlink(link, target)`; the link target is not validated.

**Scenario.** The observed command creates `/tmp/coldrun-XYZ/home/cache.db`, then the cold command sees an empty cache and behaves differently. The diff compares post-observed-root with post-cold-work, so the comparison is still well-formed, but the premise “cold started from pre-run state” is false.

**Current tests miss it.** `test_3_symlink_escape_does_not_leak_outside_content` only checks that link *content* does not enter the report. `test_copy_preserves_symlink_and_skips_fifo` checks data fidelity, not target safety. No test writes outside the copied tree and then checks whether cold is still described as counterfactual.

**Regression test.** Create a pristine root, run an observed command that writes to a path outside the copied workspace (a real tmp path, a separately mounted directory, or a symlink target that resolves outside), run the cold replay, and assert: (a) the receipt explicitly records `outside_root_writes_detected` with paths; (b) the comparison is downgraded to INCOMPLETE/UNVERIFIABLE rather than CONVERGED; and (c) if the cold command altered `work` after the before-snapshot, that state difference is not silently treated as an observed-only change. The test must fail today.

### Empty directories and file modes are weakly represented
`Snapshot.dirs` is sorted, but an empty directory and a missing directory can both be absent from `files`. `test_hashes_and_diff` only exercises a directory that contains a new file. A command that creates an empty directory, changes only permissions, or changes ownership will not necessarily diverge.

`copy_workspace()` copies regular-file permissions with `chmod` but not directory permissions or ownership; `take_snapshot()` records `mode` for regular files, but the comparison’s `_file_state()` compares `files` and `dirs`, not permission-by-permission equality (coldrun/snapshot.py:159-160, coldrun/compare.py:63-64).

**Scenario.** A build creates `dist/` (empty) in the observed run only. The snapshot comparison reports convergence. Alternatively, a command requires `0700` on a directory; both snapshots have the directory, so the replay falsely matches.

**Current tests miss it.** `test_hashes_and_diff` uses file content changes and a subdirectory that contains a file. No test asserts that empty-directory creation or permission changes produce a `files`/`dirs` divergence.

**Regression test.** Build a tree with an empty directory and a permission-only mutation. Snapshot before/after and assert `diff["dirs_added"]` or `diff["changed"]` records them. For permissions, use two files with identical content and different modes and assert they are reported as modified. These should fail now.

### Excluded and oversize files may hide the actual change
`take_snapshot()` silently skips entries matching exclude patterns; oversize files get `kind: oversize` with no content hash, and the copy loop records `truncated` but continues copying other files (coldrun/snapshot.py:98-99, 128-136, 210-215).

**Scenario.** The actual dependency or output is in `.git`, `node_modules`, an ignored build artifact, or an oversize log. The snapshots are marked incomplete, but the `files_changed` evaluator only downgrades when it sees `truncated`/`incomplete` on a relevant event. A `commands_allowed` or `files_changed` claim can still be reported as INCOMPLETE with no strong guarantee that the omitted path is named.

**Current tests miss it.** `test_caps_truncate` checks truncation but not which path was omitted. `test_incomplete_snapshot_downgrades` checks one happy downgrade. There is no test asserting that an ignored/oversize *changed* path becomes a named coverage gap and prevents PASS.

**Regression test.** Place a changed file under each of `.git`, `node_modules`, and an oversize threshold. Run `files_changed` claiming an empty list. Assert FAIL or INCOMPLETE, and that the omitted path or glob appears in `coverage_gaps`. Add a separate assertion that an oversize-changed file’s `kind` is recorded and the diff does not silently treat it as unchanged.

### “Files outside root are not observed” is a negative claim, not a verification result
`files_changed`’s coverage text says outside-root paths are unobserved (coldrun/claims.py:188). This is not the same as detecting them. The current implementation does not distinguish “I observed no changes” from “the change may have happened where I cannot look.”

**Regression test.** Write a file outside the root, run the command, evaluate `files_changed`, and assert the receipt’s evidence includes an explicit `unobservable_paths` list and the claim is never PASS solely because no in-root change was seen.

## 2. Snapshot normalization can hide real differences

### Output normalization is lossy and asymmetric with evidence
`normalize()` replaces three concrete paths with `<WORKSPACE>`, substitutes temporary-path regexes and duration regexes, and applies user-supplied regexes before any comparison (coldrun/compare.py:47-60). This is useful for stabilizing output, but it is then used to compute `divergences` and digest output for the report.

**Scenario A — false convergence.** Both runs print `/home/user/project` and `/opt/project`, respectively. If both roots map to the same replacement string and all other text matches, `obs_out == cold_out` and no stdout divergence is recorded, even though the paths are materially different.

**Scenario B — false divergence / non-minimality.** A path happens to contain a duration-like token, PID, random string matching a user regex, or a substring equal to one of the workspaces. The normalization changes one run’s output but not the other, producing a divergence whose cause is the normalizer, not the program.

**Scenario C — secret/identity leakage by equivalence class.** Two outputs differing only in the replaced token become equivalent; conversely, two outputs with different irrelevant timing text can become equivalent. The normalizer creates an equivalence relation that is not the user’s intended “same observable behaviour.”

**Current tests miss it.** There is no test asserting that normalization is injective on relevant path suffixes, nor that the normalized text is preserved in evidence. `test_clean_command_converges` proves only one benign case.

**Regression test.** Create two runs that produce outputs differing only in a root-derived path suffix not shared by the replacement string; assert divergence and that the unnormalized difference is retained in the event. Separately, produce outputs identical except for a duration-like substring and assert divergence is reported as a normalization artifact unless the user explicitly opted into timing normalization.

### `files_changed` normalization may erase leading-separator distinctions
`expected` is normalized with `str(v).replace(os.sep, "/").lstrip("./")` (coldrun/claims.py:174). `before`/`after` snapshot paths come from `relative_path()`, which replaces separators with `/`. This is mostly consistent, but `lstrip("./")` strips any leading characters that are `/` or `.`, not only the exact prefix `./`.

**Scenario.** A claimant submits a path such as `".../etc/passwd"` or `"./././a"`; the lstrip behaviour is broader than documented and can map distinct claim strings to the same expected list.

**Current tests miss it.** `test_files_changed` tests `"a.py"` and `"b.py"`. No test uses `..`, repeated `./`, or oddly prefixed paths.

**Regression test.** Evaluate `files_changed` with `["././a", "b/../b", "sub//file"]` against snapshots containing exactly `["a", "b", "sub/file"]`. Assert the normalized expected list equals the canonical ledger paths, and assert that a claim containing `..` that would resolve outside the root is rejected rather than normalized into a false match.

## 3. The probe does not establish causality or minimality

### `minimal_set` is merely the first successful restore
`probe_env_vars()` iterates candidates in order, restores one variable at a time, and sets `minimal_set = restored[:1]` as soon as any single-variable restore converges (coldrun/compare.py:206-222). It does not test subsets of restored variables, does not attempt pair/minimum-cardinality search, and stops searching once one works.

**Scenario.** `AAA_DEMO_TOKEN` and `AAA_DEMO_CONFIG` jointly control behaviour, but restoring `AAA_DEMO_TOKEN` happens to change output to match. The report says `minimal_set: [AAA_DEMO_TOKEN]` and “at least one variable independently restores convergence.” That is not minimal and may be wrong.

A second real concern: the probe compares stdout/stderr/files/exit against the *observed* run. If the non-env difference disappears for an unrelated reason in one probe (timing, network flake, randomness), the first probe that happens to converge is falsely named causal.

**Current tests miss it.** `test_env_dependency_diverges_and_probe_names_it` asserts only that the known token is in `minimal_set`. `test_probe_denylist_never_restores_home` tests denylist membership, not minimality or causal validity.

**Regression test.** Construct a command dependent on two variables and a separate filesystem/config dependency. Run the probe with an oracle that records which candidate *should* be identified. Assert that `minimal_set` is a subset of a true explanation and that, when only a combination works, the report says “interaction” rather than returning a single-element minimal set. Add a test where a non-env change causes observed/cold divergence and no single-variable probe genuinely explains it; assert the probe returns no false causal variable.

### The probe’s cap may be silently ineffective
`probe_env_vars` accepts `max_probes` but loops over `candidates[:max_probes]` while `run` also passes `max_probes=min(limits.max_probe_runs, 8)` (coldrun/compare.py:207, 298). The work cap is bounded, but there is no assertion that the total spawned probe processes cannot exceed a documented constant. More importantly, the “minimal” label is output even when `max_probes < len(candidates)`.

**Regression test.** Set `max_probes` lower than the number of candidate variables and cause the true causal variable to be after the cap. Assert the report does not claim minimality or causality; it should state the search was truncated and name the unsearched candidates.

## 4. Claim semantics can return misleading answers

### `exit_code` is meaningful even when timed out, but the semantics are murky
`run_command()` sets `timed_out=True` and waits up to 10 seconds for the killed process; `exit_code` is whatever `proc.wait()` returns (coldrun/runner.py:144-152). On Linux, a SIGKILLed child typically yields a negative “exit code” (e.g. `-9`), which is not an exit code at all. The receipt stores and compares this value literally.

**Scenario.** An observed command times out and is killed; the cold command times out and is also killed. Their “exit codes” may both be `-9`, producing PASS for an `exit_code` claim even though neither run completed. Conversely, identical timeouts may diverge because one kill happened to return a different wait status.

**Current tests miss it.** `test_timeout_kills_the_child` checks `timed_out` and non-zero exit. `test_exit_code_and_unknown` uses a clean exit-0 case. No test evaluates an `exit_code` claim against a timed-out run, and no test asserts that timeout state overrides raw exit comparison.

**Regression test.** Run a command guaranteed to time out in both observed and cold modes. Assert that `exit_code` claims are either FAIL or INCOMPLETE when `timed_out` is true, and that the verdict reason distinguishes “completed with status X” from “killed before completion.”

### `--observe-network` changes the run but the negative claim still says UNVERIFIABLE
When `--observe-network` is supplied, the observed run receives proxy environment variables, while the cold run gets a proxy regardless of that flag (coldrun/cli.py:241-267). The `no_network` evaluator returns UNVERIFIABLE when there are no observed network events, without checking whether the proxy boundary was actually enabled for the observed run (coldrun/claims.py:191-206).

**Scenario.** A user expects `--observe-network` to provide a verification boundary. If the proxy is bypassed or records no event, coldrun says UNVERIFIABLE with no indication that the attempted evidence collection changed the observed program’s behaviour. This is technically conservative but misleading because the presence/absence of the flag changes the semantics of the claim.

**Current tests miss it.** `test_no_network_is_unverifiable_and_strict_fails` checks proxy-disabled runs. `test_9_observe_network_records_attempt_without_headers` checks FAIL on a recorded event. Neither checks that a no-event result distinguishes “boundary enabled, no traffic” from “boundary disabled, unknown.”

**Regression test.** Run identical commands with and without `--observe-network` and no proxy event. Assert the verdict records whether the network boundary was active during the observed run. The no-event, boundary-active case should not silently collapse into the same UNVERIFIABLE reason as the boundary-inactive case.

### `tests_passed` accepts fabricated events
The evaluator requires a `test_event` with `exit_code==0`, `target`, and `run_id`, then returns PASS (coldrun/claims.py:208-221). The ledger is append-only and events can be inserted by anyone who can write it; there is no provenance check, signature, or requirement that the event correlate with a recorded child process.

**Scenario.** A malicious or mistaken agent inserts `{"type":"test_event","exit_code":0,"target":"pytest","run_id":"x"}` into the ledger. The claim becomes PASS even if no test runner executed.

**Current tests miss it.** `test_tests_passed_requires_explicit_event` verifies that a legitimate event passes. It does not test an event with no matching process sample, or an event injected after the run.

**Regression test.** Build a ledger with a `test_event` whose `run_id`/command does not correspond to any observed command or process sample. Assert the verdict is INCOMPLETE or UNVERIFIABLE, and that evidence includes a provenance mismatch. A positive test must additionally require the test command to appear in `commands_seen` or process samples.

### `commands_allowed` can be a false PASS due to sampling
The evaluator returns INCOMPLETE when no sampled command is outside the allowlist (coldrun/claims.py:258-264). That is honest, but it never returns PASS; it cannot prove absence. More importantly, the sampled base names are capped at 100, taken from the last process sample only, and short-lived children may be missed.

**Scenario.** A forbidden command runs briefly and is not in the sample; the claim gets INCOMPLETE. That is not wrong, but it is easy for a user to interpret INCOMPLETE as “nothing bad observed.” Theatrically, the coverage note is the only protection.

**Current tests miss it.** No test creates a short-lived forbidden child and confirms it is missed, then asserts the receipt explicitly says “could not determine” rather than “allowed.”

**Regression test.** Spawn a rapid `sh -c 'kill -9 $$'` or similarly short-lived disallowed command. Assert the receipt states that missing samples prevent a positive allowlist claim, and that a missed-child scenario is distinguished from a genuinely empty sample.

## 5. `coldrun verify` can compare the wrong comparison and claim PASS without evidence

### Comparison reuse can cross ledgers
`cmd_verify()` calls `Evidence.from_ledger(args.ledger)` once, iterates *all* `comparison` events, and `update()`s a shared dict with later events’ state (coldrun/cli.py:350-352). It does not check that the comparison event belongs to the same run/ledger identity as the claims, nor does it require any comparison event at all.

**Scenario.** A user verifies claims against ledger A, but the `--out` directory or a concatenated ledger contains a `comparison` event from ledger B. The receipt can report convergence/divergence and claims based on mixed evidence. Worse, if no comparison event exists, `converged=True` is the default and a claim can appear PASS without any comparison having occurred.

**Current tests miss it.** `test_verify_only_reuses_ledger` uses the same run that produced the ledger. It does not test a foreign comparison event or a ledger lacking one.

**Regression test.** Construct two ledgers: one with a divergent comparison and one with a successful observed run. Point `--ledger` at the second and verify a claim; assert the result rejects mismatched comparison provenance or clearly marks the comparison as absent. Add a case with zero comparison events and assert claims cannot reach PASS solely from a default True state.

### Evidence absence does not prevent a named verdict
`evaluate()` returns UNVERIFIABLE when key evidence is absent, but the report construction and CLI do not enforce a global rule that a PASS claim must have a recorded evidence reference of the appropriate type. A malformed event with a matching type but missing fields may not produce PASS, but the contract is scattered across evaluators rather than centralized.

**Scenario.** A ledger has a `snapshot` event with no `state` and a `files_changed` claim. The current evaluator will UNVERIFIABLE, which is correct, but there is no top-level assertion that every PASS verdict has non-empty typed evidence.

**Current tests miss it.** `test_files_changed` uses fully populated snapshots.

**Regression test.** For each claim type, build a ledger with zero events and one with a type-matched but content-empty event. Assert all PASS claims are impossible and that each PASS has at least one ledger reference of the exact required type.

### `verify_chain` accepts a broken ledger if `expected_head` is omitted
`verify_chain()` returns the boolean validity of the chain. `cmd_verify()` only checks `ok`; it does not require the comparison and claim events to be internally complete (coldrun/cli.py:340-346). The current `test_ledger_verify_detects_tamper_and_truncation` catches chain tampering, but it does not verify that `coldrun verify` refuses an incomplete evidence set.

**Regression test.** Truncate a valid ledger after the observed run but before a relevant snapshot claim event. Assert `coldrun verify` exits non-zero and the receipt does not contain a PASS claim.

## 6. Ledger/report consistency: the receipt head can lie

### The reported head is recomputed too early
In `cmd_run`, the code calls `head_of(ledger.path)` into `head`, appends a `receipt_head` event, then calls `head_of()` again but assigns it to the *same* local `head` without updating the report (coldrun/cli.py:306-310). The receipt is built using the pre-append head.

**Scenario.** A receipt is generated and stored. A reader later verifies the chain and gets the post-append head. The report’s “ledger head” does not match the current file’s final hash. This is a direct wrong answer about ledger state.

**Current tests miss it.** `test_clean_command_converges` verifies chain validity but not equality between the reported head and the final file hash. `test_expected_head_detects_truncation` checks external head checking, not internal consistency.

**Regression test.** Run coldrun, then assert `head_of(report.json["ledger"]["path"]) == report.json["ledger"]["head"]`. Repeat with a non-empty ledger, `--overwrite`, and with custom limits to ensure the final append is included.

### Snapshot truncation is recorded but “complete” state may still be reported
The CLI records `truncated` and `incomplete` on snapshot events, while `compare_runs()` appends a generic coverage gap when any snapshot is truncated (coldrun/cli.py:255-279, coldrun/compare.py:103-106). The report does not consistently say “comparison is incomplete” in its high-level verdict; it may report CONVERGED with a coverage gap note.

**Scenario.** A snapshot hits the file cap. The receipt can still say CONVERGED and `files_changed` may be INCOMPLETE, but the top-level comparison is not obviously incomplete.

**Current tests miss it.** `test_incomplete_snapshot_downgrades` covers the claim evaluator, not the receipt comparison state.

**Regression test.** Run a command that changes a file past the snapshot cap. Assert the report’s `comparison` has a explicit `complete: false` or `status: INCOMPLETE` field, and that the report text does not say “final workspace states match” as if the observation were exhaustive.

## 7. CLI parsing produces surprising command lines

### `--` is kept in argv
`_command_argv()` only removes a leading `--` if it is the *first* element. When argparse’s REMAINDER passes through a command that itself uses `--`, the second `--` remains in the executed argv (coldrun/cli.py:124-130).

**Scenario.** `coldrun run -- git diff --stat -- src` results in `argv=['--','git','diff','--stat','--','src']`. Git may interpret the leading `--` as end-of-options, but the executed command is not the user’s intended literal command. More subtly, a tool that distinguishes `cmd --` from `cmd` will behave differently.

**Current tests miss it.** No test asserts argv contents after a command-internal `--`.

**Regression test.** Parse `run --root /tmp --out .coldrun -- git log --oneline -- src` and assert argv is `["git","log","--oneline","--","src"]` with exactly one terminating `--`. Add a test for `--` as the command itself, e.g. `find . -exec grep -- {} +`.

### `argv[0]` that looks like a coldrun option is safe only by REMAINDER semantics
`build_parser()` uses `nargs=argparse.REMAINDER`, which usually sends everything after `--` to `argv`. But if a user forgets `--`, `coldrun run --root . -c 'print(1)'` will try to parse `-c` as a coldrun option. There is no explicit guard requiring `--` when the command has option-like tokens.

**Scenario.** `coldrun run --root . ./configure --prefix=/usr/local` works because REMAINDER begins at `./configure`, but `coldrun run -- ./configure --prefix=/usr/local` leaves a spurious `--` in argv[0]. The help text says “command to run, preceded by --”, but a malformed invocation yields a parser error rather than a clear “missing --” message.

**Regression test.** Parse a command with no `--` and option-like tokens; assert a clear `UsageError` naming the missing `--`. Parse a command with internal `--` and assert argv is normalized.

### `--root`/`--out` overlap is under-specified
`_out_dir()` resolves relative `--out` against `--root`. If `--out` equals `--root`, or a subdirectory of root is chosen as out, the ledger and reports become part of the observed workspace (coldrun/cli.py:133-134). The CLI checks for an existing ledger but does not reject an `--out` inside the root when it would change the next snapshot.

**Scenario.** `coldrun run --root /repo --out /repo/.coldrun` is the default and is excluded. But `coldrun run --root /repo --out /repo/artifacts` is allowed; the next run will see `artifacts/` unless excluded.

**Current tests miss it.** `test_rerun_in_same_out_is_refused` only checks repeated runs.

**Regression test.** Run coldrun with `--out` as a subdirectory of `--root` that is not auto-excluded. Assert the receipt records that the out directory was added to excludes, or rejects the configuration, and that the second run’s snapshot does not count the receipt/ledger as an observed change.

### Relative paths and CWD assumptions
`--root` defaults to `.`, and `--claims` is resolved relative to root only if not absolute. `--out` may be relative to the current working directory or root depending on whether it is absolute. This creates three different path bases in one command.

**Scenario.** A user runs `coldrun run --root subdir --claims claims.json` from a parent directory. If `claims.json` is in the parent, the relative-to-root resolution fails; if it is in `subdir`, it succeeds. This is plausible but not documented in the test suite.

**Regression test.** Create root `/a`, claims file at `/a/claims.json`, and run with cwd `/b`. Assert the resolved claims path, root, and out directory are absolute and recorded in the receipt. Assert no claim resolution uses cwd implicitly.

## 8. Theatrical tests: passing tests that cannot fail

### `test_no_network_never_passes_without_events`
The assertion joins `verdicts[0].reason.lower()` and `verdicts[0].coverage` and looks for `"negative"`. This checks a string property of the evaluator’s output, not the essential property: that a `no_network` claim without observed proxy events can never be PASS. The test does not assert `state == UNVERIFIABLE` in a failure-revealing way if the reason text changes; it only asserts a substring (tests/test_core.py:193-196).

**Fix.** Assert `state is UNVERIFIABLE` and that `coverage` mentions the absence of an observation boundary.

### `test_no_network_fails_on_observed_event`
This test would also pass if the evaluator returned UNVERIFIABLE with a particular message containing “FAIL” or a misleading reason, because the only check is `state == FAIL`. More importantly, it does not assert that the event belongs to the observed run or that proxy headers were not logged.

**Fix.** Assert the evidence list includes exactly the observed event and that the event has no header/body fields.

### `test_env_dependency_diverges_and_probe_names_it`
This test asserts `AAA_DEMO_TOKEN` is in `minimal_set`, but not that it is the only member, nor that the divergence was actually caused by the variable. It also accepts the current implementation’s definition of “minimal” without checking subset minimality.

**Fix.** Construct a case with a known unique cause and assert `minimal_set == [expected]`. Construct a joint-dependency case and assert the report does not claim a single-variable explanation.

### `test_clean_command_converges`
This is a valid happy-path test, but it is treated as an acceptance gate. It does not check that the cold command actually started from a fresh copy, nor that the receipt’s ledger head equals the file head. It can pass while replay integrity is compromised.

**Fix.** Add assertions that before-snapshot digest matches the copied pristine workspace and that the reported head equals the final ledger head.

### `test_verify_only_reuses_ledger`
This test verifies that a report is written and the command exits 0. It does not establish that `verify` used the correct comparison event, or that claims were evaluated against the intended ledger.

**Fix.** Use two ledgers with different outcomes and assert cross-ledger comparison events are rejected or ignored.

## 9. Recommended regression additions

### Core invariants to enforce
- `before_snapshot.digest() == sha256(pristine_copy_state)` before observed run.
- No observed or cold command may modify the pristine copy.
- Any write whose canonical path is outside `work` is an explicit event, not merely a coverage note.
- `normalize()` must never turn two outputs with different raw path suffixes into the same comparison hash unless the user supplied that exact equivalence rule.
- `minimal_set` may only be claimed when every proper subset has been tested or formally excluded.
- Timeout must suppress `exit_code == X` claims unless a completed status is separately recorded.
- `tests_passed` requires event-to-process provenance.
- `verify` requires comparison-event provenance and evidence-type matching.
- The receipt’s `ledger.head` must equal `head_of(ledger_path)` after the final append.
- Top-level `comparison.status` must be INCOMPLETE whenever any relevant snapshot is truncated or incomplete.
- `argv` must be normalized to the user’s intended executable command with no stray `--`.

### A stronger end-to-end oracle
Run the same command with deliberately swapped environmental inputs and assert the system names the correct input. Then run it twice with identical declared inputs and assert it converges. Then run it with an undisclosed input that should be observable (e.g. a file in root) and assert either divergence or an explicit unobservable coverage gap. These three outcomes must be distinguished; the current system sometimes reports the latter two as generic coverage text.

## Conclusion
coldrun’s strongest guarantees are narrow: the ledger detects byte-level tampering, secret-shaped output is redacted, HTML is escaped, and a divergence flags a difference. Its weakest point is interpretation. The suite demonstrates several mechanisms but rarely proves their essential claims: reset equivalence, normalizer safety, causal minimality, claim-evidence linkage, receipt/ledger consistency, or CLI command fidelity. These are not theoretical omissions—they are reachable with ordinary commands, real paths, timeouts, and malformed ledgers.
