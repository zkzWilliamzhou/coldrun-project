# coldrun Architecture Review — Deepening Candidates

## Scope, method and the manager's constraint

This review inspected every module in `coldrun/coldrun/*.py` and the three test files in `tests/`. It applies the `improve-codebase-architecture` vocabulary exactly: a **module** is anything with an **interface** and an **implementation**; **depth** is leverage at the interface; a **seam** is where that interface lives; an **adapter** sits at a seam; the **interface is the test surface**; and a deletion test separates useful modules from pass-throughs. Only candidates that pass the deletion test (deleting them would *concentrate* complexity rather than merely move it) are kept.

A hard constraint overrides this report: the manager has ruled that **architecture improvements must not change any function's behaviour**. This rules out the highest-leverage structural change in the codebase — collapsing `runner.py`, `proxy.py` and `observe.py` into one deep execution module — because its implementation must change (proxy startup, sampling, redaction and ledger recording would have to move). It also rules out normalising the duplicate traversal in `snapshot.py`. No candidate below may be implemented as a refactor. Each is therefore a future deepening that must be done by *adding* a deep interface in front of the existing modules, keeping every current function intact, and only then — in a later change — retiring the shallow modules. That second move is behaviour-changing and must be rejected now.

The codebase is already unusually disciplined. `redact.py`, `ledger.py`, `snapshot.py`, `hermetic.py`, `config.py`, `errors.py` and `report.py` are deep or near-deep: each has a small interface and substantial, defensible behaviour, and each was checked against the deletion test. The friction lives at the joins between them.

## Strong

### C1. `compare.py` and `normalize` — a shallow comparison seam

**Files involved.** `compare.py` (`normalize`, `compare_runs`, `_converged_signature`, `probe_env_vars`); callers `cli.py` (`cmd_run`, `_commands_bases`) and `observe.py` (`test_runner_hints`).

**The friction.** `normalize` is a module in all but name: four regexes plus three string-replace calls, plus a tuple of caller-supplied ignore patterns and a fallback when `ignore` is not a valid regex. Its interface is wide — `observed_root`, `cold_root`, `cold_home`, `ignore` — and nearly as complex as its implementation: three different roots, each carrying the same "this run-specific path must become `<WORKSPACE>`" intent. That intent leaks: `_TEMP_PATH`, `_ABS_PATH` and `_DURATION` live in `compare.py`, but `cmd_run` in `cli.py` independently decides which roots count as run-specific when it writes the receipt, and `observe.py` independently decides what a command name looks like for the candidate list. The coverage claim "Timestamps ... can produce legitimate divergence" is realised by one regex in this module; if it ever needs to know *which* timestamp matched, that state must cross the seam.

The deletion test is the deciding evidence: delete `normalize` and the comparison has nothing left. The regexes, the three-root replacement policy and the ignore-pattern contract are the comparison's substance, not decoration. It passes.

**The deepening in plain English.** Recognise comparison as a deep module whose interface is "observed run, cold run, before/after snapshots, cold workspace, ignore patterns → a `Comparison`". Absorb the three-root normalisation, the two pre-compiled path regexes and the `<WORKSPACE>`/`<DURATION>`/`<IGNORED>` vocabulary into one place; the roots become an internal normalisation table, not four parallel parameters. Keep the current `compare_runs` and `normalize` signatures available during the transition.

**Benefits in terms of locality and leverage.** *Locality:* the rules for "what counts as run-specific" live once; today they are split across `compare.py` and `cli.py`. A new environment that needs a fourth root-shaped value is a one-place change. *Leverage:* one normalisation policy serves `compare_runs`, `_converged_signature` (which repeats the four calls), the receipt, and any future claim evaluator that needs to compare two outputs. Tests would exercise observable normalisation outcomes through `Comparison` rather than four string-replace calls across two files.

**Tests that would improve.** `test_clean_command_converges`, `test_env_dependency_diverges_and_probe_names_it`, `test_no_divergence_when_variable_is_kept`, the `stdout`/`stderr` divergence assertions in `test_8_home_is_never_restored_by_probe` and the `<WORKSPACE>` assertions implicit in every e2e convergence check. These currently test normalisation only as a side effect of a full run.

### C2. `Ledger.append` vs the ledger-event vocabulary — recording policy is a hidden module

**Files involved.** `ledger.py` (`Ledger`, `append`, `read_records`); `runner.py` (`run_command` — three hand-built event dicts); `proxy.py` (`proxy_event_callback`); `snapshot.py` (no caller records its own state); `claims.py` (`Evidence.from_ledger`); `cli.py` (`cmd_run` — five more hand-built event dicts); `compare.py` (`cmd_verify` re-reading the recorded `comparison` event).

**The friction.** The ledger's *interface* — `append(event)` plus `read_records` — is deliberately tiny, and that is good. But the *vocabulary* of event types is large and growing, and it is authored in callers: `run_started`, `run_finished`, `snapshot`, `cold_config`, `commands_seen`, `network`, `comparison`, `claim_verdicts`, `receipt_head`, plus the `coverage` strings repeated in six places. `Evidence.from_ledger` and `Evidence.snapshot` know the names `"run_finished"`, `"snapshot"`, `"commands_seen"`, `"test_event"`, `"network"`; `cmd_verify` knows `"comparison"`. Every new claim evaluator or report field risks introducing a typo that only manifests as an `UNVERIFIABLE` verdict or a silently empty table. The current tests do not catch that class of bug at all: `test_events_are_redacted_before_write` checks redaction, not vocabulary conformance.

Deletion test: delete the recording policy and the claim evaluators, report, compare and verify have no evidence to read. It concentrates complexity; it passes.

**The deepening in plain English.** Add a thin event-builder surface owned by the ledger module — named constructors that return the dict and a single reader that knows the type names — so the type name, required fields, and `coverage` string live in exactly one place. No event shape changes; `Ledger.append` keeps its signature; `Evidence`'s query methods keep theirs.

**Benefits in terms of locality and leverage.** *Locality:* a claim evaluator bug of the "wrong event key" kind becomes a module-internal check instead of a cross-file hunt. *Leverage:* one canonical event vocabulary is consumed by claims, compare, verify and the report; today each grows its own knowledge of it. The interface stays the test surface — callers still pass event dicts, so nothing observable changes.

**Tests that would improve.** Add a schema-conformance test at the interface: every event produced by a full run has its required fields and a known `type`, every `coverage` string is drawn from the module's declared set. This would have caught the class of bug that currently has no test at all. `test_events_are_redacted_before_write` and `test_chain_verifies_and_detects_tampering` keep their current behaviour contract.

## Worth exploring

### C3. `redact_value` as a domain-typed adapter boundary

**Files involved.** `redact.py` (`redact_text`, `redact_url`, `redact_value`, `contains_secret_marker`); `ledger.py` (`Ledger.append` calls `redact_value`); `runner.py` (calls `redact_text` directly on argv, stdout and stderr, then separately `contains_secret_marker`); `proxy.py` (records pre-redacted fields by hand); `report.py` (receives already-redacted strings); `util.py` (`sanitize_display`).

**The friction.** Redaction is deep — the module passes the deletion test decisively — but its *adapter* boundary is uneven. `redact_value` redacts recursively; `redact_text` is called pointwise by `runner.py` for argv, streams and the marker check; `proxy.py` records a hand-built event whose fields are chosen precisely because they contain no sensitive material. The result is two different policies for "what counts as safe to record" implemented in two different files. A future event type can easily add a field that bypasses `redact_value`, and no test asserts that the ledger contains no unredacted credential shape after an arbitrary event.

**The deepening in plain English.** Treat redaction as the adapter boundary for any value entering the ledger: `Ledger.append` becomes the single call site that guarantees redaction, and pointwise callers route through the same guarantee. Add a single test-event fixture containing every secret shape and assert the whole serialised ledger contains none of them. This is a test-side deepening, not a refactor: no function's behaviour changes.

**Benefits in terms of locality and leverage.** *Locality:* the guarantee "nothing sensitive reaches the ledger" is owned by one call, rather than by the discipline of six callers. *Leverage:* one fixture and one assertion cover `redact_text`, `redact_value`, URL redaction and the proxy's field selection.

**Tests that would improve.** A new `test_no_event_field_ever_contains_a_credential_shape` using the `SECRETS` list already in `RedactTests` plus proxy-like event fields. It improves `test_events_are_redacted_before_write`, `test_secret_in_output_is_redacted`, `test_2_secret_never_hits_disk`, `test_9_observe_network_records_attempt_without_headers` and `test_connect_denied_and_headers_not_recorded`.

### C4. The coverage-gap vocabulary — duplicated strings are a shallow seam

**Files involved.** `hermetic.py` (`COVERAGE_GAPS`); `compare.py` (two inline `coverage_gaps.append` strings, plus the `coverage` field on `commands_seen`); `claims.py` (per-verdict `coverage` lists, seven of them); `proxy.py` (`coverage` field on every network event); `observe.py` (`coverage` on `sample_processes`); `report.py` (renders `coverage_gaps` as a list); `cli.py` (the `CANNOT_PROVE` tuple, which overlaps in meaning).

**The friction.** The *intent* "state the limits of what was observed" is one concept, but its expression is at least six string literals in six files. Several overlap (`compare.py` says "snapshot hit its file/byte cap"; `claims.py` says the same thing differently). A reader cannot tell which gaps are exhaustive and which are illustrative. None of these strings is tested for content — the report tests check escaping, not whether the gap list is complete.

**The deepening in plain English.** Introduce a single owned vocabulary of coverage-gap identifiers (an enum or frozen set) with their canonical prose attached once. Callers reference the identifier; the report renders the prose. Identifiers, not wording, become the stable contract, so a gap can be renamed without changing test assertions. No current string value needs to change.

**Benefits in terms of locality and leverage.** *Locality:* renaming or retiring a gap is one edit. *Leverage:* one vocabulary serves claims, compare, proxy, observe, hermetic and the report; tests can assert on identifiers (stable) rather than prose (fragile).

**Tests that would improve.** A test that every `coverage` field in a full-run receipt is a member of the declared vocabulary, and that the report renders exactly the declared set. This catches a class of omission no current test covers.

### C5. `Snapshot.digest` / `diff` — verification policy should sit behind one seam

**Files involved.** `snapshot.py` (`Snapshot.state`, `digest`, `diff`); `claims.py` (`_changed_paths`, `evaluate(..., "files_changed", ...)`); `compare.py` (`_file_state`, `compare_runs`, `_converged_signature`); `cli.py` (`cmd_run` records `before.state()` and `after.state()`); `test_core.py` (`test_hashes_and_diff`, `test_incomplete_snapshot_downgrades`).

**The friction.** "Did the files change?" is answered three ways: `Snapshot.diff` (added/removed/modified plus dirs), `_changed_paths` in claims (symmetry on keys, ignoring dirs), and `_file_state` in compare (files plus sorted dirs). They agree today, but the agreement is invisible: a change to what counts as a change must be made in three places, and the tests do not cross-check them. The deletion test is ambiguous here — each helper is small, and deleting one mostly moves its lines into the others — so this is exploratory rather than a recommendation.

**The deepening in plain English.** Make `Snapshot` the sole owner of "what is a change", with `diff` as the interface; claims and compare consume `diff` rather than recomputing it. `Snapshot.state()` and `digest()` are unchanged, so existing tests hold.

**Benefits in terms of locality and leverage.** *Locality:* the definition of a changed file lives once. *Leverage:* one change-set feeds claims, compare and the receipt.

**Tests that would improve.** A cross-check: `claims.evaluate("files_changed", ...)` and `compare_runs` must agree on the same `Snapshot.diff` for a shared fixture of trees (symlinks, special files, caps, dirs-only changes). Today no test asserts that.

## Speculative

### C6. `prepare_cold` and `copy_workspace` — duplicate traversals

**Files involved.** `snapshot.py` (`take_snapshot`, `copy_workspace`); `hermetic.py` (`prepare_cold`, `fresh_probe_workspace`); `compare.py` (`probe_env_vars`).

**The friction.** `take_snapshot` and `copy_workspace` are two near-identical depth-first walks over the same exclude patterns, the same caps, the same `lexical_contains`/`relative_path` checks, the same symlink/special/regular-file dispatch. `prepare_cold` then calls `copy_workspace` twice (pristine, then work) and `cli.py` immediately calls `take_snapshot` on the original root — three traversals of related trees. The complexity is real, but it is *internal* to the filesystem-observation implementation; externally the modules are already deep and their interfaces are clean.

**The deletion test fails the spirit of the test here.** Neither function is a pass-through — both earn their keep — but the duplication is between two implementations of the same deep module, not a shallow wrapper around a deep one. It is therefore a *merge*, not a *deepening*: valuable only if behaviour is allowed to change. Under the manager's rule it is rejected.

**Tests that would improve — but only after a behaviour-changing merge.** Shared walk-fixtures asserting that snapshot, copy, exclude-matching and cap-behaviour agree. Without the merge, these assertions would just codify the current three independent implementations.

### C7. `cli.py` orchestration — length, not shallowness

**Files involved.** `cli.py` (`cmd_run` is ~100 lines, plus `_build_result`, `_exit_code`, `_commands_bases`, `_write_reports`); `runner.py`, `compare.py`, `hermetic.py`, `proxy.py`, `claims.py`, `ledger.py`.

**The friction.** `cmd_run` knows the order of eight operations and hand-builds five event dicts. It is long, but it is not shallow: its interface (argument parser → exit code) is appropriately small, and the sequence it expresses is the product's actual workflow. Splitting it into a "orchestration module" would invent a seam where none is justified.

**One adapter means a hypothetical seam; two means a real one.** There is only one caller (`main`) and one orchestration shape. No second adapter exists, so this is a speculative rejection, not a candidate.

## Candidates that were rejected by the deletion test

`proxy_env` (`proxy.py`) is a three-line dictionary fill with no policy of its own; deleting it moves six assignments into `runner.py` and changes nothing. `RunResult` (`runner.py`) is a data carrier whose deletion would require an equally large caller-side tuple. `env_names`, `git_state`, `sample_processes` and `test_runner_hints` (`observe.py`) each contain real, locally-substitutable behaviour (procfs sampling, two `git` calls, runner-name heuristics) and are already appropriately shallow-to-deep; merging them into `runner.py` would widen `runner.py`'s interface and reduce locality. `util.py` is a bag of deep, dependency-free helpers; it passes the deletion test but has no natural seam to introduce. `config.py`, `errors.py`, `report.py`, `ledger.py` and `redact.py` were inspected and found to be the codebase's best modules — left alone.

## Top recommendation

**Start with C1 — make comparison a deep module by absorbing the three-root normalisation policy.** It is the only candidate where the friction is visibly paid today (four parallel root parameters, a regex in `compare.py` and a root-decision in `cli.py`, and a repeated four-call sequence in `_converged_signature`), where the deletion test is unambiguous, and where the gain is leverage rather than cosmetic tidiness: `compare_runs`, `_converged_signature`, the receipt, and any future claim evaluator all need the same "what is run-specific" rule. Do it as an additive interface in front of the existing functions so no current behaviour changes; the eventual retirement of the old signatures is a separate, behaviour-changing change and must be rejected now.

**Why not C6 or a runner/proxy/observe collapse.** Those would buy the most depth — one execution interface instead of three — but they are merges, not deepenings, and every implementation move changes behaviour. Under the manager's rule they are out of scope. C2 is the second-most valuable, because the event vocabulary is the codebase's quietest source of future `UNVERIFIABLE` false negatives; it can be addressed entirely through tests and a vocabulary owned by `ledger.py`, with no behaviour change.

## Refactors that would change behaviour, and must be rejected

1. **Collapsing `runner.py` + `proxy.py` + `observe.py` into one execution module.** This moves proxy startup, process sampling, redaction, stream pumping and ledger recording; it changes internal behaviour and is the single largest rejected refactor.
2. **Merging `take_snapshot` and `copy_workspace` into one filesystem walk.** Their traversal logic is duplicated, but each has distinct output contracts; sharing the walk changes both implementations.
3. **Removing `proxy_env`, `normalize`, `RunResult` or any other small helper.** The deletion test shows these are pass-throughs, but deletion itself is a behaviour change: callers must be rewritten, and `proxy_env`'s empty `NO_PROXY` guarantee is load-bearing for the `no_network` claim.
4. **Splitting `cmd_run` into an orchestration module.** No second adapter exists; the seam is hypothetical.
5. **Renaming or consolidating the coverage-gap strings in place.** Their prose is part of the current receipt contract observed by `test_html_escapes_all_untrusted_fields` and the e2e report checks; a wording change is a behaviour change.
6. **Altering event-type names, field names or the `coverage` vocabulary.** These are read by `Evidence`, `cmd_verify`, the report renderers and the tests; changing them changes behaviour.
7. **Any change to `redact_value`, `Ledger.append`, `Snapshot.digest`, `LoopbackProxy.start/_handle`, or the exit-code mapping in `errors.py` and `_exit_code`.** All are exercised by `test_e2e.py`, `test_core.py` and `test_runner_proxy.py`; the manager's rule excludes them.

The work that *is* permitted: add a deep comparison interface in front of the existing one; add a vocabulary and conformance tests around `Ledger`'s event types; add a secret-shape fixture test at the ledger interface; add an identifier-based coverage-gap vocabulary without changing current strings. None of these changes a function's behaviour, and all four concentrate knowledge that today leaks across seams.
