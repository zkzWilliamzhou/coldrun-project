# coldrun design: counterfactual replay for hidden inputs

Date: 2026-11-14. Status: implemented, verified.

## Intent and why

An AI coding agent says a build passed. A teammate reruns it in CI and gets a
different result. The difference often comes from an undeclared input: a token
in the shell, a globally installed binary, a cache in HOME, an internal
registry reachable from one machine. People debug this by guessing. coldrun
turns the guess into an experiment: replay the same command in a cold
workspace and name what went missing.

The user asked for a program that does not already exist and could matter. The
first candidate, a claim-versus-reality verifier that grades an agent's
summary, failed a hostile novelty audit. A research report found adjacent
prior art for claim checking and evidence ledgers, and its star-ceiling
analysis said a narrow verification CLI rarely earns mass adoption. That idea
was dropped. The counterfactual replay angle survived because reproducibility
tools describe environments and replay recorded workflows, while this tool
actively perturbs the environment to find undeclared inputs. See
`docs/qa/research-notes.md` for the limits of that research.

## Goals

- Wrap any direct child command with one CLI call and no dependencies.
- Start the cold run from the same tree the observed run started from.
- Name concrete ambient dependency candidates when the runs diverge.
- Keep secrets out of every artifact.
- Reconcile optional claims with four states and a stable CI exit contract.
- State what the tool cannot prove on the first screen of the README.

## Non-goals

- Sandboxing, syscall enforcement or malware analysis.
- Proving code correctness, test coverage or security.
- Parsing agent prose as evidence. Keyword summaries are not contracts.
- Distributed attestation, signed ledgers or timestamps.
- Cross-platform parity. `/proc` sampling is Linux-specific and best-effort.

## Anti-goals

A green receipt that people read as "safe". A negative claim that reaches PASS
on missing evidence. A probe that claims causality from one replay. A report
that leaks a credential or renders a filename as live HTML.

## Constraints

Python 3.10+, standard library only. Bounded time, files, bytes, depth,
output, proxy events and probe runs. Every untrusted string goes through
sanitization and contextual escaping. The ledger is hash-chained but not
authenticated. HOME-like variables are never restored by probes.

## Approaches considered

**A. Claim verifier with an evidence ledger.** Wrap a command, record side
effects, then grade the agent's summary against them. Rejected. The novelty
audit found adjacent prior art and the epistemics review showed that most
interesting claims cannot be verified from those observations. The tool would
have produced confident-looking PASS results on thin evidence.

**B. Static environment manifest.** Read lockfiles, CI config and shell
dotfiles, then list undeclared dependencies. Rejected. Static analysis cannot
tell you which input a specific command actually used. It produces lists, not
experiments.

**C. Counterfactual cold replay (chosen).** Copy the pre-run tree, scrub the
environment, rerun, compare, then probe single variables. This produces a
falsifiable statement: with these inputs removed, the behaviour changed. It
does not need to trust an agent's summary. It works on any command, in any
language, with no instrumentation inside the program.

Two variants inside C were compared. A full hermetic container gives stronger
isolation but needs Docker, root or kernel features and breaks the
zero-dependency promise. A process-level cold workspace with a loopback proxy
is weaker but runs anywhere Python runs. The weaker isolation won, and the
README states the coverage gaps instead of hiding them.

## How it works

1. Snapshot `--root` with bounded hashes, modes and symlink targets.
2. Copy the tree twice: `pristine` (baseline) and `work` (cold run).
3. Build a scrubbed environment. Keep a small baseline set plus `--keep-env`.
   Redirect HOME, TMPDIR and XDG paths into a disposable directory.
4. Run the observed command, then verify `pristine` did not change.
5. Run the same argv in `work` with the cold environment and a deny-by-default
   loopback proxy.
6. Compare exit status, normalized stdout/stderr and final workspace state.
7. On divergence, list removed env names, attempted proxy hosts and absolute
   paths referenced outside the workspace. Optionally probe single variables.
8. Reconcile optional claims against ledger events. Write JSON, Markdown and
   offline HTML. Return the documented exit code.

Normalization replaces run-specific paths and duration-like text. The receipt
records every rule it applied. `--strict-output` disables duration
normalization when timing is part of the behaviour.

## Decisions left to the builder

- Which environment variables belong in the baseline set. coldrun keeps PATH,
  locale, terminal, timezone and a few Python switches. PATH stays available
  by default because removing it breaks almost every command; `--strict-path`
  narrows it.
- Which probe cap to expose. `--max-probes` bounds work at 20 replays.
- Which globs to exclude by default. `.git`, `node_modules`, caches and the
  receipt directory itself.

## Success criteria

- 30-second demo that names a hidden environment variable.
- Ten adversarial rounds pass with evidence saved as JSON.
- No secret value in any artifact under the adversarial corpus.
- No negative claim reaches PASS.
- The reported ledger head equals the final on-disk head.
- Architecture deepening changes no function's behaviour, proven by a pinned
  behaviour contract test.

## Limits carried into the docs

Network denial is best-effort. Process sampling misses short-lived children.
Files outside the root are unobserved. A local hash chain gives integrity,
not authenticity. A matching cold run is a bounded observation, not a proof
of reproducibility.
