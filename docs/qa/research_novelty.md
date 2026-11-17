# Novelty Audit: “receipts” Claim-versus-Reality CLI for AI Coding Agents

**Audit date: 2026-11-13. Confidence: medium-high that the core bundle is pre-dated; high that the exact complete bundle is not a established standard. Scope: publicly discoverable open-source projects and vendor documentation; no claim is made that an exhaustive private or pre-release search was performed.**

## Executive conclusion

The proposal is **not a novel category**: it combines already mature observation, sandboxing, agent-tooling, evidence-chain, and claim-reconciliation techniques. It is also **not fully preempted**. The strongest conclusion is that “receipts” would compete most directly with ScopeLedger, Yoetz, Snitch, AgentDFIR, aclaim, and the Traceseal/Alibi harness rather than introduce an obviously new primitive [2][3][4][5][6][7]. ScopeLedger already describes itself as a model-agnostic CLI that wraps one command, records before/after workspace state, checks effects, and emits append-only PASS/HOLD/STOP receipts [2]. Yoetz is a closer architectural match: a local-first work ledger that compares agent-published claims with host-observed activity and produces coverage-bounded receipts [3].

The most credible unclaimed design space is the **combination of truly arbitrary command wrapping with a single evidence corpus** that includes file before/after hashes, child-process execution, environment-variable names only, git state, opt-in proxied HTTP(S), captured outputs, a structured claim schema, conservative free-text summary parsing, deterministic claim-by-claim PASS/FAIL/UNVERIFIABLE decisions, and a CI nonzero exit. Several of those pieces exist separately; the proposal’s contribution would be integration and workflow, not a new research result. It should be positioned as a “verification and CI gate,” not as a sandbox.

## Prior-art landscape by pillar

| Pillar | Existing project or mechanism | What it already does | Where overlap stops |
|---|---|---|---|
| Agent permission hooks | Claude Code hooks | PreToolUse/PostToolUse/Stop interception; `deny`/`ask`/`allow` decisions; tool logging [1] | Agent-framework-specific and primarily about controlling actions, not reconciling a CLI command’s full external effects |
| OS-enforced containment | Codex sandbox; bubblewrap; Linux Landlock; macOS `sandbox-exec`; devcontainers | Kernel- or container-enforced filesystem, process, and sometimes network boundaries | These constrain capability; they do not by themselves parse claims and emit evidence-backed PASS/FAIL receipts |
| Process and syscall observation | `strace`; eBPF; Falco; sysdig | Record `execve`, `open`, `connect`, signals, and other events | Rich telemetry is not a claim oracle; coverage and event volume make deterministic gating difficult |
| Traces and logs | OpenTelemetry | Standardized traces, metrics, logs, context propagation, and collection pipelines | Observability records what the instrumented system reports or observes; it is not an independent truth oracle for agent summaries |
| Supply-chain behavior | package and dependency analysis; sandbox test runs | Inspect builds, dependencies, and installation behavior | Usually package- or registry-oriented rather than wrapping any shell command and adjudicating human-authored claims |
| Agent transcript verification | Snitch; claimcheck | Extract claims from transcripts and check filesystem, git, test, or lockfile facts | Generally consume existing transcripts; many are agent-specific and lack full multi-signal capture plus tamper-evident local evidence |
| Evidence and forensics | AgentDFIR | Collects agent artifacts and assigns REPORTED/OBSERVED/CORROBORATED/CONTRADICTED/UNKNOWN states [4] | Forensic and incident-response posture; not a narrow, zero-dependency CI gate around an arbitrary command |
| Benchmark ground truth | Traceseal/Alibi | Runs agents in sandboxes and grades missions from disk, tests, and violations; signs result chains | Evaluation harness with sandbox lanes and mission definitions; not a universal `receipts run -- <command>` CLI in the stated design |
| Claim gating | aclaim | CI-oriented claim verifier with FAIL/UNVERIFIABLE-style logic, network hints, git diff checks, secret scanning, and a GitHub Action | Its own documentation explicitly says it is not a malware sandbox and cannot guarantee all coverage [6] |
| Command-policy evidence | ScopeLedger | Wraps a command, captures command, exit, stdout/stderr digests, before/after manifests, changes, policy, and prior-receipt hashes [2] | A directly adjacent prior art; key differentiators would be child-process and proxy-HTTP capture, agent-summary parsing, and portability beyond its current threat model |

The fact that many names overlap does not make them interchangeable. A hook framework sees tool calls; `strace` sees syscalls; Falco sees security-relevant runtime events; OpenTelemetry sees whatever is instrumented; ScopeLedger sees declared command and file effects; and Yoetz joins an agent’s published record to host observation. The novel proposition is to put a deliberately limited superset of these signals under one local command and one deterministic verdict.

## Is the exact target already claimed?

**Yes, the conceptual core is already claimed, although no public source reviewed here is a perfect match for the full specification.** ScopeLedger is the clearest direct overlap: it is model-agnostic, runs one local command, records before/after state, checks effects against policy, never executes an AI agent itself, and writes append-only PASS/HOLD/STOP receipts [2]. It also explicitly records command arguments, timestamps, exit state, output digests/sizes, before/after manifests, change sets, evidence digests, and prior-receipt digests. Aclaim is a second direct overlap for the CI gate and claim result vocabulary [6].

Yoetz and Snitch cover the other half of the value proposition: comparing what an agent says with what was independently observed. Yoetz’s receipt is explicitly coverage-bounded and identifies verified items, coverage, findings, and unresolved work [3]. Snitch extracts high-confidence claims from agent transcripts and checks them against tool calls, filesystem, and git evidence [5]. AgentDFIR provides the strongest existing “evidence is not a claim” conceptual lineage, but is oriented to investigation rather than low-friction pre-merge gating [4].

The full stated specification—**agent-agnostic `receipts run -- <command>` plus every listed evidence type plus a structured claim schema plus free-text summary extraction plus tamper-evident chain plus multiple report formats plus nonzero CI exit**—was not located as a single mature, widely deployed standard tool. That is an empirical observation from the reviewed public material, not proof that no private, renamed, or unpublished implementation exists. A credible novelty claim would therefore be “an integrated, portable, and CI-first implementation of a known pattern,” not “the first system to reconcile agent claims with observed side effects.”

The tamper-evident element must also be scoped honestly. An append-only local ledger that links each record to a prior digest can expose subsequent modification; it does not stop an operator with write access from rewriting both the ledger and all external copies. That is the same distinction ScopeLedger makes [2]. Real tamper evidence requires independent witnesses, write-once storage, signatures, or an external anchoring mechanism.

## Five reasons it may fail or look like a gimmick

1. **It duplicates what agents already promise to do.** Claude Code hooks, Codex sandboxing, and increasingly capable agents can refuse or verify actions before completion. The proposal will look redundant unless it catches concrete failures those systems miss.
2. **Users will not accept a slow, noisy wrapper around every command.** Snapshotting file trees, hashing contents, tracking child processes, and proxying network traffic add latency and compatibility risk. Uninteresting findings will create alert fatigue.
3. **Observation is not proof of correctness.** A process can write expected files and exit zero while introducing a logic bug, race condition, or malicious runtime dependency. A receipt can verify execution facts without verifying that the work was good.
4. **`UNVERIFIABLE` is likely the modal outcome.** Missing baseline git history, proxies not used, truncated streams, nondeterministic builds, and unobserved IPC mean the tool cannot reach a binary verdict. Users may treat this as a broken linter rather than a bounded evidence statement.
5. **Agent summaries are not a stable contract.** Keyword parsing will be fragile across models and languages; a parser can miss claims, misunderstand negation, or confuse a plan with an outcome. Without ground-truth-labeled corpora, false FAIL and false PASS cannot be quantified.

The proposal is especially vulnerable to the objection that it is “`strace` plus a JSON pretty-printer.” It needs a clear answer to what a receipt can prove, what it cannot, and why the verdict is cheaper and more reliable than rerunning the claim in CI.

## Five design choices most likely to make it useful

1. **Verify only externally observable, machine-checkable claims.** First-class claims should include exact paths, exit status, command lines, git ranges, required outputs, allowed network destinations, and secret-pattern absence. Avoid claims about semantic correctness.
2. **Treat `UNVERIFIABLE` as first-class and explain its cause.** Every unresolved claim should expose the missing capability—no proxy traffic, no baseline commit, no observer for a path—so users can remediate CI rather than guess.
3. **Use an evidence manifest plus content hashing, not full capture by default.** Store canonical event digests, git object hashes, before/after hashes, and a retention policy; capture only opted-in artifacts. This lowers disk and privacy risk while preserving replayability.
4. **Keep the gating interface trivial to adopt.** Support `receipts run`, exit-code contracts, SARIF/JSON/Markdown, GitHub Actions annotations, JUnit-like outputs where appropriate, and a lockfile-pinned installation.
5. **Build the verifier independently of the recorder.** The same recorded evidence should be re-verifiable by a separate binary or witness, with deterministic reports. This directly addresses the problem that the tool producing its own record can also rewrite it.

## Realistic adoption ceiling and what drives hyper-growth

A realistic ceiling for a narrow developer CLI is modest unless the tool becomes bundled with a workflow, platform, package manager, or AI-agent default. Straits such as `strace` illustrate that even a long-established, technically distinctive command can remain in the low-to-mid thousands of GitHub stars: its repository is documented at 2.7k stars with 503 forks [8]. That is not a forecast for “receipts,” merely a useful counterpoint to treating “every developer needs this” as evidence of mass adoption.

The >100k-star tier is a different adoption mechanism. Exemplars include Git, Node.js, React, Vue, TypeScript, VS Code, and Homebrew. Their common drivers are (a) a ubiquitous, painful workflow need, (b) a tool that is simple to invoke but broad in effect, (c) language- or ecosystem-wide distribution, and (d) strong network effects from contributors, platforms, or package ecosystems. A verification CLI would need a default-agent integration, a clear migration story, and a community-maintained corpus of claims and tests to approach that curve; none of that can be inferred from the current concept alone.

A defensible goal is therefore not to become the next mega-star repository. It is to become a boring, trusted CI dependency: small installation footprint, reproducible verification, stable schema, unambiguous threat model, and incremental adoption through one repository at a time.

## Recommendation

The concept should proceed only as **a differentiated integration**, not as a novelty pitch. The defensible positioning is: “a portable, agent-agnostic evidence recorder and claim verifier that turns bounded, replayable side-effect facts into CI decisions.” It should state up front that it is not a sandbox, that a local ledger is not tamper-proof, and that it verifies claims rather than code quality. If it can demonstrate, on real repositories, that it catches stale test claims, unauthorized file writes, undeclared network access, or missing required artifacts that native agent controls miss, it can earn adoption. If it only reproduces ScopeLedger/Yoetz-style recording with a new name, it will reasonably be dismissed as redundant.

## References

[1] https://platform.claude.com/docs/ko/agent-sdk/hooks
> “For PreToolUse hooks… you set permissionDecision (‘allow’, ‘deny’, ‘ask’, or ‘defer’)… deny takes priority over defer… ask… allow.”

[2] https://pypi.org/project/scopeledger/
> “ScopeLedger is a small, model-agnostic CLI… It wraps one command, records the exact before/after workspace state, checks effects against a policy, and writes an append-only PASS, HOLD, or STOP receipt.”

[3] https://pypi.org/project/yoetz
> “The receipt keeps carrying… exactly what was checked, at what coverage, and what remains open.”

[4] https://pkg.go.dev/github.com/efij/AgentDFIR@v0.12.1
> “AI-generated text is never automatically treated as proof of execution… REPORTED… OBSERVED… CORROBORATED… CONTRADICTED… UNKNOWN.”

[5] https://github.com/fristovic/snitch
> “Snitch… extracts high-confidence claims from assistant text… and flags claims contradicted by evidence: tool calls… filesystem, git, session lookback… and same-turn consistency.”

[6] https://npmjs.com/package/aclaim?activeTab=readme
> “It verifies CLAIMS, not correctness… aclaim makes the invocation safe and the result honest; it is not a malware sandbox.”

[7] https://traceseal.io/blog/alibi-grade-agents-on-ground-truth
> “The agent’s exit message is not consulted at any point. A mission passed if the disk says it passed.”

[8] https://github.com/strace/strace
> “This is strace - a diagnostic, debugging and instructional userspace utility… used to monitor… system calls, signal deliveries, and changes of process state.”
