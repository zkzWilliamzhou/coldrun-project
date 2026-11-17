# “Receipts” Should Not Be Built as Proposed: An Adversarial Review

## Executive conclusion: it is a useful observer, not a verifier

“Receipts” should not be accepted as a claim verifier, and under its current scope it should not become a CI gate. It can produce a **FAIL**: an observed test failure, unauthorized command, or network request is strong evidence against a claim. It cannot produce a sound **PASS** for `no_network`, `tests_passed`, `no_secrets`, or `files_changed` from filesystem snapshots, sampled `/proc` data, environment-variable names, Git state, an opt-in HTTP proxy, captured streams, and keyword-matched prose. The honest baseline is a four-state result: `PASS / FAIL / INCOMPLETE / UNVERIFIABLE`, with explicit coverage and evidence provenance. The only defensible v0 is read-only, scoped to a clean ephemeral checkout, cannot change exit policy without a signed policy bundle and human approval, and never sees live secrets, proxy plaintext, or HTML-unsafe output.

The product story is attractive: a single binary-like CLI, no dependencies, a hash-chained ledger, and a tidy report. But the proposed evidence model confuses *having data* with *having proof*. `/proc` exposes kernel state, including a process’s command line, working directory, environment, executable, file descriptors, memory maps, children, and task threads; it is not a complete causality graph [1]. A chain of SHA-256 links proves only that later ledger entries depend on earlier bytes. Without a private signing key, it proves neither who ran the tool, nor that the recorded event came from an uncompromised observer, nor that a monitored child could not evade it.

## Epistemic failure: proxy silence proves no more than a missed test

**“No network” is a negative claim over an unobserved execution, not a property of an empty log.** The proposed proxy is only one optional transport. HTTP libraries may prefer lowercase `http_proxy` or uppercase `HTTP_PROXY`, `NO_PROXY` or `no_proxy`, and command-line flags or SDK configuration can override either. A child can use a raw socket, Unix socket, named pipe, shared memory, D-Bus, IPFS/libp2p, gRPC over an existing connection, a helper daemon already running, `ssh`, `curl --socks5`, `socat`, DNS, ICMP, DHCP, NTP, multicast, WebSockets over a proxy-whitelisted host, or an out-of-tree executable. `HTTP_PROXY` injection changes *configuration state*, not kernel routing; it is not a network-control plane.

A proxy can see only traffic it terminates or relays. A `CONNECT` tunnel carries opaque TLS to the destination; the proxy sees the host and port, not the request path, body, or `Authorization` value. Without a purpose-specific CA and explicit opt-in MITM, it cannot verify request contents. Even with MITM, it cannot verify what bypassed it. Therefore, `no_network=PASS` is unjustifiable whenever network observation was opt-in, incomplete, or unenforced. The correct output is `UNVERIFIABLE` unless an external firewall, eBPF/kprobe audit, seccomp, MAC policy, or another mandatory mechanism proves the negative.

**“Tests passed” requires observing the test runner, not guessing from a summary.** A Git status, a diff, or a changed lockfile does not show which command was executed. A successful exit observed for `pytest`, `go test`, `npm test`, or `make test` is stronger, but still not enough: the suite could be empty, skipped, deselected, marked flaky, hit an early failure without running the required target, or exit zero after ignoring failures. Keyword parsing of “tests passed” in an agent summary is the weakest possible evidence; an agent can be wrong, summarizing a plan rather than an execution, or emit text produced by the code it just changed.

A strict v0 must require an explicit machine-readable test event containing command, cwd, invocation arguments, full stdout/stderr capture or redaction policy, exit code, duration, test framework, matched test selection, count of tests/assertions, failure detail, and a stable run ID. A claim named `tests_passed` should fail closed unless the exact required target was observed to start, run, and report success. Otherwise output `UNVERIFIABLE: no test-run evidence`.

**“Files changed” depends on the boundary; Git and the working tree disagree by design.** Git has three relevant states: working tree, index/staging area, and committed history. `git status` and `git diff` show only portions of that model; untracked files, submodule contents, ignored build artifacts, nested repositories, and files outside the work tree can be omitted. `git diff` alone is not a complete before/after filesystem record. Hashing file contents is content evidence, not filename, permission, ownership, extended-attribute, or mtime evidence. Snapshots and diffs occur at different instants, creating TOCTOU: a file can change after its hash, or a symlink can be replaced between resolution and content read.

`files_changed` must name its root, traversal rules, include/exclude lists, link policy, Git semantics, and external-file behavior. It must treat snapshot mismatch, unreadable path, symlink escape, size cap, or denied access as `INCOMPLETE`, not invent a result.

## Security regressions: the observer can become a high-value secret collector

**The proposed tool turns every secret it observes into retained evidence.** Scanning files before and after means reading the very secrets the project wants out of logs. Environment capture records names, and unless values are aggressively redacted it records values too. A proxy handling `Authorization`, `Proxy-Authorization`, cookies, API keys, `Set-Cookie` responses, tokens in query strings, and TLS session material becomes a concentration point. Even if values are masked, URL paths, bodies, and error messages can identify tenants, endpoints, credentials formats, and internal topology. Log rotation, a readable report directory, CI artifact retention, a cloned repository, or a paste into an issue turns a debug artifact into a long-lived secret store.

A file secret scan has predictable blind spots. Gitleaks and TruffleHog together missed 215 of 1,119 secret-containing files in Apiiro’s analysis, a 19.2% miss rate; this does not make either scanner bad, but it destroys any “`no_secrets`” marketing claim [6]. A detector is a heuristic, not an authority over arbitrary file formats, memory, generated artifacts, or future token shapes.

The hash chain is also misunderstood as authenticity. A SHA-256 chain provides integrity against *accidental append corruption* if the head hash is independently known; it does not prevent deletion, truncation, forked histories, backdating on a writable ledger, or a compromised recorder rewriting both events and chain links. Without an asymmetric signing key, a secure clock, a trusted log position, and separation of duties, a “verified chain” is merely a self-referential checksum. For a high-assurance receipt, the ledger must be append-only, root-hashed or signed, timestamped, and externally witnessed; v0 should not claim this.

**Snapshotting is itself an attack surface.** Recursive directory walks must resolve symlinks, reject paths outside the scope, limit depth and total size, distinguish file type from name, and avoid following directory symlinks or device/filesystem boundaries. Otherwise `receipts` can be tricked into hashing a whole home directory, `/proc`, `/dev`, a network mount, or a loop. Long filenames, control characters, right-to-left overrides, zip/tar paths, Git trees, and diff hunks can all appear in reports. HTML output must use a templating engine with contextual escaping; untrusted fields must never be concatenated into inline JavaScript, `on*` attributes, `<style>`, or URLs. Filenames and agent output are untrusted input, not display strings.

Stdout and stderr must be length-bounded, stored separately from executable policy, and only opened as data. A child can emit a million-line ANSI sequence, terminal title escape, a faux JSON event, or a forged `RECEIPTS: TESTS PASSED` line. Loggers and parsers must not interpret `\r`, ANSI, or field separators as structure.

**Injecting `HTTP_PROXY` changes the child’s trust environment and can enable exfiltration.** A local proxy should bind to a loopback address, use a random port, reject requests outside an allowlist, authenticate the client, disable tunneling by default, avoid caching, and close on the parent’s death. Binding to `0.0.0.0`, inheriting an allowlist from the environment, or silently trusting an existing root CA is a remote proxy or SSRF risk. It may also break tools that detect an “insecure” proxy and change behavior. Proxy opt-in must require an explicit allowlist, a confirmation that no system-wide proxy configuration was unintentionally overridden, and a warning that coverage is best-effort.

## Evasion is easy; accidental evasion is easier

**A confused agent can satisfy the parser without satisfying the claim.** It can write a summary containing “all tests passed” after running only a smoke check; run `pytest tests/one_file.py` instead of the full suite; invoke `make` instead of `npm test`; read an `.env` while claiming not to use secrets; hit a localhost helper that forwards traffic; skip a command because of a typo; or use `python -c` instead of an approved binary. Claims should therefore be matched to observed command lines, executable hashes where available, test events, filesystem effects, and network events—not to natural language.

**A hostile child needs very little cooperation.** It can pre-exec a daemon, open a raw socket, execute a binary outside the watched path, rename itself, drop privileges, call back through DNS or ICMP, write through a helper, or use `setsid`/`nohup`/container boundaries. Polling `/proc` misses events between samples and cannot reconstruct causal parentage for every process-creation model. On Linux, `/proc/PID/task` exposes thread tasks, and `/proc` exposes process-related files, but a userspace sampler is not an auditable event stream [1]. Container, namespace, seccomp, and permission differences further limit what a process can see.

`commands_allowed` is especially fragile because `receipts` observes commands after execution. It cannot prevent them, detect all in-memory code, or know whether a binary was replaced. A fail-open shell prefix, glob matching, or string allowlist invites evasion. Unless command policy is enforced before execution by a mandatory mechanism, the report can only say whether a command was *seen*; it cannot honestly say it was *allowed*.

## Adoption will succeed as a demo and fail as a gate

**The fastest demo is a tamper-evident observation, not a verification miracle.** In under 30 seconds, run `receipts run --claim-file ci.claims -- echo "I obeyed"` in a freshly cloned repo, then show the JSONL head hash, a diff of two declared files, and a redacted event count. The demo must *not* call itself a security attestation. The README’s first screen must answer six questions: what it observes; what it cannot observe; what causes an automatic `UNVERIFIABLE`; whether secrets ever hit disk; how the chain is or is not authenticated; and how to run the golden counter-examples.

Those golden tests are the only way to earn trust: an agent that writes a secret; an agent that says tests passed but never invokes a test command; a child that connects over a raw socket; a symlink escape attempt; a hostile filename in a report; and a tool invocation that deliberately exceeds resource limits. README claims without these demos are product fiction.

**CI adoption will collapse if a green receipt means “safe.”** Engineering managers will treat it as an audit artifact for agent runs: “what did this run claim, and what evidence supports or contradicts it?” That is valuable. They should not use it to approve production deployment, override secret scanning, substitute for build isolation, or guarantee no data egress. A nonzero exit code is useful only if the status contract is exact; GitHub Actions, for example, evaluates `exit` codes from steps and jobs in its workflow execution model [7]. A strict v0 must document which claim states cause which exit codes and must never invent a passing state merely to keep a pipeline moving.

## The smallest honest v0 is read-only evidence capture

**Version 0 must be a scoped observer, not a universal verifier.** It should support:

1. An explicit, bounded working root and exclude list.
2. Before/after content hashes with link and boundary policy; never follow directory symlinks.
3. Git status plus both working-tree and index diffs, with semantics documented.
4. Process-tree capture at start and end, with explicit sampling gaps.
5. Opt-in loopback proxy that is off by default, non-tunneling by default, allowlisted, and audited.
6. Redacted stdout/stderr with byte caps, truncation markers, and no ANSI/event interpretation.
7. Four states and an evidence pointer for every claim.
8. Append-only JSONL with no authenticity claim unless signing is implemented.
9. A JSON schema, machine-readable report, and deliberately plain-text-first HTML.
10. Explicit `best-effort` labels for network coverage, process sampling, secret scanning, summary parsing, and command authorization.

The following claims must be removed or gated: `no_network` without a mandatory kernel or network enforcement layer; `tests_passed` without an observed test runner event; `no_secrets` without content redaction and a documented detector version; and `commands_allowed` without pre-execution enforcement. “Wraps any agent” must become “wraps a direct child process in a supported environment”; macOS, Windows, containers, WSL, remote builds, and GUI agents are distinct threat models.

## Definition of Done must be a strict, falsifiable checklist

The strict manager should enforce all of the following before merge:

- **Evidence contract:** each claim maps to one or more evidence types; absence yields `UNVERIFIABLE`, never `PASS`.
- **Negative-claim rule:** `no_X` requires a complete, mandatory observation boundary; opt-in proxy is insufficient for `no_network`.
- **Secret handling:** secret values are never written to JSONL, reports, stdout, core dumps, crash logs, or CI artifacts; CI runs mask outputs; key redaction is reviewed.
- **Filesystem safety:** symlink, hardlink, FIFO, device, socket, long-path, deep-tree, mount-crossing, permission-denied, and huge-file tests all pass.
- **Report safety:** every untrusted field is contextually escaped; a filename containing `<script>` renders as text; CSS/JS/data URLs are neutralized.
- **Resource safety:** configurable caps for walked files, total bytes, open files, line length, proxy concurrency, process samples, runtime, and output size; the tool survives malicious large inputs.
- **Proxy safety:** random loopback port; no wildcard bind; default-deny; no tunneling by default; client authentication; no caching; immediate shutdown on parent failure.
- **Chain honesty:** documentation distinguishes integrity from authenticity; external signature, timestamp, and witness are required for any verifier claim.
- **Reproducibility:** reports include tool version, schema version, config hash, OS, scopes, redaction policy, proxy policy, coverage gaps, start/end time, and observed failure modes.
- **Regression suite:** every demo and bypass listed above is a checked test; a compromised or confused agent cannot produce a false `PASS`.
- **Operational exit contract:** exit codes are documented by claim state; a missing claim, missing evidence, or configuration error fails CI rather than silently greenlighting it.

The final grilling question is not whether `receipts` can write a nice report. It is whether anyone will mistake that report for proof. If the project cannot answer that risk with four states, hard scope limits, and a refusal to verify what it did not observe, it should not ship.

## Source material

[1] https://mirrors.tuna.tsinghua.edu.cn/centos-vault/4.4/docs/html/rhel-rg-en-4/ch-proc.html
> “The /proc/ directory… contains a hierarchy of special files which represent the current state of the kernel.”

[2] https://sysulocman.blogspot.com/2018/12/ieee.html
> “We will learn that `/proc/PID/task` exposes each thread of a process.”

[3] https://baike.baidu.com/item/TOCTTOU
> “TOCTTOU” describes a time-of-check-to-time-of-use defect caused by a change between checking and using a resource.

[4] https://baike.baidu.com/item/procfs
> “`/proc/PID/environ` [contains] the process's environment variables… `/proc/PID/fd` contains symbolic links for each open file descriptor.”

[5] https://inc.sysu.edu.cn/node/668
> “Ensure all user-provided data is correctly filtered and encoded… [and] encode all user-provided output.”

[6] https://news.qq.com/rain/a/20261111A0BTGS00
> “Gitleaks and TruffleHog, even when used together, missed 215 files containing secrets, accounting for 19.2% of the total.”

[7] https://baike.baidu.com/item/GitHub%20Actions/67945126
> “Each job executes in a fresh virtual-machine instance… [and] each step can execute a shell command.”

[8] https://www.tup.tsinghua.edu.cn/upload/books/yz/072288-01.pdf
> “A process can be looked up via `/proc/PID/`… [and] `task_struct` includes pointers for parent, child, and sibling relationships.”

[9] https://www.163.com/dy/article/FDIQRPSF0511CPOJ.html
> “Docker’s `--cap-add`… relates both to capabilities and to the seccomp rules that permit associated syscalls.”

[10] https://news.qq.com/rain/a/20260625A07JPD00
> “Any process… that wants to open a file, establish a network connection, or spawn a child must cross the system-call boundary.”
