# Glossary

Domain vocabulary for coldrun. Architecture reviews use these names plus the
codebase-design vocabulary: module, interface, depth, seam, adapter, leverage,
locality, deletion test.

**Observed run.** The command as you invoke it, with your current environment
and workspace. coldrun wraps it as a direct child process.

**Cold run.** The same command replayed in a copied workspace with a scrubbed
environment, a redirected HOME, and a deny-by-default loopback proxy.

**Pristine.** The copy of the workspace taken before the observed run. The
counterfactual baseline. A baseline check verifies that the observed run did
not modify it.

**Ambient dependency.** An input a command used but the repository did not
declare. The receipt calls each one a candidate, not a cause.

**Divergence.** A difference between the observed and cold runs in exit status,
stdout, stderr or final workspace state, after the recorded normalizations.

**Convergence.** No divergence inside the observation boundary. This says
nothing about inputs the tool cannot observe.

**Receipt.** The JSON, Markdown and HTML report plus the ledger that produced
it. A receipt records claims, evidence, coverage gaps, and limits.

**Ledger.** Append-only JSONL. Each record carries a sequence number, the
previous record's hash, a redacted event, and its own hash.

**Head.** The hash of the last ledger record. Store it externally to detect
truncation or replacement.

**Claim.** A machine-readable assertion about a run. coldrun reconciles claims
against ledger evidence and emits PASS, FAIL, INCOMPLETE or UNVERIFIABLE.

**Coverage gap.** A named limit on what the observers could see. Every receipt
lists them.

**Probe.** A bounded replay that restores one removed environment variable at
a time. It screens for leads. It does not prove causality or minimality.

**Normalization policy.** The single owner of rules that turn run-specific text
into comparable text: three roots, temp paths, durations, ignore patterns.
