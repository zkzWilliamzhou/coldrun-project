# ADR 0001: four states, and no PASS on missing evidence

Status: accepted, 2026-11-14.

## Context

A claim verifier that returns only PASS or FAIL invites users to read an
empty log as a passing result. The grilling report showed that `no_network`,
`tests_passed`, `no_secrets` and `commands_allowed` cannot be proven from
filesystem snapshots, sampled `/proc`, an opt-in proxy and captured streams.

## Decision

Claims return PASS, FAIL, INCOMPLETE or UNVERIFIABLE. A missing evidence type
returns UNVERIFIABLE, never PASS. Any `no_*` claim that reaches PASS gets
downgraded. Any PASS without a ledger evidence reference gets downgraded.
`--strict` fails the build on INCOMPLETE or UNVERIFIABLE with exit code 5.
`exit_code` on a timed-out run returns INCOMPLETE. `tests_passed` needs a
provenanced test event; coldrun does not fabricate one.

## Consequences

Most negative claims will read UNVERIFIABLE. That is the honest result. CI
users who want a gate can assert on the states they trust, such as
`exit_code` and `files_changed`. The tool loses the appearance of a security
attestation and gains a status contract people can reason about.

## Rejected

A binary PASS/FAIL with a "best effort" footnote. A footnote does not change
how a green checkmark gets read.
