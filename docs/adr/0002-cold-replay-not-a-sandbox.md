# ADR 0002: cold replay is an experiment, not a sandbox

Status: accepted, 2026-11-14.

## Context

Kernel-enforced containment (bubblewrap, Landlock, seccomp, containers) gives
stronger isolation than a scrubbed environment. It also needs platform
features, privileges or an installed runtime. The user asked for a program
that can run with no dependencies.

## Decision

coldrun wraps a direct child process. It copies the workspace, scrubs the
environment, redirects HOME and XDG paths, and injects a loopback proxy with
deny-by-default behaviour. It does not enforce network denial at the kernel.
`--observe-network` adds a proxy to the observed run and changes that run's
environment, so it is opt-in.

Every receipt lists the coverage gaps: raw sockets, DNS, UDP, Unix sockets,
short-lived children, writes outside the root, excluded files, PATH tools,
escaping symlinks, and duration normalization. The loopback proxy is
reachable by any local process; the docstring says it is not authentication.

## Consequences

A cold run can diverge for reasons the tool cannot see, and can converge
while still depending on an unobserved input. The receipt states this. The
tool stays portable and installable with `pip` or straight from a checkout.
`--strict-path` narrows PATH for users who want a stronger experiment.

## Rejected

Claiming "no network" or "hermetic". Both words would be false here.
