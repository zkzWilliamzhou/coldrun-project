"""Error types for coldrun.

Every error that escapes to the CLI carries a stable exit code. Keeping the
mapping here means callers never invent ad-hoc numbers.
"""

from __future__ import annotations


EXIT_OK = 0
EXIT_CLAIM_FAILED = 1
EXIT_USAGE = 2
EXIT_INTERNAL = 3
EXIT_DIVERGENCE = 4
EXIT_UNVERIFIED = 5


class ColdrunError(Exception):
    """Base class. Subclasses choose the process exit code."""

    exit_code = EXIT_INTERNAL


class ConfigError(ColdrunError):
    exit_code = EXIT_USAGE


class UsageError(ColdrunError):
    exit_code = EXIT_USAGE


class WorkspaceError(ColdrunError):
    exit_code = EXIT_USAGE


class InternalError(ColdrunError):
    exit_code = EXIT_INTERNAL
