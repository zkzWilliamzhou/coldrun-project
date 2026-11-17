"""Central limits. One place to bound every resource the tool touches.

A wrapper that runs an arbitrary command must survive that command being
hostile: huge trees, huge streams, deep directories, endless processes.
"""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass

from .errors import ConfigError
from .util import canonical_json


@dataclass(frozen=True)
class Limits:
    max_files: int = 20_000
    max_total_bytes: int = 256 * 1024 * 1024
    max_file_bytes: int = 32 * 1024 * 1024
    max_depth: int = 24
    max_path_chars: int = 512
    max_name_chars: int = 255
    max_output_bytes: int = 2 * 1024 * 1024
    timeout_s: float = 120.0
    sample_interval_s: float = 0.2
    max_process_samples: int = 200
    max_processes: int = 512
    max_proxy_events: int = 2_000
    max_probe_runs: int = 12
    proxy_timeout_s: float = 5.0

    def __post_init__(self) -> None:
        fields = {
            "max_files": (1, 500_000),
            "max_total_bytes": (1, 8 * 1024 * 1024 * 1024),
            "max_file_bytes": (1, 1024 * 1024 * 1024),
            "max_depth": (1, 128),
            "max_path_chars": (16, 8192),
            "max_name_chars": (8, 4096),
            "max_output_bytes": (256, 128 * 1024 * 1024),
            "timeout_s": (0.1, 86400.0),
            "sample_interval_s": (0.01, 60.0),
            "max_process_samples": (1, 100_000),
            "max_processes": (1, 100_000),
            "max_proxy_events": (1, 1_000_000),
            "max_probe_runs": (0, 200),
            "proxy_timeout_s": (0.1, 300.0),
        }
        for name, (low, high) in fields.items():
            value = getattr(self, name)
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                raise ConfigError(f"{name} must be a number")
            if value < low or value > high:
                raise ConfigError(f"{name} must be between {low} and {high}, got {value}")

    def digest(self) -> str:
        return hashlib.sha256(canonical_json(asdict(self)).encode("utf-8")).hexdigest()


DEFAULT_EXCLUDES = (
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".coldrun",
    "dist",
    "build",
)

# Environment variables that are safe to hand to a cold run by default.
# Everything else is removed. Names only, never values, are recorded.
BASELINE_ENV = (
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TZ",
    "PYTHONHASHSEED",
    "PYTHONIOENCODING",
    "PYTHONUTF8",
)

# Probing these restores access to the real home directory or temp space,
# which a child could write into. They are deliberately never probed.
PROBE_DENYLIST = frozenset(
    {
        "HOME",
        "TMPDIR",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_RUNTIME_DIR",
    }
)
