"""Build a cold workspace and a scrubbed environment for counterfactual replay.

The cold run starts from a copy of the workspace taken BEFORE the observed
run. That copy is the counterfactual baseline. HOME, TMPDIR and XDG_* point
into a disposable directory so a child cannot read or write the real home.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from dataclasses import dataclass, field

from .config import BASELINE_ENV, PROBE_DENYLIST, Limits
from .errors import WorkspaceError
from .snapshot import copy_workspace
from .util import is_env_name

_XDG = {
    "XDG_CACHE_HOME": ".cache",
    "XDG_CONFIG_HOME": ".config",
    "XDG_DATA_HOME": ".local/share",
    "XDG_STATE_HOME": ".local/state",
}

COVERAGE_GAPS = (
    "Network denial is best-effort: raw sockets, DNS, UDP, Unix sockets and clients that ignore proxy variables bypass the loopback proxy.",
    "Process sampling reads /proc between instants; short-lived children can be missed.",
    "Files outside the workspace root are not observed.",
    "PATH is preserved by default, so user-installed tools remain available. Use --strict-path to restrict it.",
    "HOME, TMPDIR and XDG_* are redirected but never probed; a child needing files from the real home appears as an unresolved ambient dependency.",
    "Timestamps, randomness, wall-clock reads and nondeterministic ordering can produce legitimate divergence.",
    "The loopback proxy is reachable by any local process; it is not an authentication boundary.",
    "Symlinks in the workspace are preserved as symlinks; a child can follow one that points outside the cold workspace.",
    "Duration-like text is normalized by default, so timing-only output differences do not produce a divergence. Use --strict-output to disable that.",
    "The hash chain gives integrity, not authenticity. Store the head hash outside this machine for that.",
)


@dataclass
class ColdWorkspace:
    tmp: str
    pristine: str
    work: str
    home: str
    env: dict[str, str]
    removed_names: list[str] = field(default_factory=list)
    keep_names: list[str] = field(default_factory=list)
    copy_stats: dict = field(default_factory=dict)
    coverage_gaps: list[str] = field(default_factory=lambda: list(COVERAGE_GAPS))

    def cleanup(self) -> None:
        if not self.tmp.startswith(tempfile.gettempdir() + os.sep):
            return
        shutil.rmtree(self.tmp, ignore_errors=True)


def prepare_cold(
    base_env: dict[str, str],
    root: str,
    limits: Limits,
    keep_env: tuple[str, ...] = (),
    strict_path: bool = False,
    excludes: tuple[str, ...] = (),
) -> ColdWorkspace:
    root = os.path.abspath(root)
    tmp = tempfile.mkdtemp(prefix="coldrun-")
    pristine = os.path.join(tmp, "pristine")
    work = os.path.join(tmp, "work")
    home = os.path.join(tmp, "home")
    os.makedirs(home, exist_ok=True)
    stats = copy_workspace(root, pristine, limits, excludes)
    copy_workspace(pristine, work, limits, excludes)

    keep = [name for name in dict.fromkeys(keep_env) if is_env_name(name)]
    env: dict[str, str] = {}
    for name in BASELINE_ENV:
        if name in base_env:
            env[name] = base_env[name]
    for name in keep:
        if name in base_env:
            env[name] = base_env[name]
    if strict_path:
        env["PATH"] = "/usr/bin:/bin"
    elif "PATH" not in env and "PATH" in base_env:
        env["PATH"] = base_env["PATH"]

    env["HOME"] = home
    env["TMPDIR"] = home
    env["TEMP"] = home
    env["TMP"] = home
    env["COLDRUN_HERMETIC"] = "1"
    for name, sub in _XDG.items():
        env[name] = os.path.join(home, sub)

    removed = sorted(name for name in base_env if name not in env and is_env_name(name))
    return ColdWorkspace(
        tmp=tmp,
        pristine=pristine,
        work=work,
        home=home,
        env=env,
        removed_names=removed,
        keep_names=keep,
        copy_stats=stats,
    )


def probe_candidates(removed_names: list[str], max_probes: int) -> list[str]:
    """Only restore variables that cannot redirect writes into the real home."""
    return [name for name in removed_names if name not in PROBE_DENYLIST][:max_probes]


def fresh_probe_workspace(cold: ColdWorkspace, limits: Limits, index: int) -> str:
    path = os.path.join(cold.tmp, f"probe-{index}")
    if os.path.exists(path):
        raise WorkspaceError("probe workspace already exists")
    copy_workspace(cold.pristine, path, limits)
    return path
