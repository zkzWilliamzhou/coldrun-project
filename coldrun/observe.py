"""Host observation with explicitly documented coverage gaps.

Process sampling reads /proc between instants. It is not an audit stream and
never claims to be. Environment capture records names only, never values.
"""

from __future__ import annotations

import os
import re
import subprocess
from typing import Iterable

from .config import Limits
from .redact import redact_text
from .util import is_env_name, sanitize_bytes, utc_now

_CMD_CAP = 4096


def env_names(env: dict[str, str]) -> list[str]:
    return sorted(name for name in env if is_env_name(name))


def git_state(root: str, limits: Limits) -> dict:
    state = {"available": False, "reason": "", "porcelain": "", "diff_stat": ""}
    try:
        proc = subprocess.run(
            ["git", "-C", root, "status", "--porcelain=v1", "-uall"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=min(limits.timeout_s, 20.0),
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        state["reason"] = type(exc).__name__
        return state
    if proc.returncode != 0:
        state["reason"] = "not_a_git_worktree"
        return state
    output, _ = sanitize_bytes(proc.stdout, limits.max_output_bytes)
    state["available"] = True
    state["porcelain"] = output
    try:
        diff = subprocess.run(
            ["git", "-C", root, "diff", "--stat"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=min(limits.timeout_s, 20.0),
            check=False,
        )
        state["diff_stat"], _ = sanitize_bytes(diff.stdout, limits.max_output_bytes)
    except (OSError, subprocess.TimeoutExpired) as exc:
        state["diff_stat"] = ""
        state["reason"] = "diff_" + type(exc).__name__
    return state


def _read_proc(path: str, cap: int = _CMD_CAP) -> bytes:
    try:
        with open(path, "rb") as handle:
            return handle.read(cap)
    except OSError:
        return b""


def sample_processes(limits: Limits, root: str | None = None) -> dict:
    result: dict = {
        "available": False,
        "ts": utc_now(),
        "processes": [],
        "coverage": "sampled /proc between instants; missed events are possible",
        "sampled_count": 0,
    }
    if not os.path.isdir("/proc"):
        result["reason"] = "procfs_unavailable"
        return result
    try:
        names = sorted(n for n in os.listdir("/proc") if n.isdigit())
    except OSError as exc:
        result["reason"] = type(exc).__name__
        return result
    result["available"] = True
    for name in names[: limits.max_processes]:
        pid = int(name)
        stat_raw = _read_proc(f"/proc/{pid}/stat")
        cmd_raw = _read_proc(f"/proc/{pid}/cmdline")
        if not cmd_raw:
            continue
        parts = [p.decode("utf-8", errors="replace") for p in cmd_raw.split(b"\0") if p]
        argv = [redact_text(p[: limits.max_path_chars]) for p in parts[:16]]
        stat_text = stat_raw.decode("utf-8", errors="replace")
        match = re.match(r"^\d+\s+\((.*?)\)\s+\S\s+(\d+)", stat_text)
        ppid = int(match.group(2)) if match else -1
        comm = sanitize_bytes(match.group(1).encode(), 256)[0] if match else ""
        result["processes"].append(
            {"pid": pid, "ppid": ppid, "comm": comm, "argv": argv}
        )
    result["sampled_count"] = len(result["processes"])
    return result


def test_runner_hints(samples: Iterable[dict]) -> list[str]:
    """Names of test-runner executables seen in sampled argv. Advisory only."""
    runners = ("pytest", "py.test", "unittest", "go", "npm", "yarn", "pnpm", "jest", "vitest", "cargo", "make", "mvn", "gradle")
    found = set()
    for sample in samples:
        for entry in sample.get("processes", []):
            for arg in entry.get("argv", []):
                base = os.path.basename(arg).lower()
                if base in runners:
                    found.add(base)
    return sorted(found)
