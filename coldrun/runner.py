"""Run one command and record what can be observed about it.

Streams are read by dedicated threads with byte caps; overflow is drained and
discarded so a noisy child cannot block on a full pipe. The child gets its own
process group so a timeout kills the whole tree.
"""

from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field

from .config import Limits
from .ledger import Ledger
from .observe import env_names, sample_processes
from .proxy import LoopbackProxy, proxy_env
from .redact import contains_secret_marker, redact_text
from .util import sanitize_bytes, sha256_text


@dataclass
class RunResult:
    label: str
    argv: list[str]
    cwd: str
    run_id: str = ""
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    timed_out: bool = False
    duration_s: float = 0.0
    env_names: list[str] = field(default_factory=list)
    process_samples: list[dict] = field(default_factory=list)
    proxy_events: list[dict] = field(default_factory=list)
    secret_markers_seen: bool = False
    error: str | None = None

    def signature(self) -> dict:
        return {
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "timed_out": self.timed_out,
        }


def _pump(stream, cap: int, sink: list[bytes], flag: list[bool]) -> None:
    collected = bytearray()
    truncated = False
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            if len(collected) < cap:
                room = cap - len(collected)
                collected.extend(chunk[:room])
                if len(chunk) > room:
                    truncated = True
            else:
                truncated = True
    except (OSError, ValueError):
        truncated = True
    finally:
        sink.append(bytes(collected))
        flag.append(truncated)


def run_command(
    argv: list[str],
    cwd: str,
    limits: Limits,
    label: str,
    env: dict[str, str] | None = None,
    proxy: LoopbackProxy | None = None,
    ledger: Ledger | None = None,
) -> RunResult:
    if not argv:
        raise ValueError("empty command")
    if not os.path.isdir(cwd):
        raise ValueError(f"cwd is not a directory: {cwd}")
    child_env = dict(os.environ if env is None else env)
    if proxy is not None:
        child_env = proxy_env(child_env, proxy.url)
    result = RunResult(
        label=label,
        argv=[redact_text(a) for a in argv],
        cwd="<observed>" if label == "observed" else "<cold>",
        run_id=uuid.uuid4().hex,
        env_names=env_names(child_env),
    )
    if ledger is not None:
        ledger.append(
            {
                "type": "run_started",
                "run": label,
                "run_id": result.run_id,
                "argv": result.argv,
                "env_names": result.env_names,
                "network_proxy": proxy is not None,
            }
        )

    samples: list[dict] = []
    samples.append(sample_processes(limits))
    done = threading.Event()

    def sampler() -> None:
        while not done.wait(limits.sample_interval_s):
            if len(samples) >= limits.max_process_samples:
                return
            samples.append(sample_processes(limits))

    sampler_thread = threading.Thread(target=sampler, name="coldrun-sampler", daemon=True)
    sampler_thread.start()

    started = time.monotonic()
    proc: subprocess.Popen | None = None
    out_sink: list[bytes] = []
    err_sink: list[bytes] = []
    out_flag: list[bool] = []
    err_flag: list[bool] = []
    threads: list[threading.Thread] = []
    try:
        proc = subprocess.Popen(
            argv,
            cwd=cwd,
            env=child_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        for stream, cap, sink, flag in (
            (proc.stdout, limits.max_output_bytes, out_sink, out_flag),
            (proc.stderr, limits.max_output_bytes, err_sink, err_flag),
        ):
            thread = threading.Thread(target=_pump, args=(stream, cap, sink, flag), daemon=True)
            thread.start()
            threads.append(thread)
        try:
            result.exit_code = proc.wait(timeout=limits.timeout_s)
        except subprocess.TimeoutExpired:
            result.timed_out = True
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                proc.kill()
            try:
                result.exit_code = proc.wait(timeout=10.0)
            except subprocess.TimeoutExpired:
                result.exit_code = None
                result.error = "wait_timeout_after_kill"
    except (OSError, ValueError) as exc:
        result.error = type(exc).__name__
        result.exit_code = None
    finally:
        result.duration_s = round(time.monotonic() - started, 3)
        done.set()
        sampler_thread.join(timeout=2.0)
        for thread in threads:
            thread.join(timeout=3.0)
        if proc is not None:
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
        samples.append(sample_processes(limits))
        result.process_samples = samples[: limits.max_process_samples]

    stdout_bytes = out_sink[0] if out_sink else b""
    stderr_bytes = err_sink[0] if err_sink else b""
    result.stdout_truncated = bool(out_flag and out_flag[0])
    result.stderr_truncated = bool(err_flag and err_flag[0])
    result.stdout = redact_text(sanitize_bytes(stdout_bytes, limits.max_output_bytes)[0])
    result.stderr = redact_text(sanitize_bytes(stderr_bytes, limits.max_output_bytes)[0])
    result.secret_markers_seen = contains_secret_marker(result.stdout) or contains_secret_marker(result.stderr)
    if proxy is not None:
        result.proxy_events = proxy.drain()
        for event in result.proxy_events:
            event["run"] = label
            if ledger is not None:
                ledger.append(event)
    if ledger is not None:
        ledger.append(
            {
                "type": "run_finished",
                "run": label,
                "run_id": result.run_id,
                "exit_code": result.exit_code,
                "timed_out": result.timed_out,
                "duration_s": result.duration_s,
                "stdout_sha256": sha256_text(result.stdout),
                "stderr_sha256": sha256_text(result.stderr),
                "stdout_truncated": result.stdout_truncated,
                "stderr_truncated": result.stderr_truncated,
                "secret_markers_seen": result.secret_markers_seen,
                "process_samples": len(result.process_samples),
                "network_events": len(result.proxy_events),
                "error": result.error,
            }
        )
    return result
