"""Safe external-process execution.

- argument arrays only (never a shell);
- hard timeout, the whole process group is killed;
- stdout/stderr captured with a size cap (excess is discarded, not buffered);
- minimal environment, with HOME/XDG/TMP redirected to a dedicated temp dir.

This is hygiene, not a sandbox: the child still runs as the current user.
"""

import os
import shutil
import signal
import subprocess  # noqa: S404
import threading
import time
from dataclasses import dataclass
from pathlib import Path


@dataclass
class ToolRun:
    returncode: int | None
    stdout: bytes
    stderr: bytes
    timed_out: bool
    output_truncated: bool
    cancelled: bool = False


def find_executable(name: str, search_path: str | None = None) -> str | None:
    """Resolve a fixed executable name. ``search_path`` is for tests only."""
    return shutil.which(name, path=search_path)


def build_env(workdir: Path) -> dict[str, str]:
    """Minimal environment; all tool state/caches go under ``workdir``."""
    home = workdir / "home"
    for sub in ("home", "cache", "config", "tmp"):
        (workdir / sub).mkdir(parents=True, exist_ok=True)
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "XDG_CACHE_HOME": str(workdir / "cache"),
        "XDG_CONFIG_HOME": str(workdir / "config"),
        "TMPDIR": str(workdir / "tmp"),
        "LANG": "C.UTF-8",
        "NO_COLOR": "1",
        # A scanned repo's .git/config must not be able to run commands via git.
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_COUNT": "2",
        "GIT_CONFIG_KEY_0": "core.fsmonitor",
        "GIT_CONFIG_VALUE_0": "false",
        "GIT_CONFIG_KEY_1": "core.hooksPath",
        "GIT_CONFIG_VALUE_1": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "SEMGREP_SETTINGS_FILE": str(workdir / "config" / "semgrep_settings.yml"),
        "SEMGREP_VERSION_CACHE_PATH": str(workdir / "cache" / "semgrep_version"),
        "SEMGREP_SEND_METRICS": "off",
    }


def _drain(stream, cap: int, sink: bytearray, flag: list[bool]) -> None:
    while True:
        chunk = stream.read(65536)
        if not chunk:
            return
        room = cap - len(sink)
        if room > 0:
            sink.extend(chunk[:room])
        if len(chunk) > room:
            flag[0] = True  # keep draining so the child never blocks on a full pipe


def run_tool(
    argv: list[str],
    *,
    timeout: float,
    cwd: Path,
    env: dict[str, str],
    max_stdout: int = 20 * 1024 * 1024,
    max_stderr: int = 64 * 1024,
    cancel: threading.Event | None = None,
) -> ToolRun:
    proc = subprocess.Popen(  # noqa: S603 - fixed argv, no shell
        argv,
        cwd=str(cwd),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        shell=False,
    )
    out, err = bytearray(), bytearray()
    out_trunc, err_trunc = [False], [False]
    threads = [
        threading.Thread(
            target=_drain, args=(proc.stdout, max_stdout, out, out_trunc), daemon=True
        ),
        threading.Thread(
            target=_drain, args=(proc.stderr, max_stderr, err, err_trunc), daemon=True
        ),
    ]
    for t in threads:
        t.start()

    timed_out = False
    cancelled = False
    deadline = time.monotonic() + timeout
    while True:  # short slices so a cancel request is honoured within ~0.2 s
        try:
            proc.wait(timeout=max(0.0, min(0.2, deadline - time.monotonic())))
            break
        except subprocess.TimeoutExpired:
            pass
        cancelled = cancel is not None and cancel.is_set()
        timed_out = not cancelled and time.monotonic() >= deadline
        if cancelled or timed_out:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
            break
    for t in threads:
        t.join(timeout=5)
    return ToolRun(
        returncode=None if (timed_out or cancelled) else proc.returncode,
        stdout=bytes(out),
        stderr=bytes(err),
        timed_out=timed_out,
        output_truncated=out_trunc[0] or err_trunc[0],
        cancelled=cancelled,
    )


def tool_version(executable: str, argv_tail: list[str], workdir: Path) -> str | None:
    try:
        run = run_tool(
            [executable, *argv_tail], timeout=15, cwd=workdir, env=build_env(workdir),
            max_stdout=4096, max_stderr=4096,
        )  # fmt: skip
    except OSError:
        return None
    if run.timed_out or run.returncode != 0:
        return None
    text = run.stdout.decode("utf-8", "replace").strip().splitlines()
    return text[0][:64] if text else None
