#!/usr/bin/env python
"""dev_reload.py — hot-reload supervisor for the pwnproxy backend.

Runs a backend command (normally ``pwnproxy start ...``), watches the source
trees for ``*.py`` changes and restarts the whole child process tree when one
changes. Used by ``dev.ps1 -Reload`` and ``dev.sh --reload``; both scripts run
the exact same command through this supervisor:

    python scripts/dev_reload.py \
        --health-url http://127.0.0.1:17171/api/v1/health \
        --ports 17170,17171,17173 \
        --log .dev-logs/reload.log \
        -- pwnproxy start --resume-last ...

Behaviour contract (one ``[reload]`` line per event, appended to ``--log``):

- A saved file triggers ONE restart after a ~1 s debounce (several saves group
  into one restart). The whole child tree is killed (Windows: ``taskkill /T /F``;
  POSIX: the child runs in its own session, SIGTERM then SIGKILL on the group),
  the script waits for the given ports to be free (max ~10 s, warns otherwise),
  relaunches the same command and polls the health URL (max 45 s by default,
  ``--health-timeout``).
- If the new child dies or never answers (half-saved syntax error) the
  supervisor does NOT quit: it reports and waits for the next change to retry.
- If the child dies on its own (no code change) it reports and waits for the
  next change instead of looping restarts.
- SIGINT/SIGTERM to the supervisor kills the child tree and exits, so the dev
  scripts' cleanup keeps freeing the ports.

The child's stdout/stderr are inherited untouched: the dev scripts redirect
them to the usual pwnproxy logs. Only the pure pieces (path filter, port
waiting, process-tree kill, health polling) are unit-tested without real
processes; see tests/dev/test_dev_reload.py.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

# Directory names that never count as watched code, wherever they appear.
EXCLUDED_DIR_NAMES = frozenset({"__pycache__", ".dev-logs", "tests"})
# Top-level watched trees (relative to the repo root) and their exclusions.
WATCHED_TOP_DIRS = ("pwnproxy", "apps")
EXCLUDED_APP_SUBDIRS = frozenset({"web"})

DEBOUNCE_SECONDS = 1.0
PORT_WAIT_TIMEOUT = 10.0
# Real backend cold start measured >15 s on Windows (first smoke run reported a
# false 'restart failed' at 15 s while the backend was still importing); 45 s
# default, still overridable with --health-timeout.
HEALTH_TIMEOUT = 45.0
MONITOR_INTERVAL = 0.5


# ── Pure helpers (unit-tested without processes) ────────────────────────────

def is_watched_file(path: str | Path, repo_root: str | Path) -> bool:
    """True when *path* is a ``*.py`` under pwnproxy/ or apps/ worth watching."""
    path = Path(path)
    repo_root = Path(repo_root)
    try:
        rel = path.resolve().relative_to(repo_root.resolve())
    except ValueError:
        return False
    parts = rel.parts
    if not parts or parts[0] not in WATCHED_TOP_DIRS:
        return False
    if path.suffix != ".py":
        return False
    if any(part in EXCLUDED_DIR_NAMES for part in parts):
        return False
    app_web_excluded = parts[0] == "apps" and len(parts) > 1 and parts[1] in EXCLUDED_APP_SUBDIRS
    return not app_web_excluded


def relative_to_repo(path: str | Path, repo_root: str | Path) -> str:
    """Repo-relative path string for log lines; falls back to the raw path."""
    try:
        return str(Path(path).resolve().relative_to(Path(repo_root).resolve()))
    except ValueError:
        return str(path)


def parse_ports(spec: str) -> list[int]:
    """Parse the ``--ports`` value ('17170,17171') into ints."""
    ports: list[int] = []
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        value = int(chunk)
        if value not in ports:
            ports.append(value)
    return ports


def port_is_free(port: int, host: str = "127.0.0.1") -> bool:
    """True when nothing is listening on *port*: binding it succeeds."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, port))
            return True
        except OSError:
            return False


def wait_ports_free(
    ports: list[int],
    timeout: float = PORT_WAIT_TIMEOUT,
    interval: float = 0.25,
    checker=port_is_free,
) -> list[int]:
    """Block until every port in *ports* is free; return the ones still busy.

    *checker* is injectable so tests can drive this without real sockets.
    """
    deadline = time.monotonic() + timeout
    busy = [p for p in ports if not checker(p)]
    while busy and time.monotonic() < deadline:
        time.sleep(interval)
        busy = [p for p in ports if not checker(p)]
    return busy


def _signal_group(proc: subprocess.Popen, sig: signal.Signals) -> None:
    """Signal *proc*'s process group with *sig*; fall back to the child alone.

    ``killpg`` on the CALLER'S OWN process group would signal this process
    too: when a test runner spawns its child without ``start_new_session``
    and kills the group, the runner dies with it (this exact mistake cancelled
    CI run 51307242547 at ~53%, right when tests/dev/ started). When the child
    shares our group — or its group cannot be determined — signal only the
    child instead.
    """
    try:
        child_pgid = os.getpgid(proc.pid)
    except OSError:
        child_pgid = None
    if child_pgid is not None and child_pgid != os.getpgid(0):
        try:
            os.killpg(child_pgid, sig)
            return
        except (ProcessLookupError, PermissionError):
            pass
    if sig == signal.SIGTERM:
        proc.terminate()
    else:
        proc.kill()


def kill_process_tree(proc: subprocess.Popen, timeout: float = 8.0) -> bool:
    """Kill *proc* and its whole tree; True when it is gone afterwards.

    Windows: ``taskkill /T /F /PID``. POSIX: the child should have been spawned
    with ``start_new_session=True`` (see ``_spawn``), so its process group takes
    SIGTERM, waits, then SIGKILL; a child sharing our own group is signalled
    directly instead (see ``_signal_group``).
    """
    pid = proc.pid
    if proc.poll() is not None:
        return True
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/T", "/F", "/PID", str(pid)],
            capture_output=True,
        )
    else:
        _signal_group(proc, signal.SIGTERM)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return True
        time.sleep(0.1)
    if os.name != "nt":
        _signal_group(proc, signal.SIGKILL)
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                return True
            time.sleep(0.1)
    return proc.poll() is not None


# The health URL is loopback: never go through a proxy. The default
# opener consults the system/env proxy configuration (on Windows, the
# registry proxy), which can route the probe through a dead or slow
# proxy and inflate the measured "API ready" time.
_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def poll_health(url: str, timeout: float = HEALTH_TIMEOUT, interval: float = 0.5, errors: list | None = None) -> float | None:
    """Poll *url* until it answers (<500); return elapsed seconds or None.

    When *errors* is a list, the last exception text of each attempt is appended
    to it, so a 'restart failed' line can say WHY the probe never succeeded.
    """
    started = time.monotonic()
    deadline = started + timeout
    while time.monotonic() < deadline:
        try:
            with _NO_PROXY_OPENER.open(url, timeout=2) as response:  # noqa: S310
                if 200 <= response.status < 500:
                    return time.monotonic() - started
                if errors is not None:
                    errors.append(f"HTTP {response.status}")
        except Exception as exc:  # noqa: BLE001 - the reason IS the payload here
            if errors is not None:
                errors.append(f"{type(exc).__name__}: {exc}")
        time.sleep(interval)
    return None


class Debouncer:
    """Groups file changes arriving within ``seconds`` of each other into one batch.

    Every ``add`` pushes the deadline forward, so a burst of saves restarts the
    backend once, after the last save. The clock is injectable for tests.
    """

    def __init__(self, seconds: float, clock=time.monotonic) -> None:
        self.seconds = seconds
        self._clock = clock
        self._deadline: float | None = None
        self._files: list[str] = []

    def add(self, files: list[str] | set[str]) -> None:
        self._files.extend(files)
        self._deadline = self._clock() + self.seconds

    def remaining(self) -> float:
        if self._deadline is None:
            return 0.0
        return max(0.0, self._deadline - self._clock())

    def due(self) -> bool:
        return self.remaining() == 0.0 and self._deadline is not None

    def take(self) -> list[str]:
        """Return the grouped changes (sorted, deduplicated) and reset."""
        files = sorted(set(self._files))
        self._files = []
        self._deadline = None
        return files


# ── Supervisor plumbing ─────────────────────────────────────────────────────

@dataclass
class SupervisorConfig:
    command: list[str]
    repo_root: Path
    health_url: str
    ports: list[int]
    log_path: Path
    child_log: str | None = None
    debounce: float = DEBOUNCE_SECONDS
    port_timeout: float = PORT_WAIT_TIMEOUT
    health_timeout: float = HEALTH_TIMEOUT


class ReloadLog:
    """Appends one ``[reload]`` line per event; creation failures stay silent."""

    def __init__(self, path: Path) -> None:
        self.path = path
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        except OSError:
            pass

    def msg(self, text: str) -> None:
        line = f"[reload] {text}"
        try:
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError:
            pass


_current_proc: subprocess.Popen | None = None


def _spawn(config: SupervisorConfig) -> subprocess.Popen:
    kwargs: dict = {}
    if os.name != "nt":
        # Own session => the whole tree dies with one killpg.
        kwargs["start_new_session"] = True
    return subprocess.Popen(config.command, cwd=str(config.repo_root), **kwargs)


def _terminate_current() -> None:
    global _current_proc
    if _current_proc is not None and _current_proc.poll() is None:
        kill_process_tree(_current_proc)
    _current_proc = None


async def supervise(config: SupervisorConfig, log: ReloadLog) -> None:
    global _current_proc

    watch_dirs = [config.repo_root / name for name in WATCHED_TOP_DIRS if (config.repo_root / name).is_dir()]
    if not watch_dirs:
        log.msg(f"no watched directories under {config.repo_root}; nothing to do")
        return

    queue: asyncio.Queue = asyncio.Queue()
    stop_event = asyncio.Event()

    loop = asyncio.get_running_loop()
    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is None:
            continue
        with contextlib.suppress(NotImplementedError, RuntimeError, AttributeError):
            # Windows raises NotImplementedError here: KeyboardInterrupt covers Ctrl+C, see main().
            loop.add_signal_handler(sig, stop_event.set)

    async def watcher() -> None:
        from watchfiles import awatch

        async for changes in awatch(*watch_dirs, recursive=True):
            files = set()
            for change in changes:
                raw = change[1]
                path_str = raw.decode() if isinstance(raw, bytes) else str(raw)
                if is_watched_file(path_str, config.repo_root):
                    files.add(relative_to_repo(path_str, config.repo_root))
            if files:
                await queue.put(("changed", sorted(files)))

    async def monitor(holder: dict) -> None:
        while not stop_event.is_set():
            proc = holder["proc"]
            if proc is not None and proc.poll() is not None:
                await queue.put(("died", proc.returncode))
                holder["proc"] = None
                return
            await asyncio.sleep(MONITOR_INTERVAL)

    holder: dict = {"proc": None}
    _current_proc = _spawn(config)
    holder["proc"] = _current_proc
    log.msg(f"backend started (pid {_current_proc.pid})")

    watcher_task = asyncio.create_task(watcher())
    monitor_task = asyncio.create_task(monitor(holder))

    try:
        while True:
            getter = asyncio.create_task(queue.get())
            stopper = asyncio.create_task(stop_event.wait())
            done, pending = await asyncio.wait([getter, stopper], return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            if stopper in done:
                break
            kind, payload = getter.result()

            if kind == "died":
                log.msg(f"backend exited unexpectedly (code {payload}); waiting for the next change")
                holder["proc"] = None
                monitor_task = asyncio.create_task(monitor(holder))
                continue

            # 'changed': debounce (group rapid saves into one restart), then act.
            debouncer = Debouncer(config.debounce)
            debouncer.add(payload)
            stopped_during_debounce = False
            while True:
                waiter = asyncio.create_task(queue.get())
                try:
                    kind2, payload2 = await asyncio.wait_for(waiter, timeout=debouncer.remaining())
                except TimeoutError:
                    waiter.cancel()
                    break
                if kind2 == "changed":
                    debouncer.add(payload2)
                elif kind2 == "died":
                    log.msg(f"backend exited during a save (code {payload2}); will relaunch")
                    holder["proc"] = None
                if stop_event.is_set():
                    stopped_during_debounce = True
                    break
            if stopped_during_debounce:
                break

            files = debouncer.take()
            log.msg(f"{files[0]} changed" + (f" (+{len(files) - 1} more)" if len(files) > 1 else ""))
            log.msg("restarting backend")
            old = holder["proc"]
            if old is not None:
                kill_process_tree(old)
            busy = wait_ports_free(config.ports, timeout=config.port_timeout)
            if busy:
                log.msg(f"WARNING: ports still busy after {config.port_timeout:.0f}s: {','.join(map(str, busy))}")
            monitor_task.cancel()
            new_proc = _spawn(config)
            _current_proc = new_proc
            holder["proc"] = new_proc
            probe_errors: list[str] = []
            elapsed = await asyncio.to_thread(poll_health, config.health_url, config.health_timeout, 0.5, probe_errors)
            if elapsed is not None:
                log.msg(f"API ready in {elapsed:.1f} s")
            else:
                hint = config.child_log or str(log.path)
                reason = f" (last probe: {probe_errors[-1]})" if probe_errors else ""
                log.msg(f"restart failed: backend not healthy within {config.health_timeout:.0f}s{reason}; see {hint}")
            monitor_task = asyncio.create_task(monitor(holder))
    finally:
        watcher_task.cancel()
        monitor_task.cancel()
        await asyncio.gather(watcher_task, monitor_task, return_exceptions=True)
        _terminate_current()
        log.msg("supervisor stopped; backend tree killed")


def parse_args(argv: list[str]) -> tuple[argparse.Namespace, list[str]]:
    if "--" not in argv:
        raise SystemExit("[reload] usage: dev_reload.py [options] -- <command...>")
    split = argv.index("--")
    parser = argparse.ArgumentParser(
        prog="dev_reload.py",
        description="Run a backend command and restart it on *.py changes.",
    )
    parser.add_argument("--health-url", required=True, help="URL polled until it answers after each restart")
    parser.add_argument("--ports", required=True, help="Comma-separated ports to wait for being free between restarts")
    parser.add_argument("--log", required=True, help="File receiving one '[reload]' line per event")
    parser.add_argument("--repo-root", default=os.getcwd(), help="Repository root (watched trees live here)")
    parser.add_argument("--child-log", default=None, help="Path shown in 'restart failed' lines (the backend log)")
    parser.add_argument("--debounce", type=float, default=DEBOUNCE_SECONDS, help="Seconds of quiet before restarting")
    parser.add_argument("--port-timeout", type=float, default=PORT_WAIT_TIMEOUT, help="Max seconds waiting for ports to free")
    parser.add_argument("--health-timeout", type=float, default=HEALTH_TIMEOUT, help="Max seconds polling health after restart")
    args = parser.parse_args(argv[:split])
    command = argv[split + 1 :]
    if not command:
        parser.error("no command given after '--'")
    return args, command


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    args, command = parse_args(argv)
    config = SupervisorConfig(
        command=command,
        repo_root=Path(args.repo_root),
        health_url=args.health_url,
        ports=parse_ports(args.ports),
        log_path=Path(args.log),
        child_log=args.child_log,
        debounce=args.debounce,
        port_timeout=args.port_timeout,
        health_timeout=args.health_timeout,
    )
    log = ReloadLog(config.log_path)
    if os.name != "nt":
        signal.signal(signal.SIGTERM, lambda signum, frame: (_ for _ in ()).throw(KeyboardInterrupt))
    # KeyboardInterrupt is the stop path: supervise()'s finally already killed the tree.
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(supervise(config, log))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())