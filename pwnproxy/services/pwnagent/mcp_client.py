"""External MCP servers as tools: lazy SDK import, fingerprints, acceptance (D12).

What this module owns:

- **Lazy `mcp` import.** The SDK is an optional extra. Importing it happens
  inside :func:`_sdk` at first use; without it installed the app still boots,
  every declared server is reported ``unavailable`` with the reason, and the
  registry simply has no ``mcp.*`` tools. ``MCP_SDK_MISSING`` is the reason
  string the Web shows.
- **Spawning.** :class:`McpServerClient` runs one ``stdio`` server through the
  SDK's client. The child does NOT inherit this process's environment: it gets
  a minimal fixed set (PATH, SystemRoot/SystemDrive on Windows, HOME on POSIX)
  plus the variable NAMES the operator declared in ``env``. Nothing else —
  no API token, no Brave key, no AWS session. The child's stderr goes to
  ``os.devnull`` (never to our stdout or a log line).
- **Background start.** :meth:`McpManager.refresh` schedules every server's
  start in parallel and returns immediately: a server that answers slowly
  never holds the app's boot. While a server is starting, its status is
  ``available: false, reason: "starting"``.
- **Lifecycle.** :meth:`McpManager.aclose` stops and reaps every process (app
  shutdown / config change). A start still in progress is cancelled and its
  client closed (task, stderr, child process) — never left behind.
- **Dead server.** A server that dies (its process exits, a call fails at the
  transport) has its client closed and REMOVED from the live map, is marked
  unavailable with a reason, and is retried after a growing wait — not on
  every call. :meth:`McpManager.call` never blocks on that wait. An ordinary
  JSON-RPC error answer (:class:`McpError`) is NOT a death: the server is
  alive and the call just answers an error.
- **Timeout.** Two separate clocks: :data:`START_TIMEOUT_S` bounds one server's
  start (a first ``npx`` download is slow), and the per-call ``timeout_s``
  bounds each list/call. A hung server answers within that time with an
  error; it never blocks the turn.
- **Fingerprint + acceptance.** Each tool's ``(name, description, schema)`` is
  hashed. An unseen fingerprint — first time, or a change — leaves the tool
  disabled until a person with a ``full`` token accepts it
  (:meth:`AcceptanceStore.accept`, and :meth:`McpManager.accept` updates the
  in-memory catalog too, so the tool is offered without a restart). Before a
  tool is CALLED the current fingerprint is checked again against the accepted
  set: a tool that changed under us (or whose acceptance was never given) is
  never invoked.
- **Listing freshness.** One listing is trusted until it is older than
  :data:`LIST_CACHE_TTL_S`; a re-read (by TTL or on the server's own
  ``notifications/tools/list_changed``) replaces the cached catalog. A reader
  (the REST GET) never asks a server: it sees memory only.
- **Description/data safety.** A tool description is third-party data: it is
  sanitized, size-capped, and a tool whose name is not a provider-legal
  identifier is dropped outright.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import hashlib
import json
import logging
import os
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import String, select
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from pwnproxy.services.hunt.sanitize import sanitize_text
from pwnproxy.services.pwnagent.external_config import McpServerConfig
from pwnproxy.services.pwnagent.mcp_schema import validate_schema_shape

logger = logging.getLogger(__name__)

#: Reason shown when the optional ``mcp`` package is not installed.
MCP_SDK_MISSING = "mcp package is not installed (install the optional extra)"

#: Reason shown when a declared server could not be started.
MCP_SERVER_DOWN = "server did not start"

#: Reason shown while a server is still starting (background refresh).
MCP_STARTING = "starting"

#: Reason shown when a server listed nothing.
MCP_NO_TOOLS = "server listed no tools"

#: Reason shown when a running server died and is waiting for its retry.
MCP_SERVER_DEAD = "server exited"

#: Upper bound on one server's START (handshake only). A first ``npx`` run
#: downloads packages and easily passes ten seconds; this is separate from
#: the per-call ``timeout_s`` so a short call timeout never stops a server
#: from starting at all.
START_TIMEOUT_S = 60.0

#: Byte cap for a tool description coming from a third-party server.
MAX_DESCRIPTION_BYTES = 2048

#: Byte cap for one tool result content string handed to the model.
MAX_RESULT_BYTES = 3800

#: Cap on the number of tools a single server may register (a rogue server
#: cannot flood the registry / prompt).
MAX_TOOLS_PER_SERVER = 64

#: Prefix of every external MCP tool name.
TOOL_NAME_PREFIX = "mcp."

#: A remote tool name must be a plain identifier: OpenAI and Anthropic only
#: accept ``[a-zA-Z0-9_-]{1,64}`` per tool name, so a remote name with a dot,
#: space or control character is not registered at all.
REMOTE_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

#: Cap for the raw remote tool name read from a server (a longer name is
#: refused, never truncated to collide with another tool).
MAX_REMOTE_NAME_LEN = 128

#: How long a tool listing is trusted before it is re-read (seconds). A newer
#: list replaces the cached one; a call re-checks the fingerprint either way.
LIST_CACHE_TTL_S = 60.0

#: How long a re-read triggered by ``notifications/tools/list_changed`` waits
#: before it gives up and leaves the old cache in place.
LIST_CHANGED_TIMEOUT_S = 10.0

#: First wait before a dead server is retried; doubles on each failure, capped.
RETRY_BASE_S = 5.0
RETRY_MAX_S = 300.0

#: Minimum environment a child needs to start at all (never secrets).
_BASE_ENV_NAMES: tuple[str, ...] = (
    "PATH",
    "SystemRoot",
    "SystemDrive",
    "windir",
    "COMSPEC",
    "PATHEXT",
    "HOME",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "TMP",
    "TEMP",
)


def child_environment(declared: tuple[str, ...]) -> dict[str, str]:
    """The environment a spawned server receives: minimal base + declared names.

    Only variable NAMES from ``declared`` are copied from this process's
    environment when they are set; nothing else is inherited. A declared name
    that is unset simply passes nothing.
    """
    env: dict[str, str] = {}
    for name in (*_BASE_ENV_NAMES, *declared):
        if not name:
            continue
        value = os.environ.get(name)
        if value is not None:
            env[name] = value
    return env


# ── SDK import (lazy) ────────────────────────────────────────────────────────


class McpUnavailable(RuntimeError):
    """The SDK is missing or a server could not be used; message is the reason."""


def _is_protocol_error(exc: BaseException) -> bool:
    """Whether *exc* is an ordinary JSON-RPC error ANSWER from the server.

    The SDK raises :class:`~mcp.shared.exceptions.McpError` when the server
    answered the request with a JSON-RPC ``error`` object (invalid params,
    unknown tool, and so on). The transport is healthy: that is not a dead
    server and must not take the server offline.

    One ``McpError`` IS a transport death: the SDK synthesizes a
    ``CONNECTION_CLOSED`` error (``code == -32000``, message "Connection
    closed") when the read stream ended while a request was in flight. That
    one counts as a failure, not a protocol refusal.
    """
    try:
        from mcp.shared.exceptions import McpError  # type: ignore[import-not-found]
        from mcp.types import CONNECTION_CLOSED  # type: ignore[import-not-found]
    except Exception:
        return False
    if not isinstance(exc, McpError):
        return False
    error = getattr(exc, "error", None)
    code = getattr(error, "code", None)
    return code != CONNECTION_CLOSED


def sdk_available() -> bool:
    """Whether the optional ``mcp`` package can be imported."""
    import importlib.util

    return importlib.util.find_spec("mcp") is not None


def _sdk() -> Any:
    """Import the SDK lazily; raise :class:`McpUnavailable` when absent."""
    try:
        from mcp import ClientSession  # type: ignore[import-not-found]
        from mcp.client.stdio import StdioServerParameters, stdio_client  # type: ignore[import-not-found]
    except Exception as exc:  # ImportError or a broken install
        raise McpUnavailable(MCP_SDK_MISSING) from exc
    return ClientSession, StdioServerParameters, stdio_client


# ── Fingerprints ─────────────────────────────────────────────────────────────


def tool_fingerprint(name: str, description: str, schema: Any) -> str:
    """Stable sha256 of a tool's ``(name, description, schema)``.

    The schema is serialized with sorted keys so a server that reorders its
    properties does not look like a changed tool.
    """
    canonical = json.dumps(
        {"name": name, "description": description, "schema": schema},
        sort_keys=True,
        separators=(",", ":"),
        default=str,
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# ── Description safety ───────────────────────────────────────────────────────


#: A callable applied to a description to redact secrets (identity if none).
_Redactor = Callable[[str], str]


def safe_description(text: str, *, redact: _Redactor | None = None) -> tuple[str, bool]:
    """Sanitize and cap a third-party tool description.

    Returns:
        ``(description, dropped)`` — ``dropped`` True when the description was
        blank (it is replaced by a short fixed marker). Secrets are redacted
        and the byte cap is applied.
    """
    cleaned = sanitize_text(text or "")
    if redact is not None:
        cleaned = redact(cleaned)
    if not cleaned.strip():
        return "(no description)", True
    encoded = cleaned.encode("utf-8")
    if len(encoded) <= MAX_DESCRIPTION_BYTES:
        return cleaned, False
    return encoded[:MAX_DESCRIPTION_BYTES].decode("utf-8", errors="ignore") + " [truncated]", False


# ── Acceptance storage (agents.db) ───────────────────────────────────────────


class _AcceptanceBase(DeclarativeBase):
    pass


class ExternalToolAcceptanceORM(_AcceptanceBase):
    """One accepted fingerprint for an external tool (survives restarts)."""

    __tablename__ = "external_tool_acceptances"

    tool_name: Mapped[str] = mapped_column(String(160), primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), primary_key=True)
    accepted_by: Mapped[str] = mapped_column(String(80), default="full")
    accepted_at: Mapped[str] = mapped_column(String(40), default="")


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


class AcceptanceStore:
    """Persistent acceptance of external-tool fingerprints (``agents.db``).

    Takes an :class:`~sqlalchemy.ext.asyncio.AsyncEngine` — production passes
    the one :class:`~pwnproxy.services.agents.storage.AgentsStorage` already
    owns, so no second engine is opened and nothing is left for the caller to
    close. :meth:`AcceptanceStore.owns_engine` says whether this store opened
    its own (tests, or a wiring without a catalog): that one is disposed by
    :meth:`AcceptanceStore.aclose`.
    """

    def __init__(self, engine: AsyncEngine, *, owns_engine: bool = False) -> None:
        self._engine = engine
        self._owns = owns_engine
        self._session = async_sessionmaker(engine, expire_on_commit=False)
        self._ready = False
        self._ensure_lock = asyncio.Lock()

    @classmethod
    def open_default(cls) -> AcceptanceStore:
        """Store over ``config_dir()/agents.db``, owning its engine."""
        from pwnproxy.shared.config_dir import config_dir

        path = config_dir() / "agents.db"
        engine = create_async_engine(f"sqlite+aiosqlite:///{path.absolute()}", echo=False)
        return cls(engine, owns_engine=True)

    async def _ensure(self) -> None:
        if self._ready:
            return
        # Parallel starts list their tools at the same time and each asks the
        # store about acceptances; without the lock both would try to CREATE
        # the table and one fails ("table ... already exists").
        async with self._ensure_lock:
            if self._ready:
                return
            async with self._engine.begin() as conn:
                await conn.run_sync(_AcceptanceBase.metadata.create_all)
            self._ready = True

    async def is_accepted(self, tool_name: str, fingerprint: str) -> bool:
        await self._ensure()
        async with self._session() as session:
            row = await session.get(ExternalToolAcceptanceORM, (tool_name, fingerprint))
            return row is not None

    async def accepted_fingerprints(self, tool_name: str) -> set[str]:
        await self._ensure()
        async with self._session() as session:
            rows = await session.execute(
                select(ExternalToolAcceptanceORM.fingerprint).where(
                    ExternalToolAcceptanceORM.tool_name == tool_name
                )
            )
            return set(rows.scalars().all())

    async def accept(self, tool_name: str, fingerprint: str, *, accepted_by: str) -> None:
        """Record a person's acceptance of *fingerprint* for *tool_name*."""
        await self._ensure()
        async with self._session() as session:
            existing = await session.get(ExternalToolAcceptanceORM, (tool_name, fingerprint))
            if existing is None:
                session.add(
                    ExternalToolAcceptanceORM(
                        tool_name=tool_name,
                        fingerprint=fingerprint,
                        accepted_by=accepted_by,
                        accepted_at=_now_iso(),
                    )
                )
                await session.commit()

    @property
    def owns_engine(self) -> bool:
        """Whether this store opened its own engine (disposed by ``aclose``)."""
        return self._owns

    async def aclose(self) -> None:
        """Dispose the engine if this store opened it; a shared one is left."""
        if self._owns:
            await self._engine.dispose()


# ── A spawned server ─────────────────────────────────────────────────────────


@dataclass(frozen=True)
class RemoteTool:
    """One tool as the server described it, plus the safety verdict."""

    server: str
    name: str
    description: str
    schema: dict[str, Any]
    fingerprint: str
    accepted: bool

    @property
    def full_name(self) -> str:
        """``mcp.<server>.<tool>``."""
        return f"{TOOL_NAME_PREFIX}{self.server}.{self.name}"

    @property
    def offered(self) -> bool:
        """Whether the tool may be listed to a model (accepted fingerprint)."""
        return self.accepted


def _valid_remote_name(name: str) -> bool:
    """Whether a remote tool name is registerable at all.

    A name that is empty, has a control character, is longer than
    :data:`MAX_REMOTE_NAME_LEN`, or is not ``[A-Za-z0-9_-]{1,64}`` cannot be
    called by either provider's wire format and is dropped instead of being
    coerced (a coerced name could collide with another tool's).
    """
    if not name or len(name) > MAX_REMOTE_NAME_LEN:
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name):
        return False
    return bool(REMOTE_NAME_RE.fullmatch(name))


class McpServerClient:
    """One stdio server connection: list tools, call a tool, close.

    The SDK's async context managers are entered inside a dedicated task so
    the stdio client's anyio task group lives in the same task for its whole
    lifetime — the pattern the SDK documents (entering in one task and closing
    in another breaks its cancel scope).

    ``close`` cancels a start still in progress: the task is cancelled, the
    stderr sink closed, and the child process (recorded via its PID as soon as
    the SDK spawns it) is waited for and, if it survives, killed.
    """

    def __init__(self, config: McpServerConfig) -> None:
        self._config = config
        self._session: Any | None = None
        self._task: asyncio.Task[None] | None = None
        self._ready = asyncio.Event()
        self._start_error: str | None = None
        self._close_request: asyncio.Event | None = None
        self._exited = False
        self._stderr_sink: Any = None
        #: Event set when the server says its tool list changed
        #: (``notifications/tools/list_changed``).
        self.list_changed = asyncio.Event()
        #: PID of the child process while it is known to be alive.
        self.child_pid: int | None = None
        #: The child process object as the SDK opened it (has pid/returncode/
        #: kill). Kept so cleanup can check liveness and kill THIS process,
        #: never a recycled PID that happens to match.
        self._child_process: Any | None = None

    @property
    def config(self) -> McpServerConfig:
        return self._config

    @property
    def alive(self) -> bool:
        """Whether the connection is up (the task still running, no error)."""
        return (
            self._session is not None
            and self._start_error is None
            and self._task is not None
            and not self._task.done()
        )

    @property
    def available(self) -> bool:
        return self.alive

    @property
    def exited(self) -> bool:
        """Whether the server process exited on its own after starting."""
        return self._exited

    @property
    def unavailable_reason(self) -> str | None:
        if self._exited:
            return MCP_SERVER_DEAD
        return self._start_error

    def record_child_pid(self, pid: int | None) -> None:
        """Remember the child process id (the manager hooks the SDK's spawn)."""
        if isinstance(pid, int) and pid > 0:
            self.child_pid = pid

    def record_child_process(self, process: Any) -> None:
        """Remember the child the SDK just spawned for THIS client.

        Only called from the spawn hook when this client's task carries the
        spawn-owner context variable, so a subprocess started elsewhere in the
        process is never attributed here.
        """
        pid = getattr(process, "pid", None)
        if isinstance(pid, int) and pid > 0:
            self.child_pid = pid
            self._child_process = process

    def child_alive(self) -> bool:
        """Whether THIS client's child process is still running.

        Uses the process object when it was recorded: its ``returncode`` is
        ``None`` while alive (asyncio/anyio set it when it reaps the child).
        Falls back to :func:`_pid_alive` on the recorded pid when only the pid
        is known (an un-wrapped spawn path). A client that never spawned a
        child reports dead.
        """
        process = self._child_process
        if process is not None:
            with contextlib.suppress(Exception):
                return getattr(process, "returncode", None) is None
        pid = self.child_pid
        if isinstance(pid, int) and pid > 0:
            return _pid_alive(pid)
        return False

    async def wait_ready(self) -> bool:
        """Wait for the start to finish (ready or failed); True when alive."""
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(self._ready.wait(), timeout=START_TIMEOUT_S + 1.0)
        return self.alive

    async def open(self, *, timeout_s: float = START_TIMEOUT_S) -> None:
        """Start the server and initialize the MCP session.

        *timeout_s* bounds the START only (handshake); calls use the
        per-call ``config.timeout_s``.
        """
        ClientSession, StdioServerParameters, stdio_client = _sdk()

        params = StdioServerParameters(
            command=self._config.command,
            args=list(self._config.args),
            env=child_environment(self._config.env),
            cwd=self._config.cwd,
        )
        loop = asyncio.get_running_loop()
        self._close_request = asyncio.Event()
        self._ready.clear()
        self._start_error = None
        self._exited = False
        self.list_changed.clear()
        # The SDK hands this stream to the child as its stderr: it needs a
        # real file descriptor, so ``os.devnull`` (closed in ``close``), never
        # an in-memory text wrapper (that raised UnsupportedOperation).
        self._stderr_sink = _stderr_sink()

        # ``message_handler`` receives every server notification; the SDK only
        # has built-in handling for logging and elicitation, so a tool-list
        # change notification is observed here.
        async def _on_message(message: Any) -> None:
            if _is_tools_list_changed(message):
                self.list_changed.set()

        async def _run() -> None:
            # The SDK spawns the child from this task (and from tasks it
            # creates inside the same context): carrying the owner in a
            # context variable is what lets the one spawn wrapper attribute
            # THIS process to THIS client and nothing else. The hook is only
            # installed until the spawn happened (the handshake follows right
            # after it): once no start is in flight ``anyio.open_process`` is
            # the original again.
            owner_token = _SPAWN_OWNER.set(self)
            hook_installed = True
            _install_spawn_hook()
            try:
                async with stdio_client(params, errlog=self._stderr_sink) as (read, write):
                    _release_spawn_hook()
                    hook_installed = False
                    async with ClientSession(read, write, message_handler=_on_message) as session:
                        await session.initialize()
                        self._session = session
                        self._ready.set()
                        assert self._close_request is not None
                        await self._close_request.wait()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                if self._close_request is not None and self._close_request.is_set():
                    # Closing on purpose: not a failure worth reporting.
                    self._start_error = None
                else:
                    self._start_error = f"{MCP_SERVER_DOWN}: {type(exc).__name__}"
                    logger.warning(
                        "mcp server %r failed to start (%s)",
                        self._config.name,
                        type(exc).__name__,
                    )
                self._ready.set()
            else:
                # The context managers returned on their own: the child exited
                # while we still wanted it.
                if self._close_request is not None and not self._close_request.is_set():
                    self._exited = True
                    logger.warning("mcp server %r exited on its own", self._config.name)
            finally:
                self._session = None
                self._ready.set()
                with contextlib.suppress(ValueError, LookupError):
                    _SPAWN_OWNER.reset(owner_token)
                if hook_installed:
                    _release_spawn_hook()

        self._task = loop.create_task(_run(), name=f"mcp-server-{self._config.name}")
        try:
            await asyncio.wait_for(self._ready.wait(), timeout=timeout_s)
        except TimeoutError:
            self._start_error = f"{MCP_SERVER_DOWN}: timed out after {timeout_s}s"
            await self.close()

    async def close(self) -> None:
        """Stop the server and reap its task, child process and stderr sink.

        Also safe (and required) while a start is still in progress: the start
        task is cancelled instead of being left running, and a child that was
        spawned is waited for and, if still alive, killed.
        """
        if self._close_request is not None:
            self._close_request.set()
        task = self._task
        if task is not None:
            if not task.done():
                try:
                    await asyncio.wait_for(asyncio.shield(task), timeout=5.0)
                except TimeoutError:
                    task.cancel()
                    with contextlib.suppress(BaseException):
                        await task
                except (asyncio.CancelledError, Exception):
                    pass
            if not task.done():
                task.cancel()
                with contextlib.suppress(BaseException):
                    await task
            self._task = None
        self._session = None
        _close_sink(self._stderr_sink)
        self._stderr_sink = None
        await _reap_child(self._child_process, self.child_pid)
        self.child_pid = None
        self._child_process = None

    async def list_tools(self) -> list[Any]:
        """Ask the server for its tools (bounded by the config timeout).

        A JSON-RPC error answer (:class:`McpError`) is raised as is: the
        server is alive. Any other failure is the transport going away and
        marks the client exited.
        """
        session = self._session
        if not self.alive or session is None:
            raise McpUnavailable(self.unavailable_reason or MCP_SERVER_DOWN)
        try:
            return await asyncio.wait_for(session.list_tools(), timeout=self._config.timeout_s)
        except TimeoutError:
            raise
        except Exception as exc:
            if _is_protocol_error(exc):
                raise
            self._exited = True
            raise McpUnavailable(MCP_SERVER_DEAD) from exc

    async def call(self, tool_name: str, arguments: dict[str, Any]) -> Any:
        """Call one remote tool (bounded by the config timeout).

        A JSON-RPC error answer (:class:`McpError`) is raised as is: the
        server is alive and answered an error. Only a transport failure marks
        the client exited.
        """
        session = self._session
        if not self.alive or session is None:
            raise McpUnavailable(self.unavailable_reason or MCP_SERVER_DOWN)
        try:
            return await asyncio.wait_for(
                session.call_tool(tool_name, arguments=arguments),
                timeout=self._config.timeout_s,
            )
        except TimeoutError:
            raise
        except Exception as exc:
            if _is_protocol_error(exc):
                raise
            self._exited = True
            raise McpUnavailable(MCP_SERVER_DEAD) from exc


def _is_tools_list_changed(message: Any) -> bool:
    """Whether a server notification says the tool list changed."""
    try:
        root = getattr(message, "root", message)
        name = getattr(root, "method", None)
        return name == "notifications/tools/list_changed"
    except Exception:
        return False


def _pid_alive(pid: int) -> bool:
    """Whether a process with *pid* is still running (best effort).

    Windows: ``OpenProcess`` + the wait status; POSIX: ``kill(pid, 0)``.
    Any error counts as "not alive" (nothing left to reap).
    """
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            synchronize = 0x00100000
            query_limited = 0x1000
            handle = kernel32.OpenProcess(synchronize | query_limited, False, pid)
            if not handle:
                return False
            try:
                wait_timeout_0 = 0
                result = kernel32.WaitForSingleObject(handle, wait_timeout_0)
                if result == 0:  # WAIT_OBJECT_0: exited
                    return False
                code = wintypes.DWORD(0)
                if kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return code.value == 259  # STILL_ACTIVE
                return False
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except Exception:
        return False
    return True


async def _reap_child(
    process: Any | None, pid: int | None, *, grace_s: float = 1.0
) -> None:
    """Wait briefly for a child to exit, then kill it if it survives.

    Called after the SDK's context managers are torn down: normally the child
    is already gone (the SDK closed its stdin and terminated it). If the task
    was cancelled mid-start, a spawned child may still be alive; it is killed
    so no orphan outlives the manager.

    When the process object was recorded (:attr:`McpServerClient._child_process`)
    liveness and killing use THAT object: ``returncode`` is ``None`` while it
    runs and ``kill()`` targets the exact child, so a recycled PID can never be
    hit. Only when no object is known does it fall back to the pid, and even
    then only kills after confirming the pid is alive.

    Never blocks the event loop: on Windows the tree kill (``taskkill``) and
    ``process.wait()`` run in a worker thread via :func:`asyncio.to_thread`.
    """
    if process is not None:

        def _alive() -> bool:
            with contextlib.suppress(Exception):
                return getattr(process, "returncode", None) is None
            return False

        deadline = asyncio.get_running_loop().time() + grace_s
        while _alive():
            if asyncio.get_running_loop().time() >= deadline:
                break
            await asyncio.sleep(0.05)
        if not _alive():
            return
        child_pid = getattr(process, "pid", None)
        if os.name == "nt" and isinstance(child_pid, int) and child_pid > 0:
            # Windows first: the tree kill (``taskkill /T``) must run while
            # the parent is still alive, because taskkill walks the tree from
            # the parent's PID. Killing the parent first (``process.kill``)
            # leaves grandchildren (npx -> node) orphaned and unreachable, so
            # the tree kill goes BEFORE killing this process. Runs in a
            # worker thread so the event loop is never held.
            with contextlib.suppress(Exception):
                await asyncio.to_thread(_taskkill_tree, child_pid)
        if _alive():
            try:
                process.kill()
            except Exception:
                with contextlib.suppress(Exception):
                    process.terminate()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(process.wait(), timeout=1.0)
        return

    if not isinstance(pid, int) or pid <= 0:
        return
    deadline = asyncio.get_running_loop().time() + grace_s
    while _pid_alive(pid):
        if asyncio.get_running_loop().time() >= deadline:
            break
        await asyncio.sleep(0.05)
    if not _pid_alive(pid):
        return
    with contextlib.suppress(Exception):
        if os.name == "nt":
            await asyncio.to_thread(_taskkill_tree, pid)
        else:
            import signal

            os.kill(pid, signal.SIGKILL)


def _taskkill_tree(pid: int) -> None:
    """Kill *pid* and its tree on Windows (runs in a worker thread)."""
    import subprocess

    with contextlib.suppress(Exception):
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            check=False,
            capture_output=True,
            timeout=5,
        )


def _stderr_sink() -> Any:
    """A text stream the SDK writes the child's stderr to (kept out of ours).

    The child's stderr is untrusted third-party text. It goes to ``os.devnull``
    — never to our stdout or a log line — and the handle is closed when the
    server stops (:meth:`McpServerClient.close`).

    The SDK hands this object to a subprocess as its stderr, so it must be a
    real file with a ``fileno()`` (a plain in-memory text sink raised
    ``UnsupportedOperation`` and no server started).
    """
    return open(os.devnull, "w", encoding="utf-8")


def _close_sink(sink: Any) -> None:
    """Close a stderr sink opened by :func:`_stderr_sink` (never raises)."""
    if sink is None:
        return
    with contextlib.suppress(Exception):
        sink.close()


# ── Manager ──────────────────────────────────────────────────────────────────


@dataclass
class ServerTools:
    """What one server contributed to the registry this refresh."""

    name: str
    available: bool
    reason: str | None = None
    tools: list[RemoteTool] = field(default_factory=list)
    starting: bool = False


#: The :class:`McpServerClient` whose start task is spawning a child right now.
#: Set by the client's ``_run`` task (and inherited by every task/callback it
#: creates) and read by the one spawn wrapper installed by
#: :func:`_install_spawn_hook`. A spawn performed without this value (a
#: subprocess started by any other caller) is left alone: its process is never
#: attributed to an MCP client.
_SPAWN_OWNER: contextvars.ContextVar[McpServerClient | None] = contextvars.ContextVar(
    "pwnagent_mcp_spawn_owner", default=None
)

#: Reference count of spawns in flight; the hook sits on ``anyio.open_process``
#: while it is > 0 and is RESTORED (to the exact original) when the last start
#: finishes. One wrapper, never nested: two servers starting at the same time
#: share it and each is attributed its own child by :data:`_SPAWN_OWNER`.
_SPAWN_HOOK_REFS = 0
_SPAWN_HOOK_ORIGINAL: Any | None = None


def _install_spawn_hook() -> None:
    """Put the spawn wrapper on ``anyio.open_process`` (ref-counted, once).

    The MCP SDK's ``mcp.client.stdio`` opens the child through the
    ``anyio.open_process`` it imported (on Windows after
    ``create_windows_process``); wrapping the anyio function on the module the
    SDK holds is the one chokepoint every stdio start passes through. The
    wrapper is a pass-through unless the calling task carries
    :data:`_SPAWN_OWNER` (set by :meth:`McpServerClient.open`), so a subprocess
    started anywhere else in the process is never attributed to a server and is
    never killed by a server's cleanup.

    Installed while at least one start is in flight and restored to the
    original when the last one ends (:func:`_release_spawn_hook`): no nested
    patches, no restore in the wrong order leaving a patch behind.
    """
    global _SPAWN_HOOK_REFS, _SPAWN_HOOK_ORIGINAL
    _SPAWN_HOOK_REFS += 1
    if _SPAWN_HOOK_REFS > 1 or _SPAWN_HOOK_ORIGINAL is not None:
        return
    try:
        import anyio  # type: ignore[import-not-found]
    except Exception:
        _SPAWN_HOOK_REFS -= 1
        return
    original = getattr(anyio, "open_process", None)
    if original is None:
        _SPAWN_HOOK_REFS -= 1
        return

    async def _spy(*args: Any, **kwargs: Any) -> Any:
        process = await original(*args, **kwargs)
        owner = _SPAWN_OWNER.get()
        if owner is not None:
            with contextlib.suppress(Exception):
                owner.record_child_process(process)
        return process

    with contextlib.suppress(Exception):
        anyio.open_process = _spy
        _SPAWN_HOOK_ORIGINAL = original


def _release_spawn_hook() -> None:
    """Undo one :func:`_install_spawn_hook`; restore the original at zero."""
    global _SPAWN_HOOK_REFS, _SPAWN_HOOK_ORIGINAL
    if _SPAWN_HOOK_REFS <= 0:
        return
    _SPAWN_HOOK_REFS -= 1
    if _SPAWN_HOOK_REFS > 0 or _SPAWN_HOOK_ORIGINAL is None:
        return
    original = _SPAWN_HOOK_ORIGINAL
    _SPAWN_HOOK_ORIGINAL = None
    try:
        import anyio  # type: ignore[import-not-found]

        anyio.open_process = original
    except Exception:
        pass


def _protocol_error_text(exc: BaseException) -> str:
    """Readable text for a JSON-RPC error answer (no raw server payload)."""
    try:
        error = getattr(exc, "error", None)
        code = getattr(error, "code", None)
        if code is not None:
            return f"mcp server answered an error (code {code})"
    except Exception:
        pass
    return "mcp server answered an error"


class McpManager:
    """Owns every declared server's connection and tool catalog.

    Built once per process (like the tool registry). :meth:`refresh` reads the
    config (passed in from :func:`load_external_config`), restarts a server
    whose table changed, drops one that disappeared, and STARTS the new ones in
    the background, in parallel: a slow server never holds the caller. While a
    server is starting, its row carries ``available: false, reason: "starting"``.
    :meth:`aclose` stops everything (app shutdown), including a start still in
    progress (its client is closed: task, stderr, child process).

    A server that dies has its client closed and removed, is marked unavailable
    with :data:`MCP_SERVER_DEAD` and is retried after a growing wait
    (:data:`RETRY_BASE_S`, doubled, capped at :data:`RETRY_MAX_S`) — never on
    every call. An ordinary JSON-RPC error answer is not a death.

    Args:
        acceptances: Fingerprint store (``agents.db``).
    """

    def __init__(
        self,
        acceptances: AcceptanceStore,
    ) -> None:
        self._acceptances = acceptances
        self._clients: dict[str, McpServerClient] = {}
        self._configs: dict[str, McpServerConfig] = {}
        self._tools: dict[str, ServerTools] = {}
        #: When each server's current listing was read (monotonic seconds).
        self._listed_at: dict[str, float] = {}
        self._start_tasks: dict[str, asyncio.Task[None]] = {}
        self._retry_tasks: dict[str, asyncio.Task[None]] = {}
        self._watch_tasks: dict[str, asyncio.Task[None]] = {}
        self._retry_at: dict[str, float] = {}
        self._retry_delay: dict[str, float] = {}
        #: ``(full_name, fingerprint)`` pairs accepted in this process since
        #: the last restart, kept so a listing that started before the
        #: accept cannot overwrite the accepted copy when it lands after.
        self._accepted_now: set[tuple[str, str]] = set()
        #: Every declared server table (kept for retries, not just running ones).
        self._all_configs: dict[str, McpServerConfig] = {}
        self._loop: asyncio.AbstractEventLoop | None = None
        self._lock = asyncio.Lock()
        self._closing = False

    @property
    def tools(self) -> dict[str, ServerTools]:
        """The last refreshed per-server tool catalog."""
        return self._tools

    def server_status(self, name: str) -> ServerTools | None:
        return self._tools.get(name)

    async def refresh(self, servers: Mapping[str, McpServerConfig]) -> None:
        """Apply *servers*: restart changed ones, start new in the BACKGROUND."""
        async with self._lock:
            self._loop = asyncio.get_running_loop()
            await self._refresh_locked(servers)

    async def _refresh_locked(self, servers: Mapping[str, McpServerConfig]) -> None:
        sdk_ok = sdk_available()
        self._all_configs = dict(servers)
        changed = {
            name
            for name, client in self._clients.items()
            if servers.get(name) != self._configs.get(name)
        }
        for name in list(self._clients):
            if name not in servers or name in changed:
                await self._stop_server(name)
        for name in list(self._start_tasks):
            if name not in servers or name in changed:
                await self._cancel_start(name)
        for name in list(self._retry_tasks):
            if name not in servers or name in changed:
                self._cancel_task(self._retry_tasks.pop(name))
                self._retry_at.pop(name, None)
        for name, config in servers.items():
            if name in self._clients or name in self._start_tasks:
                continue
            pending_retry = self._retry_tasks.get(name)
            if pending_retry is not None and not pending_retry.done():
                # A dead server is already on its retry schedule: do not
                # overwrite the row nor spawn a second start beside it.
                continue
            if not config.usable:
                self._tools[name] = ServerTools(name=name, available=False, reason=MCP_SERVER_DOWN)
                continue
            if not sdk_ok:
                self._tools[name] = ServerTools(name=name, available=False, reason=MCP_SDK_MISSING)
                continue
            # Background start: the row says "starting" until the handshake
            # finishes (or fails), and every server starts in parallel.
            self._tools[name] = ServerTools(name=name, available=False, reason=MCP_STARTING, starting=True)
            self._spawn_start(name, config)
        for name in list(self._tools):
            if name not in servers:
                del self._tools[name]

    def _spawn_start(self, name: str, config: McpServerConfig) -> None:
        """Start one server in its own task, tracked for cancellation."""
        task = asyncio.create_task(self._start_server(name, config), name=f"mcp-start-{name}")
        self._start_tasks[name] = task

        def _done(finished: asyncio.Task[None], n: str = name) -> None:
            if self._start_tasks.get(n) is finished:
                self._start_tasks.pop(n, None)

        task.add_done_callback(_done)

    async def _start_server(self, name: str, config: McpServerConfig) -> None:
        """Start one server (its own task) and publish its tool list."""
        if self._closing:
            return
        client = McpServerClient(config)
        try:
            await client.open(timeout_s=START_TIMEOUT_S)
        except asyncio.CancelledError:
            # The start was cancelled (aclose / config change): close the
            # client so no task, stderr or child process is left behind.
            with contextlib.suppress(BaseException):
                await client.close()
            raise
        except Exception as exc:
            logger.warning("mcp server %r could not be started (%s)", name, type(exc).__name__)
            self._tools[name] = ServerTools(name=name, available=False, reason=MCP_SERVER_DOWN)
            await client.close()
            self._schedule_retry(name)
            return
        if not client.available:
            # A child that exited right away reads as a death ("server
            # exited"), anything else as "server did not start".
            reason = client.unavailable_reason or MCP_SERVER_DOWN
            if client.exited:
                reason = MCP_SERVER_DEAD
            self._tools[name] = ServerTools(name=name, available=False, reason=reason)
            await client.close()
            self._schedule_retry(name)
            return
        self._clients[name] = client
        self._configs[name] = config
        self._retry_delay.pop(name, None)
        self._retry_at.pop(name, None)
        self._tools[name] = await self._describe(client, config)
        self._listed_at[name] = self._now()
        if not self._tools[name].available:
            # The first listing found the server dead or unreadable: go
            # through the same path as any other death so it is retried.
            await self._after_bad_listing(name, client, self._tools[name])
            return
        if client.alive:
            self._watch_list_changes(name, client)

    async def _after_bad_listing(self, name: str, client: McpServerClient, row: ServerTools) -> None:
        """Handle a listing that came back unavailable (death or timeout).

        - the child is gone (or the client marked itself exited) → the server
          died: :meth:`_mark_dead` closes it and schedules a retry;
        - the child is alive but the listing timed out or was refused → the
          row stays unavailable, and the client is closed + retried on the
          same schedule: a listing that expired by time is never unavailable
          "forever" either. Re-using the dead path means there is exactly one
          place that closes and retries.
        """
        if self._clients.get(name) is not client:
            return
        await self._mark_dead(name, keep_task=asyncio.current_task())

    def _now(self) -> float:
        """Monotonic clock (a real loop when one runs, else ``time.monotonic``)."""
        try:
            return asyncio.get_running_loop().time()
        except RuntimeError:
            import time

            return time.monotonic()

    def _watch_list_changes(self, name: str, client: McpServerClient) -> None:
        """Watch a live client: list_changed notifications AND the child's life.

        Polls every 0.5 s. Two jobs:

        - ``notifications/tools/list_changed``: re-read the listing.
        - the child process exits while nobody is calling: ``client.alive``
          stayed True (the SDK's task blocks on a pipe that never closes), so
          the watcher checks the PROCESS itself (:meth:`McpServerClient.child_alive`)
          and routes a death through :meth:`_mark_dead`.

        On a death the watcher is the one noticing, while ``_mark_dead`` pops
        (and would normally cancel) ``_watch_tasks[name]``. It calls
        ``_mark_dead(name, keep_task=asyncio.current_task())`` so exiting is
        clean: ``_mark_dead`` skips cancelling the task that invoked it.
        """
        existing = self._watch_tasks.get(name)
        if existing is not None and not existing.done():
            return
        loop = self._loop or asyncio.get_running_loop()

        async def _watch() -> None:
            try:
                while not self._closing:
                    if self._clients.get(name) is not client:
                        return
                    if not client.alive:
                        return
                    if not client.child_alive():
                        await self._mark_dead(name, keep_task=asyncio.current_task())
                        return
                    try:
                        await asyncio.wait_for(client.list_changed.wait(), timeout=0.5)
                    except TimeoutError:
                        continue
                    client.list_changed.clear()
                    with contextlib.suppress(Exception):
                        await self._refresh_one(name, client)
            except asyncio.CancelledError:
                raise

        self._watch_tasks[name] = loop.create_task(_watch(), name=f"mcp-watch-{name}")

    async def _refresh_one(self, name: str, client: McpServerClient) -> None:
        """Re-read one server's listing (TTL elapsed or a change notification).

        A listing that comes back unavailable because the child died goes
        through :meth:`_mark_dead` (close + retry), never left unavailable
        forever; a read timeout on a live child keeps the row unavailable and
        schedules a retry too (see :meth:`_after_bad_listing`).
        """
        if self._closing or self._clients.get(name) is not client:
            return
        config = self._configs.get(name)
        if config is None or config != client.config:
            return
        row = await self._describe(client, config)
        self._tools[name] = row
        self._listed_at[name] = self._now()
        if not row.available:
            await self._after_bad_listing(name, client, row)

    async def _describe(self, client: McpServerClient, config: McpServerConfig) -> ServerTools:
        """List a server's tools, fingerprint them and read acceptances."""
        try:
            listed = await client.list_tools()
        except TimeoutError:
            return ServerTools(
                name=config.name, available=False, reason=f"{MCP_SERVER_DOWN}: timed out"
            )
        except McpUnavailable as exc:
            return ServerTools(name=config.name, available=False, reason=str(exc) or MCP_SERVER_DOWN)
        except Exception as exc:
            # An ordinary JSON-RPC error answer: the server is alive, the
            # listing just could not be read.
            logger.warning(
                "mcp server %r refused the tool listing (%s)", config.name, type(exc).__name__
            )
            previous = self._tools.get(config.name)
            tools = previous.tools if previous is not None else []
            return ServerTools(name=config.name, available=True, reason=None, tools=tools)
        raw_tools = getattr(listed, "tools", []) if listed is not None else []
        remote: list[RemoteTool] = []
        for index, tool in enumerate(raw_tools):
            if index >= MAX_TOOLS_PER_SERVER:
                logger.warning(
                    "mcp server %r listed more than %d tools; extra dropped",
                    config.name,
                    MAX_TOOLS_PER_SERVER,
                )
                break
            raw_name = getattr(tool, "name", "") or ""
            name = raw_name if isinstance(raw_name, str) else ""
            if not _valid_remote_name(name):
                logger.warning(
                    "mcp server %r listed a tool with an unusable name; dropped", config.name
                )
                continue
            description = str(getattr(tool, "description", "") or "")
            schema = getattr(tool, "inputSchema", None)
            schema = schema if isinstance(schema, dict) else {"type": "object"}
            try:
                schema = validate_schema_shape(schema)
            except Exception:
                # A schema we cannot even read is not offered.
                continue
            fingerprint = tool_fingerprint(name, description, schema)
            clean_description, _dropped = safe_description(description)
            accepted = await self._acceptances.is_accepted(
                f"{TOOL_NAME_PREFIX}{config.name}.{name}", fingerprint
            )
            if not accepted:
                # An accept() may have landed while this listing was in flight
                # (list_tools/store awaited after the accept): do not lose it by
                # overwriting with a not-accepted copy.
                accepted = self._accepted_in_memory(config.name, name, fingerprint)
            remote.append(
                RemoteTool(
                    server=config.name,
                    name=name,
                    description=clean_description,
                    schema=schema,
                    fingerprint=fingerprint,
                    accepted=accepted,
                )
            )
        if not remote:
            return ServerTools(name=config.name, available=False, reason=MCP_NO_TOOLS)
        return ServerTools(name=config.name, available=True, tools=remote)

    def _accepted_in_memory(self, server: str, tool: str, fingerprint: str) -> bool:
        """Whether an :meth:`accept` already accepted this exact fingerprint.

        Covers the accept-while-listing race: ``_describe`` awaits
        ``list_tools`` and the store read; an :meth:`accept` that landed in
        between registers ``(full_name, fingerprint)`` synchronously before it
        awaits the store. A listing that finishes after must not overwrite the
        accepted copy with ``accepted=False`` (and a later listing must not
        either, until the store write has landed).
        """
        return (f"{TOOL_NAME_PREFIX}{server}.{tool}", fingerprint) in self._accepted_now

    def _cancel_task(self, task: asyncio.Task[None] | None) -> None:
        if task is not None and not task.done():
            task.cancel()

    async def _cancel_start(self, name: str) -> None:
        """Cancel a start still in progress and close whatever it opened."""
        task = self._start_tasks.pop(name, None)
        if task is None:
            return
        if not task.done():
            task.cancel()
        with contextlib.suppress(BaseException):
            await task

    async def _stop_server(self, name: str) -> None:
        client = self._clients.pop(name, None)
        self._configs.pop(name, None)
        self._listed_at.pop(name, None)
        watcher = self._watch_tasks.pop(name, None)
        self._cancel_task(watcher)
        retry_task = self._retry_tasks.pop(name, None)
        self._cancel_task(retry_task)
        self._retry_at.pop(name, None)
        if client is not None:
            await client.close()

    def _schedule_retry(self, name: str) -> None:
        """Retry a failed/dead server after a growing wait (never per call)."""
        if self._closing or self._loop is None:
            return
        existing = self._retry_tasks.get(name)
        if existing is not None and not existing.done():
            return
        config = self._configs.get(name) or self._all_configs.get(name)
        if config is None:
            return
        delay = self._next_delay(name)
        self._retry_at[name] = self._loop.time() + delay
        self._retry_tasks[name] = self._loop.create_task(
            self._retry_later(name, config, delay), name=f"mcp-retry-{name}"
        )

    def _next_delay(self, name: str) -> float:
        current = self._retry_delay.get(name)
        delay = RETRY_BASE_S if current is None else min(current * 2, RETRY_MAX_S)
        self._retry_delay[name] = delay
        return delay

    async def _retry_later(self, name: str, config: McpServerConfig, delay: float) -> None:
        try:
            await asyncio.sleep(delay)
        except asyncio.CancelledError:
            raise
        if self._closing:
            return
        if self._retry_tasks.get(name) is asyncio.current_task():
            self._retry_tasks.pop(name, None)
        if name in self._clients or name in self._start_tasks:
            return
        # A refresh may have arrived while the retry was waiting: start with
        # the newest config (and stop if the server was removed).
        if name not in self._all_configs:
            return
        config = self._all_configs[name]
        if not config.usable:
            return
        previous = self._tools.get(name)
        self._tools[name] = ServerTools(
            name=name,
            available=False,
            reason=MCP_STARTING,
            tools=previous.tools if previous is not None else [],
            starting=True,
        )
        self._spawn_start(name, config)

    async def _mark_dead(
        self, name: str, *, keep_task: asyncio.Task[Any] | None = None
    ) -> None:
        """Record that a server's process is gone, close it and schedule a retry.

        The dead client is CLOSED and REMOVED from the live map: keeping it
        there blocked the retry (``_retry_later`` skipped a name that was
        still in ``_clients``) and left its task, stderr sink and child behind.

        *keep_task* is the caller's own task when the caller IS the watcher
        (which noticed the death): the watcher is popped and left to return
        by itself instead of being cancelled while it is still closing the
        client and scheduling the retry.
        """
        client = self._clients.pop(name, None)
        self._configs.pop(name, None)
        self._listed_at.pop(name, None)
        watcher = self._watch_tasks.pop(name, None)
        if watcher is not None and watcher is not keep_task:
            self._cancel_task(watcher)
        if client is not None:
            client._exited = True
            with contextlib.suppress(BaseException):
                await client.close()
        previous = self._tools.get(name)
        tools = previous.tools if previous is not None else []
        self._tools[name] = ServerTools(name=name, available=False, reason=MCP_SERVER_DEAD, tools=tools)
        self._schedule_retry(name)

    async def ensure_current(self, server: str, tool: str) -> tuple[bool, str | None]:
        """Re-check that a tool's CURRENT fingerprint is still accepted.

        Returns ``(ok, reason)``. The live list is re-read when the cache is
        older than :data:`LIST_CACHE_TTL_S` (or a ``list_changed``
        notification was observed); either way the tool's current fingerprint
        must be in the accepted set — a server whose tool changed after
        acceptance is never called.
        """
        tools = self.tools.get(server)
        if tools is None or not tools.available:
            return False, (tools.reason if tools is not None else MCP_SERVER_DOWN) or MCP_SERVER_DOWN
        client = self._clients.get(server)
        if client is not None and client.alive:
            listed_at = self._listed_at.get(server, 0.0)
            changed = client.list_changed.is_set()
            if changed or self._now() - listed_at > LIST_CACHE_TTL_S:
                if changed:
                    client.list_changed.clear()
                await self._refresh_one(server, client)
            tools = self.tools.get(server) or tools
            if not tools.available:
                # The re-read found the server dead (or unreadable): go through
                # _mark_dead so it is closed and retried, and answer with the
                # real cause (a death is not a "changed tool").
                await self._after_bad_listing(server, client, tools)
                row = self.tools.get(server)
                return False, (row.reason if row is not None else MCP_SERVER_DEAD) or MCP_SERVER_DOWN
        remote = next((t for t in tools.tools if t.name == tool), None)
        if remote is None:
            return False, "tool is not in the server's list"
        accepted = await self._acceptances.is_accepted(remote.full_name, remote.fingerprint)
        if not accepted:
            return False, "fingerprint not accepted"
        return True, None

    async def accept(
        self, server: str, tool: str, *, fingerprint: str | None = None
    ) -> ServerTools | None:
        """Accept one tool's REVIEWED fingerprint (persist + offer it).

        The single place that persists an acceptance and flips the in-memory
        catalog: the REST route only forwards what the person reviewed.

        When *fingerprint* is given it MUST match the tool's current
        fingerprint — ``None`` means "accept whatever is current" (used by
        tests and scripts calling the manager directly). The comparison and
        the persist happen without an ``await`` between them, so a re-listing
        cannot swap the tool between the check and the write: nothing is
        persisted (and nothing offered) when the fingerprint moved on. In that
        case the method returns ``None``; the caller answers its 409.

        Returns the updated server row, or ``None`` when the server or tool is
        not available or the reviewed fingerprint is no longer current.
        """
        row = self.tools.get(server)
        if row is None or not row.available:
            return None
        for index, remote in enumerate(row.tools):
            if remote.name != tool:
                continue
            if fingerprint is not None and remote.fingerprint != fingerprint:
                return None
            # No await between the check above and the two updates below: the
            # listing cannot change under us (all catalog writes are atomic on
            # the event loop and happen in one step, see _describe). The
            # in-memory marker is set BEFORE the store await so a listing that
            # started earlier and lands later keeps the accepted copy.
            if not remote.accepted:
                row.tools[index] = replace(remote, accepted=True)
            self._accepted_now.add((remote.full_name, remote.fingerprint))
            await self._acceptances.accept(
                remote.full_name, remote.fingerprint, accepted_by="full"
            )
            return row
        return None

    async def call(
        self, server: str, tool: str, arguments: dict[str, Any]
    ) -> tuple[bool, str]:
        """Call one remote tool; return ``(ok, text)`` with text sanitized/capped.

        Before the call the tool's current fingerprint is checked again
        (:meth:`ensure_current`): a tool that changed after its acceptance is
        not invoked. A timeout or error answers ``(False, message)``; the
        message never includes the arguments (they can carry secrets) or the
        server's raw exception text (third-party data).
        """
        client = self._clients.get(server)
        if client is None or not client.alive:
            if server in self._clients:
                await self._mark_dead(server)
                return False, MCP_SERVER_DEAD
            # No live client: the row says why (dead, starting, down...).
            row = self.tools.get(server)
            return False, (row.reason if row is not None and row.reason else MCP_SERVER_DOWN)
        if not client.child_alive():
            await self._mark_dead(server)
            return False, MCP_SERVER_DEAD
        current_ok, reason = await self.ensure_current(server, tool)
        if not current_ok:
            if reason in (MCP_SERVER_DEAD, MCP_SERVER_DOWN, MCP_NO_TOOLS) or "did not start" in (
                reason or ""
            ):
                return False, reason or MCP_SERVER_DOWN
            return False, f"tool changed since acceptance ({reason})"
        try:
            result = await client.call(tool, arguments)
        except TimeoutError:
            return False, f"mcp server {server!r} timed out"
        except McpUnavailable as exc:
            if client.exited:
                await self._mark_dead(server)
            return False, str(exc) or MCP_SERVER_DOWN
        except Exception as exc:
            if _is_protocol_error(exc):
                # A JSON-RPC error answer: the server is alive and said no.
                return False, _protocol_error_text(exc)
            logger.warning("mcp call %s.%s failed (%s)", server, tool, type(exc).__name__)
            await self._mark_dead(server)
            return False, f"mcp server {server!r} call failed"
        if client.exited or not client.alive:
            await self._mark_dead(server)
            return False, MCP_SERVER_DEAD
        return True, _render_result(result)

    async def aclose(self) -> None:
        """Stop and reap every server and every background task."""
        self._closing = True
        async with self._lock:
            for name in list(self._watch_tasks):
                self._cancel_task(self._watch_tasks.pop(name))
            for task in list(self._retry_tasks.values()):
                self._cancel_task(task)
            self._retry_tasks.clear()
            # Cancel every start still in progress (each closes its client,
            # child process included) before tearing down the live ones.
            for name in list(self._start_tasks):
                await self._cancel_start(name)
            self._start_tasks.clear()
            for client in list(self._clients.values()):
                await client.close()
            self._clients.clear()
            self._configs.clear()
            self._listed_at.clear()
            self._tools.clear()
            self._all_configs.clear()


def _render_result(result: Any) -> str:
    """Turn a ``CallToolResult`` into one sanitized, size-capped text.

    Text content arrives as a list of content items; each text item is kept,
    non-text items are named (type only, never their bytes). The joined text
    is sanitized and cut at :data:`MAX_RESULT_BYTES`.
    """
    pieces: list[str] = []
    content = getattr(result, "content", None) or []
    for item in content:
        text = getattr(item, "text", None)
        if isinstance(text, str):
            pieces.append(text)
        else:
            kind = str(getattr(item, "type", "item") or "item")
            pieces.append(f"[{kind}]")
    joined = "\n".join(pieces) if pieces else ""
    if getattr(result, "isError", False):
        joined = f"error: {joined}" if joined else "error: tool returned an error"
    cleaned = sanitize_text(joined)
    encoded = cleaned.encode("utf-8")
    if len(encoded) <= MAX_RESULT_BYTES:
        return cleaned
    return encoded[:MAX_RESULT_BYTES].decode("utf-8", errors="ignore") + " [truncated]"


__all__ = [
    "LIST_CACHE_TTL_S",
    "MCP_NO_TOOLS",
    "MCP_SDK_MISSING",
    "MCP_SERVER_DEAD",
    "MCP_SERVER_DOWN",
    "MCP_STARTING",
    "MAX_DESCRIPTION_BYTES",
    "MAX_RESULT_BYTES",
    "MAX_TOOLS_PER_SERVER",
    "REMOTE_NAME_RE",
    "RETRY_BASE_S",
    "RETRY_MAX_S",
    "TOOL_NAME_PREFIX",
    "AcceptanceStore",
    "ExternalToolAcceptanceORM",
    "McpManager",
    "McpServerClient",
    "McpUnavailable",
    "RemoteTool",
    "ServerTools",
    "child_environment",
    "safe_description",
    "sdk_available",
    "tool_fingerprint",
]
