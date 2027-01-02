import asyncio
import contextlib
import json
import logging
import shutil
import uuid
from collections.abc import Callable, Iterable
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy.ext.asyncio import AsyncEngine

from pwnproxy.services.session.backup import (
    REASON_DELETE,
    BackupError,
    backup_session,
    protect_previous_copies_on_creation,
)
from pwnproxy.services.session.backup_auto import AutoBackupRunner
from pwnproxy.services.session.names import (
    DELETING_PREFIX,
    RESTORE_TEMP_PREFIX,
    existing_session_path,
    new_session_path,
    removable_session_path,
)
from pwnproxy.services.session.paths import comparable_path
from pwnproxy.services.session.scope_match import (
    matches_in_scope,
    matches_out_of_scope,
)
from pwnproxy.services.session.storage import TokenStorage
from pwnproxy.services.session.store import TaskStore
from pwnproxy.services.session.target_policy import (
    TARGET_OUT_OF_SCOPE,
    TARGET_SCOPE_NO_RULES,
    TARGET_SCOPE_OFF,
)
from pwnproxy.shared.config_dir import config_dir
from pwnproxy.shared.ports import DEFAULT_PROXY_PORT
from pwnproxy.shared.task_model import create_task_engine, init_task_db

logger = logging.getLogger(__name__)

#: Sessions root, derived from :func:`config_dir` so ``PWNPROXY_CONFIG_DIR``
#: moves the sessions with the rest of the data. Read through this module at
#: call time (``names.py`` and the REST layer do) so patches take effect.
SESSIONS_ROOT = config_dir() / "sessions"
DEFAULT_SESSION_NAME = "default"
LAST_SESSION_FILE = SESSIONS_ROOT / ".last_session"
AUTO_SAVE_INTERVAL = 60

#: Why active scanners are not receiving traffic, in words the user can act on.
#: Published verbatim by ``GET /sessions/scope``, ``GET /workers`` and the Web UI:
#: the client never recomputes the rule, it only shows these two sentences.
ACTIVE_SCAN_BLOCKED_SCOPE_OFF = (
    "Scope is off: active scanners only run on in-scope traffic. Turn the scope on."
)
ACTIVE_SCAN_BLOCKED_NO_RULES = (
    "Scope has no include rules: add at least one target to scan."
)


class SessionBusyError(RuntimeError):
    """The active session cannot be renamed or deleted right now.

    Carries one sentence for the user — the API answers ``409`` with it
    verbatim. Two refusals land here, and in both cases NOTHING was lost:

    * a task (or an active crawl) is still running and the operation would
      close the engines that cancel it — the task is never cancelled;
    * another process holds the session folder open and the move was refused
      — nothing was deleted, the session stays whole.
    """


def _deletion_refused_sentence(name: str, *, copied: bool) -> str:
    """The clear sentence a refused deletion carries (API 409 / CLI exit 1).

    The move to the staging folder was refused — another process (the running
    proxy, its crawler, an open handle) has the session open — so NOTHING was
    deleted and the session stays whole. ``copied`` says whether the final
    backup copy already exists, and the sentence says so too.
    """
    sentence = (
        f"Cannot delete '{name}': another process has the folder open. "
        "Nothing was deleted."
    )
    if copied:
        sentence += " The final backup copy already exists."
    return sentence


def _cleanup_deleting_leftovers() -> None:
    """Best-effort removal of the ``.deleting-*`` staging folders left behind.

    A staged folder whose removal failed belongs to a session that is already
    deleted (it moved away from its name); it is never a session, never
    listed, never opened and never copied. The next deletion cleans them up;
    a failure here never blocks the deletion (the folder stays for the one
    after).
    """
    try:
        entries = list(SESSIONS_ROOT.iterdir())
    except OSError:
        return
    for entry in entries:
        if not entry.name.startswith(DELETING_PREFIX):
            continue
        try:
            target = removable_session_path(entry)
        except ValueError:
            continue  # Not a plain direct-child folder: leave it alone.
        with contextlib.suppress(OSError):
            shutil.rmtree(target)


def _remove_session_folder(path: Path, *, copied: bool) -> None:
    """The ONE physical removal of a session folder, shared by every path.

    The folder MOVES IN ONE STEP (``Path.rename``) to a sibling
    ``sessions/.deleting-<name>-<random>`` and only the sibling is removed:

    * the move refused (Windows: another process holds the folder open)
      raises :class:`SessionBusyError` — NOTHING was deleted, the session
      stays whole and its caller can report the sentence;
    * the ``rmtree`` runs on the staged sibling (no handle of the server
      points at it any more) and is checked with
      :func:`removable_session_path` first; a failure there leaves the
      session deleted — it is gone from its name — with a warning, and the
      staging folder stays for :func:`_cleanup_deleting_leftovers`.
    """
    staging = path.with_name(f"{DELETING_PREFIX}{path.name}-{uuid.uuid4().hex[:12]}")
    try:
        path.rename(staging)
    except OSError as exc:
        raise SessionBusyError(
            _deletion_refused_sentence(path.name, copied=copied)
        ) from exc
    try:
        shutil.rmtree(removable_session_path(staging))
    except (OSError, ValueError) as exc:
        logger.warning(
            "Session '%s' was deleted, but its staging folder could not be "
            "fully removed (%s); the next deletion cleans it up.",
            path.name,
            exc,
        )


class ScopeConfig:
    def __init__(self, data: dict | None = None) -> None:
        d = data or {}
        self.in_scope: list[str] = d.get("in_scope", [])
        self.out_of_scope: list[str] = d.get("out_of_scope", [])
        enabled = d.get("enabled")
        if enabled is None:
            self.enabled = len(self.in_scope) > 0
        else:
            self.enabled = enabled
        if self.enabled and not self.in_scope:
            logger.warning("ScopeConfig enabled with empty in_scope list")
        #: Fixed identification headers a bug bounty program requires on every
        #: request sent to an in-scope host (see ``shared.session_headers``).
        #: Old scope files without the key load as ``{}``.
        raw_headers = d.get("request_headers") or {}
        self.request_headers: dict[str, str] = (
            {str(k): str(v) for k, v in raw_headers.items()}
            if isinstance(raw_headers, dict)
            else {}
        )

    def to_dict(self) -> dict:
        return {
            "in_scope": self.in_scope,
            "out_of_scope": self.out_of_scope,
            "enabled": self.enabled,
            "request_headers": dict(self.request_headers),
        }

    def is_out_of_scope(self, url: str) -> bool:
        """Whether a defined scope explicitly excludes *url* via an ``out_of_scope`` rule.

        Returns ``False`` when no scope is defined (scope off or no include
        rules) — the gate is closed and nothing is excluded then. The verdict
        always agrees with :meth:`is_in_scope`: a URL is out of scope only when
        the gate rejects it and an exclusion rule matches it.
        """
        if self.target_gate_code() is not None:
            return False
        if self.is_in_scope(url):
            return False
        return matches_out_of_scope(self.out_of_scope, url)

    def is_in_scope(self, url: str) -> bool:
        """Whether *url* may be touched under this scope.

        The rule itself lives in
        :mod:`pwnproxy.services.session.scope_match`, which compiles the
        pattern lists once per content; the verdict is identical to the
        per-pattern ``fnmatch`` walk. The live lists are read on every call, so
        a pattern appended in place is honoured on the next check.

        Returns ``True`` when the scope is off or has no include rule;
        otherwise ``False`` when an ``out_of_scope`` pattern matches *url* or no
        ``in_scope`` pattern does.
        """
        if not self.enabled:
            return True
        if not self.in_scope:
            return True
        if matches_out_of_scope(self.out_of_scope, url):
            return False
        return matches_in_scope(self.in_scope, url)

    def active_scan_blocked_reason(self) -> str | None:
        """Return why automatic scanning is not allowed right now, or ``None``.

        This is **the** rule for "may an automatically captured flow be handed
        to the scanners" (proxy, proxy worker and crawler all ask here, through
        :meth:`pwnproxy.shared.flow_filter.FlowFilter.allow_active_scan`).
        Capture and history are deliberately not part of it: with the scope off
        traffic keeps being captured, stored and shown in the UI.

        The gate conditions live in :meth:`target_gate_code` — the same ones the
        target policy uses — so the two vocabularies cannot drift apart.

        Returns:
            ``ACTIVE_SCAN_BLOCKED_SCOPE_OFF`` when the scope is disabled,
            ``ACTIVE_SCAN_BLOCKED_NO_RULES`` when it is enabled with no include
            rule (nothing would ever match), otherwise ``None``.
        """
        code = self.target_gate_code()
        if code == TARGET_SCOPE_OFF:
            return ACTIVE_SCAN_BLOCKED_SCOPE_OFF
        if code == TARGET_SCOPE_NO_RULES:
            return ACTIVE_SCAN_BLOCKED_NO_RULES
        return None

    def active_scan_allowed(self) -> bool:
        """Whether active scanners may receive automatically captured traffic.

        Shorthand of ``active_scan_blocked_reason() is None`` so callers that
        only need the verdict cannot disagree with the ones that need the words.
        """
        return self.active_scan_blocked_reason() is None

    def target_gate_code(self) -> str | None:
        """Global gate for anything that generates traffic on its own.

        The scope must be **on** with **at least one include rule**: with the
        scope off everything matches (``is_in_scope`` returns ``True``), and
        enabled-without-rules would silently let every URL through — both are
        exactly the states the target policy must refuse (audit 10-dic-2026).

        Returns:
            ``TARGET_SCOPE_OFF`` / ``TARGET_SCOPE_NO_RULES``, or ``None`` when
            the gate is open (per-URL checks still apply on top of it).
        """
        if not self.enabled:
            return TARGET_SCOPE_OFF
        if not self.in_scope:
            return TARGET_SCOPE_NO_RULES
        return None

    def target_blocked_reason(self, url: str) -> str | None:
        """Why *url* may not be a target of self-generated traffic, or ``None``.

        **The** single rule for "may the crawler / bruteforce / passive
        discovery touch *url*": the global gate (:meth:`target_gate_code`) plus
        the per-URL match (:meth:`is_in_scope`). Every layer asks here — the
        REST API before creating a job, the crawler worker on ``crawl.start`` /
        ``bruteforce.start`` and on live scope updates, the engine before
        fetching a seed or a candidate — and no layer copies the rule.

        Capture, history and intercept keep using :meth:`is_in_scope` directly
        and are deliberately **not** part of this policy.

        Args:
            url: Absolute URL about to be touched.

        Returns:
            ``TARGET_SCOPE_OFF`` / ``TARGET_SCOPE_NO_RULES`` when the whole
            gate is closed, ``TARGET_OUT_OF_SCOPE`` when the gate is open but
            *url* does not match it, otherwise ``None``.
        """
        code = self.target_gate_code()
        if code is not None:
            return code
        if not self.is_in_scope(url):
            return TARGET_OUT_OF_SCOPE
        return None

    def target_allowed(self, url: str) -> bool:
        """Whether *url* may be a target of self-generated traffic.

        Shorthand of ``target_blocked_reason(url) is None`` so verdict-only
        callers cannot disagree with the ones that need the reason code.
        """
        return self.target_blocked_reason(url) is None

    def targets_blocked(self, urls: Iterable[str]) -> tuple[str | None, list[str]]:
        """Aggregate verdict for a start request (seeds / base URLs).

        Same rule as :meth:`target_blocked_reason`, reduced over a list: a
        closed global gate wins (there is nothing to list when the whole gate
        is shut), otherwise the offending URLs are collected in order, deduped.
        Every per-URL decision goes through :meth:`target_blocked_reason` —
        this method adds no rule of its own.

        Returns:
            ``(reason, urls)`` — ``(None, [])`` when everything may proceed;
            ``urls`` is empty except for ``TARGET_OUT_OF_SCOPE``.
        """
        # Checked once up front so an empty list still reports a closed gate.
        gate = self.target_gate_code()
        if gate is not None:
            return gate, []
        offending: list[str] = []
        for url in urls:
            if (
                self.target_blocked_reason(url) == TARGET_OUT_OF_SCOPE
                and url not in offending
            ):
                offending.append(url)
        if offending:
            return TARGET_OUT_OF_SCOPE, offending
        return None, []


class ProxyConfig:
    def __init__(self, data: dict | None = None) -> None:
        d = data or {}
        self.host: str = d.get("host", "127.0.0.1")
        self.port: int = d.get("port", DEFAULT_PROXY_PORT)
        self.ssl_insecure: bool = d.get("ssl_insecure", True)
        self.upstream: str | None = d.get("upstream", None)
        self.capture_enabled: bool = d.get("capture_enabled", True)
        #: Per-session switch for the proxy auto-scan. Off by default: only a
        #: literal JSON ``true`` turns it on, and an old ``proxy.json`` without
        #: the key reads as off.
        self.auto_scan_enabled: bool = d.get("auto_scan_enabled", False) is True

    def to_dict(self) -> dict:
        return {
            
            "ssl_insecure": self.ssl_insecure,
            "upstream": self.upstream,
            "capture_enabled": self.capture_enabled,
            "auto_scan_enabled": self.auto_scan_enabled,
        }


class SessionManager:
    def __init__(
        self,
        traffic_engine: AsyncEngine,
        scanner_engine: AsyncEngine,
        token_storage: TokenStorage,
        on_session_change: Callable | None = None,
    ):
        self._traffic_engine = traffic_engine
        self._scanner_engine = scanner_engine
        self._token_storage = token_storage
        self._on_session_change = on_session_change

        self._active_name: str | None = None
        self._active_path: Path = SESSIONS_ROOT / "default"
        #: Folder the session engines currently point at (``None`` until
        #: ``_point_engines`` finishes). ``save()`` compares it with
        #: ``_active_path`` to decide whether the engines must be repointed.
        self._engines_path: Path | None = None
        self._unsaved: bool = False
        self._save_lock = asyncio.Lock()
        self._auto_save_task: asyncio.Task | None = None
        self._running = False
        #: Automatic backups (open/switch/interval/close and config.toml). It only
        #: schedules copies in background threads; the copy logic lives in
        #: :mod:`pwnproxy.services.session.backup`.
        self._backups = AutoBackupRunner()

        self.scope = ScopeConfig()
        self.proxy_config = ProxyConfig()
        #: Main-process FlowFilter wired at boot (see cli/start.py): the
        #: live holder REST endpoints toggle/hot-swap. Untyped on purpose:
        #: FlowFilter imports ScopeConfig from this module.
        self.flow_filter: Any = None
        self.task_store: TaskStore | None = None

        self._plugin_loader: any | None = None
        self._warned_legacy_plugins: bool = False
        self._interceptor_controller: any | None = None
        self._proxy_engine: any | None = None
        self._pending_module_state: dict | None = None
        self._crawler_engine = None
        self._cartographer_engine: AsyncEngine | None = None
        self._hunt_engine: AsyncEngine | None = None
        self._on_scope_change: Callable | None = None

    def set_scope_change_handler(self, handler: Callable) -> None:
        """Register the callback fired after every scope update with the
        serialized scope dict (single consumer: the main-process event bus)."""
        self._on_scope_change = handler

    async def update_scope(self, data: dict) -> dict:
        """Single write point for scope (ownership matrix: SessionManager is
        the scope owner). Mutates the config, persists, and publishes via the
        scope-change handler. Returns the serialized scope.

        Transport layers (REST/TUI/CLI) MUST call this instead of assigning
        ``manager.scope`` directly — component fan-out (proxy/crawler) stays
        in the transport because it needs app-level component handles.
        """
        merged = dict(data or {})
        if merged.get("request_headers") is None:
            # Absent (or null) keeps the current headers: a caller saving
            # scope rules must not silently erase the identification headers.
            # An explicit ``{}`` clears them.
            merged.pop("request_headers", None)
            merged["request_headers"] = dict(self.scope.request_headers)
        self.scope = ScopeConfig(merged)
        await self.save()
        if self._on_scope_change:
            try:
                await self._on_scope_change(self.scope.to_dict())
            except Exception as exc:
                logger.warning("Scope change callback failed: %s", exc)
        return self.scope.to_dict()

    def set_module_providers(self, plugin_loader=None, interceptor_controller=None) -> None:
        self._plugin_loader = plugin_loader
        self._interceptor_controller = interceptor_controller
        if self._pending_module_state:
            asyncio.create_task(self._apply_module_state(self._pending_module_state))
            self._pending_module_state = None

    def set_proxy_engine(self, proxy_engine: any) -> None:
        self._proxy_engine = proxy_engine

    def get_proxy_engine(self):
        return self._proxy_engine

    def get_scope(self) -> ScopeConfig:
        """Return the scope in force, read on every call.

        ``update_scope`` and ``load`` *replace* the ``ScopeConfig`` instance, so
        anything that must follow the session scope live (the main-process
        ``FlowFilter`` that gates the auto-scan) holds this method, not an
        instance. Never returns a copy: the callers read, they do not mutate.
        """
        return self.scope

    def _reset_proxy_config(self, config: ProxyConfig | None = None) -> None:
        """Reset ``proxy_config`` to a fresh config, keeping host and port.

        The host/port requested at startup survive every reset — with or
        without a session — instead of falling back to the defaults. When
        ``config`` is given (a session's ``proxy.json``), it is the base
        that gets its host/port overwritten by the requested ones.
        """
        current_host = self.proxy_config.host
        current_port = self.proxy_config.port
        self.proxy_config = config if config is not None else ProxyConfig()
        self.proxy_config.host = current_host
        self.proxy_config.port = current_port

    def proxy_launch_params(self) -> tuple[str | None, str]:
        """``(db_path, scope_json)`` to launch the proxy worker with.

        The scope JSON always describes the scope in force — the empty
        scope when there is no active session — so the worker's first
        stdin line is valid either way. ``db_path`` is ``None`` without an
        active session (the worker then captures nowhere).
        """
        scope_json = json.dumps(self.scope.to_dict())
        if self._active_name is not None and self._active_path is not None:
            return str(self._active_path / "traffic.db"), scope_json
        return None, scope_json

    async def _apply_proxy_config(self, *, start_stopped: bool = False) -> None:
        """Restart the proxy subprocess on the state in force right now.

        The worker is a SEPARATE PROCESS with its own connection to
        ``<active session>/traffic.db``: closing this process's engines does
        not release it, so every operation that moves the folder
        (:meth:`rename_session`, :meth:`delete`) stops the worker first and
        brings it back here with the path and scope of the session that ended
        up active — no db path and the empty scope when there is none,
        exactly as the startup without a session hands ``proxy.start``.

        A proxy that was not running is never started (``start_stopped``
        says whether a stopped worker may be brought up — only the rename/
        delete paths set it, and only after they stopped it themselves). A
        restart failure is recorded, never raised: the session operation it
        follows already happened and must not be undone nor answered as a
        500; the proxy status shows it is down.
        """
        if not self._proxy_engine:
            return
        if not getattr(self._proxy_engine, "active", False) and not start_stopped:
            return
        db_path, scope_json = self.proxy_launch_params()
        try:
            if hasattr(self._proxy_engine, "restart"):
                await self._proxy_engine.restart(self.proxy_config, db_path=db_path, scope_json=scope_json)
        except Exception as e:
            logger.error(f"Error restarting proxy: {e}")

    async def _stop_proxy_for_folder_move(self) -> bool:
        """Stop the proxy subprocess before the session folder moves.

        Returns whether the proxy was active (running or still starting),
        so the caller knows whether :meth:`_apply_proxy_config` must bring
        it back afterwards (a proxy that was off stays off). The stop
        failure is recorded and reported as stopped: the move will then
        refuse on its own and the restore path brings the proxy back with
        the intact folder.
        """
        engine = self._proxy_engine
        if engine is None or not getattr(engine, "active", False):
            return False
        try:
            await engine.stop()
        except Exception as exc:
            logger.error("Could not stop the proxy before the folder move: %s", exc)
        return True

    @property
    def active_name(self) -> str | None:
        return self._active_name

    @property
    def active_path(self) -> Path:
        return self._active_path

    @property
    def has_unsaved_changes(self) -> bool:
        return self._unsaved

    @property
    def has_active_session(self) -> bool:
        return self._active_name is not None

    def start_auto_save(self) -> None:
        """Start the periodic auto-save loop if it is not already running.

        Idempotent: a second call leaves the single loop untouched. Every
        startup path that ends with an active session must call this — the
        interactive picker in ``pwnproxy start`` never goes through
        :meth:`start`, and without the loop that process never auto-saves.
        """
        self._running = True
        if self._auto_save_task is not None and not self._auto_save_task.done():
            return
        self._auto_save_task = asyncio.create_task(self._auto_save_loop())
        backups = getattr(self, "_backups", None)
        if backups is not None:
            backups.start()

    async def start(self) -> None:
        SESSIONS_ROOT.mkdir(parents=True, exist_ok=True)
        last = await self._read_last_session()
        if last:
            # The recorded last session may be gone (or never have been a valid
            # folder name): start without it, never fail on a stale pointer.
            with contextlib.suppress(ValueError):
                await self.load(last)
        self.start_auto_save()

    async def stop(self) -> None:
        self._running = False
        if self._auto_save_task:
            self._auto_save_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._auto_save_task
        if self._unsaved and self._active_name:
            await self.save()
        backups = getattr(self, "_backups", None)
        if backups is not None:
            await backups.stop(
                self._active_path if self._active_name else None,
                self._active_name,
            )

    async def create(self, name: str) -> None:
        # ``new_session_path`` validates the name: a folder is only ever made
        # as a direct child of the sessions root.
        path = new_session_path(name)
        if path.exists():
            raise ValueError(f"Session '{name}' already exists")
        previous = self._active_snapshot()
        path.mkdir(parents=True)
        self._protect_on_session_created(path)
        meta = {
            "name": name,
            "created_at": datetime.now().isoformat(),
            "last_modified": datetime.now().isoformat(),
            "version": 1,
        }
        (path / "session.json").write_text(json.dumps(meta, indent=2))
        scope = ScopeConfig()
        (path / "scope.json").write_text(json.dumps(scope.to_dict(), indent=2))
        (path / "modules.json").write_text(json.dumps(self._gather_module_state(), indent=2))
        self._active_name = name
        self._active_path = path
        self._unsaved = False
        self.scope = scope
        self._reset_proxy_config()
        (path / "proxy.json").write_text(json.dumps(self.proxy_config.to_dict(), indent=2))
        await self._point_engines(path)
        await self._write_last_session(name)
        await self._apply_proxy_config()
        await self._notify_change()
        self._note_backup_open(path)
        self._note_backup_left(previous, path)

    @staticmethod
    def _protect_on_session_created(path: Path) -> None:
        """Protect the previous copies when a session folder is created again.

        If the backup folder already keeps copies of that name (the working
        folder was lost and a new session got the same name), the newest one is
        marked protected before the first copy of the new session. A failure
        never stops the session from being created: it is recorded in the backup
        status and the pending marker keeps the new session from being copied
        until the old copy is protected.
        """
        try:
            protect_previous_copies_on_creation(path.name)
        except (BackupError, OSError) as exc:
            logger.warning(
                "Could not protect the previous backup copies of session '%s': %s",
                path.name,
                exc,
            )

    def _active_snapshot(self) -> tuple[str, Path] | None:
        """The active session before a change, or ``None`` when there is none."""
        name = getattr(self, "_active_name", None)
        if not name:
            return None
        return (name, Path(self._active_path))

    def _note_backup_open(self, path: Path) -> None:
        """Tell the backup runner a session was opened (schedules the ``open`` copy)."""
        backups = getattr(self, "_backups", None)
        if backups is not None:
            backups.session_opened(path, path.name)

    def _note_backup_left(self, previous: tuple[str, Path] | None, new_path: Path) -> None:
        """Tell the backup runner the previous session was left (schedules ``switch``).

        Called only after ``_point_engines`` released the old engines, with the
        folder captured *before* the change.
        """
        if previous is None:
            return
        previous_name, previous_path = previous
        with contextlib.suppress(OSError):
            if comparable_path(Path(previous_path).resolve()) == comparable_path(
                Path(new_path).resolve()
            ):
                return
        backups = getattr(self, "_backups", None)
        if backups is not None:
            backups.session_left(previous_path, previous_name)

    def _gather_module_state(self) -> dict:
        """Return the session-scoped module state.

        Plugin activation is **not** here any more: it is a machine-wide setting
        stored in ``~/.pwnproxy/config.toml`` (``[plugin.activation]``). Keeping
        it in ``modules.json`` mixed machine configuration with client evidence
        and, with one loader per process, made switching sessions silently change
        what scans the live traffic.
        """
        return {
            "interceptor_enabled": self._interceptor_controller.enabled if self._interceptor_controller else True,
        }

    async def _apply_module_state(self, state: dict) -> None:
        if self._interceptor_controller and "interceptor_enabled" in state:
            current = self._interceptor_controller.enabled
            wanted = state["interceptor_enabled"]
            if current != wanted:
                self._interceptor_controller.set_enabled(wanted)

        if "plugins" in state and not self._warned_legacy_plugins:
            # Sessions written before the activation moved to config.toml. The
            # key is ignored on purpose (the config file is the only source of
            # truth) and the file is left untouched; warn once, not per load.
            logger.warning(
                "Ignoring the legacy 'plugins' key in modules.json of session '%s': "
                "plugin activation now lives in ~/.pwnproxy/config.toml [plugin.activation]",
                self._active_name or "?",
            )
            self._warned_legacy_plugins = True

    async def save(self) -> None:
        """Write the session JSON files and persist pending changes.

        The engines are only repointed when they do not already live in
        ``_active_path``. Repointing disposes the ``TaskStore`` (cancelling
        in-flight scans/Intruder/Cartographer runs) and recreates every
        session engine, so calling it on a plain save killed running work.
        A session rename changes ``_active_path`` and relies on this check to
        move the engines on the next save.
        """
        if not self._active_name:
            return
        async with self._save_lock:
            folder_existed = self._active_path.exists()
            self._active_path.mkdir(parents=True, exist_ok=True)
            if not folder_existed:
                # The folder vanished and is being made again: a creation.
                self._protect_on_session_created(self._active_path)
            # ``created_at`` is written once, at creation, and survives every
            # save: the meta file is rewritten on every change and the
            # creation date must not disappear with it (a session renamed
            # before its engines moved keeps its history).
            meta: dict = {"name": self._active_name}
            created_at = self._read_created_at(self._active_path / "session.json")
            if created_at:
                meta["created_at"] = created_at
            meta["last_modified"] = datetime.now().isoformat()
            meta["version"] = 1
            (self._active_path / "session.json").write_text(
                json.dumps(meta, indent=2)
            )
            (self._active_path / "scope.json").write_text(
                json.dumps(self.scope.to_dict(), indent=2)
            )
            (self._active_path / "proxy.json").write_text(
                json.dumps(self.proxy_config.to_dict(), indent=2)
            )
            (self._active_path / "modules.json").write_text(
                json.dumps(self._gather_module_state(), indent=2)
            )
            if self._engines_path != self._active_path:
                await self._point_engines(self._active_path)
            self._unsaved = False

    @staticmethod
    def _read_created_at(meta_file: Path) -> str | None:
        """The ``created_at`` of a session's ``session.json``, or ``None``.

        Missing, unreadable or malformed meta files simply have no creation
        date: a save must never fail over it, and the date is only carried
        forward when it is there.
        """
        try:
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        created = meta.get("created_at") if isinstance(meta, dict) else None
        return created if isinstance(created, str) and created else None

    async def load(self, name: str) -> None:
        # Only a folder that already exists as a direct child of the sessions
        # root can be opened; ``path.name`` is its real name (on a
        # case-insensitive filesystem it may differ from the one asked for).
        path = existing_session_path(name)
        if self._unsaved:
            await self.save()
        previous = self._active_snapshot()
        self._active_name = path.name
        self._active_path = path
        await self._point_engines(path)
        scope_file = path / "scope.json"
        if scope_file.exists():
            self.scope = ScopeConfig(json.loads(scope_file.read_text()))
        else:
            self.scope = ScopeConfig()
            
        proxy_file = path / "proxy.json"
        base_config = (
            ProxyConfig(json.loads(proxy_file.read_text()))
            if proxy_file.exists()
            else ProxyConfig()
        )
        self._reset_proxy_config(base_config)

        modules_file = path / "modules.json"
        if modules_file.exists():
            state = json.loads(modules_file.read_text())
            if self._plugin_loader and self._interceptor_controller:
                await self._apply_module_state(state)
            else:
                self._pending_module_state = state
        self._unsaved = False
        await self._write_last_session(name)
        await self._apply_proxy_config()
        await self._notify_change()
        self._note_backup_open(path)
        self._note_backup_left(previous, path)

    async def _use_default_session(self) -> None:
        """Activate ``default`` and read its saved scope/proxy config.

        Boot lands here when there is no last session to restore (or the
        user asked for no restore). Pointing the engines is not enough:
        :meth:`load` also reads ``scope.json``/``proxy.json``, and skipping
        that read here silently dropped a saved scope rule. The folder may
        not exist yet — ``_point_engines`` creates it — so there is no
        scope to read in that case, same as :meth:`load` on a fresh folder.
        Host/port requested at startup survive, exactly as in :meth:`load`.
        """
        self._active_name = DEFAULT_SESSION_NAME
        self._active_path = SESSIONS_ROOT / DEFAULT_SESSION_NAME
        await self._point_engines(self._active_path)

        scope_file = self._active_path / "scope.json"
        if scope_file.exists():
            self.scope = ScopeConfig(json.loads(scope_file.read_text()))
        else:
            self.scope = ScopeConfig()

        proxy_file = self._active_path / "proxy.json"
        base_config = (
            ProxyConfig(json.loads(proxy_file.read_text()))
            if proxy_file.exists()
            else ProxyConfig()
        )
        self._reset_proxy_config(base_config)

    @staticmethod
    async def delete_session(name: str, *, backup: bool = True) -> Path:
        """Delete a session folder: the ONE deletion path, used by the API and the CLI.

        Order: the final verified copy (reason ``delete``) is made FIRST — it
        is read-only and consistent even while the session's databases are
        open —, the folder is checked once more (:func:`removable_session_path`),
        and only then the folder MOVES IN ONE STEP to a ``.deleting-<name>-<random>``
        sibling that is the only thing removed (:func:`_remove_session_folder`).
        A refused move deletes NOTHING (``SessionBusyError`` with a sentence); a
        failed staged removal leaves the session deleted with a warning and the
        staging folder for the next cleanup (:func:`_cleanup_deleting_leftovers`,
        run at the start).

        Args:
            name: Session name.
            backup: Whether to make the final copy. Only the CLI's
                ``--no-backup`` (confirmed by the user) passes ``False``; the
                API always copies.

        Returns:
            The removed session folder.

        Raises:
            SessionBusyError: Another process has the folder open; nothing was
                deleted.
            ValueError: The name is not a session folder.
            BackupFailedError: The final copy failed; nothing was removed and
                the session stays whole.
        """
        path = removable_session_path(existing_session_path(name))
        await asyncio.to_thread(_cleanup_deleting_leftovers)
        if backup:
            await asyncio.to_thread(
                backup_session, path, REASON_DELETE, session_name=path.name
            )
        # Checked once more: copying takes time and the folder may have
        # changed while it ran.
        path = removable_session_path(path)
        await asyncio.to_thread(_remove_session_folder, path, copied=backup)
        return path

    async def delete(self, name: str, *, backup: bool = True) -> None:
        """Delete a session; the ACTIVE one is copied, closed, moved and staged.

        One deletion rule for both paths (this one and :meth:`delete_session`,
        the folder-level one the CLI uses): the final ``delete`` copy is made
        FIRST with every handle still open (the copy is read-only and
        consistent), and only then — for the ACTIVE session — the proxy worker
        subprocess is stopped (it holds its own connection to ``traffic.db``),
        the change hook stops the crawler subprocess, the engines close, the
        folder moves in one step to a ``.deleting-<name>-<random>`` sibling and
        the sibling is what gets removed (:func:`_remove_session_folder`). A
        move that is refused OR anything else failing before the removal
        completes deletes NOTHING: the session is restored exactly as it was —
        active, engines open on the intact folder, proxy back up — and the
        ``SessionBusyError`` sentence says another process has it open. After
        a successful removal the proxy is brought back as the startup WITHOUT
        a session leaves it (no db path, no scope), and only when it was
        running before.

        Everything — deciding which session this is, the busy check (a task OR
        an active crawl) and the removal — runs under the save lock, so no
        task can start between the decision and the move. After a successful
        removal the manager is left where the startup WITHOUT a session leaves
        it (:meth:`_leave_no_session`): no active name, engines back at the
        process defaults, no task store.

        Args:
            name: Session name.
            backup: Whether to make the final copy. Only the CLI's
                ``--no-backup`` (confirmed by the user) passes ``False``; the
                API always copies.

        Raises:
            SessionBusyError: A task or an active crawl of the session is
                still running, or another process holds the folder open —
                nothing was cancelled and nothing was deleted.
            ValueError: The name is not a session folder.
            BackupFailedError: The final copy failed; the session stays whole
                and usable (nothing had been touched yet).
        """
        path = existing_session_path(name)
        async with self._save_lock:
            if path.name != self._active_name:
                # Not the active session: no engines of ours to close; the ONE
                # deletion path does the work (a refused move deletes nothing).
                await SessionManager.delete_session(name, backup=backup)
                return
            await self._raise_if_busy(path.name, "delete")
            # The path guard runs BEFORE the active state is touched: what is
            # about to be moved and removed must be a real session folder.
            path = removable_session_path(path)
            await asyncio.to_thread(_cleanup_deleting_leftovers)
            if backup:
                await asyncio.to_thread(
                    backup_session, path, REASON_DELETE, session_name=path.name
                )
            # The final copy ran with every handle open — the copy is
            # read-only and consistent even while the session's databases
            # are being written. NOW the handles let go: the proxy worker
            # subprocess (its own connection to traffic.db), the crawler
            # subprocess (via the change hook) and the engines.
            proxy_was_running = await self._stop_proxy_for_folder_move()
            self._active_name = None
            await self._notify_change()
            try:
                from pwnproxy.services.session.backup_fs import wait_for_session_copies

                await asyncio.to_thread(wait_for_session_copies, path, 15.0)
                await self._close_engines()
                await asyncio.to_thread(_remove_session_folder, path, copied=backup)
            except BaseException:
                # The move never happened: the session is intact. Restore it
                # exactly as it was — active, engines open on the folder,
                # proxy back up — and let the error travel (a refused move
                # is a SessionBusyError whose sentence says nothing was
                # deleted; anything else keeps the session usable too).
                self._active_name = path.name
                await self._point_engines(path)
                if proxy_was_running:
                    await self._apply_proxy_config(start_stopped=True)
                await self._notify_change()
                raise
            await self._leave_no_session()
            if proxy_was_running:
                # The proxy comes back as the startup WITHOUT a session
                # leaves it: no db path, no scope — the worker runs without
                # storage until a session is opened again.
                await self._apply_proxy_config(start_stopped=True)
            backups = getattr(self, "_backups", None)
            if backups is not None:
                backups.forget_active()

    async def _raise_if_busy(self, session_name: str, action: str) -> None:
        """Refuse while the session has work in flight — a task or a crawl.

        An active crawl counts as a task in progress: its job row lives in the
        session's ``crawler.db`` (the crawler subprocess owns it), so the gate
        asks there too — the same read the crawler endpoints make. A crawl in
        flight is never cut off: the refusal happens before the change hook
        stops anything.
        """
        busy = self.task_store is not None and await self.task_store.has_running_tasks()
        if not busy:
            busy = await self._crawler_has_active_jobs()
        if busy:
            raise SessionBusyError(
                f"Cannot {action} '{session_name}': a task is still running. "
                "Wait for it to finish or cancel it first."
            )

    async def _crawler_has_active_jobs(self) -> bool:
        """Whether the session's crawler database holds a queued/running job.

        ``crawler.db`` only exists once the crawler worker has run here, and
        the jobs table only once it initialised: a session that never crawled
        has neither, and the gate opens without creating an empty file.
        """
        if self._crawler_engine is None or not (self._active_path / "crawler.db").exists():
            return False
        from sqlalchemy.exc import OperationalError

        from pwnproxy.services.crawler.storage import JobStorage

        try:
            jobs = await JobStorage(self._crawler_engine).list_active()
        except OperationalError:
            # The file exists but the worker never created the schema (hand
            # written or corrupted): nothing is crawling through it.
            return False
        return bool(jobs)

    @staticmethod
    def list() -> list[dict]:
        if not SESSIONS_ROOT.exists():
            return []
        sessions = []
        for entry in sorted(SESSIONS_ROOT.iterdir()):
            # ``.restore-*`` folders are a restore in progress (or a leftover
            # of one that died) and ``.deleting-*`` the staging folder of a
            # deletion in progress (or of one whose removal failed): neither
            # is ever a session.
            if entry.is_dir() and not entry.name.startswith(
                (RESTORE_TEMP_PREFIX, DELETING_PREFIX)
            ):
                meta_file = entry / "session.json"
                meta = {}
                if meta_file.exists():
                    meta = json.loads(meta_file.read_text())
                sessions.append({
                    "name": entry.name,
                    "created_at": meta.get("created_at"),
                    "last_modified": meta.get("last_modified"),
                    "version": meta.get("version", 1),
                })
        return sessions

    @staticmethod
    async def _rename_folder(old_path: Path, new_path: Path, new_name: str) -> None:
        """Move a session folder to its new name (the filesystem part of a rename).

        The backup copies of the destination name are protected BEFORE the
        move, exactly like creating the name again: the evidence of a lost
        session that the name reuses must not be pushed out by the copies of
        the renamed one. A background backup reads the folder's files, so
        in-flight copies are waited for before the move (Windows: an open
        handle makes the rename fail).

        THE MOVE IS THE BOUNDARY: everything that fails before it (the
        destination race answering ``ValueError``, Windows refusing the
        ``OSError``, a read failure) propagates and the caller restores the
        old session; once the folder carries the new name the rename IS done —
        the metadata is rewritten valid inside (:meth:`_rewrite_session_meta`)
        and never fails the rename.

        Args:
            old_path: Resolved folder of the existing session.
            new_path: ``SESSIONS_ROOT / <new name>``, validated by the caller
                through :func:`new_session_path`.
            new_name: The new session name, written into ``session.json``.

        Raises:
            ValueError: The destination folder already exists (before the
                move — the caller restores the old session).
            OSError: The folder could not be moved (before the move — same).
        """
        if new_path.exists():
            raise ValueError(f"Session '{new_name}' already exists")
        SessionManager._protect_on_session_created(new_path)
        from pwnproxy.services.session.backup_fs import wait_for_session_copies

        await asyncio.to_thread(wait_for_session_copies, old_path, 15.0)
        old_path.rename(new_path)
        SessionManager._rewrite_session_meta(new_path, new_name)

    @staticmethod
    def _rewrite_session_meta(folder: Path, new_name: str) -> None:
        """Write a valid ``session.json`` for the folder that just took *new_name*.

        A readable meta file keeps its content (``created_at`` included) and
        takes the new name and today's date; a corrupt, unreadable or missing
        one is rewritten valid. The folder already carries the new name — this
        never fails the rename: a failure is recorded and the rename stands.
        """
        meta_file = folder / "session.json"
        meta: dict = {}
        try:
            if meta_file.exists():
                loaded = json.loads(meta_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    meta = loaded
        except (OSError, ValueError):
            logger.warning(
                "The session.json of the renamed folder '%s' was unreadable; "
                "rewriting it valid.",
                new_name,
            )
        meta["name"] = new_name
        meta.setdefault("created_at", datetime.now().isoformat())
        meta["last_modified"] = datetime.now().isoformat()
        meta["version"] = 1
        try:
            meta_file.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        except OSError as exc:
            logger.warning(
                "Could not rewrite session.json after renaming to '%s': %s "
                "(the folder already carries the new name).",
                new_name,
                exc,
            )

    @staticmethod
    async def rename(old: str, new: str) -> None:
        """Rename a session folder (the folder-level operation).

        Validates both names, protects the backup copies of the destination
        name and moves the folder. This is the entry point for a session that
        is NOT the active one; renaming the ACTIVE session goes through
        :meth:`rename_session`, which also closes and repoints the engines
        (Windows cannot move a folder whose databases are open).
        """
        old_path = existing_session_path(old)
        new_path = new_session_path(new)
        await SessionManager._rename_folder(old_path, new_path, new)

    async def rename_session(self, old: str, new: str) -> None:
        """Rename a session; the ACTIVE one is moved together with its engines.

        The folder cannot move while anything holds a handle inside it: on
        Windows the move fails (``PermissionError``) and on Linux the holders
        would keep writing to the old path. So the one entry point for the
        ACTIVE session releases every handle first:

        * a running task (or an active crawl) refuses the rename
          (:class:`SessionBusyError`); nothing is cancelled and nothing is cut
          off;
        * under the save lock: the proxy worker subprocess is stopped (it holds
          its own connection to ``traffic.db``), the change hook stops the
          components that hold handles outside this process (the crawler
          subprocess), in-flight backup copies are waited for, the engines are
          closed, the folder is moved, every engine is repointed at the new
          folder, the recorded last session and the backup runner follow the
          new name, and the proxy is brought back up on the new path with the
          scope in force — only when it was running before;
        * anything that fails BEFORE the move (the destination race answering
          ``ValueError``, Windows refusing the ``OSError``) restores the old
          session exactly as it was — active, engines open on the intact
          folder, proxy back up — and the error travels (the API answers 409,
          never 500); once the folder carries the new name the rename IS done:
          a metadata failure is recorded inside :meth:`_rename_folder` and the
          new name stands. A cancellation mid-operation lands in the same
          ``finally`` that restarts the proxy and notifies the change hook, so
          nothing is left stopped or half-notified.

        A non-active session only needs the folder moved; this method
        dispatches to :meth:`rename` for it.

        Args:
            old: Current session name (the folder's real name wins on a
                case-insensitive filesystem).
            new: New session name, validated as a new name.

        Raises:
            SessionBusyError: A task of the active session is still running.
            ValueError: A name is invalid, the source does not exist or the
                destination already exists.
            OSError: The folder could not be moved; the session was left
                usable.
        """
        old_path = existing_session_path(old)
        new_path = new_session_path(new)
        async with self._save_lock:
            if old_path.name != self._active_name:
                # Not the active session: its databases are not open here,
                # the folder-level operation is enough.
                await SessionManager._rename_folder(old_path, new_path, new)
                return
            if new_path.exists():
                raise ValueError(f"Session '{new}' already exists")
            await self._raise_if_busy(old_path.name, "rename")
            # The proxy worker is a separate process with its own connection
            # to the folder's traffic.db: stopping it (and the crawler via
            # the change hook) is what lets the folder move on Windows.
            proxy_was_running = await self._stop_proxy_for_folder_move()
            # The change hook keys on the active state: cleared, it stops the
            # components holding handles outside this process (the crawler
            # subprocess writes crawler.db); restored after the move, it
            # starts them again on the new folder.
            self._active_name = None
            await self._notify_change()
            try:
                try:
                    from pwnproxy.services.session.backup_fs import wait_for_session_copies

                    await asyncio.to_thread(wait_for_session_copies, old_path, 15.0)
                    await self._close_engines()
                    await SessionManager._rename_folder(old_path, new_path, new)
                except BaseException:
                    # Anything that fails BEFORE the move: the folder never
                    # took the new name (``_rename_folder`` raises only
                    # before the boundary — everything after it is recorded
                    # inside). Restore the session exactly as it was so it
                    # stays usable; the error travels (the API answers 409,
                    # never 500).
                    self._active_name = old_path.name
                    await self._point_engines(old_path)
                    raise
                # The folder carries the new name: the rename IS done from
                # here. The backup runner follows the new name — the only
                # public way to repoint it: from now on it copies the new
                # folder under the new name and never recreates the old one.
                # No ``session_left``: the session was not left, it moved;
                # its history continues.
                self._active_name = new
                self._active_path = new_path
                await self._write_last_session(new)
                await self._point_engines(new_path)
                self._backups.session_opened(new_path, new)
            finally:
                # The proxy comes back wherever the session ended up — the
                # new folder after a successful move, the old one after a
                # failure or a cancellation — and only when it was running
                # before. A failed restart is recorded inside
                # ``_apply_proxy_config``, never raised.
                if proxy_was_running:
                    await self._apply_proxy_config(start_stopped=True)
                await self._notify_change()

    async def _ensure_lazy(self) -> None:
        self._active_name = None
        self._active_path = SESSIONS_ROOT / "default"
        self._unsaved = False
        self.scope = ScopeConfig()
        self._reset_proxy_config()
        await self._notify_change()

    async def _leave_no_session(self) -> None:
        """Leave the manager where the startup WITHOUT a session leaves it.

        Deleting the ACTIVE session must not leave the engines pointing at the
        deleted folder: every read would answer 500 (or worse, recreate files
        inside a folder that no longer exists). The state matches
        :meth:`_ensure_lazy` — no active name, ``default`` path, no unsaved
        changes, fresh scope — plus the engines back at the process defaults
        through the SAME factories the no-session startup uses (no path is
        written here by hand): the default traffic DB, the default scanner DB
        and the token store's default DB. The proxy host/port survive exactly
        like ``load`` and ``_ensure_default`` keep them: opening another
        session after this must not move the proxy back to the default port.
        """
        await self._close_engines()
        self.task_store = None
        self._crawler_engine = None
        self._cartographer_engine = None
        self._hunt_engine = None
        self._active_name = None
        self._active_path = SESSIONS_ROOT / "default"
        self._unsaved = False
        self.scope = ScopeConfig()
        self._reset_proxy_config()
        # The engines go back to the process defaults — the place the
        # no-session start keeps them (the default traffic DB, the default
        # scanner DB and TokenStorage's default token DB).
        from pwnproxy.shared.db import create_engine, init_db
        from pwnproxy.shared.findings.storage import (
            FindingStorage,
            default_scanner_db_path,
        )

        self._traffic_engine = create_engine()
        await init_db(self._traffic_engine)
        self._scanner_engine = create_engine(db_path=str(default_scanner_db_path()))
        await FindingStorage(self._scanner_engine).create_table()
        await self._token_storage.repoint(None)

    async def _ensure_default(self) -> None:
        default = SESSIONS_ROOT / DEFAULT_SESSION_NAME
        if not default.exists():
            return
        self._active_name = DEFAULT_SESSION_NAME
        self._active_path = default
        self._unsaved = False
        await self._point_engines(default)
        scope_file = default / "scope.json"
        if scope_file.exists():
            self.scope = ScopeConfig(json.loads(scope_file.read_text()))
        else:
            self.scope = ScopeConfig()
            
        # Preserve host/port from current config
        proxy_file = default / "proxy.json"
        base_config = (
            ProxyConfig(json.loads(proxy_file.read_text()))
            if proxy_file.exists()
            else ProxyConfig()
        )
        self._reset_proxy_config(base_config)

        modules_file = default / "modules.json"
        if modules_file.exists():
            state = json.loads(modules_file.read_text())
            if self._plugin_loader and self._interceptor_controller:
                await self._apply_module_state(state)
            else:
                self._pending_module_state = state
        await self._apply_proxy_config()
        await self._notify_change()
        self._note_backup_open(default)

    async def _close_engines(self) -> None:
        """Close every database handle the active session holds.

        Windows refuses to rename or delete a folder while a file inside it
        is open, so the active rename/delete closes the pools first; the
        repointing step (:meth:`_point_engines`) recreates them at the new
        folder (or the deletion proceeds with the folder gone). The task store
        is shut down BEFORE its engine goes away, exactly like
        :meth:`_point_engines` does. The cartographer engine flushes the
        session's pending route-test annotations BEFORE it goes away (the
        folder may move or vanish next, and a disposed engine must never
        reopen the old file). ``_engines_path`` is cleared so a save
        after a failure repoints instead of trusting a half-closed state.
        """
        self._engines_path = None
        await self._traffic_engine.dispose()
        await self._scanner_engine.dispose()
        await self._token_storage.engine.dispose()
        if self.task_store is not None:
            await self.task_store.dispose()
        if self._crawler_engine is not None:
            await self._crawler_engine.dispose()
        if self._cartographer_engine is not None:
            # Route-test annotations made while this session was active
            # belong to ITS cartographer.db: flush them before the engine
            # goes away — the folder may be renamed or deleted right after
            # (Windows refuses to move or remove a folder with an open
            # file), and a disposed engine must never reopen the old file.
            # Anything that still cannot be written is dropped here (with a
            # warning) rather than kept for the next session. The same call
            # guards the repointing path in ``_point_engines``.
            from pwnproxy.services.cartographer.route_tests import flush_route_tests

            await flush_route_tests()
            await self._cartographer_engine.dispose()
            self._cartographer_engine = None
        if self._hunt_engine is not None:
            # Hunt run tracking: same rule as cartographer above — a disposed
            # engine must never reopen the old session's hunt.db.
            await self._hunt_engine.dispose()
            self._hunt_engine = None

    async def _point_engines(self, session_path: Path) -> None:
        """Point every session engine (and the task store) at *session_path*.

        Clears ``_engines_path`` first and sets it only when everything above
        succeeded, so a failure halfway leaves the folder unmarked and the
        next ``save()`` retries instead of trusting a half-pointed state.
        """
        from sqlalchemy.ext.asyncio import create_async_engine

        self._engines_path = None
        folder_existed = session_path.exists()
        session_path.mkdir(parents=True, exist_ok=True)
        if not folder_existed:
            # Created here (the automatic ``default`` session, or a folder
            # deleted and reopened): protect copies of a previous same name.
            self._protect_on_session_created(session_path)

        traffic_db = session_path / "traffic.db"
        traffic_url = f"sqlite+aiosqlite:///{traffic_db.absolute()}"
        new_traffic = create_async_engine(traffic_url, echo=False)
        await self._traffic_engine.dispose()
        self._traffic_engine = new_traffic
        from pwnproxy.shared.db import init_db
        await init_db(self._traffic_engine)

        scanner_db = session_path / "scanner_results.db"
        scanner_url = f"sqlite+aiosqlite:///{scanner_db.absolute()}"
        new_scanner = create_async_engine(scanner_url, echo=False)
        await self._scanner_engine.dispose()
        self._scanner_engine = new_scanner
        # Single migration path (same as startup): ``create_table`` creates the
        # schema when missing AND runs the additive ``findings-dedup`` migration
        # on databases from before it. A bare ``metadata.create_all`` skips the
        # pre-existing table, leaving old sessions without the fingerprint
        # columns — every later save would then die on the missing column.
        from pwnproxy.shared.findings.storage import FindingStorage
        await FindingStorage(new_scanner).create_table()

        tokens_db = session_path / "tokens.db"
        await self._token_storage.repoint(str(tokens_db.absolute()))

        task_engine = create_task_engine(str(session_path))
        await init_task_db(task_engine)
        # Shut the previous store down BEFORE its engine goes away: in-flight
        # task coroutines are cancelled and their records moved to terminal
        # states, so nothing is left "running" against a disposed database
        # (which would also block the duplicate-run guard until the stale
        # sweep fired minutes later).
        if self.task_store is not None:
            await self.task_store.dispose()
        self.task_store = TaskStore(task_engine)
        await self.task_store.init()

        crawler_db = session_path / "crawler.db"
        crawler_url = f"sqlite+aiosqlite:///{crawler_db.absolute()}"
        if self._crawler_engine is not None:
            await self._crawler_engine.dispose()
        self._crawler_engine = create_async_engine(crawler_url, echo=False)

        # Cartographer keeps its own per-session database (run history plus the
        # bundle/slice caches). Disposing the previous engine first mirrors the
        # crawler pattern: a session switch must never leave a live connection
        # to the old session's cartographer.db.
        cartographer_db = session_path / "cartographer.db"
        cartographer_url = f"sqlite+aiosqlite:///{cartographer_db.absolute()}"
        from pwnproxy.services.cartographer.route_tests import (
            create_route_test_tables,
            flush_route_tests,
        )

        if self._cartographer_engine is not None:
            # Route tests: see ``_close_engines`` — flush before the old
            # engine goes away, drop what cannot be written.
            await flush_route_tests()
            await self._cartographer_engine.dispose()
            self._cartographer_engine = None
        self._cartographer_engine = create_async_engine(cartographer_url, echo=False)
        from pwnproxy.services.cartographer.storage import CartographerStorage
        await CartographerStorage(self._cartographer_engine).create_table()
        # The route-test tables live in the SAME per-session database with
        # their own metadata; ``tested_since`` is seeded once, here.
        await create_route_test_tables(self._cartographer_engine)

        # Hunt run tracking keeps its own per-session database too (D1/D9):
        # an external agent client's runs, events, chain candidates and
        # approvals. Same dispose-then-recreate rule as cartographer above.
        hunt_db = session_path / "hunt.db"
        hunt_url = f"sqlite+aiosqlite:///{hunt_db.absolute()}"
        if self._hunt_engine is not None:
            await self._hunt_engine.dispose()
            self._hunt_engine = None
        self._hunt_engine = create_async_engine(hunt_url, echo=False)
        from pwnproxy.services.hunt.storage import HuntStorage

        await HuntStorage(self._hunt_engine).create_table()

        # pwnagent (tasks/messages/turns/participants, task 2.4) is an
        # additive pass over the SAME hunt.db / same engine -- not a
        # separate database, so it follows the active session for free
        # once its tables exist here.
        from pwnproxy.services.pwnagent.storage import PwnAgentStorage

        await PwnAgentStorage(self._hunt_engine).create_table()

        self._engines_path = session_path

    async def _write_last_session(self, name: str) -> None:
        SESSIONS_ROOT.mkdir(parents=True, exist_ok=True)
        (LAST_SESSION_FILE).write_text(name)

    async def _read_last_session(self) -> str | None:
        if LAST_SESSION_FILE.exists():
            return LAST_SESSION_FILE.read_text().strip()
        return None

    async def _auto_save_loop(self) -> None:
        while self._running:
            await asyncio.sleep(AUTO_SAVE_INTERVAL)
            if self._unsaved and self._active_name:
                try:
                    await self.save()
                    logger.debug(f"Auto-saved session '{self._active_name}'")
                except Exception as e:
                    logger.error(f"Auto-save failed: {e}")

    async def _notify_change(self) -> None:
        if self._on_session_change:
            await self._on_session_change(self._active_name)

    def mark_unsaved(self) -> None:
        self._unsaved = True

    def get_traffic_engine(self) -> AsyncEngine:
        return self._traffic_engine

    def get_scanner_engine(self) -> AsyncEngine:
        return self._scanner_engine

    def get_token_storage(self) -> TokenStorage:
        return self._token_storage

    def get_crawler_engine(self):
        return self._crawler_engine

    def get_cartographer_engine(self) -> AsyncEngine | None:
        """Per-session cartographer engine (``cartographer.db``), or ``None``
        before the first session is pointed."""
        return self._cartographer_engine

    def get_hunt_engine(self) -> AsyncEngine | None:
        """Per-session hunt-tracking engine (``hunt.db``), or ``None``
        before the first session is pointed (D1/D9)."""
        return self._hunt_engine
