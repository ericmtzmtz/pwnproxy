import asyncio
import contextlib
import json
import logging
import shutil
from collections.abc import Callable, Iterable
from datetime import datetime
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncEngine

from pwnproxy.services.session.backup import (
    REASON_DELETE,
    BackupError,
    backup_session,
    protect_previous_copies_on_creation,
)
from pwnproxy.services.session.backup_auto import AutoBackupRunner
from pwnproxy.services.session.names import (
    RESTORE_TEMP_PREFIX,
    existing_session_path,
    new_session_path,
    removable_session_path,
)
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
from pwnproxy.shared.ports import DEFAULT_PROXY_PORT
from pwnproxy.shared.task_model import create_task_engine, init_task_db

logger = logging.getLogger(__name__)

SESSIONS_ROOT = Path.home() / ".pwnproxy" / "sessions"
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

    def to_dict(self) -> dict:
        return {
            "in_scope": self.in_scope,
            "out_of_scope": self.out_of_scope,
            "enabled": self.enabled,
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

    def to_dict(self) -> dict:
        return {
            
            "ssl_insecure": self.ssl_insecure,
            "upstream": self.upstream,
            "capture_enabled": self.capture_enabled,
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
        self.task_store: TaskStore | None = None

        self._plugin_loader: any | None = None
        self._warned_legacy_plugins: bool = False
        self._interceptor_controller: any | None = None
        self._proxy_engine: any | None = None
        self._pending_module_state: dict | None = None
        self._crawler_engine = None
        self._cartographer_engine: AsyncEngine | None = None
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
        self.scope = ScopeConfig(data)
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

    async def _apply_proxy_config(self) -> None:
        if not self._proxy_engine:
            return
        if not getattr(self._proxy_engine, "running", False):
            return
        db_path = None
        scope_json = None
        if self._active_name and self._active_path:
            db_path = str(self._active_path / "traffic.db")
            scope_json = json.dumps(self.scope.to_dict())
        try:
            if hasattr(self._proxy_engine, "restart"):
                await self._proxy_engine.restart(self.proxy_config, db_path=db_path, scope_json=scope_json)
        except Exception as e:
            logger.error(f"Error restarting proxy: {e}")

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
        current_host = self.proxy_config.host
        current_port = self.proxy_config.port
        self.proxy_config = ProxyConfig()
        self.proxy_config.host = current_host
        self.proxy_config.port = current_port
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
            if Path(previous_path).resolve() == Path(new_path).resolve():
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
            meta = {
                "name": self._active_name,
                "last_modified": datetime.now().isoformat(),
                "version": 1,
            }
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
            
        current_host = self.proxy_config.host
        current_port = self.proxy_config.port
        proxy_file = path / "proxy.json"
        if proxy_file.exists():
            self.proxy_config = ProxyConfig(json.loads(proxy_file.read_text()))
        else:
            self.proxy_config = ProxyConfig()
        self.proxy_config.host = current_host
        self.proxy_config.port = current_port
            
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

    @staticmethod
    async def delete_session(name: str, *, backup: bool = True) -> Path:
        """Delete a session folder: the one deletion path, used by the API and the CLI.

        Order: validate the name (:func:`existing_session_path`), make the final
        verified copy (reason ``delete``), check the folder once more
        (:func:`removable_session_path`) and remove it. When the copy fails the
        session stays whole and the raised exception carries the reason.

        Args:
            name: Session name.
            backup: Whether to make the final copy. Only the CLI's
                ``--no-backup`` (confirmed by the user) passes ``False``; the
                API always copies.

        Returns:
            The removed session folder.
        """
        path = removable_session_path(existing_session_path(name))
        if backup:
            await asyncio.to_thread(
                backup_session, path, REASON_DELETE, session_name=path.name
            )
        # Checked once more: copying takes time and the folder may have
        # changed while it ran.
        path = removable_session_path(path)
        shutil.rmtree(path)
        return path

    async def delete(self, name: str, *, backup: bool = True) -> None:
        # ``existing_session_path`` refuses anything that is not a session
        # folder: an empty name used to point at the sessions root itself and
        # ``..`` at the whole config folder. ``removable_session_path`` checks
        # the folder once more right before the removal. ``delete_session``
        # makes the final backup copy between the two checks.
        path = await SessionManager.delete_session(name, backup=backup)
        if path.name == self._active_name:
            self._active_name = None
            self._active_path = SESSIONS_ROOT / "default"
            self._unsaved = False
            backups = getattr(self, "_backups", None)
            if backups is not None:
                backups.forget_active()

    @staticmethod
    def list() -> list[dict]:
        if not SESSIONS_ROOT.exists():
            return []
        sessions = []
        for entry in sorted(SESSIONS_ROOT.iterdir()):
            # ``.restore-*`` folders are a restore in progress (or a leftover
            # of one that died): never a session.
            if entry.is_dir() and not entry.name.startswith(RESTORE_TEMP_PREFIX):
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
    async def rename(old: str, new: str) -> None:
        # The source is an existing session (a direct child of the root); the
        # destination is a brand-new name and is validated as such.
        old_path = existing_session_path(old)
        new_path = new_session_path(new)
        if new_path.exists():
            raise ValueError(f"Session '{new}' already exists")
        # A background backup of the folder reads its files: on Windows an open
        # database handle makes the rename fail, so wait for those copies.
        from pwnproxy.services.session.backup_fs import wait_for_session_copies

        await asyncio.to_thread(wait_for_session_copies, old_path, 15.0)
        old_path.rename(new_path)
        meta_file = new_path / "session.json"
        if meta_file.exists():
            meta = json.loads(meta_file.read_text())
            meta["name"] = new
            meta["last_modified"] = datetime.now().isoformat()
            meta_file.write_text(json.dumps(meta, indent=2))

    async def _ensure_lazy(self) -> None:
        self._active_name = None
        self._active_path = SESSIONS_ROOT / "default"
        self._unsaved = False
        self.scope = ScopeConfig()
        self.proxy_config = ProxyConfig()
        await self._notify_change()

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
        current_host = self.proxy_config.host
        current_port = self.proxy_config.port
        proxy_file = default / "proxy.json"
        if proxy_file.exists():
            self.proxy_config = ProxyConfig(json.loads(proxy_file.read_text()))
        else:
            self.proxy_config = ProxyConfig()
        self.proxy_config.host = current_host
        self.proxy_config.port = current_port
            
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
        if self._cartographer_engine is not None:
            await self._cartographer_engine.dispose()
        self._cartographer_engine = create_async_engine(cartographer_url, echo=False)
        from pwnproxy.services.cartographer.storage import CartographerStorage
        await CartographerStorage(self._cartographer_engine).create_table()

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
