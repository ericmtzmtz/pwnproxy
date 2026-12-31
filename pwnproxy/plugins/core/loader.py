import asyncio
import contextlib
import logging
from collections.abc import AsyncGenerator
from dataclasses import dataclass
from typing import Any

from pwnproxy.plugins.core.base import (
    Finding,
    PluginContext,
    PluginMetadata,
    PwnPlugin,
    ScannerPlugin,
)
from pwnproxy.plugins.core.catalog import (
    FAILURE_INSTANTIATION,
    FAILURE_ON_LOAD,
    SOURCE_BUILTIN,
    PluginRecord,
    discover_plugins,
    off_reason,
    record_enabled,
)
from pwnproxy.plugins.core.config import (
    ActivationConfigError,
    load_activation,
    set_plugin_enabled,
)
from pwnproxy.shared.bus.transports.inprocess import InProcessBus
from pwnproxy.shared.findings.events import publish_stored_finding
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.coverage import ScanCoverage, sanitize_coverage_error

logger = logging.getLogger(__name__)


class PluginLoadError(Exception):
    """Exception raised when a plugin fails to load."""


class PluginNotFoundError(LookupError):
    """Raised by :meth:`UniversalPluginLoader.toggle` for an unknown plugin name.

    The API maps it to ``404``: the name is not in the catalog, so there is no
    state to create.
    """

    def __init__(self, name: str) -> None:
        super().__init__(name)
        self.name = name


class PluginUnavailableError(RuntimeError):
    """Raised by :meth:`UniversalPluginLoader.toggle` when a plugin cannot run.

    Covers a plugin whose discovery failed and one whose ``on_load()`` fails at
    that moment. The API maps it to ``409`` with the reason.
    """


class UnknownScannersError(ValueError):
    """Raised by :meth:`UniversalPluginLoader.trigger_flow` for unknown names.

    ``unknown`` keeps the raw spellings the caller sent (in request order) and
    ``available`` is the sorted catalog: the API maps it to ``400`` with the
    same detail sentence the trigger endpoint always answered.
    """

    def __init__(self, unknown: list[str], available: list[str]) -> None:
        super().__init__(f"Unknown scanner(s): {unknown}. Available: {available}")
        self.unknown = unknown
        self.available = available


class NoRunnableScannerError(RuntimeError):
    """Raised by :meth:`UniversalPluginLoader.trigger_flow` when nothing can run.

    Every requested scanner is off or broken, so nothing was launched; the API
    maps it to ``409`` with ``message`` as the detail and ``skipped`` carrying
    the per-scanner reason.
    """

    def __init__(self, message: str, skipped: dict[str, str]) -> None:
        super().__init__(message)
        self.skipped = skipped


@dataclass(frozen=True)
class TriggerOutcome:
    """What :meth:`UniversalPluginLoader.trigger_flow` launched.

    Args:
        scanners: Canonical names of the plugins that were launched.
        skipped: ``{name: reason}`` for requested plugins that did not run
            (off or broken), in the caller's spelling-independent canonical
            name.
    """

    scanners: list[str]
    skipped: dict[str, str]


def _plugin_name(plugin: PwnPlugin) -> str:
    """Name of ``plugin`` for logs and locks, safe when metadata is missing."""
    metadata = getattr(plugin, "metadata", None)
    if metadata is not None and metadata.name:
        return metadata.name
    return plugin.__class__.__name__


def _catalog_error(record: PluginRecord, error: str, *, phase: str) -> PluginRecord:
    """Return ``record`` with its failure recorded, keeping the factory only for ``on_load``.

    Args:
        record: Catalog record that failed at runtime.
        error: Reason, already formatted for the catalog and the ``409`` body.
        phase: Runtime phase that failed — ``FAILURE_INSTANTIATION`` or
            ``FAILURE_ON_LOAD``.

    Returns:
        The record with the failure recorded. ``factory`` is dropped **unless**
        the phase is ``FAILURE_ON_LOAD``: such a plugin cannot run, but the
        configuration API still builds a disposable instance from the factory to
        let the user fix whatever made ``on_load()`` raise. With no factory
        (discovery failed, constructor raised) there is nothing to configure and
        every route answers ``409``.
    """
    return PluginRecord(
        name=record.name,
        source=record.source,
        package=record.package,
        version=record.version,
        entry_point=record.entry_point,
        factory=record.factory if phase == FAILURE_ON_LOAD else None,
        error=error,
        metadata=record.metadata,
        failed_phase=phase,
    )


def _implicit_consumes(plugin: PwnPlugin) -> list[str]:
    """Channels a plugin consumes implicitly via duck-typed handlers.

    Shared by ``load``, ``start`` and ``activate`` (3 real consumers) — the
    same computation was duplicated verbatim in all three before extraction.
    """
    implicit: list[str] = []
    if hasattr(plugin, "on_finding") and "finding" not in plugin.metadata.consumes:
        implicit.append("finding")
    if hasattr(plugin, "on_surface") and "surface" not in plugin.metadata.consumes:
        implicit.append("surface")
    if hasattr(plugin, "on_evidence") and "evidence" not in plugin.metadata.consumes:
        implicit.append("evidence")
    return implicit


class UniversalPluginLoader:
    """Universal plugin loader that connects plugins based on contracts."""
    
    def __init__(self, hook_bus: HookBus, bus=None, scanners_path: str | None = None):
        self.hook_bus = hook_bus
        self.bus = bus  # Optional MessageBus
        self._scanners_path = scanners_path
        self._plugins: dict[str, PwnPlugin] = {}
        self._plugin_tasks: dict[str, asyncio.Task] = {}
        # Explicit trigger tasks (``trigger_flow``), keyed by plugin name.
        # They bypass the shared flow queue and are cancelled with the plugin.
        self._trigger_tasks: dict[str, set[asyncio.Task]] = {}
        # One lock per plugin so a consumer and an explicit trigger never run
        # the same plugin's ``on_flow`` at the same time.
        self._flow_locks: dict[str, asyncio.Lock] = {}
        self._timeout = 0.1  # Short timeout for consumer loop responsiveness
        # Auto-scan batch tracker (optional; wired in server startup so the
        # proxy auto-scan path reports windowed started/completed events).
        self.autoscan = None
        # Per-plugin config for auto-discovered scanners, keyed by plugin name.
        # Set by the caller before start() when a runtime value (the SSRF
        # callback port) must reach a plugin that ``start`` loads by itself.
        self.plugin_configs: dict[str, dict] = {}
        # Catalog (built-ins + installed entry points) and the activation table
        # it was resolved against. Both come from ``pwnproxy.plugins.core``;
        # the loader never walks the tree or reads the config on its own.
        self._catalog: list[PluginRecord] = []
        self._activation: dict[str, bool] = {}
        # Glass-box failure registry (openspec/changes/glass-box-hunt-mode):
        # ``{plugin_name: sanitized_error}`` for plugins that failed to start
        # or raised during ``run_scan``. Consumed (read + cleared) by
        # ``collect_coverage`` so the next scan starts clean.
        self._plugin_failures: dict[str, str] = {}
        # Skip registry: ``{plugin_name: sanitized_reason}`` for a scanner that
        # was requested by name but is off, so it did not run. Consumed (read +
        # cleared) by ``collect_coverage`` like the failure registry; a failure
        # for the same name wins over the skip.
        self._plugin_skips: dict[str, str] = {}
        # Cumulative flows dropped before reaching each scanner because its
        # ``flow`` consumer queue was full (``{plugin_name: count}``). Kept on
        # the loader, not the queue, so it survives deactivate/activate and
        # queue replacement. Published by ``GET /workers``.
        self._dropped_flows: dict[str, int] = {}
        # Read-only session window handed to every plugin loaded through this
        # loader (``build_scan_loader(session_reader=...)``). ``None`` keeps the
        # historical behaviour (reader built from ``_session_manager`` when one
        # is wired, else none). Kept separate from ``_session_manager`` so a
        # one-shot scan does not turn on ``wire_client`` or the finding-store
        # wiring the live loader owns.
        self._scan_session_reader: Any = None

    def record_plugin_failure(self, name: str, error: str) -> None:
        """Register why a scanner could not run in this scan.

        The text is sanitized (:func:`~pwnproxy.shared.scan.coverage.sanitize_coverage_error`:
        single line, no absolute paths, at most 160 chars) because it reaches
        the public scan report. :meth:`collect_coverage` consumes the registry:
        a recorded failure becomes the scanner's ``status="failed"`` coverage
        entry, whether or not the scanner also reported coverage of its own.
        """
        self._plugin_failures[name] = sanitize_coverage_error(error)

    def record_plugin_skip(self, name: str, reason: str) -> None:
        """Register why a scanner that was asked for did not run this scan.

        Twin of :meth:`record_plugin_failure` (same sanitizing): the reason
        reaches the public scan report. :meth:`collect_coverage` consumes the
        registry and turns it into the scanner's ``status="skipped"`` coverage
        entry with the 0-request fields the coverage model already has. When a
        name has both a failure and a skip recorded, the failure wins.
        """
        self._plugin_skips[name] = sanitize_coverage_error(reason)

    async def load(
        self, 
        plugin: PwnPlugin, 
        channel_mapping: dict[str, str] | None = None
    ) -> None:
        """Load a plugin and connect it to appropriate channels based on contracts.
        
        Args:
            plugin: The plugin instance to load
            channel_mapping: Optional mapping of plugin consumes/produces to actual channel names
        """
        # Ensure plugin has metadata; construct default if missing
        if not hasattr(plugin, "metadata") or plugin.metadata is None:
            # Build metadata from class attributes if available
            meta = PluginMetadata(
                name=getattr(plugin, "name", plugin.__class__.__name__),
                version=getattr(plugin, "version", "0.0.0"),
                author=getattr(plugin, "author", ""),
                category=getattr(plugin, "category", ""),
                description=getattr(plugin, "description", ""),
                consumes=getattr(plugin, "consumes", []),
                produces=getattr(plugin, "produces", []),
            )
            plugin.metadata = meta
        name = plugin.metadata.name or plugin.__class__.__name__
        
        if name in self._plugins:
            logger.warning("Plugin %s already loaded, skipping", name)
            return

        # Register plugin channels based on consumes/produces
        if channel_mapping is None:
            channel_mapping = {}
        
        # Consume channels are wired when consumer tasks start in start().
        # Register the channels that the plugin produces to.

        for produce_type in plugin.metadata.produces:
            channel_name = channel_mapping.get(produce_type, produce_type)
            self.hook_bus.register_channel(channel_name)
        
        logger.info("Loaded plugin: %s with channels: %s", name, list(plugin.metadata.consumes))
        self._plugins[name] = plugin

    async def load_builtin(self, plugin: PwnPlugin, config: dict | None = None) -> None:
        """Load a builtin plugin and call its on_load hook."""
        await self.load(plugin)
        # Function-level import: keeps the loader's import graph free of the
        # cartographer service chain (and any cycle through it) until a plugin
        # is actually loaded.
        from pwnproxy.plugins.core.session_reader import SessionReader

        sm = getattr(self, "_session_manager", None)
        # A one-shot scan may hand its own reader (``build_scan_loader``), which
        # wins over the live loader's; without one the reader is built from the
        # session manager exactly as before.
        reader = self._scan_session_reader
        if reader is None:
            reader = SessionReader(sm) if sm is not None else None
        wire_client = self._build_wire_client(plugin, sm)
        ctx = PluginContext(
            config=config or {},
            hook_bus=self.hook_bus,
            session_reader=reader,
            wire_client=wire_client,
        )
        plugin.context = ctx
        await plugin.on_load()

    @staticmethod
    def _build_wire_client(plugin: PwnPlugin, session_manager: Any):
        """Build the plugin's ``PluginWireClient`` from the live session.

        ``None`` when no session manager is wired (test/legacy paths). The
        scope checker reads the scope in force on every call (``get_scope``),
        so scope changes made after the plugin loaded take effect; the TLS and
        upstream settings come from the proxy configuration.
        """
        if session_manager is None:
            return None
        from pwnproxy.plugins.core.wire_bridge import PluginWireClient

        proxy_cfg = getattr(session_manager, "proxy_config", None)
        get_scope = getattr(session_manager, "get_scope", None)
        if not callable(get_scope):
            return None

        name = (
            plugin.metadata.name
            if plugin.metadata is not None
            else plugin.__class__.__name__
        )
        return PluginWireClient(
            scope_checker=lambda url: get_scope().is_in_scope(url),
            plugin_name=name,
            ssl_insecure=bool(getattr(proxy_cfg, "ssl_insecure", False)),
            upstream_proxy=getattr(proxy_cfg, "upstream", None),
        )

    def _flow_lock(self, name: str) -> asyncio.Lock:
        """Return the per-plugin lock serializing ``on_flow`` work for ``name``."""
        lock = self._flow_locks.get(name)
        if lock is None:
            lock = asyncio.Lock()
            self._flow_locks[name] = lock
        return lock

    async def _process_message(
        self, plugin: PwnPlugin, consume_type: str, data: Any
    ) -> None:
        """Dispatch one message to the plugin handler and publish its results.

        A ``flow`` message runs under the plugin's flow lock, so the consumer
        and an explicit :meth:`trigger_flow` never execute the same plugin's
        ``on_flow`` concurrently.

        Args:
            plugin: Plugin that consumes the message.
            consume_type: Channel category (``flow``, ``finding``, ...).
            data: Payload received from the queue/bus.
        """
        if consume_type == "flow" and hasattr(plugin, "on_flow"):
            async with self._flow_lock(_plugin_name(plugin)):
                async for result in self._handle_flow(plugin, data):
                    if result is not None:
                        await self._publish_results(plugin, result)
            return
        if consume_type in ("finding", "surface", "evidence"):
            handler = getattr(plugin, f"on_{consume_type}", None)
            if handler is not None:
                result = await handler(data)
                if result is not None:
                    await self._publish_results(plugin, result)
                return
        logger.warning("Plugin %s has no handler for %s", _plugin_name(plugin), consume_type)

    async def _consume_one(
        self, plugin: PwnPlugin, consume_type: str, channel_name: str, data: Any
    ) -> None:
        """Handle one message, isolating any failure to that message.

        An exception raised by the plugin handler or while publishing one of
        its results is logged with the plugin name and the error **type** only
        — the message text may echo the URL query, headers or body, which must
        not reach the log — and the consumer keeps reading the next message.
        Cancellation is always propagated.
        """
        try:
            await self._process_message(plugin, consume_type, data)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.error(
                "Plugin %s failed handling %s message: %s",
                _plugin_name(plugin),
                consume_type,
                type(e).__name__,
            )

    def _record_flow_drops(self, name: str, count: int) -> None:
        """Add ``count`` flows dropped from ``name``'s consumer queue."""
        if count > 0:
            self._dropped_flows[name] = self._dropped_flows.get(name, 0) + count

    def dropped_flows_by_scanner(self) -> dict[str, int]:
        """Cumulative flows dropped before reaching each scanner.

        Only scanners that lost at least one flow are present. The counter is
        per scanner, not per queue, so it survives a toggle off/on.
        """
        return dict(self._dropped_flows)

    async def _run_consumer(
        self, 
        plugin: PwnPlugin, 
        consume_type: str, 
        channel_name: str
    ) -> None:
        """Run a consumer task for a plugin on a specific channel.

        One bad message never kills the consumer: the failure is logged and the
        loop moves on to the next message (both the bus and the HookBus path).
        If subscribing itself is broken, the consumer logs once and returns
        instead of retrying in a tight loop.

        Flow consumers label their queue with the scanner name and count drops
        on it, so a full queue names the scanner in the warning and
        ``GET /workers`` shows the lost flows per scanner.
        """
        plugin_name = _plugin_name(plugin)
        on_drop = None
        if consume_type == "flow":
            def _on_flow_drop(count: int, name: str = plugin_name) -> None:
                self._record_flow_drops(name, count)

            on_drop = _on_flow_drop
        # New branch: use InProcessBus if available
        if self.bus is not None:
            try:
                if isinstance(self.bus, InProcessBus):
                    stream = self.bus.subscribe(channel_name, label=plugin_name, on_drop=on_drop)
                else:
                    stream = self.bus.subscribe(channel_name)
                async for envelope in stream:
                    await self._consume_one(plugin, consume_type, channel_name, envelope.data)
            except asyncio.CancelledError:
                logger.debug("Consumer cancelled for %s on %s", plugin_name, channel_name)
                raise
            except Exception as e:
                logger.error(
                    "Consumer %s on %s could not subscribe: %s",
                    plugin_name,
                    channel_name,
                    type(e).__name__,
                )
        else:
            # Legacy: use HookBus
            queue = None
            try:
                queue = self.hook_bus.register(channel_name)
                set_drop_metrics = getattr(queue, "set_drop_metrics", None)
                if callable(set_drop_metrics):
                    set_drop_metrics(plugin_name, on_drop)

                while True:
                    try:
                        # Wait for data with a timeout to allow graceful shutdown
                        data = await asyncio.wait_for(queue.get(), timeout=self._timeout)
                    except asyncio.CancelledError:
                        logger.debug("Consumer cancelled for %s on %s", plugin_name, channel_name)
                        raise
                    except TimeoutError:
                        # Timeout indicates no data; loop again to check for cancellation
                        continue
                    await self._consume_one(plugin, consume_type, channel_name, data)

            except asyncio.CancelledError:
                logger.debug("Consumer cancelled for %s on %s", plugin_name, channel_name)
                raise
            except Exception as e:
                logger.error(
                    "Failed to start consumer %s on %s: %s",
                    plugin_name,
                    channel_name,
                    type(e).__name__,
                )
            finally:
                # A cancelled consumer (toggle off, unload, shutdown) must
                # give its queue back, or every toggle leaks another dead
                # queue on the channel — the InProcessBus branch unregisters
                # in its iterator's ``finally``; this is the HookBus twin.
                if queue is not None:
                    self.hook_bus.unregister(channel_name, queue)

    async def _handle_flow(self, plugin: PwnPlugin, flow: Flow) -> AsyncGenerator[Any, None]:
        """Handle flow data - either through new on_flow() or legacy scan() method."""
        if self.autoscan is not None:
            try:
                await self.autoscan.report_flow(flow)
            except Exception:
                logger.debug("autoscan report_flow failed", exc_info=True)
        if hasattr(plugin, "on_flow"):
            async for result in plugin.on_flow(flow):
                yield result

    def _events_session_id(self) -> str | None:
        """Return the session name outgoing events should be tagged with.

        Prefers the running scan job's session (headless scans can name a
        session explicitly, and concurrent sessions must not cross), falling
        back to the manager's active session. Never a UUID: the rest of the bus
        and the WS rooms filter by session *name*.
        """
        sid = getattr(self, "_current_scan_session", None)
        if not sid:
            sm = getattr(self, "_session_manager", None)
            if sm and getattr(sm, "active_name", None):
                sid = sm.active_name
        return sid

    async def _publish_results(self, plugin: PwnPlugin, result: Any) -> None:
        """Publish plugin results to appropriate channels."""
        if result is None:
            return

        # Tag finding/triage events with session_id where known (for WS rooms)
        # Prefer the scan job's session (for headless scans with explicit session_name)
        # over the global active_name, to handle concurrent sessions correctly.
        tagged = result
        if isinstance(result, dict) and "session_id" not in result:
            sid = self._events_session_id()
            if sid:
                tagged = {**result, "session_id": sid}

        for produce_type in plugin.metadata.produces:
            channel_name = produce_type  # Default mapping
            self.hook_bus.publish(channel_name, tagged)
            if self.autoscan is not None and produce_type == "finding":
                try:
                    await self.autoscan.report_finding()
                except Exception:
                    logger.debug("autoscan report_finding failed", exc_info=True)

    # -- Explicit scanner trigger -----------------------------------------

    def _resolve_scanner_record(self, raw: str) -> PluginRecord | None:
        """Resolve a requested name against the catalog.

        Exact match first, then a case-insensitive match, then ``_`` read as
        ``-`` (and case-insensitive again). This accepts ``SQli``, ``sqli`` and
        ``command_injection`` for ``command-injection`` without loosening the
        contract to a fuzzy match.
        """
        lowered = raw.lower()
        dashed = lowered.replace("_", "-")
        for candidate in (raw, lowered, dashed):
            for record in self._catalog:
                if record.name == candidate:
                    return record
        return None

    async def trigger_flow(
        self, flow: Flow, scanners: list[str] | None
    ) -> TriggerOutcome:
        """Run ``flow`` through the requested scanners on this live loader.

        Unlike publishing on the ``flow`` channel, this bypasses the shared
        queue: each requested scanner's ``on_flow`` runs in a tracked
        background task and the call returns immediately, so the HTTP request
        is not held open by the scan. A per-plugin lock keeps it from running
        concurrently with the consumer or another explicit trigger.

        Args:
            flow: Flow to scan.
            scanners: Requested names (``None`` or empty means every enabled
                healthy scanner in the catalog). Duplicates and spelling
                variants run a plugin once.

        Returns:
            :class:`TriggerOutcome` with the launched plugin names and the
            ``{name: reason}`` map for requested plugins that were skipped
            (off or broken).

        Raises:
            UnknownScannersError: Some requested name is not in the catalog.
                Nothing is launched.
            NoRunnableScannerError: None of the requested scanners can run
                (all off or broken). Nothing is launched.
        """
        available = sorted(record.name for record in self._catalog)
        if scanners:
            resolved: list[PluginRecord] = []
            unknown: list[str] = []
            seen: set[str] = set()
            for raw in scanners:
                record = self._resolve_scanner_record(raw)
                if record is None:
                    unknown.append(raw)
                    continue
                if record.name in seen:
                    continue
                seen.add(record.name)
                resolved.append(record)
            if unknown:
                raise UnknownScannersError(unknown, available)
        else:
            resolved = list(self._catalog)

        runnable: list[PluginRecord] = []
        skipped: dict[str, str] = {}
        for record in resolved:
            name = record.name
            if record.error or record.factory is None:
                skipped[name] = (
                    f"Scanner '{name}' failed to load: "
                    f"{record.error or 'no factory available'}"
                )
                continue
            if not self.plugin_enabled(name) or name not in self._plugins:
                skipped[name] = off_reason(name)
                continue
            runnable.append(record)

        if not runnable:
            if len(skipped) == 1:
                message = next(iter(skipped.values()))
            else:
                message = "; ".join(f"{n}: {r}" for n, r in sorted(skipped.items()))
                if not message:
                    message = "No scanner available"
            raise NoRunnableScannerError(message, skipped)

        launched: list[str] = []
        for record in runnable:
            plugin = self._plugins[record.name]
            task = asyncio.create_task(self._run_trigger(plugin, flow))
            self._trigger_tasks.setdefault(record.name, set()).add(task)
            # A done callback (not ``finally`` inside the coroutine) also runs
            # when the task is cancelled before it ever starts, so tracking
            # cannot leak an entry after an immediate deactivate/unload.
            task.add_done_callback(
                lambda done, name=record.name: self._forget_trigger_task(name, done)
            )
            launched.append(record.name)
            logger.debug("Triggered scanner %s for flow %s", record.name, flow.id)
        return TriggerOutcome(scanners=launched, skipped=skipped)

    def _forget_trigger_task(self, name: str, task: asyncio.Task) -> None:
        """Drop a finished or cancelled trigger task from ``_trigger_tasks``."""
        pending = self._trigger_tasks.get(name)
        if pending is None:
            return
        pending.discard(task)
        if not pending:
            self._trigger_tasks.pop(name, None)

    async def _run_trigger(self, plugin: PwnPlugin, flow: Flow) -> None:
        """Run one explicitly triggered flow for ``plugin`` and publish results.

        The task is tracked in ``_trigger_tasks`` until it finishes (or is
        cancelled); the caller registers the done callback that removes it. A
        handler or publish failure is isolated to this trigger.
        """
        name = _plugin_name(plugin)
        async with self._flow_lock(name):
            try:
                async for result in self._handle_flow(plugin, flow):
                    if result is not None:
                        await self._publish_results(plugin, result)
            except asyncio.CancelledError:
                raise
            except Exception as e:
                logger.error(
                    "Plugin %s failed handling triggered flow: %s",
                    name,
                    type(e).__name__,
                )

    # -- Catalog -----------------------------------------------------------
    #
    # ``discover_scanners`` used to walk ``plugins/scanners/*/plugin.py`` on its
    # own; that made it a second (third, fourth...) source of truth next to the
    # hardcoded registries in the CLI and the transport layer. Discovery now
    # belongs to ``pwnproxy.plugins.core.catalog``: the loader only loads what
    # the catalog found, honouring the machine-wide activation table.

    def catalog(self) -> list[PluginRecord]:
        """Return the catalog this loader resolved (built-ins first, then installed)."""
        return list(self._catalog)

    def get_record(self, name: str) -> PluginRecord | None:
        """Return the catalog record for ``name`` (``None`` when unknown)."""
        return next((record for record in self._catalog if record.name == name), None)

    def known_names(self) -> list[str]:
        """Return every plugin name in the catalog, broken ones included."""
        return [record.name for record in self._catalog]

    def plugin_enabled(self, name: str) -> bool:
        """Return the effective state of ``name``: configured **and** able to run.

        A plugin that failed to discover/load reports ``False`` even when the
        configuration says ``true``: reporting it as enabled would promise
        scanning that is not happening.
        """
        record = self.get_record(name)
        if record is None or record.error:
            return False
        plugin = self._plugins.get(name)
        if plugin is not None and plugin.metadata is not None and plugin.metadata.disabled:
            return False
        return record_enabled(record, self._activation)

    def disabled_names(self) -> list[str]:
        """Return the names that are off, broken or not (used by one-shot scans).

        "Off" means the activation rule says no (``catalog.record_enabled``)
        or the plugin is paused at runtime (``metadata.disabled``). A plugin
        that is on but broken is **not** listed here: it is not off, and a
        one-shot scan has to report it as ``failed`` instead of dropping it
        silently. Broken and off stays listed (it is off).
        """
        disabled: list[str] = []
        for record in self._catalog:
            if not record_enabled(record, self._activation):
                disabled.append(record.name)
                continue
            plugin = self._plugins.get(record.name)
            if plugin is not None and plugin.metadata is not None and plugin.metadata.disabled:
                disabled.append(record.name)
        return disabled

    def _replace_record(self, record: PluginRecord) -> None:
        """Swap ``record`` into the catalog, keeping the catalog's order."""
        for index, current in enumerate(self._catalog):
            if current.name == record.name:
                self._catalog[index] = record
                return
        self._catalog.append(record)
        self._catalog.sort(key=lambda r: (0 if r.source == SOURCE_BUILTIN else 1, r.name))

    def _set_catalog_error(self, name: str, error: str, *, phase: str) -> None:
        """Record a runtime load failure (and its ``phase``) on the catalog entry."""
        record = self.get_record(name)
        if record is not None:
            self._replace_record(_catalog_error(record, error, phase=phase))

    async def refresh_catalog(self, scanners_path: str | None = None) -> list[PluginRecord]:
        """Rebuild the catalog and load every enabled plugin, isolating failures.

        Args:
            scanners_path: Override for the built-in scanners directory.

        Returns:
            The new catalog. A plugin that fails to import, instantiate or run
            its ``on_load()`` gets its ``error`` recorded and is left out of the
            loaded set; the rest (and the proxy) keep working.
        """
        path = scanners_path if scanners_path is not None else self._scanners_path
        self._catalog = discover_plugins(path)
        self._activation = load_activation()
        for record in self._catalog:
            if record.error:
                logger.warning(
                    "Plugin %s (%s) is unavailable: %s", record.name, record.package, record.error
                )
                continue
            if not self.plugin_enabled(record.name):
                logger.debug("Plugin %s (%s) is disabled; not loading it", record.name, record.source)
                continue
            await self._load_record(record)
        return list(self._catalog)

    async def _load_record(self, record: PluginRecord) -> bool:
        """Load one catalog record. Returns ``False`` when it could not be loaded.

        A record whose ``error`` is set is never loaded, whatever it carries: the
        factory of a plugin that failed ``on_load()`` is kept for the
        configuration API, and a broken plugin must not start running because of
        it.
        """
        if record.factory is None or record.error:
            return False
        if record.name in self._plugins:
            return True
        try:
            plugin = record.factory()
        except Exception as exc:
            self._set_catalog_error(
                record.name, f"instantiation failed ({exc})", phase=FAILURE_INSTANTIATION
            )
            logger.warning("Plugin %s (%s) could not be instantiated: %s", record.name, record.package, exc)
            return False
        try:
            await self.load_builtin(plugin, config=self.plugin_configs.get(record.name))
        except Exception as exc:
            # ``load_builtin`` registers the plugin before ``on_load``; a
            # half-loaded plugin must not stay in the loaded set.
            self._plugins.pop(record.name, None)
            with contextlib.suppress(Exception):
                await plugin.on_unload()
            self._set_catalog_error(
                record.name,
                f"on_load failed ({type(exc).__name__}: {exc})",
                phase=FAILURE_ON_LOAD,
            )
            logger.warning(
                "Plugin %s (%s) failed on_load and stays disabled: %s", record.name, record.package, exc
            )
            return False
        logger.info("Loaded plugin %s (%s)", record.name, record.source)
        return True

    async def discover_scanners(self, scanners_path: str | None = None) -> None:
        """Discover and load the scanners (kept as the historical entry point).

        Kept because ``start()``, ``pwnproxy start`` and the port guard call it;
        it is now a thin alias of :meth:`refresh_catalog` so there is exactly one
        discovery path.
        """
        await self.refresh_catalog(scanners_path)

    async def retry_load(self, name: str) -> str | None:
        """Re-discover and try to load ``name`` once.

        Returns:
            ``None`` when the plugin is loaded, otherwise the reason it could
            not be (also recorded in the catalog). No automatic retries: a
            broken package must not hammer the log or the disk.
        """
        records = discover_plugins(self._scanners_path)
        fresh = next((record for record in records if record.name == name), None)
        if fresh is None:
            return f"plugin '{name}' is no longer in the catalog"
        self._replace_record(fresh)
        if fresh.error:
            return fresh.error
        if name in self._plugins:
            return None
        loaded = await self._load_record(fresh)
        if loaded:
            return None
        record = self.get_record(name)
        return record.error if record is not None else f"plugin '{name}' could not be loaded"

    async def toggle(self, name: str) -> str:
        """Enable or disable ``name`` and persist the decision.

        The decision is written to ``[plugin.activation]`` *before* the call is
        reported as done: a failed write leaves the in-memory state untouched so
        the process never disagrees with the file.

        Args:
            name: Plugin name as published by the catalog.

        Returns:
            ``"enabled"`` or ``"disabled"``.

        Raises:
            PluginNotFoundError: the name is not in the catalog.
            PluginUnavailableError: the plugin is broken (discovery failed) or
                its ``on_load()`` failed during this call; it stays disabled.
            ActivationConfigError: the config file cannot be written.
        """
        record = self.get_record(name)
        if record is None:
            raise PluginNotFoundError(name)

        if self.plugin_enabled(name):
            set_plugin_enabled(name, False)  # may raise ActivationConfigError
            self._activation[name] = False
            self.deactivate(name)
            return "disabled"

        was_loaded = name in self._plugins
        if record.error or not was_loaded:
            error = await self.retry_load(name)
            if error:
                raise PluginUnavailableError(f"plugin '{name}' cannot run: {error}")
        try:
            set_plugin_enabled(name, True)
        except ActivationConfigError:
            if not was_loaded:
                await self.unload(name)
            raise
        self._activation[name] = True
        await self.activate(name)
        return "enabled"

    async def activate(self, name: str) -> bool:
        """Start consuming for ``name`` (idempotent: no duplicate consumer tasks).

        ``metadata.disabled`` is not enough to decide this: a plugin loaded after
        ``start()`` (the ``toggle`` path) has never had consumers, yet its
        metadata says enabled. The running consumer tasks are the truth, so this
        only creates the ones that are missing.

        Args:
            name: Loaded plugin name.

        Returns:
            ``True`` when the plugin is active afterwards, ``False`` when it is
            not loaded at all.
        """
        plugin = self._plugins.get(name)
        if plugin is None:
            logger.warning("Cannot activate unknown plugin: %s", name)
            return False
        plugin.metadata.disabled = False
        implicit_consumes = _implicit_consumes(plugin)
        all_consumes = list(plugin.metadata.consumes) + implicit_consumes
        started = False
        for consume_type in all_consumes:
            task_key = f"{name}_{consume_type}"
            if task_key in self._plugin_tasks:
                continue
            task = asyncio.create_task(self._run_consumer(plugin, consume_type, consume_type))
            self._plugin_tasks[task_key] = task
            started = True
        if started:
            logger.info("Activated plugin: %s", name)
        else:
            logger.debug("Plugin %s is already consuming", name)
        return True

    def deactivate(self, name: str) -> bool:
        """Stop consuming for ``name`` by cancelling its consumer tasks.

        The plugin stays loaded so it can be re-activated without reloading.
        """
        plugin = self._plugins.get(name)
        if plugin is None:
            logger.warning("Cannot deactivate unknown plugin: %s", name)
            return False
        if plugin.metadata.disabled:
            logger.debug("Plugin %s is already disabled", name)
            return True
        plugin.metadata.disabled = True
        for task_key in list(self._plugin_tasks.keys()):
            if task_key.startswith(f"{name}_"):
                task = self._plugin_tasks.pop(task_key)
                task.cancel()
        for task in list(self._trigger_tasks.get(name, set())):
            task.cancel()
        logger.info("Deactivated plugin: %s", name)
        return True

    def list_active(self) -> list[dict[str, Any]]:
        """Return the loaded, enabled plugins with their metadata."""
        return [self.get_plugin_info(name) for name in self.list_plugins()
                if self.get_plugin_info(name) and not self._plugins[name].metadata.disabled]

    def watchdog_stats(self) -> dict[str, Any]:
        """Return the runtime-disabled plugin names."""
        disabled = [name for name, p in self._plugins.items() if p.metadata.disabled]
        return {"disabled": disabled}

    async def start(self, name: str | None = None) -> None:
        """Start consumer tasks for plugins and wire FindingStorage to HookBus."""
        # Build the catalog (built-ins + installed entry points) and load the
        # enabled plugins. A broken plugin is recorded and skipped, never fatal.
        await self.refresh_catalog()

        # Existing plugin consumer startup
        plugins_to_start = [name] if name is not None else list(self._plugins)
        for pname in plugins_to_start:
            if pname in self._plugins:
                await self.activate(pname)
        
        # Wire FindingStorage to the "finding" channel if session manager is available
        try:
            session_manager = getattr(self, "_session_manager", None)
            if session_manager is None:
                # attempt to get from hook_bus app state if running under FastAPI
                session_manager = getattr(self.hook_bus, "app", None) and getattr(self.hook_bus.app, "state", None) and getattr(self.hook_bus.app.state, "session_manager", None)
            if session_manager:
                from pwnproxy.shared.findings.storage import FindingStorage
                sm = session_manager
                # Ensure findings table exists in current engine
                tmp = FindingStorage(sm.get_scanner_engine())
                await tmp.create_table()
                async def _consume_findings():
                    q = self.hook_bus.register("finding")
                    while True:
                        finding = await q.get()
                        if isinstance(finding, dict) and "id" in finding:
                            # Already persisted by its producer (``POST
                            # /api/v1/findings`` publishes the saved row and
                            # announces it on ``finding.stored`` itself);
                            # saving it again would duplicate the finding. A
                            # dict *without* ``id`` is a raw finding from a
                            # plugin and is still stored.
                            continue
                        try:
                            storage = FindingStorage(sm.get_scanner_engine())
                            result = await storage.save_or_merge(finding)
                            if result.outcome == "merged":
                                # An equal-or-weaker repeat of a finding the UI
                                # already has: counters moved, nothing new to
                                # announce (repeats must not flood the stream).
                                continue
                            row = await storage.get(result.id)
                        except Exception as e:
                            # No row, no event: the UI must never show a finding
                            # that is not in the session database.
                            logger.error("Failed to save finding: %s", e)
                            continue
                        if row is None:
                            logger.warning(
                                "Saved finding %s could not be re-read; no live event emitted",
                                result.id,
                            )
                            continue
                        publish_stored_finding(
                            self.hook_bus, row, self._events_session_id(),
                            updated=result.outcome == "upgraded",
                        )
                asyncio.create_task(_consume_findings())
        except Exception as e:
            logger.error("Failed to wire FindingStorage: %s", e)




    async def unload(self, name: str) -> None:
        """Unload a plugin and stop its consumer tasks."""
        plugin = self._plugins.get(name)
        if plugin is None:
            return
        
        # Cancel consumer tasks
        for task_key in list(self._plugin_tasks.keys()):
            if task_key.startswith(f"{name}_"):
                task = self._plugin_tasks.pop(task_key)
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task

        # Cancel explicit trigger tasks before on_unload so the plugin is not
        # mid-scan when it tears down.
        triggered = list(self._trigger_tasks.pop(name, set()))
        for task in triggered:
            task.cancel()
        for task in triggered:
            with contextlib.suppress(asyncio.CancelledError):
                await task
        self._flow_locks.pop(name, None)

        # Call plugin unload hook
        try:
            await plugin.on_unload()
        except Exception as e:
            logger.error("Error during plugin unload %s: %s", name, e)
        
        del self._plugins[name]
        logger.info("Unloaded plugin: %s", name)

    def get_plugin(self, name: str) -> PwnPlugin | None:
        """Get a loaded plugin by name."""
        return self._plugins.get(name)

    def list_plugins(self) -> list[str]:
        """List all loaded plugin names."""
        return list(self._plugins.keys())

    def get_plugin_info(self, name: str) -> dict[str, Any] | None:
        """Get information about a loaded plugin."""
        plugin = self._plugins.get(name)
        if plugin is None:
            return None
            
        return {
            "name": plugin.metadata.name,
            "version": plugin.metadata.version,
            "author": plugin.metadata.author,
            "category": plugin.metadata.category,
            "description": plugin.metadata.description,
            "disabled": plugin.metadata.disabled,
            "consumes": plugin.metadata.consumes,
            "produces": plugin.metadata.produces,
            "capabilities": plugin.metadata.capabilities,
            "parameters": plugin.metadata.parameters,
            "examples": plugin.metadata.examples,
            "storage": str(plugin.metadata.storage) if plugin.metadata.storage else None,
        }

    async def shutdown(self) -> None:
        """Shut down all consumer tasks and unload all plugins."""
        for name in list(self._plugins.keys()):
            await self.unload(name)

    def collect_coverage(self) -> dict[str, dict]:
        """Read + reset every loaded scanner's per-scan coverage.

        Calls ``take_coverage()`` on each loaded :class:`ScannerPlugin` (the
        read resets their accumulators, so one call per scan) and keeps only
        the scanners that reported something. Then consumes the skip registry
        (:meth:`record_plugin_skip`): each recorded skip becomes a
        ``status="skipped"`` entry with its reason. Finally consumes the
        glass-box failure registry (:meth:`record_plugin_failure`): each
        recorded failure becomes a ``status="failed"`` entry — upgrading the
        scanner's own report when it also produced coverage, or standing in for
        a scanner that never reported at all (it failed before it could run).
        A name with both a failure and a skip is reported as ``failed``.

        Returns:
            ``{plugin_name: ScanCoverage.to_dict()}`` — points counted in
            words, never internal keys. A plugin whose coverage read fails is
            logged and skipped; it must not break the scan result.
        """
        collected: dict[str, dict] = {}
        for plugin in self._plugins.values():
            if not isinstance(plugin, ScannerPlugin):
                continue
            take = getattr(plugin, "take_coverage", None)
            if not callable(take):
                continue
            try:
                coverage = take()
            except Exception as e:  # a broken reporter must not break the scan
                logger.error("Coverage error for %s: %s", getattr(plugin.metadata, "name", "?"), e)
                continue
            if coverage:
                collected[getattr(plugin.metadata, "name", "?")] = coverage

        # Requested-but-off scanners: read + clear so the next scan starts clean.
        skips = dict(self._plugin_skips)
        self._plugin_skips.clear()
        for name, reason in skips.items():
            if name in collected:
                collected[name]["status"] = "skipped"
                collected[name]["skip_reason"] = reason
                collected[name]["error"] = None
            else:
                collected[name] = ScanCoverage(scanner=name, status="skipped", skip_reason=reason).to_dict()

        # Glass-box failures: read + clear so the next scan starts clean.
        failures = dict(self._plugin_failures)
        self._plugin_failures.clear()
        for name, err in failures.items():
            if name in collected:
                collected[name]["status"] = "failed"
                collected[name]["skip_reason"] = None
                collected[name]["error"] = err
            else:
                collected[name] = ScanCoverage(scanner=name, status="failed", error=err).to_dict()
        return collected


# Backward compatibility - keep the old PluginLoader interface for existing code
class PluginLoader(UniversalPluginLoader):
    """Backward compatibility wrapper for UniversalPluginLoader."""
    
    def __init__(self, hook_bus=None, bus=None):
        if hook_bus is None:
            from pwnproxy.shared.hooks import HookBus
            hook_bus = HookBus()
        super().__init__(hook_bus, bus=bus)
    
    def get_scanner(self, name: str) -> PwnPlugin | None:
        """Get a scanner plugin (backward compatibility)."""
        return self.get_plugin(name)
    
    def get_all_scanners(self) -> dict[str, PwnPlugin]:
        """Get all scanner plugins (backward compatibility)."""
        return {name: plugin for name, plugin in self._plugins.items() if hasattr(plugin, 'on_flow')}
    
    async def run_scan(self, flow: Flow) -> list[Finding]:
        """Run a scan across loaded scanner plugins.

        Depth and evasion are load-time properties baked into the chain. A
        scanner that raises is isolated: the error is logged, recorded in the
        failure registry (surfaced as ``status="failed"`` coverage) and the
        remaining scanners still run.

        Each plugin runs under its per-plugin flow lock — the same lock the
        live consumer and ``trigger_flow`` take — so a one-shot scan never
        executes a plugin's ``on_flow`` concurrently with live traffic, an
        explicit trigger, or another scan. Different plugins hold different
        locks and never block each other.
        """
        results: list[Finding] = []
        for plugin in self._plugins.values():
            if isinstance(plugin, ScannerPlugin):
                name = _plugin_name(plugin)
                async with self._flow_lock(name):
                    try:
                        if hasattr(plugin, "on_flow"):
                            async for finding in plugin.on_flow(flow):
                                if finding:
                                    results.append(finding)
                    except Exception as e:
                        logger.error("Scan error for %s: %s", name, e)
                        self.record_plugin_failure(
                            name,
                            f"Scanner failed during execution ({type(e).__name__})",
                        )
        return results
