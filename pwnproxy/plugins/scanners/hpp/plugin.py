"""The ``hpp`` plugin the core discovers.

A built-in scanner, **disabled by default**: the operator enables it once in Settings
and the core lists it in ``GET /api/v1/plugins``. Lifecycle:

* ``on_load`` resolves the settings in force (stored file > scan configuration >
  documented defaults), validates them and builds the detector. A stored value that
  broke the rule leaves the plugin in ``error`` in the catalog with the reason shown,
  and it stays configurable;
* the settings are published here (``config_schema``), ``config_read`` reports the
  values in force and ``config_write`` persists a partial write and hands it to the
  **live** detector, so the next flow uses it with no reload - including while the
  plugin is disabled, because the store writes the file either way;
* ``on_flow`` hands the flow to the detector and ``yield`` s the findings, which is the
  whole integration: the core stores them, emits the live event and runs its triage.
  The method **never raises** - one unusable flow must not take the proxy down - and a
  flow that raised is reported as the scan's ``failed`` with the error *type* only;
* the plugin owns the detector's memory of the probes already tried, so a settings
  write keeps it and a reload drops it;
* ``on_unload`` closes the core client. Nothing else is written: this scanner keeps no
  state of its own beyond its settings file.
"""

from __future__ import annotations

import contextlib
import logging
from collections.abc import AsyncGenerator
from typing import Any

from pwnproxy.plugins.core import settings_store
from pwnproxy.plugins.core.base import Finding, PluginMetadata, ScannerPlugin
from pwnproxy.plugins.core.config_schema import FieldSpec, PluginConfigSchema
from pwnproxy.plugins.scanners.hpp import CAPABILITIES, PLUGIN_NAME, TECHNIQUES
from pwnproxy.plugins.scanners.hpp.detector import HppDetector
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.pollution.config import (
    DEFAULT_MAX_REQUESTS_PER_FLOW,
    MAX_REQUESTS_CEILING,
    PollutionConfig,
)
from pwnproxy.shared.scan.probe_memory import ProbeMemory
from pwnproxy.shared.scan.replayers.pollution import PollutionReplayer
from pwnproxy.shared.scan.run_depth import DEFAULT_DEPTH, DEPTHS, is_manual_scan

logger = logging.getLogger(__name__)

#: The settings this scanner publishes. The numbers are the run-configuration
#: constants, so the schema and the validator cannot disagree.
SETTINGS: tuple[FieldSpec, ...] = (
    FieldSpec(
        key="depth",
        type="enum",
        choices=DEPTHS,
        default=DEFAULT_DEPTH,
        help=(
            "'standard' confirms each differential with a second round; 'fast' does "
            "not; 'deep' runs as 'standard'."
        ),
    ),
    FieldSpec(
        key="max_requests_per_flow",
        type="integer",
        minimum=1,
        maximum=MAX_REQUESTS_CEILING,
        default=DEFAULT_MAX_REQUESTS_PER_FLOW,
        help="Replays allowed for one flow, controls and confirmation rounds included.",
    ),
)


class HppPlugin(ScannerPlugin):
    """HTTP parameter pollution, as a differential observation.

    Attributes:
        metadata: What the core publishes in the catalog and in Settings.
        detector: The detector of this session (``None`` until ``on_load``).
    """

    metadata = PluginMetadata(
        name=PLUGIN_NAME,
        version="0.2.0",
        author="pwnproxy",
        description=(
            "HTTP parameter pollution: sends one query or form parameter twice with a "
            "marker value and reports when the server resolves the duplicate "
            "deterministically."
        ),
        consumes=["flow"],
        produces=["finding"],
        capabilities=list(CAPABILITIES),
        enabled_by_default=False,
    )
    techniques = list(TECHNIQUES)

    def __init__(self, metadata=None, context=None) -> None:
        """Create the plugin; nothing is read, verified or written here."""
        super().__init__(metadata, context)
        self._replayer: PollutionReplayer | None = None
        self._detector: HppDetector | None = None
        self._probes = ProbeMemory()
        self._current: PollutionConfig | None = None

    @property
    def detector(self) -> HppDetector | None:
        """The detector of this session (``None`` until ``on_load``)."""
        return self._detector

    @property
    def probes(self) -> ProbeMemory:
        """The probes already tried: created by ``on_load``, kept across settings writes.

        Emptied by a reload and **not** by a ``config_write``: changing ``depth`` does
        not change which endpoints were already probed.
        """
        return self._probes

    def config_schema(self) -> PluginConfigSchema:
        """Return the run settings this scanner publishes.

        Called by the core's configuration routes on an instance built by the catalog
        factory - not loaded, no ``PluginContext`` - so it only returns the
        declaration; a scanner publishes no collection and no action.
        """
        return PluginConfigSchema(plugin=PLUGIN_NAME, settings=SETTINGS)

    def config_read(self) -> dict[str, Any]:
        """Return the settings in force: exactly what the next flow will use."""
        return _settings_of(self._in_force())

    def config_write(self, values: dict[str, Any]) -> None:
        """Persist a partial settings write and apply it to the live detector.

        The plugin instance is not reloaded: the write becomes a new
        :class:`~pwnproxy.shared.scan.pollution.config.PollutionConfig` that the
        detector built by ``on_load`` is replaced with, so the next flow obeys the new
        values. Works while the plugin is disabled too - the file is what the next
        load reads - and works over a **broken stored file**: the write repairs the
        invalid stored keys (``settings_store.repair``, with a warning) and keeps the
        valid ones, so the operator can fix the file from the application. The read
        path and the load path keep showing the error; a value the *client* writes
        that is invalid still rejects the whole write and nothing is persisted.

        Raises:
            PluginValidationError: A setting the client wrote is not valid - the
                message names it and nothing is written; or the file could not be
                written, because the operator has to know the change did not stick.
        """
        base = settings_store.repair(SETTINGS, self._write_base())
        if base["max_requests_per_flow"] > MAX_REQUESTS_CEILING:
            # A manual hunt scan lifted the ceiling above the published range
            # (the schema publishes 1..20); the stored file stays inside it.
            base["max_requests_per_flow"] = DEFAULT_MAX_REQUESTS_PER_FLOW
        saved = settings_store.write(PLUGIN_NAME, SETTINGS, values, base=base)
        self._current = PollutionConfig.from_plugin_config(saved)
        self._use()

    def _write_base(self) -> dict[str, Any]:
        """The settings a write starts from, and one that never raises.

        When loaded, the live configuration; otherwise the values the store and the
        scan configuration resolve to - which may include a stored value the load
        path refuses. ``config_write`` repairs those instead of failing here; the
        read path (``_in_force``) keeps showing the error.
        """
        if self._current is not None:
            return _settings_of(self._current)
        return settings_store.resolve(
            SETTINGS,
            context_config=self._config_values(),
            stored=settings_store.read(PLUGIN_NAME, SETTINGS),
        )

    async def on_load(self) -> None:
        """Resolve the settings in force, validate them and build the detector.

        Raises:
            ValueError: A stored or configured value is invalid. The core shows it as
                this plugin's ``error`` in ``GET /api/v1/plugins`` and the toggle
                answers ``409`` instead of pretending it runs; the plugin stays
                configurable because the catalog keeps its factory.
        """
        config: Any = self.context.config if self.context is not None else {}
        manual = is_manual_scan(config)
        stored = settings_store.read(PLUGIN_NAME, SETTINGS)
        values = settings_store.resolve(
            SETTINGS, context_config=config, stored=stored, manual=manual
        )
        try:
            run_config = PollutionConfig.from_plugin_config(values, allow_hunt=manual)
        except ValueError as exc:
            logger.info("%s refused to start: %s", PLUGIN_NAME, exc)
            raise
        self._replayer = PollutionReplayer()
        self._probes = ProbeMemory()  # a reload probes every endpoint again
        self._detector = HppDetector(self._replayer, config=run_config, probes=self._probes)
        self._current = run_config
        logger.info(
            "%s ready (depth %s, %d replay(s) per flow)",
            PLUGIN_NAME,
            run_config.depth,
            run_config.max_requests_per_flow,
        )

    async def on_flow(self, flow: Flow) -> AsyncGenerator[Finding, None]:
        """Test the parameters of one captured flow and yield its differentials.

        A flow with nothing testable is reported as ``skipped`` with the reason in
        words (glass-box coverage) instead of passing silently; a flow that runs is
        reported with the replays it sent and whether the flow's budget cut it; a flow
        that raised is reported as ``failed`` with the error **type** only - never the
        message, which can carry request data.

        Args:
            flow: Flow the core delivered to the plugin.

        Yields:
            One ``Finding`` per parameter whose differential was observed twice.
        """
        detector = self._detector
        if detector is None:
            logger.debug("%s received a flow while not loaded; ignoring it", PLUGIN_NAME)
            return
        reason = detector.skip_reason(flow)
        if reason is not None:
            self._record_skip(reason)
            return
        try:
            async for finding in detector.scan(flow):
                yield finding
        except Exception as exc:  # plugin boundary: one bad flow must not kill the proxy
            logger.exception(
                "%s failed to evaluate flow %s", PLUGIN_NAME, getattr(flow, "id", "?")
            )
            self.coverage_accumulator.add_failure(type(exc).__name__)
        else:
            self._record_ran(capped=detector.capped)

    async def on_unload(self) -> None:
        """Close the core client; the detector holds no other resource."""
        await self._discard()

    async def _discard(self) -> None:
        """Drop the detector and close the core client (after unload or a failed start)."""
        replayer, self._replayer = self._replayer, None
        self._detector = None
        self._current = None
        if replayer is not None:
            with contextlib.suppress(Exception):  # the loop may already be gone at shutdown
                await replayer.close()

    def _in_force(self) -> PollutionConfig:
        """The configuration in force right now, for reads and as a write's base.

        When loaded, the detector's own configuration; otherwise the one the store
        and the scan configuration resolve to. A hand-edited file that broke the
        rule raises ``ValueError`` here too: the reader has to see the same words
        the load path shows.
        """
        if self._current is not None:
            return self._current
        values = settings_store.resolve(
            SETTINGS,
            context_config=self._config_values(),
            stored=settings_store.read(PLUGIN_NAME, SETTINGS),
        )
        return PollutionConfig.from_plugin_config(values)

    def _use(self) -> None:
        """Install the configuration in force on the loaded scanner.

        Same instance, same replayer, same probe memory: only the detector is
        replaced, so a settings write keeps what was already probed.
        """
        replayer = self._replayer
        if replayer is not None and self._current is not None:
            self._detector = HppDetector(replayer, config=self._current, probes=self._probes)

    def _config_values(self) -> Any:
        """``PluginContext.config`` of this instance (``{}`` when there is no context)."""
        return self.context.config if self.context is not None else {}


def _settings_of(config: PollutionConfig) -> dict[str, Any]:
    """Return the flat settings payload of ``config`` (the shape every channel reads)."""
    return {
        "depth": config.depth,
        "max_requests_per_flow": config.max_requests_per_flow,
    }
