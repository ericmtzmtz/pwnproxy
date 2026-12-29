"""The plugin contract: metadata, context, optional hooks and the configuration API.

Everything here is *duck-typed* on purpose: a plugin implements the methods it
needs and the core asks for them with ``getattr``. There is no ABC to inherit
(adding one would break the eleven plugins in the tree and every installed one),
so this docstring is the contract.

Hooks the core calls when it has loaded the plugin
--------------------------------------------------

``on_load()`` / ``on_unload()`` (inherited no-ops) and the channel hooks that the
metadata declares (``on_flow``, ``on_finding``, ``on_surface``, ``on_evidence``).

Configuration and actions (all optional, sync or ``async``)
-----------------------------------------------------------

A plugin publishes its configuration by implementing the first of these; the core
turns the schema into the ``/api/v1/plugins/{name}/…`` routes and never stores a
value. A plugin that implements none of them behaves exactly as before.

================================================  ==========================================
Method                                            Called by
================================================  ==========================================
``config_schema() -> PluginConfigSchema``          ``GET …/schema``
``config_read() -> dict[str, Any]``                ``GET …/settings``
``config_write(values: dict[str, Any]) -> None``   ``PATCH …/settings``
``collection_list(name: str) -> list[dict]``       ``GET …/collections/{c}``
``collection_create(name, values) -> dict``        ``POST …/collections/{c}``
``collection_update(name, item_id, values)``       ``PATCH …/collections/{c}/{id}``
``collection_delete(name, item_id) -> None``       ``DELETE …/collections/{c}/{id}``
``run_action(name, parameters) -> Any``            ``POST …/actions/{a}``
================================================  ==========================================

Rules for an author:

* A result is a **flat mapping** of *field key → value*; a collection item also
  carries its ``id`` (the identifier used to edit and delete it). Everything the
  schema does not declare is ignored by the server.
* ``config_read`` reports a secret as ``{"<key>__set": True}`` — the value itself
  is discarded by the server, so returning it publishes nothing but tells the
  server that the plugin is not keeping its half of the contract.
* ``config_write`` and ``collection_*`` are the **only seam**: persist and apply
  the change to the live state there. The core does **not** reload the plugin
  after a write (a reload would replay buffered events and restart consumer
  tasks), so there is no ``on_config_changed`` hook either.
* Reject a business rule with :class:`PluginValidationError` (``422`` with your
  message) and a vanished item with :class:`PluginItemNotFound` (``404``). Any
  other exception becomes the fixed ``500`` body and the trace goes to the log.
* Build the object in ``__init__`` without side effects (no network, no store, no
  tasks): the core may instantiate a plugin that is **not** loaded to read or
  write its configuration, and ``on_load()`` is never called on that instance.
  Open the store in ``on_load()``.
* **An action never returns a secret** in ``result``: the core has no schema of a
  result, so it cannot redact it. A parameter can never be declared ``secret``
  either (a long action persists its parameters in the task store).
"""

from __future__ import annotations

import builtins
import logging
from collections.abc import AsyncGenerator, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any

from pwnproxy.plugins.core.chain_support import reflect_chain_failures
from pwnproxy.plugins.core.config_schema import (  # noqa: F401  (configuration contract, re-exported for plugins)
    SCHEMA_VERSION,
    ActionSpec,
    CollectionSpec,
    FieldSpec,
    InvalidPluginSchema,
    PluginConfigSchema,
    PluginItemNotFound,
    PluginValidationError,
    SchemaViolation,
)
from pwnproxy.plugins.core.contracts import FlowConsumer
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.coverage import CoverageAccumulator
from pwnproxy.shared.scan.finding import Finding  # noqa: F401  (re-exported for plugins)

# Expose datetime in builtins for test modules that reference it without import
builtins.datetime = datetime

logger = logging.getLogger(__name__)

if TYPE_CHECKING:  # annotation only; avoids the import at module load
    from pwnproxy.plugins.core.wire_bridge import PluginWireClient


def _take_replayer_requests(replayer: Any) -> int:
    """Read + reset a replayer's request counter, defensively.

    Only a real ``int`` at or above zero counts: stubs and ``MagicMock``
    replayers (whose ``take_requests_sent()`` returns a mock, never an int)
    contribute ``0`` instead of crashing the coverage report.

    Args:
        replayer: The plugin's replayer (``None`` when not loaded yet).

    Returns:
        Requests sent since the last read, or ``0`` for anything unusable.
    """
    take = getattr(replayer, "take_requests_sent", None)
    if not callable(take):
        return 0
    val = take()
    return val if type(val) is int and val >= 0 else 0


def _take_replayer_failures(replayer: Any) -> tuple[int, str | None]:
    """Read + reset a replayer's failed-request counter and last error type.

    Defensive like :func:`_take_replayer_requests`: replayers that predate
    the failure counter (external plugins, stubs, ``MagicMock``) contribute
    ``(0, None)``. Only a real ``int`` at or above zero and a non-empty
    ``str`` are accepted.

    Args:
        replayer: The plugin's replayer (``None`` when not loaded yet).

    Returns:
        ``(requests_failed, last_failure_type)`` since the last read.
    """
    failed = 0
    take_failed = getattr(replayer, "take_requests_failed", None)
    if callable(take_failed):
        val = take_failed()
        if type(val) is int and val >= 0:
            failed = val
    error_type: str | None = None
    take_type = getattr(replayer, "take_last_failure_type", None)
    if callable(take_type):
        val = take_type()
        if isinstance(val, str) and val:
            error_type = val
    return failed, error_type


def _take_replayer_answered(replayer: Any) -> int | None:
    """Read + reset a replayer's answered-request counter, defensively.

    Returns ``None`` when the replayer does not report answered requests
    (``None``, external plugins, ``MagicMock``), so the accumulator can fall
    back to ``requests_sent - requests_failed`` for that flow.
    """
    take = getattr(replayer, "take_requests_answered", None)
    if not callable(take):
        return None
    val = take()
    return val if type(val) is int and val >= 0 else None


@dataclass
class PluginMetadata:
    name: str
    version: str
    author: str = ""
    category: str = ""
    description: str = ""
    disabled: bool = False
    parameters: dict = field(default_factory=dict)
    capabilities: list[str] = field(default_factory=list)
    examples: list[dict] = field(default_factory=list)
    consumes: list[str] = field(default_factory=list)
    produces: list[str] = field(default_factory=list)
    storage: type | None = None
    #: Whether a **built-in** plugin runs when ``[plugin.activation]`` says
    #: nothing about it. An installed package is never on by default, whatever
    #: this field says. Only the catalog reads it (``catalog.enabled_by_default``).
    enabled_by_default: bool = True


@dataclass
class PluginContext:
    config: dict = field(default_factory=dict)
    hook_bus: Any = None
    #: Read-only session window (:class:`~pwnproxy.plugins.core.session_reader.SessionReader`)
    #: wired by the loader when a session manager is available; ``None`` otherwise.
    session_reader: Any = None
    #: Raw-wire client (``pwnproxy.shared.wire`` facade) with the active session's
    #: scope gate and a per-plugin rate limit
    #: (:class:`~pwnproxy.plugins.core.wire_bridge.PluginWireClient`); ``None``
    #: when the loader has no session manager to wire it from.
    wire_client: PluginWireClient | None = None

    def update(self, **overrides) -> None:
        self.config = {**self.config, **overrides}


class PwnPlugin:
    metadata: PluginMetadata | None = None
    context: PluginContext | None = None

    def __init__(self, metadata: PluginMetadata | None = None, context: PluginContext | None = None):
        import copy
        if metadata is not None:
            self.metadata = metadata
        elif getattr(self.__class__, "metadata", None) is not None and isinstance(self.__class__.metadata, PluginMetadata):
            # Preserve class-level PluginMetadata instead of shadowing with None.
            # Copy so per-instance mutation (disabled) does not affect the class.
            self.metadata = copy.copy(self.__class__.metadata)
        else:
            self.metadata = metadata
        if context is not None:
            self.context = context
        elif getattr(self.__class__, "context", None) is not None:
            self.context = copy.copy(self.__class__.context)
        else:
            self.context = context

    async def on_load(self) -> None:
        pass

    async def on_unload(self) -> None:
        pass

    def emit_finding(self, finding: Finding) -> bool:
        """Publish ``finding`` on the standard ``finding`` channel.

        Lets an on-demand action (e.g. ``run_action``) persist a finding
        through the loader's storage consumer (``_consume_findings``) without
        touching ``scanner_results.db`` or any other store directly.

        Returns:
            ``True`` when the finding was published, ``False`` when the plugin
            has no context or the context has no hook bus (nothing published).
        """
        context = self.context
        hook_bus = getattr(context, "hook_bus", None) if context is not None else None
        if hook_bus is None:
            return False
        hook_bus.publish("finding", finding)
        return True


class ScannerPlugin(PwnPlugin, FlowConsumer):
    """Scanner contract plus the per-scan coverage reporting channel.

    Coverage bookkeeping lives here so every scanner reports the same shape
    (``ScanCoverage.to_dict()`` in words, never internal keys) and the loader
    can read + reset it with :meth:`collect_coverage`. See
    ``openspec/changes/scan-coverage-channel``.
    """

    category: str = "scanner"
    consumes: list[str] = ["flow"]
    produces: list[str] = ["finding"]

    async def on_flow(self, flow: Flow) -> AsyncGenerator[Finding, None]:
        raise NotImplementedError
        yield  # Make this a generator (never reached but required for type)

    @property
    def coverage_accumulator(self) -> CoverageAccumulator:
        """Lazy per-scan coverage accumulator (created on first use).

        Scanner plugins are long-lived singletons; the accumulator survives
        between flows of one scan and is emptied by :meth:`take_coverage`.
        """
        accumulator = getattr(self, "_coverage_accumulator", None)
        if accumulator is None:
            name = self.metadata.name if self.metadata else self.__class__.__name__
            accumulator = CoverageAccumulator(name)
            self._coverage_accumulator = accumulator
        return accumulator

    def _accumulate_envelope_coverage(self, points: list) -> None:
        """Record the truncation state left behind by ``scan_flow``.

        For the point-oriented scanners (xss, ssrf, sqli, command-injection):
        reads ``self._scanner``'s ``FlowBudgetMixin`` state after the flow's
        envelope closed — ``_last_truncated_points`` (the cut/skipped point
        keys) and ``_last_flow_budget.truncated`` (the hard envelope cut at
        least once → ``capped``). Missing/mock attributes count as nothing
        truncated; the points themselves always count. The replayer's request
        counter is read + reset here too (glass-box ``requests_sent``).
        """
        scanner = getattr(self, "_scanner", None)
        truncated_keys = getattr(scanner, "_last_truncated_points", None)
        if not isinstance(truncated_keys, (set, frozenset, list, tuple)):
            truncated_keys = ()
        budget = getattr(scanner, "_last_flow_budget", None)
        capped = getattr(budget, "truncated", False) is True
        replayer = getattr(self, "_replayer", None)
        reqs = _take_replayer_requests(replayer)
        failed, failure_type = _take_replayer_failures(replayer)
        answered = _take_replayer_answered(replayer)
        self.coverage_accumulator.add_flow(
            len(points), truncated_keys, capped=capped, requests_sent=reqs,
            requests_failed=failed, requests_answered=answered,
            last_failure_type=failure_type,
        )
        # Glass-box truth: stages that raised during the flow are reported
        # (failed when every stage failed, ran + error when some completed).
        reflect_chain_failures(
            self.coverage_accumulator,
            getattr(scanner, "_last_stage_failures", None),
            getattr(scanner, "_last_stages_completed", 0),
        )

    def _accumulate_chain_coverage(self, points: list) -> None:
        """Record ``self._scanner.chain``'s truncation state after a whole-flow run.

        For lfi/xxe, whose chain is built once and reset at the start of every
        ``run``: ``chain.truncated_points`` holds the cut point keys. These
        scanners have no flow envelope, so ``capped`` stays False. The
        replayer's request counter is read + reset here too.
        """
        scanner = getattr(self, "_scanner", None)
        chain = getattr(scanner, "chain", None)
        truncated_keys = getattr(chain, "truncated_points", None)
        if not isinstance(truncated_keys, (set, frozenset, list, tuple)):
            truncated_keys = ()
        replayer = getattr(self, "_replayer", None)
        reqs = _take_replayer_requests(replayer)
        failed, failure_type = _take_replayer_failures(replayer)
        answered = _take_replayer_answered(replayer)
        self.coverage_accumulator.add_flow(
            len(points), truncated_keys, capped=False, requests_sent=reqs,
            requests_failed=failed, requests_answered=answered,
            last_failure_type=failure_type,
        )
        # Glass-box truth from the whole-flow chain (lfi/xxe): same rule as
        # the envelope family — failed when every stage failed, ran + error
        # when at least one stage completed.
        reflect_chain_failures(
            self.coverage_accumulator,
            getattr(chain, "stage_failures", None),
            getattr(chain, "stages_executed", 0),
        )

    def _record_skip(self, reason: str) -> None:
        """Mark the scan as skipped for this flow: nothing was injectable.

        Consumes the replayer's request counter first (a skip should not
        carry requests from earlier work into the next scan's report) and
        records ``reason`` as the scanner's ``skip_reason``.
        """
        replayer = getattr(self, "_replayer", None)
        _take_replayer_requests(replayer)
        _take_replayer_failures(replayer)
        _take_replayer_answered(replayer)
        self.coverage_accumulator.add_skip(reason)

    def _record_ran(
        self,
        *,
        points_total: int = 0,
        capped: bool = False,
        truncated_keys: Iterable[Any] = (),
    ) -> None:
        """Mark the scanner as ran even with zero points (flow-level scanners).

        Flow-level scanners (``cors``, ``authorization-matrix``, ...) have no
        injection points to count but did run; this reports them as ``"ran"``
        with whatever they sent, instead of vanishing from the coverage.
        """
        replayer = getattr(self, "_replayer", None)
        reqs = _take_replayer_requests(replayer)
        failed, failure_type = _take_replayer_failures(replayer)
        answered = _take_replayer_answered(replayer)
        self.coverage_accumulator.add_ran(
            points_total=points_total,
            requests_sent=reqs,
            requests_failed=failed,
            requests_answered=answered,
            last_failure_type=failure_type,
            capped=capped,
            truncated_keys=truncated_keys,
        )

    def take_coverage(self) -> dict | None:
        """Return this scanner's aggregated coverage and reset the accumulator.

        Returns:
            The ``ScanCoverage.to_dict()`` accumulated since the last call, or
            ``None`` when no injection point was tested (the scanner did not
            run, or the flows had nothing injectable).
        """
        return self.coverage_accumulator.take()


class HookPlugin(PwnPlugin):
    category: str = "hook"
    
    async def on_request(self, flow: Flow) -> Flow | None:
        return flow

    async def on_response(self, flow: Flow) -> Flow | None:
        return flow


# Import new types (after the class defs to avoid an import cycle)
from pwnproxy.plugins.core.types import Evidence, Surface  # noqa: E402


class CrawlerPlugin(PwnPlugin):
    category: str = "crawler"
    consumes: list[str] = ["surface"]
    produces: list[str] = ["surface"]

    async def on_surface(self, surface: Surface) -> Surface | None:
        return surface


class ExploiterPlugin(PwnPlugin):
    category: str = "exploiter"
    consumes: list[str] = ["evidence"]
    produces: list[str] = ["finding"]

    async def on_evidence(self, evidence: Evidence) -> Finding | None:
        return None
    category: str = "hook"

    async def on_request(self, flow: Flow) -> Flow | None:
        return flow

    async def on_response(self, flow: Flow) -> Flow | None:
        return flow
