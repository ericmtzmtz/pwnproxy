"""The plugin the core discovers: ``authorization-matrix``.

A built-in scanner, **disabled by default**: the operator enables it once in Settings
and the core lists it in ``GET /api/v1/plugins``. All configuration is read from
``PluginContext.config`` inside ``on_load`` - the plugin receives nothing through
``on_flow`` besides the flow.

Lifecycle:

* ``on_load`` resolves the settings in force and opens the identity store, then builds
  the session's replayer and matrix runner. A failure raises a plain ``ValueError``:
  the loader marks the plugin ``failed`` with the reason and the proxy keeps running;
* ``on_flow`` evaluates one flow and ``yield`` s the findings it confirms, which is
  the whole integration: the core stores them, emits the live event and runs its
  triage. A flow the matrix will not replay (halted, idle, unknown origin, static
  resource, no usable baseline, already replayed, no attacker) is reported as
  ``skipped`` with the reason in words (glass-box coverage); a flow that runs is
  reported with the replays it sent. The method **never raises**: a flow the product
  cannot use is counted and skipped, because taking the proxy down over one flow would
  be a worse bug than any missed finding;
* ``on_unload`` logs the session summary, closes the core client and the identity
  store.
"""

from __future__ import annotations

import contextlib
import logging
from collections.abc import AsyncGenerator
from typing import Any

from pwnproxy.plugins.core.base import (
    Finding,
    PluginConfigSchema,
    PluginMetadata,
    ScannerPlugin,
)
from pwnproxy.plugins.core.config_schema import PluginValidationError
from pwnproxy.plugins.scanners.authorization_matrix import (
    PLUGIN_NAME,
    PLUGIN_VERSION,
    messages_matrix,
    messages_stateful,
    stateful_ghost_fields,
    stateful_shadow_routes,
)
from pwnproxy.plugins.scanners.authorization_matrix.config import PLUGIN_SCHEMA
from pwnproxy.plugins.scanners.authorization_matrix.identities.store import IdentityStore
from pwnproxy.plugins.scanners.authorization_matrix.plugin_config import PluginConfiguration
from pwnproxy.plugins.scanners.authorization_matrix.replay.identity_replayer import IdentityReplayer
from pwnproxy.plugins.scanners.authorization_matrix.runner import MatrixRunner
from pwnproxy.plugins.scanners.authorization_matrix.session import MatrixSession, MatrixSettings
from pwnproxy.shared.models import Flow

logger = logging.getLogger(__name__)

#: The two stateful actions (shadow routes / ghost fields): coroutines over the
#: live session, dispatched by ``run_action`` before the synchronous
#: identity-management actions of ``plugin_config.PluginConfiguration``. Not
#: imported from ``config``/``config_stateful``: this is a dispatch-only set
#: of names, not the schema declaration.
_STATEFUL_ACTION_NAMES = frozenset({"probe_shadow_routes", "probe_ghost_fields"})


class AuthorizationMatrixPlugin(ScannerPlugin):
    """Cross-identity authorization matrix (BOLA/BFLA).

    Attributes:
        metadata: What the core publishes in the catalog and in Settings.
        session: Local state opened by :meth:`on_load` (``None`` until loaded).
    """

    metadata = PluginMetadata(
        name=PLUGIN_NAME,
        version=PLUGIN_VERSION,
        author="pwnproxy",
        category="scanner",
        description=(
            "Cross-identity authorization matrix (BOLA/BFLA): replays captured flows "
            "with other test identities and reports confirmed leaks."
        ),
        consumes=["flow"],
        produces=["finding"],
        capabilities=["bola", "bfla"],
        enabled_by_default=False,
    )

    def __init__(self, metadata=None, context=None) -> None:
        """Create the plugin; nothing is read or opened here."""
        super().__init__(metadata, context)
        self._session: MatrixSession | None = None
        self._runner: MatrixRunner | None = None

    @property
    def session(self) -> MatrixSession | None:
        """The open session, or ``None`` while the plugin is not loaded."""
        return self._session

    @property
    def runner(self) -> MatrixRunner | None:
        """The matrix of this plugin session (``None`` until ``on_load``)."""
        return self._runner

    def config_schema(self) -> PluginConfigSchema:
        """Return the configuration this plugin publishes to every channel.

        Called by the core's configuration routes on an instance built by the catalog
        factory - not loaded, and without a ``PluginContext`` - so it only returns the
        module-level declaration and touches no store and no file. The other seven
        methods of the contract delegate to
        :class:`pwnproxy.plugins.scanners.authorization_matrix.plugin_config.\
PluginConfiguration`.

        Returns:
            The single :data:`pwnproxy.plugins.scanners.authorization_matrix.config.\
PLUGIN_SCHEMA` value object, which the core validates with ``validate_schema`` before
            publishing it.
        """
        return PLUGIN_SCHEMA

    def config_read(self) -> dict[str, Any]:
        """Return the settings flat: ``environment`` plus the fixed anonymous identity."""
        return self._configuration().config_read()

    def config_write(self, values: dict[str, Any]) -> None:
        """Persist the settings sent and apply them to the live session."""
        self._configuration().config_write(values)

    def collection_list(self, collection: str) -> list[dict[str, Any]]:
        """Return the authenticated identities as flat items (no anonymous row)."""
        return self._configuration().collection_list(collection)

    def collection_create(self, collection: str, values: dict[str, Any]) -> dict[str, Any]:
        """Store one new authenticated identity and return its item."""
        return self._configuration().collection_create(collection, values)

    def collection_update(
        self, collection: str, item_id: str, values: dict[str, Any]
    ) -> dict[str, Any]:
        """Write the fields sent onto ``item_id`` and return the item."""
        return self._configuration().collection_update(collection, item_id, values)

    def collection_delete(self, collection: str, item_id: str) -> None:
        """Delete an authenticated identity; the anonymous one has no item."""
        self._configuration().collection_delete(collection, item_id)

    async def run_action(self, action: str, parameters: dict[str, Any]) -> dict[str, Any]:
        """Run one declared action; none of them returns a credential.

        The two stateful actions (shadow routes / ghost fields) are coroutines
        because they replay through the session's replayer; the core awaits
        whatever ``run_action`` returns (``config_service._resolve``), and the
        identity actions keep their synchronous seam inside
        :class:`~pwnproxy.plugins.scanners.authorization_matrix.plugin_config.\
PluginConfiguration`.

        Raises:
            PluginValidationError: The action is unknown, or a stateful action
                ran without an open session or without the core's session
                window.
        """
        if action in _STATEFUL_ACTION_NAMES:
            return await self._run_stateful(action, parameters)
        return self._configuration().run_action(action, parameters)

    async def _run_stateful(self, action: str, parameters: dict[str, Any]) -> dict[str, Any]:
        """Run one stateful action over the live session.

        Raises:
            PluginValidationError: No open session, or the core wired no
                session window (``PluginContext.session_reader``); in words,
                ``422``.
        """
        session = self._session
        runner = self._runner
        reader = getattr(self.context, "session_reader", None) if self.context is not None else None
        if session is None or runner is None or reader is None or not reader.has_active_session:
            raise PluginValidationError("session", messages_stateful.stateful_session_required())
        identities = session.identities.list()
        if action == "probe_shadow_routes":
            return await stateful_shadow_routes.probe_shadow_routes(
                reader,
                identities,
                runner.replayer,
                self.emit_finding,
                host=str(parameters.get("host") or ""),
                risk=str(parameters.get("risk") or "all"),
                max_routes=int(parameters.get("max_routes") or 25),
                dry_run=bool(parameters.get("dry_run") or False),
            )
        return await stateful_ghost_fields.probe_ghost_fields(
            reader,
            identities,
            runner.replayer,
            self.emit_finding,
            host=str(parameters.get("host") or ""),
            field_key=str(parameters.get("field_key") or ""),
            max_fields=int(parameters.get("max_fields") or 10),
            dry_run=bool(parameters.get("dry_run", True)),
        )

    def _configuration(self) -> PluginConfiguration:
        """Configuration over the open session, or over this unloaded instance."""
        runner = self._runner
        return PluginConfiguration(
            session=self._session,
            liveness=runner.liveness if runner is not None else None,
        )

    async def on_load(self) -> None:
        """Resolve the settings, open the identity store and build the matrix.

        Raises:
            ValueError: The identity store could not be opened. The core marks the
                plugin ``failed`` with this message in ``GET /api/v1/plugins`` and
                the toggle answers ``409`` instead of pretending it is running.
        """
        config: Any = self.context.config if self.context is not None else {}
        try:
            settings = MatrixSettings.from_plugin_config(config)
            session = MatrixSession(settings=settings, identities=IdentityStore())
            reader = getattr(self.context, "session_reader", None) if self.context is not None else None
            refusal = reader.target_blocked_reason if reader is not None else None
            self._session = session
            self._runner = MatrixRunner(
                session=session,
                replayer=IdentityReplayer(),
                refusal=refusal,
            )
        except Exception as exc:  # plugin boundary: never leak a traceback to the core
            self._close_session()
            raise ValueError(
                f"{PLUGIN_NAME} could not start ({type(exc).__name__}: {exc})."
            ) from exc
        identities = session.identities.list()
        authenticated = len([identity for identity in identities if not identity.is_anonymous])
        logger.info(messages_matrix.matrix_ready(len(identities), authenticated))

    async def on_flow(self, flow: Flow) -> AsyncGenerator[Finding, None]:
        """Replay one captured flow with the other identities.

        Args:
            flow: Flow the core delivered to the plugin.

        Yields:
            One ``Finding`` per cell confirmed by a seeded marker of the origin
            identity.
        """
        runner = self._runner
        if runner is None:
            logger.debug("%s received a flow while not loaded; ignoring it", PLUGIN_NAME)
            return
        try:
            async for finding in runner.handle(flow):
                yield finding
        except Exception:  # plugin boundary: one bad flow must not kill the proxy
            logger.exception("%s failed to evaluate flow %s", PLUGIN_NAME, getattr(flow, "id", "?"))
        else:
            reason = runner.last_skip_reason
            sent = runner.take_requests_sent()
            if reason is not None:
                self.coverage_accumulator.add_skip(reason)
            else:
                self.coverage_accumulator.add_ran(requests_sent=sent)

    async def on_unload(self) -> None:
        """Log the session summary, then close the client and the store."""
        runner, self._runner = self._runner, None
        if runner is not None:
            runner.close_report()
            with contextlib.suppress(Exception):  # the loop may already be gone at shutdown
                await runner.aclose()
        self._close_session()

    def _close_session(self) -> None:
        """Close the identity store of the open session, if any."""
        session, self._session = self._session, None
        if session is not None:
            session.close()
