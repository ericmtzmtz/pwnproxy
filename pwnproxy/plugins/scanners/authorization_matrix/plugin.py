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

from pwnproxy.plugins.core.base import Finding, PluginMetadata, ScannerPlugin
from pwnproxy.plugins.scanners.authorization_matrix import PLUGIN_NAME, PLUGIN_VERSION, messages_matrix
from pwnproxy.plugins.scanners.authorization_matrix.identities.store import IdentityStore
from pwnproxy.plugins.scanners.authorization_matrix.replay.identity_replayer import IdentityReplayer
from pwnproxy.plugins.scanners.authorization_matrix.runner import MatrixRunner
from pwnproxy.plugins.scanners.authorization_matrix.session import MatrixSession, MatrixSettings
from pwnproxy.shared.models import Flow

logger = logging.getLogger(__name__)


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
            self._session = session
            self._runner = MatrixRunner(
                session=session,
                replayer=IdentityReplayer(),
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
