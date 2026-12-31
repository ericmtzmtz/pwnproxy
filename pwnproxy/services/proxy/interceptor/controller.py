import asyncio
import copy
import logging
from collections.abc import Callable
from dataclasses import dataclass

import mitmproxy.http

from pwnproxy.services.proxy.interceptor.addon import InterceptorAddon
from pwnproxy.services.proxy.interceptor.editing import (
    EditError,
    EditPayload,
    Phase,
    apply,
    describe_flow,
    field_of_other_phase,
    phase_of,
    validate,
)
from pwnproxy.shared.models import Flow

logger = logging.getLogger(__name__)

#: Error codes the API layer maps onto HTTP answers.
ERROR_NOT_FOUND = "not_found"
ERROR_PHASE_MISMATCH = "phase_mismatch"
ERROR_INVALID = "invalid"


class InterceptorError(Exception):
    """A refused interceptor action; ``code`` tells the API which HTTP status."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


@dataclass
class FlowSnapshot:
    """Immutable snapshot of a flow at intercept time, used for diff comparison."""
    method: str
    url: str
    request_headers: dict[str, str]
    request_body: bytes | None
    status_code: int | None
    response_headers: dict[str, str] | None
    response_body: bytes | None

    @classmethod
    def from_flow(cls, flow: Flow) -> "FlowSnapshot":
        return cls(
            method=flow.method,
            url=flow.url,
            request_headers=copy.deepcopy(flow.request_headers),
            request_body=flow.request_body,
            status_code=flow.status_code,
            response_headers=copy.deepcopy(flow.response_headers)
            if flow.response_headers else None,
            response_body=flow.response_body,
        )


class InterceptorController:
    """Manages intercepted flows: queuing, display dispatch, user actions."""

    def __init__(self, addon: InterceptorAddon, on_intercepted: Callable[[Flow], None]):
        self._addon = addon
        self._on_intercepted = on_intercepted
        self._pending: dict[str, Flow] = {}
        self._snapshots: dict[str, FlowSnapshot] = {}
        self._consumer_task: asyncio.Task | None = None

    @property
    def pending_count(self) -> int:
        return len(self._pending)

    @property
    def held_count(self) -> int:
        """Flows the addon is actually holding right now.

        The Resume table in the addon is the truth after a response hook
        re-publishes a flow that was already in the queue: the queue itself
        only grows. The sidebar badge and the editor read this.
        """
        return self._addon.pending_count()

    @property
    def enabled(self) -> bool:
        return self._addon.enabled

    def set_on_intercepted(self, callback: Callable[[Flow], None]) -> None:
        self._on_intercepted = callback

    def start(self) -> None:
        self._consumer_task = asyncio.create_task(self._consume_loop())

    def stop(self) -> None:
        if self._consumer_task:
            self._consumer_task.cancel()
            self._consumer_task = None

    async def _consume_loop(self) -> None:
        while True:
            try:
                flow: Flow = await self._addon._output_queue.get()
                self._handle_intercepted(flow)
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Interceptor consume error: {e}", exc_info=True)

    def _handle_intercepted(self, flow: Flow) -> None:
        # The addon publishes the same flow id twice when it holds the request
        # and later the response: the second publication replaces the first
        # row (the queue entry now reads Response with its status) instead of
        # listing the flow twice. The snapshot stays the first one.
        self._pending[flow.id] = flow
        self._snapshots.setdefault(flow.id, FlowSnapshot.from_flow(flow))
        self._on_intercepted(flow)

    def pending_summaries(self) -> list[dict]:
        """Rows of the queue: phase and identity only, never bodies or headers."""
        rows: list[dict] = []
        for flow_id, flow in self._pending.items():
            rows.append({
                "id": flow.id,
                "phase": self._addon.held_phase(flow_id)
                or (Phase.RESPONSE if flow.status_code is not None else Phase.REQUEST),
                "method": flow.method,
                "url": flow.url,
                "status_code": flow.status_code,
                "timestamp": getattr(flow, "timestamp", None),
            })
        return rows

    def forward(self, flow_id: str) -> None:
        self._addon.resume(flow_id)
        self._pending.pop(flow_id, None)
        self._snapshots.pop(flow_id, None)

    def forward_with_edits(self, flow_id: str, edited: Flow) -> None:
        """TUI path: apply a whole ``Flow`` and resume (behaviour unchanged)."""
        mflow = self._addon.resume(flow_id)
        if mflow is None:
            return
        if mflow.request:
            mflow.request.method = edited.method
            mflow.request.url = edited.url
            mflow.request.headers.clear()
            for k, v in edited.request_headers.items():
                mflow.request.headers[k] = v
            mflow.request.content = edited.request_body
        if mflow.response and edited.status_code is not None:
            mflow.response.status_code = edited.status_code
            mflow.response.headers.clear()
            if edited.response_headers:
                for k, v in edited.response_headers.items():
                    mflow.response.headers[k] = v
            mflow.response.content = edited.response_body
        self._pending.pop(flow_id, None)
        self._snapshots.pop(flow_id, None)

    def drop(self, flow_id: str) -> None:
        self._addon.kill(flow_id)
        self._pending.pop(flow_id, None)
        self._snapshots.pop(flow_id, None)

    @property
    def pending(self) -> dict[str, Flow]:
        return dict(self._pending)

    def forward_all(self) -> None:
        for flow_id in list(self._pending.keys()):
            self.forward(flow_id)

    def drop_all(self) -> None:
        for flow_id in list(self._pending.keys()):
            self.drop(flow_id)

    def set_enabled(self, value: bool) -> None:
        if value == self._addon.enabled:
            return
        self._addon.set_enabled(value)
        if not value:
            self._addon.resume_all()
            self._pending.clear()
            self._snapshots.clear()
        logger.info(f"Interceptor {'ON' if value else 'OFF'}")

    def toggle(self) -> None:
        self.set_enabled(not self._addon.enabled)

    def get_snapshot(self, flow_id: str) -> FlowSnapshot | None:
        return self._snapshots.get(flow_id)

    # --- editor (REST) ----------------------------------------------------

    def held_flow(self, flow_id: str) -> mitmproxy.http.HTTPFlow | None:
        """The real mitmproxy flow currently held under *flow_id*, or ``None``.

        Read from the addon's own table: it is the first thing to go when a
        flow is resumed (by this process or by turning the interceptor off),
        so a flow that is no longer held is no longer editable.
        """
        return self._addon.get_held(flow_id)

    def phase(self, flow_id: str) -> str | None:
        """The phase a held flow is being held in: request, response or ``None``."""
        return self._addon.held_phase(flow_id)

    def describe(self, flow_id: str) -> dict:
        """Full detail of the held flow as the editor shows it.

        Raises :class:`InterceptorError` (``not_found``) when the flow is no
        longer held: another tab forwarded it, the interceptor was turned off
        or its timeout fired.
        """
        held = self._addon.get_held(flow_id)
        if held is None:
            raise InterceptorError(ERROR_NOT_FOUND, f"Flow {flow_id} is no longer held")
        return describe_flow(held)

    def check_payload(self, flow_id: str, phase: str, payload: EditPayload) -> None:
        """Steps 1-3 of :meth:`apply_edits`, split out so the API layer can run
        its target-policy gate between a valid payload and the mutation."""
        held = self._addon.get_held(flow_id)
        if held is None:
            raise InterceptorError(ERROR_NOT_FOUND, f"Flow {flow_id} is no longer held")
        current = phase_of(held)
        if phase != current:
            raise InterceptorError(
                ERROR_PHASE_MISMATCH,
                f"Flow {flow_id} is now held in its {current} phase, not {phase}",
            )
        foreign = field_of_other_phase(phase, payload)
        if foreign is not None:
            other = Phase.RESPONSE if phase == Phase.REQUEST else Phase.REQUEST
            raise InterceptorError(
                ERROR_INVALID,
                f"Field {foreign!r} belongs to the {other} phase; "
                f"this flow is held in its {phase} phase",
            )
        try:
            validate(held, phase, payload)
        except EditError as exc:
            raise InterceptorError(ERROR_INVALID, str(exc)) from exc

    def apply_edits(self, flow_id: str, phase: str, payload: EditPayload) -> None:
        """Validate everything, apply the edits and only then resume the flow.

        Order is fixed and every failure leaves the flow held and intact:

        1. the flow is still held? (``not_found``)
        2. ``phase`` is the phase it is being held in? (``phase_mismatch``:
           the request was already forwarded and its response is what is held
           now, or the opposite while the request is still held)
        3. no field of the other phase, and every field of this phase valid?
           (``invalid``, with the message the sender shows)
        4. apply onto the real mitmproxy message, then resume.

        A validation failure never resumes: :func:`validate` and
        :func:`apply` are separate steps here on purpose.
        """
        self.check_payload(flow_id, phase, payload)
        held = self._addon.get_held(flow_id)
        assert held is not None  # check_payload just proved it
        apply(held, phase, payload)
        self._addon.resume(flow_id)
        self._pending.pop(flow_id, None)
        self._snapshots.pop(flow_id, None)
