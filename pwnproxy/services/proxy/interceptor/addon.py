import asyncio
import logging

import mitmproxy.http

from pwnproxy.services.proxy.interceptor.editing import phase_of
from pwnproxy.shared.models import Flow

logger = logging.getLogger(__name__)


class InterceptorAddon:
    """Mitmproxy addon that intercepts flows for user inspection."""

    def __init__(self, output_queue: asyncio.Queue, flow_filter=None):
        self._output_queue = output_queue
        self._intercepted: dict[str, mitmproxy.http.HTTPFlow] = {}
        self._enabled: bool = False
        self._flow_filter = flow_filter

    @property
    def enabled(self) -> bool:
        return self._enabled

    def set_enabled(self, value: bool) -> None:
        self._enabled = value

    def set_scope_filter(self, flow_filter) -> None:
        self._flow_filter = flow_filter

    def _hold(self, f: mitmproxy.http.HTTPFlow) -> None:
        """Hold the real flow and publish it for the queue's consumer.

        The held flow is the mitmproxy object itself: the controller reads
        its headers and body from it and writes edits back onto it before
        resuming, so the API and the TUI both see the same live object.
        """
        f.intercept()
        self._intercepted[f.id] = f
        pwn_flow = Flow.from_mitmproxy(f)
        self._output_queue.put_nowait(pwn_flow)

    def request(self, f: mitmproxy.http.HTTPFlow) -> None:
        if not self._enabled:
            return
        if self._flow_filter and not self._flow_filter.allow(f.request.pretty_url):
            return
        self._hold(f)

    def response(self, f: mitmproxy.http.HTTPFlow) -> None:
        if not self._enabled:
            return
        if self._flow_filter and not self._flow_filter.allow(f.request.pretty_url):
            return
        self._hold(f)

    def get_held(self, flow_id: str) -> mitmproxy.http.HTTPFlow | None:
        """The real mitmproxy flow currently held under *flow_id*, if any."""
        return self._intercepted.get(flow_id)

    def held_phase(self, flow_id: str) -> str | None:
        """Current phase of the held flow: ``"request"``, ``"response"`` or ``None``.

        Inferred from the held flow itself (``flow.response`` exists once the
        response hook ran), never from a separate counter that could drift.
        """
        held = self._intercepted.get(flow_id)
        if held is None:
            return None
        return phase_of(held)

    def resume(self, flow_id: str) -> mitmproxy.http.HTTPFlow | None:
        f = self._intercepted.pop(flow_id, None)
        if f is None:
            logger.warning(f"resume: flow {flow_id} not found")
            return None
        f.resume()
        return f

    def kill(self, flow_id: str) -> mitmproxy.http.HTTPFlow | None:
        f = self._intercepted.pop(flow_id, None)
        if f is None:
            logger.warning(f"kill: flow {flow_id} not found")
            return None
        f.kill()
        return f

    def resume_all(self) -> None:
        for flow_id in list(self._intercepted.keys()):
            self.resume(flow_id)

    def kill_all(self) -> None:
        for flow_id in list(self._intercepted.keys()):
            self.kill(flow_id)

    def pending_count(self) -> int:
        return len(self._intercepted)
