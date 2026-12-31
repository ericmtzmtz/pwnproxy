"""Controller + addon with real mitmproxy flows: order of validate → apply → resume.

The fake that matters (mitmproxy's flow) is real. A wrapper counts the
``resume`` call only to prove it happens after the edits and never on a
rejected payload; the edits themselves are checked on the real flow object.
"""
from __future__ import annotations

import asyncio

import pytest
from mitmproxy.test import tflow

from pwnproxy.services.proxy.interceptor.addon import InterceptorAddon
from pwnproxy.services.proxy.interceptor.controller import (
    ERROR_INVALID,
    ERROR_NOT_FOUND,
    ERROR_PHASE_MISMATCH,
    InterceptorController,
    InterceptorError,
)
from pwnproxy.services.proxy.interceptor.editing import EditPayload


class CountedAddon(InterceptorAddon):
    """Real addon that records when resume() is called relative to the edits."""

    def __init__(self, q: asyncio.Queue) -> None:
        super().__init__(q)
        self.resume_calls: list[tuple[str, str | None, str | None]] = []

    def resume(self, flow_id: str):
        held = self._intercepted.get(flow_id)
        snapshot = None
        if held is not None:
            snapshot = (held.request.method, held.request.text)
        self.resume_calls.append((flow_id, held is not None, snapshot))  # type: ignore[arg-type]
        return super().resume(flow_id)


def _hold(addon: InterceptorAddon, q: asyncio.Queue, controller: InterceptorController,
          flow_id: str = "f1", phase: str = "request"):
    f = tflow.tflow()
    f.id = flow_id
    f.request.method = "POST"
    f.request.url = "https://example.test/x"
    f.request.headers.clear()
    f.request.headers.add("Host", "example.test")
    f.request.content = b"before"
    f.response = None
    addon.request(f)
    q.get_nowait()
    held = addon.get_held(flow_id)
    from pwnproxy.shared.models import Flow
    controller._pending[flow_id] = Flow.from_mitmproxy(held)
    if phase == "response":
        f.response = tflow.tresp()
        f.response.status_code = 200
        f.response.content = b"resp-before"
        addon.response(f)
        q.get_nowait()
        controller._pending[flow_id] = Flow.from_mitmproxy(held)
    return f


@pytest.fixture
def scene():
    q: asyncio.Queue = asyncio.Queue()
    addon = CountedAddon(q)
    addon.set_enabled(True)
    controller = InterceptorController(addon, lambda _f: None)
    return controller, addon, q


def test_apply_edits_resumes_only_after_writing_the_flow(scene):
    controller, addon, q = scene
    f = _hold(addon, q, controller)
    controller.apply_edits("f1", "request", EditPayload(method="PUT", request_body="after"))
    assert addon.resume_calls == [("f1", True, ("PUT", "after"))]
    assert (f.request.method, f.request.text) == ("PUT", "after")
    assert controller.pending_count == 0 and addon.pending_count() == 0


def test_invalid_payload_never_resumes_and_flow_is_intact(scene):
    controller, addon, q = scene
    f = _hold(addon, q, controller)
    with pytest.raises(InterceptorError) as err:
        controller.apply_edits("f1", "request", EditPayload(request_headers=[["X-Bad", "a\r\nb"]]))
    assert err.value.code == ERROR_INVALID
    assert addon.resume_calls == []
    assert addon.get_held("f1") is f
    assert (f.request.method, f.request.text, f.request.headers["Host"]) == ("POST", "before", "example.test")


def test_phase_mismatch_never_resumes(scene):
    controller, addon, q = scene
    f = _hold(addon, q, controller, phase="response")
    with pytest.raises(InterceptorError) as err:
        controller.apply_edits("f1", "request", EditPayload(method="GET"))
    assert err.value.code == ERROR_PHASE_MISMATCH
    assert addon.resume_calls == []
    assert addon.get_held("f1") is f
    assert f.request.method == "POST"


def test_unknown_flow_is_not_found(scene):
    controller, addon, _q = scene
    with pytest.raises(InterceptorError) as err:
        controller.apply_edits("nope", "request", EditPayload(method="GET"))
    assert err.value.code == ERROR_NOT_FOUND
    assert addon.resume_calls == []


def test_foreign_phase_field_never_resumes(scene):
    controller, addon, q = scene
    _hold(addon, q, controller)
    with pytest.raises(InterceptorError) as err:
        controller.apply_edits("f1", "request", EditPayload(status_code=200))
    assert err.value.code == ERROR_INVALID
    assert "status_code" in err.value.detail
    assert addon.resume_calls == []


def test_describe_raises_not_found_after_forward(scene):
    controller, addon, q = scene
    _hold(addon, q, controller)
    controller.forward("f1")
    with pytest.raises(InterceptorError) as err:
        controller.describe("f1")
    assert err.value.code == ERROR_NOT_FOUND


def test_pending_summary_reports_the_held_phase(scene):
    controller, addon, q = scene
    _hold(addon, q, controller)
    assert controller.pending_summaries()[0]["phase"] == "request"
    controller.forward("f1")
    f = _hold(addon, q, controller, flow_id="f2", phase="response")
    assert controller.pending_summaries()[0]["phase"] == "response"
    assert controller.pending_summaries()[0]["status_code"] == 200
    assert f.response is not None


def test_forward_after_a_response_hold_removes_the_row(scene):
    controller, addon, q = scene
    _hold(addon, q, controller, flow_id="f3", phase="response")
    assert addon.pending_count() == 1
    controller.forward("f3")
    assert addon.pending_count() == 0
    assert controller.pending_summaries() == []
