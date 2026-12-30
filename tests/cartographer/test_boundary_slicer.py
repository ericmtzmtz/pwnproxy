"""Boundary slicer contract tests for :mod:`pwnproxy.services.cartographer.boundary_slicer`.

Each test pins one contract rule of trust-boundary detection (design D4):
2-hop callback resolution across an 80 KB gap, the nullable strict-equality
risk with and without guards, enum/literal exclusions, ``source`` vs
``origin`` discrimination, MessageChannel/WebSocket-transport exclusions,
chrome.runtime listeners, SharedWorker ports, IPC bridges and custom-event
world bridges.

Expectations come from the spec, never from observed output.
"""

from __future__ import annotations

from pwnproxy.services.cartographer.boundary_slicer import slice_boundaries

# 80 KB of inert filler between the registration site and the validators.
FILLER = 'var pad = "' + "x" * 80_000 + '";'


def _two_hop_source(validator_body: str) -> str:
    """``o`` calls ``wz`` and ``qH``; both live 80 KB away from the listener."""
    return (
        "function o(e) { wz(e); qH(e.data.secureKey, expectedKey); }\n"
        + FILLER
        + "function wz(e) { track(e.action); }\n"
        + f"function qH(r, n) {{ {validator_body} }}\n"
        + 'window.addEventListener("message", o);\n'
    )


class TestMultiHopResolution:
    def test_two_hop_resolution_flags_unguarded_equality(self):
        source = _two_hop_source('if (r === n) { unlock(); }')
        entries = slice_boundaries(source, "ext.js")
        assert len(entries) == 1
        entry = entries[0]
        assert entry.boundary_type == "postmessage"
        assert entry.callback_name == "o"
        assert entry.callback_resolved_hops == 2
        assert entry.nullable_strict_equality_risk is True
        assert entry.risk == "high"
        # The resolved validator code is attached to the snippet.
        assert "function qH" in entry.slice_snippet
        assert "r === n" in entry.slice_snippet

    def test_string_guard_suppresses_the_risk(self):
        source = _two_hop_source(
            'if (typeof r === "string" && r.length > 0 && r === n) { unlock(); }'
        )
        entries = slice_boundaries(source, "ext.js")
        assert len(entries) == 1
        assert entries[0].nullable_strict_equality_risk is False
        assert entries[0].callback_resolved_hops == 2

    def test_unresolved_named_callback_reports_zero_hops(self):
        source = 'window.addEventListener("message", zzzMissing);\n'
        entries = slice_boundaries(source, "ext.js")
        assert len(entries) == 1
        assert entries[0].callback_name == "zzzMissing"
        assert entries[0].callback_resolved_hops == 0

    def test_single_hop_callback(self):
        source = (
            "function h(e) { use(e.data); }\n"  # `use` is not declared: no second hop
            + 'window.addEventListener("message", h);\n'
        )
        entries = slice_boundaries(source, "ext.js")
        assert len(entries) == 1
        assert entries[0].callback_name == "h"
        assert entries[0].callback_resolved_hops == 1

    def test_inline_handler_needs_no_resolution(self):
        source = 'window.addEventListener("message", function (e) { use(e.data); });\n'
        entries = slice_boundaries(source, "ext.js")
        assert len(entries) == 1
        assert entries[0].callback_name == ""
        assert entries[0].callback_resolved_hops == 0


class TestOriginChecks:
    def test_source_comparison_is_not_an_origin_check(self):
        source = (
            'window.addEventListener("message", function (e) {\n'
            "  if (e.source === win) { return; }\n"
            "  go(e.data);\n"
            "});\n"
        )
        entries = slice_boundaries(source, "ext.js")
        assert len(entries) == 1
        assert entries[0].checks_origin is False

    def test_origin_literal_comparison_is_an_origin_check(self):
        source = (
            'window.addEventListener("message", function (e) {\n'
            '  if (e.origin === "https://app.example") { return; }\n'
            "  go(e.data);\n"
            "});\n"
        )
        entries = slice_boundaries(source, "ext.js")
        assert len(entries) == 1
        assert entries[0].checks_origin is True
        assert entries[0].risk == "low"

    def test_sender_id_check_is_an_origin_check(self):
        source = (
            "chrome.runtime.onMessage.addListener(function (msg, sender) {\n"
            "  if (sender.id !== chrome.runtime.id) { return; }\n"
            "  render(msg);\n"
            "});\n"
        )
        entries = slice_boundaries(source, "ext.js")
        assert len(entries) == 1
        assert entries[0].boundary_type == "chrome_runtime_on_message"
        assert entries[0].checks_origin is True


class TestNullableStrictEqualityExclusions:
    def test_enum_comparison_is_not_a_risk(self):
        source = (
            'window.addEventListener("message", function (e) {\n'
            "  if (e.readyState !== WebSocket.OPEN) { return; }\n"
            "  handle(e.data);\n"
            "});\n"
        )
        entries = slice_boundaries(source, "ext.js")
        assert len(entries) == 1
        assert entries[0].nullable_strict_equality_risk is False

    def test_literal_comparison_is_not_a_risk(self):
        source = (
            'window.addEventListener("message", function (e) {\n'
            '  if (e.data.mode === "sync") { run(); }\n'
            "});\n"
        )
        entries = slice_boundaries(source, "ext.js")
        assert len(entries) == 1
        assert entries[0].nullable_strict_equality_risk is False


class TestReceiverExclusions:
    def test_message_channel_polyfill_ports_are_ignored(self):
        source = (
            "var ch = new MessageChannel();\n"
            "ch.port1.onmessage = function (e) { render(e.data); };\n"
            'ch.port2.postMessage("ping");\n'
        )
        assert slice_boundaries(source, "polyfill.js") == []

    def test_websocket_transport_onmessage_is_ignored(self):
        source = (
            'var sock = new WebSocket("wss://gw.example.com/live");\n'
            "sock.onmessage = function (ev) { render(ev.data); };\n"
        )
        assert slice_boundaries(source, "ws_transport.js") == []

    def test_broadcast_channel_receivers_are_ignored(self):
        # BroadcastChannel traffic stays between cooperating contexts of the
        # same app/origin; it is not a cross-origin postMessage boundary.
        # Both registration spellings are noise: addEventListener and the
        # onmessage assignment on the assigned channel variable.
        assigned = (
            'var bc = new BroadcastChannel("chan");\n'
            'bc.addEventListener("message", function (e) { go(e.data); });\n'
            "bc.onmessage = function (e) { go(e.data); };\n"
        )
        assert slice_boundaries(assigned, "bc.js") == []
        # Inline construction: the receiver walk stops at ``)`` and yields an
        # empty receiver, so the construction next to the match is the signal.
        inline = (
            'new BroadcastChannel("chan").addEventListener("message", '
            "function (e) { go(e.data); });\n"
        )
        assert slice_boundaries(inline, "bc_inline.js") == []

    def test_worker_self_message_listener_is_ignored(self):
        # In a worker, ``self`` is the worker's own global scope: its message
        # listener only ever receives from the creating thread, never from an
        # arbitrary origin.
        source = 'self.addEventListener("message", function (e) { go(e.data); });\n'
        assert slice_boundaries(source, "worker.js") == []

    def test_setimmediate_polyfill_listener_is_ignored(self):
        # The setImmediate polyfill (``setImmediate$`` and its bundler-suffixed
        # spellings) registers a message listener that only drains a local
        # callback queue.
        for receiver in ("setImmediate$", "setImmediate$1", "timers.setImmediate$"):
            source = f'{receiver}.addEventListener("message", function (e) {{ drain(); }});\n'
            assert slice_boundaries(source, "polyfill.js") == [], receiver

    def test_real_window_listener_survives_the_noise_exclusions(self):
        # The exclusions above must not eat a genuine cross-origin window
        # listener sharing the bundle with the noise receivers.
        source = (
            'var bc = new BroadcastChannel("chan");\n'
            'bc.addEventListener("message", function (e) { go(e.data); });\n'
            'self.addEventListener("message", function (e) { go(e.data); });\n'
            'window.addEventListener("message", function (e) {\n'
            '  if (e.origin === "https://app.example") { go(e.data); }\n'
            "});\n"
        )
        entries = slice_boundaries(source, "mixed.js")
        assert len(entries) == 1
        assert entries[0].boundary_type == "postmessage"
        assert entries[0].checks_origin is True


class TestListenerClearing:
    """``onmessage = null | undefined | false`` clears a listener, not a boundary."""

    def test_clear_assignments_create_no_boundary(self):
        source = (
            "window.onmessage = null;\n"
            "port.onmessage = undefined;\n"
            "worker.onmessage = false;\n"
        )
        assert slice_boundaries(source, "clear.js") == []

    def test_real_handlers_survive_alongside_clearing(self):
        source = (
            "function handleMsg(e) { go(e.data); }\n"
            "window.onmessage = handleMsg;\n"
            "window.onmessage = null;\n"
            'window.addEventListener("message", this);\n'
            "window.onmessage = function (e) { go(e.data); };\n"
        )
        entries = slice_boundaries(source, "clear.js")
        # The named handler, the ``this`` DOM EventListener and the inline
        # function are boundaries; the clearing assignment is not.
        assert len(entries) == 3
        assert entries[0].boundary_type == "postmessage"
        assert entries[0].callback_name == "handleMsg"
        assert entries[1].callback_name == "this"
        assert entries[2].callback_name == ""


class TestIpcAndWorkerBoundaries:
    def test_ipc_bridge_only_when_web_exposed(self):
        source = 'chrome.runtime.sendMessage({action: "doThing", payload: data});\n'
        exposed = slice_boundaries(source, "content.js", war_exposed=True)
        isolated = slice_boundaries(source, "sw.js", war_exposed=False)
        assert len(exposed) == 1
        assert exposed[0].boundary_type == "ipc_bridge"
        assert exposed[0].war_exposed is True
        assert isolated == []

    def test_shared_worker_and_its_port(self):
        source = (
            'var worker = new SharedWorker("worker.js");\n'
            "worker.port.start();\n"
            "worker.port.onmessage = function (e) { render(e.data); };\n"
        )
        entries = slice_boundaries(source, "ext.js")
        assert len(entries) == 2
        assert {entry.boundary_type for entry in entries} == {"shared_worker"}

    def test_execute_script_without_sender_check_is_high(self):
        source = (
            "chrome.runtime.onMessage.addListener(function (msg) {\n"
            "  chrome.tabs.executeScript(null, {code: msg.code});\n"
            "});\n"
        )
        entries = slice_boundaries(source, "ext.js")
        assert len(entries) == 1
        assert entries[0].boundary_type == "chrome_runtime_on_message"
        assert entries[0].risk == "high"
        assert entries[0].forwards_to_ipc is True

    def test_war_exposed_listener_without_origin_check_is_high(self):
        source = (
            'window.addEventListener("message", function (e) {\n'
            "  go(e.data);\n"
            "});\n"
        )
        isolated = slice_boundaries(source, "ext.js", war_exposed=False)
        exposed = slice_boundaries(source, "ext.js", war_exposed=True)
        assert isolated[0].risk == "medium"
        assert exposed[0].risk == "high"

    def test_custom_event_world_bridges(self):
        source = (
            'window.addEventListener("__nx_bridge", function (e) { handle(e.detail); });\n'
            'document.dispatchEvent(new CustomEvent("__nx_ready", {detail: 1}));\n'
        )
        entries = slice_boundaries(source, "ext.js")
        assert len(entries) == 2
        assert {entry.boundary_type for entry in entries} == {"custom_event_bridge"}

    def test_standard_dom_listener_is_not_a_boundary(self):
        source = 'window.addEventListener("click", function () { go(); });\n'
        assert slice_boundaries(source, "ext.js") == []