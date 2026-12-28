"""Raw wire mode of ``POST /api/v1/repeater/send`` (change ``raw-wire-transport``, lote C).

Default payload keeps today's contract; raw mode preserves a mismatched
Content-Length, the canary aborts with zero orphan bytes, a pair travels on
one socket; malformed -> 400, out-of-scope -> 409, dry_run sends nothing,
agent tokens cannot send for real, persisted evidence carries no secrets (D5).
"""

# ruff: noqa: F811

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.target_policy import TARGET_OUT_OF_SCOPE, build_target_blocked_message
from pwnproxy.transport.rest.repeater import RepeaterSendRequest

from ._repeater_raw_fakes import agent_app, completed_result, loopback, raw_app  # noqa: F401


class TestDefaultContract:
    def test_schema_defaults_are_the_pre_change_contract(self):
        body = RepeaterSendRequest(raw_request="GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        assert (
            body.wire_mode,
            body.keep_content_length,
            body.pause_offset,
            body.pause_ms,
            body.detect_early_response,
            body.abort_on_early_response,
            body.follow_up_raw_request,
            body.dry_run,
            body.url,
        ) == ("standard", False, None, 0, False, True, None, False, None)

    def test_default_payload_travels_the_unchanged_httpx_path(self, raw_app):
        client = raw_app[0]
        mock_resp = AsyncMock(status_code=200, headers={"content-type": "text/plain"}, text="Hello World")
        mock_engine = MagicMock()
        mock_engine.send = AsyncMock(return_value=mock_resp)
        mock_engine.close = AsyncMock()
        with patch("pwnproxy.transport.rest.repeater.RepeaterEngine", return_value=mock_engine):
            r = client.post(
                "/api/v1/repeater/send",
                json={"raw_request": "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"},
            )
        assert r.status_code == 200
        body = r.json()
        assert body["status_code"] == 200
        assert body["body_preview"] == "Hello World"
        assert body["task_id"]
        assert body["wire_mode"] == "standard"
        assert body["dry_run"] is False
        assert body["ttfb_ms"] is None
        assert body["follow_up"] is None
        assert body["connection_reused"] is None
        assert mock_engine.send.call_args.kwargs == {"keep_content_length": False}


class TestRawExactBytes:
    def test_mismatched_content_length_reaches_the_wire_verbatim(self, raw_app):
        client = raw_app[0]
        with loopback() as server:
            raw = (
                "POST / HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{server.port}\r\n"
                "Content-Type: text/plain\r\n"
                "Content-Length: 99\r\n"  # mismatched on purpose: body is 3 bytes
                "\r\n"
                "abc"
            )
            r = client.post(
                "/api/v1/repeater/send",
                json={"raw_request": raw, "wire_mode": "raw_http1"},
            )
            assert r.status_code == 200, r.text
            data = r.json()
            assert server.records == [raw.encode("utf-8")]
            assert data["status_code"] == 200
            assert data["wire_mode"] == "raw_http1"
            assert data["body_preview"] == "ok"
            assert data["early_response_detected"] is False
            assert data["protocol"] == "http/1.1"
            assert isinstance(data["ttfb_ms"], float) and data["ttfb_ms"] >= 0
            assert isinstance(data["total_ms"], float) and data["total_ms"] >= 0

    def test_early_response_canary_aborts_with_zero_orphan_bytes(self, raw_app):
        client = raw_app[0]
        with loopback() as server:
            head = (
                "POST / HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{server.port}\r\n"
                "Content-Length: 5\r\n"
                "\r\n"
            )
            raw = head + "abcde"
            r = client.post(
                "/api/v1/repeater/send",
                json={
                    "raw_request": raw,
                    "wire_mode": "raw_http1",
                    "pause_offset": len(head.encode("utf-8")),
                    "pause_ms": 400,
                    "detect_early_response": True,
                    "abort_on_early_response": True,
                },
            )
            assert r.status_code == 200, r.text
            data = r.json()
            assert data["early_response_detected"] is True
            assert data["bytes_written"] == 0
            # Zero orphan bytes: the server received the head and nothing else.
            assert server.records == [head.encode("utf-8")]

    def test_pair_travels_on_one_socket(self, raw_app):
        client = raw_app[0]
        with loopback("pair") as server:
            host = f"127.0.0.1:{server.port}"
            first = f"GET /first HTTP/1.1\r\nHost: {host}\r\n\r\n"
            second = f"GET /second HTTP/1.1\r\nHost: {host}\r\n\r\n"
            r = client.post(
                "/api/v1/repeater/send",
                json={
                    "raw_request": first,
                    "wire_mode": "raw_http1",
                    "follow_up_raw_request": second,
                },
            )
            assert r.status_code == 200, r.text
            data = r.json()
            assert data["connection_reused"] is True
            assert data["status_code"] == 200
            assert data["follow_up"]["status_code"] == 200
            # One socket: both request lines travelled on the same connection.
            assert server.connection_count == 1
            assert b"/first" in server.records[0] and b"/second" in server.records[0]


class TestRawValidation:
    @pytest.mark.parametrize(
        "payload",
        [
            {"raw_request": ""},
            {"raw_request": "GARBAGE"},
            {"raw_request": "GET / HTTP/1.1\r\n\r\n"},  # no Host, no absolute form
            {
                "raw_request": "GET / HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n",
                "follow_up_raw_request": "BAD",
            },
            {"raw_request": "GET / HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n", "url": "not-a-url"},
        ],
    )
    def test_invalid_payload_answers_400(self, raw_app, payload):
        client = raw_app[0]
        r = client.post("/api/v1/repeater/send", json={"wire_mode": "raw_http1", **payload})
        assert r.status_code == 400


class TestRawScopeGate:
    @pytest.mark.parametrize("dry_run", [False, True])
    def test_out_of_scope_target_answers_409_without_a_socket(self, raw_app, dry_run):
        # D7: dry_run validates the plan against the session scope too — the
        # 409 is identical and no socket opens in either mode.
        client, _, session_mgr = raw_app
        session_mgr.scope = ScopeConfig({"enabled": True, "in_scope": ["example.com"]})
        with loopback() as server:
            raw = f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{server.port}\r\n\r\n"
            r = client.post(
                "/api/v1/repeater/send",
                json={"raw_request": raw, "wire_mode": "raw_http1", "dry_run": dry_run},
            )
            assert r.status_code == 409
            target_url = f"http://127.0.0.1:{server.port}"
            assert r.json()["detail"] == {
                "reason": TARGET_OUT_OF_SCOPE,
                "message": build_target_blocked_message(TARGET_OUT_OF_SCOPE, urls=[target_url]),
                "urls": [target_url],
            }
            assert server.connection_count == 0  # no socket opened

    def test_in_scope_target_passes_the_gate(self, raw_app):
        client, _, session_mgr = raw_app
        session_mgr.scope = ScopeConfig({"enabled": True, "in_scope": ["127.0.0.1:*"]})
        with loopback() as server:
            raw = f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{server.port}\r\n\r\n"
            r = client.post(
                "/api/v1/repeater/send",
                json={"raw_request": raw, "wire_mode": "raw_http1"},
            )
            assert r.status_code == 200, r.text
            assert server.connection_count == 1


class TestRawDryRunAndTokenGate:
    def test_dry_run_returns_the_validated_plan_without_sending(self, raw_app):
        client, task_store, session_mgr = raw_app
        # In-scope target: the D7 gate runs before the dry-run plan is answered.
        session_mgr.scope = ScopeConfig({"enabled": True, "in_scope": ["127.0.0.1:*"]})
        with loopback() as server:
            raw = (
                "POST / HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{server.port}\r\n"
                "Authorization: Bearer SECRET-BEARER-9999\r\n"
                "Content-Length: 3\r\n"
                "\r\n"
                "abc"
            )
            r = client.post(
                "/api/v1/repeater/send",
                json={
                    "raw_request": raw,
                    "wire_mode": "raw_http1",
                    "dry_run": True,
                    "pause_offset": 10,
                    "pause_ms": 350,
                    "detect_early_response": True,
                    "follow_up_raw_request": "GET /next HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                },
            )
            assert r.status_code == 200, r.text
            expected_preview = raw.replace("Authorization: Bearer SECRET-BEARER-9999", "Authorization: Bearer [redacted]")
            assert r.json() == {
                "task_id": None, "status_code": None, "headers": {}, "body_preview": "",
                "timing_ms": None, "wire_mode": "raw_http1", "dry_run": True,
                "ttfb_ms": None, "total_ms": None, "early_response_detected": None,
                "timed_out_stage": None, "protocol": None, "bytes_written": None,
                "follow_up": None, "connection_reused": None,
                "target_url": f"http://127.0.0.1:{server.port}",
                "byte_length": len(raw.encode("utf-8")), "pause_offset": 10, "pause_ms": 350,
                "detect_early_response": True, "abort_on_early_response": True,
                "has_follow_up": True, "redacted_preview": expected_preview,
            }
            assert server.connection_count == 0  # zero requests sent
            assert task_store.creates == []  # not even a task row

    def test_agent_token_cannot_send_for_real(self, agent_app):
        client = agent_app[0]
        r = client.post(
            "/api/v1/repeater/send",
            json={
                "raw_request": "GET / HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n",
                "wire_mode": "raw_http1",
            },
        )
        assert r.status_code == 403
        detail = r.json()["detail"]
        assert "full" in detail and "dry_run" in detail

    def test_agent_token_can_dry_run(self, agent_app):
        client, _, session_mgr = agent_app
        # A non-full token passes the strict scope gate: enable it with the
        # target host of the dry-run plan.
        session_mgr.scope = ScopeConfig({"enabled": True, "in_scope": ["127.0.0.1:*"]})
        r = client.post(
            "/api/v1/repeater/send",
            json={
                "raw_request": "GET / HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n",
                "wire_mode": "raw_http1",
                "dry_run": True,
            },
        )
        assert r.status_code == 200, r.text
        assert r.json()["dry_run"] is True


class TestRawPersistedEvidence:
    def test_persisted_evidence_carries_no_secrets(self, raw_app):
        client, task_store = raw_app[0], raw_app[1]
        secret_response = (
            b"HTTP/1.1 200 OK\r\nSet-Cookie: session=SECRET-SETCOOKIE-7777; Path=/\r\n"
            b"Content-Length: 2\r\n\r\nok"
        )
        with loopback("fixed", response=secret_response) as server:
            raw = (
                "GET / HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{server.port}\r\n"
                "Authorization: Bearer SECRET-BEARER-9999\r\n"
                "Cookie: session=SECRET-COOKIE-8888\r\n"
                "\r\n"
            )
            r = client.post(
                "/api/v1/repeater/send",
                json={"raw_request": raw, "wire_mode": "raw_http1"},
            )
            assert r.status_code == 200, r.text
            data = r.json()
            # The API answer crosses the boundary too (design D5).
            assert data["headers"]["Set-Cookie"] == "[redacted]"

            persisted = completed_result(task_store, data["task_id"])
            blob = json.dumps(persisted)
            for secret in ("SECRET-BEARER-9999", "SECRET-COOKIE-8888", "SECRET-SETCOOKIE-7777"):
                assert secret not in blob
            assert persisted["headers"]["Set-Cookie"] == "[redacted]"
            # The task config does not carry the raw request either.
            config_blob = json.dumps(dict(task_store.creates[-1][1]))
            assert "SECRET-BEARER-9999" not in config_blob
            assert "SECRET-COOKIE-8888" not in config_blob
            assert "[redacted]" in config_blob
