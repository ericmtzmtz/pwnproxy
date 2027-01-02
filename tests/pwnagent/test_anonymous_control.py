"""Anonymous control for access-control findings (31-dic-2026).

The real defect: a validator stored finding 21 -- "confirmed BOLA", high
severity -- on ``GET /api/Feedbacks/``, a list that is **public** (the same
request without any session answers the same body). The control had even been
run earlier and was ignored, so this is enforced by code now.

Contract pinned here:

- ``replay_flow(without_session=true)`` removes ``Authorization``,
  ``Proxy-Authorization`` and ``Cookie``; it cannot be combined with
  ``session_flow_id`` or with a ``header_overrides`` entry for those headers
  (``422`` before sending, after the scope/Host gate);
- the answer and the stored task result carry ``session_sent`` and
  ``body_sha256`` (canonical: sorted keys, no extra whitespace, computed on the
  FULL body before truncation);
- ``add_finding`` refuses a confirmed access-control finding on GET/HEAD that
  does not cite the two replay tasks, and refuses it when the anonymous replay
  answered 2xx with the same body (the resource is public), or when the access
  replay used the owner's own session or did not answer 2xx;
- tentative/inferred findings, other classes and mutating methods are not
  blocked.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import tempfile
from datetime import datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.services.pwnagent import anonymous_control as ac
from pwnproxy.services.pwnagent.api_client import ApiReply
from pwnproxy.services.pwnagent.tools import build_tool_registry
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.store import TaskStore
from pwnproxy.shared.db import Base as CoreBase
from pwnproxy.shared.db import FlowRecord
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.task_model import create_task_engine, init_task_db
from pwnproxy.transport.rest.app import app

ORIGIN = "http://juice.test:3000"
SECRET = b"test-secret"


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def make_token(claims: dict) -> str:
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64url(json.dumps(claims, separators=(",", ":")).encode())
    sig = _b64url(hmac.new(SECRET, f"{header}.{payload}".encode(), hashlib.sha256).digest())
    return f"{header}.{payload}.{sig}"


TOKEN_1 = make_token({"id": 26, "email": "juice-user@juice.com"})
TOKEN_2 = make_token({"id": 64, "email": "juice-user2@juice.com"})

#: Ordered like the real capture: login 1, user 1 session flow, login 2, user 2
#: session flow, the public list.
SEEDED = [
    dict(
        method="POST", url=f"{ORIGIN}/rest/user/login", status_code=200,
        request_headers={"Host": "juice.test:3000", "Content-Type": "application/json"},
        request_body=b'{"email":"juice-user@juice.com","password":"x"}',
        response_headers={"Content-Type": "application/json"},
        response_body=json.dumps({"authentication": {"token": TOKEN_1}}).encode(),
    ),
    dict(
        method="GET", url=f"{ORIGIN}/rest/basket/26", status_code=200,
        request_headers={"Host": "juice.test:3000", "Authorization": f"Bearer {TOKEN_1}",
                         "Cookie": "sid=cookie-user-1", "Proxy-Authorization": "Basic PROXY-SECRET"},
        request_body=None, response_headers={}, response_body=None,
    ),
    dict(
        method="POST", url=f"{ORIGIN}/rest/user/login", status_code=200,
        request_headers={"Host": "juice.test:3000", "Content-Type": "application/json"},
        request_body=b'{"email":"juice-user2@juice.com","password":"y"}',
        response_headers={"Content-Type": "application/json"},
        response_body=json.dumps({"authentication": {"token": TOKEN_2}}).encode(),
    ),
    dict(
        method="GET", url=f"{ORIGIN}/rest/basket/64", status_code=200,
        request_headers={"Host": "juice.test:3000", "Authorization": f"Bearer {TOKEN_2}",
                         "Cookie": "sid=cookie-user-2"},
        request_body=None, response_headers={}, response_body=None,
    ),
    dict(  # the public list: the real finding 21 was on GET /api/Feedbacks/
        method="GET", url=f"{ORIGIN}/api/Feedbacks/", status_code=200,
        request_headers={"Host": "juice.test:3000", "Authorization": f"Bearer {TOKEN_1}",
                         "Cookie": "sid=cookie-user-1"},
        request_body=None, response_headers={}, response_body=None,
    ),
    dict(  # a mutating endpoint (the gate must not touch it)
        method="POST", url=f"{ORIGIN}/api/Feedbacks/", status_code=201,
        request_headers={"Host": "juice.test:3000", "Authorization": f"Bearer {TOKEN_1}"},
        request_body=b'{"comment":"hi"}', response_headers={}, response_body=None,
    ),
]


@pytest.fixture
def scene(api_client):
    app.state.hook_bus = HookBus()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        traffic = create_async_engine(f"sqlite+aiosqlite:///{Path(tmp) / 'traffic.db'}")
        task_engine = create_task_engine(str(tmp))

        async def _init():
            async with traffic.begin() as conn:
                await conn.run_sync(CoreBase.metadata.create_all)
            await init_task_db(task_engine)

        asyncio.run(_init())
        store = TaskStore(task_engine)
        asyncio.run(store.init())
        manager = MagicMock()
        manager.active_name = "juice-shop"
        manager.task_store = store
        manager.scope = ScopeConfig({"enabled": True, "in_scope": ["juice.test"]})
        manager.get_traffic_engine.return_value = traffic
        app.state.session_manager = manager
        factory = sessionmaker(traffic, class_=AsyncSession, expire_on_commit=False)

        async def _seed():
            async with factory() as s:
                for row in SEEDED:
                    s.add(FlowRecord(
                        method=row["method"], url=row["url"], status_code=row["status_code"],
                        request_headers=row["request_headers"], request_body=row.get("request_body"),
                        response_headers=row.get("response_headers", {}),
                        response_body=row.get("response_body"), timestamp=datetime.utcnow(),
                    ))
                await s.commit()

        asyncio.run(_seed())
        with api_client(app) as client:
            yield client
        asyncio.run(traffic.dispose())
        asyncio.run(task_engine.dispose())


def _mock_engine(captured: list, status: int = 200, resp_text: str = '{"ok": true}'):
    resp = MagicMock()
    resp.status_code = status
    resp.headers = {"content-type": "application/json"}
    resp.text = resp_text
    engine = MagicMock()
    engine.send = AsyncMock(side_effect=lambda parsed, **kw: captured.append(parsed) or resp)
    engine.close = AsyncMock()
    return engine


def _replay(client, captured, payload, *, status=200, resp_text='{"ok": true}'):
    with patch("pwnproxy.transport.rest.flow_replay.RepeaterEngine",
               return_value=_mock_engine(captured, status=status, resp_text=resp_text)):
        return client.post("/api/v1/repeater/replay-flow", json=payload)


# ── without_session on the route ─────────────────────────────────────────────


class TestWithoutSession:
    def test_without_session_sends_none_of_the_three_headers(self, scene):
        captured: list = []
        r = _replay(scene, captured, {"flow_id": 2, "without_session": True})
        assert r.status_code == 200
        lowered = {k.lower() for k in captured[0]["headers"]}
        assert "authorization" not in lowered
        assert "cookie" not in lowered
        assert "proxy-authorization" not in lowered
        # The request itself was sent (the template's method/url/path survive).
        assert captured[0]["method"] == "GET"
        assert captured[0]["url"].endswith("/rest/basket/26")

    def test_without_session_reports_session_sent_false_and_null_identities(self, scene):
        captured: list = []
        r = _replay(scene, captured, {"flow_id": 2, "without_session": True})
        assert r.status_code == 200
        body = r.json()
        assert body["session_sent"] is False
        assert body["used_identity"] is None
        assert body["same_identity"] is None
        # template_identity still names the template's own session (label only).
        assert body["template_identity"]["subject"] == "26"
        assert TOKEN_1 not in r.text
        assert "cookie-user-1" not in r.text

    def test_a_normal_replay_reports_session_sent_true(self, scene):
        captured: list = []
        r = _replay(scene, captured, {"flow_id": 2})
        assert r.status_code == 200
        assert r.json()["session_sent"] is True

    def test_without_session_with_session_flow_id_is_422_before_sending(self, scene):
        captured: list = []
        r = _replay(scene, captured, {"flow_id": 2, "session_flow_id": 4, "without_session": True})
        assert (r.status_code, captured) == (422, [])
        assert r.json()["detail"] == (
            "without_session cannot be combined with session_flow_id: an anonymous "
            "control must not borrow a session"
        )

    @pytest.mark.parametrize("header", ["Authorization", "Cookie", "Proxy-Authorization"])
    def test_without_session_with_override_session_header_is_422(self, scene, header):
        captured: list = []
        r = _replay(scene, captured, {
            "flow_id": 2, "without_session": True,
            "header_overrides": {header: "x"},
        })
        assert (r.status_code, captured) == (422, [])
        assert r.json()["detail"] == (
            "without_session cannot be combined with a header_overrides entry for "
            f"{header}: the anonymous control must not send a session"
        )

    def test_without_session_scope_gate_runs_first(self, scene):
        captured: list = []
        r = _replay(scene, captured, {
            "flow_id": 2, "url": "http://evil.invalid/x", "without_session": True,
            "session_flow_id": 4,
        })
        assert (r.status_code, captured) == (422, [])
        assert r.json()["detail"]["reason"] == "out_of_scope"


# ── target_changed: same_identity only means "unchanged template" ───────────


class TestTargetChanged:
    def test_changed_path_with_own_session_is_same_identity_null(self, scene):
        # A real IDOR: user A's flow, path overridden to user B's resource, own
        # session. The session is the owner's, but the TARGET changed, so the
        # template identity says nothing about who owns the resource.
        captured: list = []
        r = _replay(scene, captured, {"flow_id": 2, "path": "/rest/basket/64"})
        assert r.status_code == 200
        body = r.json()
        assert body["target_changed"] is True
        assert body["same_identity"] is None
        assert body["used_identity"]["subject"] == "26"

    def test_unchanged_template_with_own_session_is_same_identity_true(self, scene):
        captured: list = []
        r = _replay(scene, captured, {"flow_id": 2})
        assert r.status_code == 200
        body = r.json()
        assert body["target_changed"] is False
        assert body["same_identity"] is True

    def test_changed_query_is_target_changed(self, scene):
        captured: list = []
        r = _replay(scene, captured, {"flow_id": 2, "url": f"{ORIGIN}/rest/basket/26?x=1"})
        assert r.status_code == 200
        assert r.json()["target_changed"] is True
        assert r.json()["same_identity"] is None

    def test_replaced_or_patched_body_is_target_changed(self, scene):
        captured: list = []
        # Flow 6 is a POST with a JSON body: replacing or patching the body is a
        # changed target even when the URL is the template's own.
        r = _replay(scene, captured, {"flow_id": 6, "body": '{"comment": "other"}'})
        assert r.status_code == 200
        assert r.json()["target_changed"] is True
        r = _replay(scene, captured, {"flow_id": 6, "json_patch": {"comment": "x"}})
        assert r.status_code == 200
        assert r.json()["target_changed"] is True

    def test_unchanged_body_and_url_is_not_target_changed(self, scene):
        captured: list = []
        r = _replay(scene, captured, {"flow_id": 6})
        assert r.status_code == 200
        assert r.json()["target_changed"] is False

    def test_task_result_carries_target_changed(self, scene):
        captured: list = []
        r = _replay(scene, captured, {"flow_id": 2, "path": "/rest/basket/64"})
        task = scene.get(f"/api/v1/tasks/{r.json()['task_id']}").json()
        assert task["result"]["target_changed"] is True


class TestFindingAcceptedWithChangedTarget:
    def test_changed_path_and_own_session_is_accepted(self, scene):
        from pwnproxy.services.pwnagent.api_client import ApiReply
        from pwnproxy.services.pwnagent.tool_contract import ToolContext
        from pwnproxy.services.pwnagent.tools import AddFindingArgs, build_tool_registry

        # Replay: user A's flow with the path changed to user B's basket.
        captured: list = []
        acc = _replay(scene, captured, {"flow_id": 2, "path": "/rest/basket/64"},
                      status=200, resp_text='{"id": 64, "owner": "juice-user2"}')
        assert acc.status_code == 200
        assert acc.json()["same_identity"] is None
        anon = _replay(scene, captured, {"flow_id": 2, "path": "/rest/basket/64",
                                          "without_session": True},
                       status=401, resp_text='{"error": "unauthorized"}')
        assert anon.status_code == 200

        class Api:
            async def call(self, method, path, *, params=None, json=None):
                if method == "GET" and path.startswith("/api/v1/tasks/"):
                    tid = path.rsplit("/", 1)[-1]
                    return ApiReply(200, data=scene.get(f"/api/v1/tasks/{tid}").json())
                if method == "POST" and path == "/api/v1/findings":
                    return ApiReply(200, data={"id": 1, "scanner": "manual", "duplicate": False})
                raise AssertionError(f"unexpected {method} {path}")

        registry = build_tool_registry(Api(), wait_s=0, sleep=_no_sleep)
        args = AddFindingArgs(
            scanner="manual", url=f"{ORIGIN}/rest/basket/64", method="GET",
            param_name="id", param_location="path", technique="IDOR / BOLA",
            severity="high", confidence="confirmed", payload="", evidence="same body",
            access_task_id=acc.json()["task_id"],
            anonymous_task_id=anon.json()["task_id"],
        )
        result = asyncio.run(registry["add_finding"].handler(
            ToolContext(run_id="run-1", task_id="t-1", role="exploit-validator"), args))
        assert result.ok is True, result.content

    def test_unchanged_template_with_own_session_is_still_refused(self, scene):
        from pwnproxy.services.pwnagent.api_client import ApiReply
        from pwnproxy.services.pwnagent.tool_contract import ToolContext
        from pwnproxy.services.pwnagent.tools import AddFindingArgs, build_tool_registry

        captured: list = []
        acc = _replay(scene, captured, {"flow_id": 2})
        assert acc.json()["same_identity"] is True
        anon = _replay(scene, captured, {"flow_id": 2, "without_session": True}, status=401)
        assert anon.status_code == 200

        class Api:
            async def call(self, method, path, *, params=None, json=None):
                if method == "GET" and path.startswith("/api/v1/tasks/"):
                    tid = path.rsplit("/", 1)[-1]
                    return ApiReply(200, data=scene.get(f"/api/v1/tasks/{tid}").json())
                if method == "POST" and path == "/api/v1/findings":
                    return ApiReply(200, data={"id": 1, "scanner": "manual", "duplicate": False})
                raise AssertionError(f"unexpected {method} {path}")

        registry = build_tool_registry(Api(), wait_s=0, sleep=_no_sleep)
        args = AddFindingArgs(
            scanner="manual", url=f"{ORIGIN}/rest/basket/26", method="GET",
            param_name="id", param_location="path", technique="IDOR / BOLA",
            severity="high", confidence="confirmed", payload="", evidence="same body",
            access_task_id=acc.json()["task_id"],
            anonymous_task_id=anon.json()["task_id"],
        )
        result = asyncio.run(registry["add_finding"].handler(
            ToolContext(run_id="run-1", task_id="t-1", role="exploit-validator"), args))
        assert result.ok is False
        assert "same_identity is true" in result.content


# ── query strings and request_sha256 ─────────────────────────────────────────


class TestQueryStringAndRequestHash:
    def test_finding_with_a_query_string_is_accepted(self, scene):
        from pwnproxy.services.pwnagent.api_client import ApiReply
        from pwnproxy.services.pwnagent.tool_contract import ToolContext
        from pwnproxy.services.pwnagent.tools import AddFindingArgs, build_tool_registry

        captured: list = []
        url = f"{ORIGIN}/rest/basket/64?id=5"
        acc = _replay(scene, captured, {"flow_id": 2, "url": url})
        assert acc.status_code == 200
        anon = _replay(scene, captured, {"flow_id": 2, "url": url, "without_session": True},
                       status=401)
        assert anon.status_code == 200

        class Api:
            async def call(self, method, path, *, params=None, json=None):
                if method == "GET" and path.startswith("/api/v1/tasks/"):
                    tid = path.rsplit("/", 1)[-1]
                    return ApiReply(200, data=scene.get(f"/api/v1/tasks/{tid}").json())
                if method == "POST" and path == "/api/v1/findings":
                    return ApiReply(200, data={"id": 1, "scanner": "manual", "duplicate": False})
                raise AssertionError(f"unexpected {method} {path}")

        registry = build_tool_registry(Api(), wait_s=0, sleep=_no_sleep)
        args = AddFindingArgs(
            scanner="manual", url=url, method="GET", param_name="id",
            param_location="query", technique="IDOR / BOLA", severity="high",
            confidence="confirmed", payload="", evidence="same body",
            access_task_id=acc.json()["task_id"],
            anonymous_task_id=anon.json()["task_id"],
        )
        result = asyncio.run(registry["add_finding"].handler(
            ToolContext(run_id="run-1", task_id="t-1", role="exploit-validator"), args))
        assert result.ok is True, result.content

    def test_two_replays_with_different_ids_are_refused(self, scene):
        from pwnproxy.services.pwnagent.api_client import ApiReply
        from pwnproxy.services.pwnagent.tool_contract import ToolContext
        from pwnproxy.services.pwnagent.tools import AddFindingArgs, build_tool_registry

        captured: list = []
        acc = _replay(scene, captured, {"flow_id": 2, "url": f"{ORIGIN}/rest/basket/64?id=5"})
        anon = _replay(scene, captured, {"flow_id": 2, "url": f"{ORIGIN}/rest/basket/64?id=6",
                                          "without_session": True}, status=401)
        assert (acc.status_code, anon.status_code) == (200, 200)

        class Api:
            async def call(self, method, path, *, params=None, json=None):
                if method == "GET" and path.startswith("/api/v1/tasks/"):
                    tid = path.rsplit("/", 1)[-1]
                    return ApiReply(200, data=scene.get(f"/api/v1/tasks/{tid}").json())
                if method == "POST" and path == "/api/v1/findings":
                    return ApiReply(200, data={"id": 1, "scanner": "manual", "duplicate": False})
                raise AssertionError(f"unexpected {method} {path}")

        registry = build_tool_registry(Api(), wait_s=0, sleep=_no_sleep)
        args = AddFindingArgs(
            scanner="manual", url=f"{ORIGIN}/rest/basket/64?id=5", method="GET",
            param_name="id", param_location="query", technique="IDOR / BOLA",
            severity="high", confidence="confirmed", payload="", evidence="same body",
            access_task_id=acc.json()["task_id"],
            anonymous_task_id=anon.json()["task_id"],
        )
        result = asyncio.run(registry["add_finding"].handler(
            ToolContext(run_id="run-1", task_id="t-1", role="exploit-validator"), args))
        assert result.ok is False
        assert "different requests" in result.content

    def test_task_result_carries_request_sha256(self, scene):
        captured: list = []
        r = _replay(scene, captured, {"flow_id": 2, "url": f"{ORIGIN}/rest/basket/64?id=5"})
        task = scene.get(f"/api/v1/tasks/{r.json()['task_id']}").json()
        assert isinstance(task["result"]["request_sha256"], str)
        assert len(task["result"]["request_sha256"]) == 64


# ── body_sha256 ──────────────────────────────────────────────────────────────


class TestBodySha256:
    def test_same_json_different_key_order_hashes_equal(self):
        a = json.dumps({"a": 1, "b": [1, 2], "c": {"x": 1, "y": 2}})
        b = json.dumps({"c": {"y": 2, "x": 1}, "b": [1, 2], "a": 1})
        assert ac.body_sha256(a) == ac.body_sha256(b)

    def test_different_json_hashes_differ(self):
        assert ac.body_sha256('{"a": 1}') != ac.body_sha256('{"a": 2}')

    def test_non_json_is_hashed_byte_for_byte_and_never_raises(self):
        assert ac.body_sha256("plain") == hashlib.sha256(b"plain").hexdigest()
        assert ac.body_sha256(b"\x00\x01") == hashlib.sha256(b"\x00\x01").hexdigest()
        for garbage in (None, "", "   ", "{bad json", b"\xff\xfe", 123, object()):
            assert ac.body_sha256(garbage) is None or isinstance(ac.body_sha256(garbage), str)

    def test_route_stores_body_sha256_on_the_full_body_before_truncation(self, scene):
        big = json.dumps({"pad": "x" * 20000, "a": 1})
        captured: list = []
        r = _replay(scene, captured, {"flow_id": 2}, resp_text=big)
        assert r.status_code == 200
        body = r.json()
        assert body["body_truncated"] is True  # truncated in the answer...
        # ...but the hash is over the FULL body.
        assert body["body_sha256"] == ac.body_sha256(big)
        task = scene.get(f"/api/v1/tasks/{body['task_id']}").json()
        assert task["result"]["body_sha256"] == ac.body_sha256(big)
        assert task["result"]["session_sent"] is True


# ── The gate (pure) ──────────────────────────────────────────────────────────


def _task(task_id="t", *, method="GET", url=f"{ORIGIN}/api/Feedbacks/", status_code=200,
          session_sent=True, same_identity=None, body_sha256="H", status="completed",
          type_="repeater", request_sha256="REQ") -> dict:
    return {
        "id": task_id,
        "type": type_,
        "status": status,
        "config": {"method_sent": method, "url_sent": url},
        "result": {
            "status_code": status_code, "session_sent": session_sent,
            "same_identity": same_identity, "body_sha256": body_sha256,
            "request_sha256": request_sha256,
        },
    }


def _finding(**over) -> dict:
    base = {
        "confidence": "confirmed", "method": "GET", "url": f"{ORIGIN}/api/Feedbacks/",
        "technique": "IDOR / BOLA on another user's feedback", "scanner": "manual",
    }
    base.update(over)
    return base


class TestGatePure:
    def test_the_real_public_list_case_is_refused(self):
        outcome = ac.check_anonymous_control(
            finding=_finding(),
            access_task=_task("acc", body_sha256="SAME"),
            anonymous_task=_task("anon", session_sent=False, body_sha256="SAME"),
            access_task_id="acc", anonymous_task_id="anon",
        )
        assert outcome.ok is False
        assert "same body" in outcome.message
        assert "missing authentication" in outcome.message

    def test_anonymous_401_with_access_200_is_the_positive_case(self):
        outcome = ac.check_anonymous_control(
            finding=_finding(),
            access_task=_task("acc", body_sha256="A"),
            anonymous_task=_task("anon", session_sent=False, status_code=401, body_sha256="B"),
            access_task_id="acc", anonymous_task_id="anon",
        )
        assert outcome == ac.ControlOutcome(ok=True)

    def test_missing_both_task_ids_is_refused_with_the_replay_instruction(self):
        outcome = ac.check_anonymous_control(
            finding=_finding(), access_task=None, anonymous_task=None,
            access_task_id=None, anonymous_task_id=None,
        )
        assert outcome.ok is False
        assert "without_session" in outcome.message
        assert "access_task_id" in outcome.message and "anonymous_task_id" in outcome.message

    def test_missing_one_task_id_is_refused(self):
        outcome = ac.check_anonymous_control(
            finding=_finding(), access_task=_task("acc"), anonymous_task=None,
            access_task_id="acc", anonymous_task_id=None,
        )
        assert outcome.ok is False
        assert "anonymous_task_id is missing" in outcome.message

    def test_access_task_same_identity_true_is_refused(self):
        outcome = ac.check_anonymous_control(
            finding=_finding(),
            access_task=_task("acc", same_identity=True),
            anonymous_task=_task("anon", session_sent=False, status_code=401),
            access_task_id="acc", anonymous_task_id="anon",
        )
        assert outcome.ok is False
        assert "same_identity" in outcome.message

    def test_access_task_not_2xx_is_refused(self):
        outcome = ac.check_anonymous_control(
            finding=_finding(),
            access_task=_task("acc", status_code=403),
            anonymous_task=_task("anon", session_sent=False, status_code=401),
            access_task_id="acc", anonymous_task_id="anon",
        )
        assert outcome.ok is False
        assert "did not answer 2xx" in outcome.message

    def test_anonymous_task_with_session_sent_is_refused(self):
        outcome = ac.check_anonymous_control(
            finding=_finding(),
            access_task=_task("acc"),
            anonymous_task=_task("anon", session_sent=True, status_code=401),
            access_task_id="acc", anonymous_task_id="anon",
        )
        assert outcome.ok is False
        assert "without_session" in outcome.message

    def test_different_url_or_method_is_refused(self):
        other = ac.check_anonymous_control(
            finding=_finding(),
            access_task=_task("acc"),
            anonymous_task=_task("anon", url=f"{ORIGIN}/api/other/", session_sent=False,
                                 status_code=401),
            access_task_id="acc", anonymous_task_id="anon",
        )
        assert other.ok is False
        assert "finding's own URL" in other.message
        # Both replays agree with each other (HEAD) but not with the finding (GET).
        method = ac.check_anonymous_control(
            finding=_finding(),
            access_task=_task("acc", method="HEAD"),
            anonymous_task=_task("anon", method="HEAD", session_sent=False, status_code=401),
            access_task_id="acc", anonymous_task_id="anon",
        )
        assert method.ok is False
        assert "finding's own method" in method.message

    def test_tentative_or_inferred_is_not_blocked(self):
        for confidence in ("tentative", "inferred"):
            outcome = ac.check_anonymous_control(
                finding=_finding(confidence=confidence), access_task=None, anonymous_task=None,
                access_task_id=None, anonymous_task_id=None,
            )
            assert outcome.ok is True

    def test_other_classes_are_not_blocked(self):
        outcome = ac.check_anonymous_control(
            finding=_finding(technique="SQL injection in the feedback search"),
            access_task=None, anonymous_task=None,
            access_task_id=None, anonymous_task_id=None,
        )
        assert outcome.ok is True

    def test_mutating_method_is_not_blocked(self):
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            outcome = ac.check_anonymous_control(
                finding=_finding(method=method), access_task=None, anonymous_task=None,
                access_task_id=None, anonymous_task_id=None,
            )
            assert outcome.ok is True

    def test_a_failed_access_task_or_other_type_is_refused(self):
        for task_id, task in (
            ("a", _task("a", status="running")),
            ("b", _task("b", type_="scan")),
        ):
            outcome = ac.check_anonymous_control(
                finding=_finding(), access_task=task,
                anonymous_task=_task("anon", session_sent=False, status_code=401),
                access_task_id=task_id, anonymous_task_id="anon",
            )
            assert outcome.ok is False


class TestVocabulary:
    def test_access_control_class_uses_the_shared_vocabulary(self):
        assert ac.access_control_class("IDOR", "manual") == "access_control"
        assert ac.access_control_class("broken access control", "") == "access_control"
        assert ac.access_control_class("otra cuenta", "") == "access_control"
        assert ac.access_control_class("SQL injection", "") == "injection"
        assert ac.access_control_class("", "xss") == "xss"
        assert ac.access_control_class(None, None) == "other"

    def test_gated_method_only_get_and_head(self):
        assert ac.gated_method("GET") is True
        assert ac.gated_method("head") is True
        assert ac.gated_method("POST") is False
        assert ac.gated_method(None) is False


# ── add_finding tool: the gate wired end to end ─────────────────────────────


class _FakeApi:
    """Canned API: POST /api/v1/findings and GET /api/v1/tasks/{id}."""

    def __init__(self, tasks: dict[str, dict]) -> None:
        self.tasks = tasks
        self.calls: list[tuple[str, str, dict | None, object]] = []

    async def call(self, method, path, *, params=None, json=None):
        self.calls.append((method, path, dict(params) if params else None, json))
        if method == "GET" and path.startswith("/api/v1/tasks/"):
            task_id = path.rsplit("/", 1)[-1]
            if task_id in self.tasks:
                return ApiReply(status=200, data=self.tasks[task_id])
            return ApiReply(status=404, data={"detail": "Task not found"})
        if method == "POST" and path == "/api/v1/findings":
            return ApiReply(status=200, data={"id": 1, "scanner": "manual", "duplicate": False})
        raise AssertionError(f"unexpected API call: {method} {path}")


async def _no_sleep(_s: float) -> None:
    return None


def _ctx():
    from pwnproxy.services.pwnagent.tool_contract import ToolContext

    return ToolContext(run_id="run-1", task_id="t-1", role="exploit-validator")


def _finding_args(**over):
    from pwnproxy.services.pwnagent.tools import AddFindingArgs

    base = dict(
        scanner="manual", url=f"{ORIGIN}/api/Feedbacks/", method="GET",
        param_name="id", param_location="query", technique="IDOR / BOLA",
        severity="high", confidence="confirmed", payload="", evidence="same body",
    )
    base.update(over)
    return AddFindingArgs(**base)


    def test_missing_request_sha256_is_refused_with_a_clear_reason(self):
        for which, access, anon in (
            ("access_task_id", _task("acc", request_sha256=None), _task("anon", request_sha256="R")),
            ("anonymous_task_id", _task("acc", request_sha256="R"), _task("anon", request_sha256=None)),
        ):
            outcome = ac.check_anonymous_control(
                finding=_finding(), access_task=access, anonymous_task=anon,
                access_task_id="acc", anonymous_task_id="anon",
            )
            assert outcome.ok is False
            assert f"{which} carries no request_sha256" in outcome.message

    def test_request_sha256_differs_is_refused(self):
        outcome = ac.check_anonymous_control(
            finding=_finding(),
            access_task=_task("acc", request_sha256="A"),
            anonymous_task=_task("anon", session_sent=False, status_code=401, request_sha256="B"),
            access_task_id="acc", anonymous_task_id="anon",
        )
        assert outcome.ok is False
        assert "different requests" in outcome.message
        assert "request_sha256 differs" in outcome.message


class TestRequestSha256AndUrlKey:
    def test_request_sha256_ignores_headers_and_sorts_nothing(self):
        # Same method + URL + body -> same hash; a different query differs.
        assert ac.request_sha256("GET", f"{ORIGIN}/x?id=5", "") == ac.request_sha256(
            "get", f"{ORIGIN}/x?id=5", ""
        )
        assert ac.request_sha256("GET", f"{ORIGIN}/x?id=5", "") != ac.request_sha256(
            "GET", f"{ORIGIN}/x?id=6", ""
        )
        assert ac.request_sha256("GET", f"{ORIGIN}/x", "a") != ac.request_sha256(
            "GET", f"{ORIGIN}/x", "b"
        )

    def test_url_key_strips_userinfo_query_and_fragment(self):
        assert ac.url_key("http://u:p@h/x?id=5#f") == "http://h/x"
        assert ac.url_key(f"{ORIGIN}/x/?id=5") == ac.url_key(f"{ORIGIN}/x")
        assert ac.url_key(None) == ""

    def test_request_sha256_is_exception_free(self):
        for bad in (None, "", 123, object()):
            assert ac.request_sha256(bad, None, None) is None


class TestAddFindingTool:
    def test_public_list_case_is_refused_and_nothing_is_stored(self):
        tasks = {
            "acc": _task("acc", body_sha256="SAME"),
            "anon": _task("anon", session_sent=False, body_sha256="SAME"),
        }
        api = _FakeApi(tasks)
        registry = build_tool_registry(api, wait_s=0, sleep=_no_sleep)
        definition = registry["add_finding"]
        result = asyncio.run(definition.handler(
            _ctx(), _finding_args(access_task_id="acc", anonymous_task_id="anon")))
        assert result.ok is False
        assert "same body" in result.content
        assert [c[1] for c in api.calls if c[0] == "POST"] == []  # nothing stored

    def test_positive_case_is_stored_with_both_task_ids_in_extra(self):
        tasks = {
            "acc": _task("acc", body_sha256="A"),
            "anon": _task("anon", session_sent=False, status_code=401, body_sha256="B"),
        }
        api = _FakeApi(tasks)
        registry = build_tool_registry(api, wait_s=0, sleep=_no_sleep)
        definition = registry["add_finding"]
        result = asyncio.run(definition.handler(
            _ctx(), _finding_args(access_task_id="acc", anonymous_task_id="anon")))
        assert result.ok is True
        post = [c for c in api.calls if c[0] == "POST"]
        assert len(post) == 1
        assert (
            post[0][3]["scanner"],
            post[0][3]["extra"],
        ) == (
            "pwnagent",
            {
                "access_task_id": "acc",
                "anonymous_task_id": "anon",
                "reported_by": "exploit-validator",
                "reported_scanner": "manual",
            },
        )

    def test_missing_ids_is_refused_with_the_instruction(self):
        api = _FakeApi({})
        registry = build_tool_registry(api, wait_s=0, sleep=_no_sleep)
        definition = registry["add_finding"]
        result = asyncio.run(definition.handler(_ctx(), _finding_args()))
        assert result.ok is False
        assert "without_session" in result.content
        assert "access_task_id" in result.content and "anonymous_task_id" in result.content
        assert [c[1] for c in api.calls if c[0] == "POST"] == []

    def test_a_mutating_finding_is_stored_without_the_gate(self):
        api = _FakeApi({})
        registry = build_tool_registry(api, wait_s=0, sleep=_no_sleep)
        definition = registry["add_finding"]
        result = asyncio.run(definition.handler(
            _ctx(), _finding_args(method="POST", technique="IDOR / BOLA")))
        assert result.ok is True
        assert any(c[0] == "POST" for c in api.calls)

    def test_a_tentative_finding_is_stored_without_the_gate(self):
        api = _FakeApi({})
        registry = build_tool_registry(api, wait_s=0, sleep=_no_sleep)
        definition = registry["add_finding"]
        result = asyncio.run(definition.handler(
            _ctx(), _finding_args(confidence="tentative")))
        assert result.ok is True
        assert any(c[0] == "POST" for c in api.calls)

    def test_descriptions_mention_the_anonymous_control(self):
        api = _FakeApi({})
        registry = build_tool_registry(api, wait_s=0, sleep=_no_sleep)
        add = registry["add_finding"].description
        assert "without_session=true" in add
        assert "access_task_id" in add and "anonymous_task_id" in add
        assert "missing authentication" in add
        replay = registry["replay_flow"].description
        assert "without_session=true" in replay
        assert "body_sha256" in replay
