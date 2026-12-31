"""Replay-flow with session identity: the real two-user case (31-dic-2026).

The first real PwnAgent run could not tell two captured users apart: it chose
the LOGIN flow of user 2 as ``session_flow_id`` (a login carries no
``Authorization`` -- its token is in the response body), swapped the template's
Authorization for harmless cookies, read the ``401`` as an expired session and
ended up asking a human for a session that was already captured.

The contract pinned here:

- a login flow chosen as ``session_flow_id`` for a template that sends
  ``Authorization`` is a ``422`` before anything is sent, naming a later
  same-origin flow of that user when one exists;
- a ``header_overrides`` Authorization allows it; a cookie-only template is
  untouched;
- the answer carries ``template_identity``, ``used_identity`` and
  ``same_identity`` (labels only -- never a token or a cookie) and the task
  result keeps them;
- the existing same-origin / scope / host rules run first and unchanged;
- the token from the login response is never sent and never echoed.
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

#: Ordered like the real capture: login of user 1, its later session flow, login
#: of user 2, its later session flow (id 4, the newest).
SEEDED = [
    dict(  # 1: login of user 1 -- no Authorization; token in the response body.
        method="POST", url=f"{ORIGIN}/rest/user/login", status_code=200,
        request_headers={"Host": "juice.test:3000", "Content-Type": "application/json"},
        request_body=b'{"email":"juice-user@juice.com","password":"x"}',
        response_headers={"Content-Type": "application/json"},
        response_body=json.dumps({"authentication": {"token": TOKEN_1}}).encode(),
    ),
    dict(  # 2: user 1 session flow.
        method="GET", url=f"{ORIGIN}/rest/basket/26", status_code=200,
        request_headers={"Host": "juice.test:3000", "Authorization": f"Bearer {TOKEN_1}",
                         "Cookie": "sid=cookie-user-1"},
    ),
    dict(  # 3: login of user 2.
        method="POST", url=f"{ORIGIN}/rest/user/login", status_code=200,
        request_headers={"Host": "juice.test:3000", "Content-Type": "application/json"},
        request_body=b'{"email":"juice-user2@juice.com","password":"y"}',
        response_headers={"Content-Type": "application/json"},
        response_body=json.dumps({"authentication": {"token": TOKEN_2}}).encode(),
    ),
    dict(  # 4: user 2 session flow (carries the login-3 token).
        method="GET", url=f"{ORIGIN}/rest/basket/64", status_code=200,
        request_headers={"Host": "juice.test:3000", "Authorization": f"Bearer {TOKEN_2}",
                         "Cookie": "sid=cookie-user-2"},
    ),
    dict(  # 5: a flow of user 2 on another origin (same-origin rule test).
        method="GET", url="http://other.test:80/x", status_code=200,
        request_headers={"Authorization": f"Bearer {TOKEN_2}"},
    ),
]


@pytest.fixture
def scene(api_client):
    app.state.hook_bus = HookBus()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        traffic_engine = create_async_engine(f"sqlite+aiosqlite:///{Path(tmp) / 'traffic.db'}")
        task_engine = create_task_engine(str(tmp))

        async def _init():
            async with traffic_engine.begin() as conn:
                await conn.run_sync(CoreBase.metadata.create_all)
            await init_task_db(task_engine)

        asyncio.run(_init())
        task_store = TaskStore(task_engine)
        asyncio.run(task_store.init())

        session_mgr = MagicMock()
        session_mgr.active_name = "juice-shop"
        session_mgr.task_store = task_store
        session_mgr.scope = ScopeConfig({"enabled": True, "in_scope": ["juice.test"]})
        session_mgr.get_traffic_engine.return_value = traffic_engine
        app.state.session_manager = session_mgr

        factory = sessionmaker(traffic_engine, class_=AsyncSession, expire_on_commit=False)

        async def _seed():
            async with factory() as session:
                for row in SEEDED:
                    session.add(FlowRecord(
                        method=row["method"], url=row["url"], status_code=row["status_code"],
                        request_headers=row["request_headers"], request_body=row.get("request_body"),
                        response_headers=row.get("response_headers", {}),
                        response_body=row.get("response_body"), timestamp=datetime.utcnow(),
                    ))
                await session.commit()

        asyncio.run(_seed())

        with api_client(app) as client:
            yield client

        asyncio.run(traffic_engine.dispose())
        asyncio.run(task_engine.dispose())


def _mock_engine(captured: list, status: int = 200, resp_text: str = '{"ok": true}'):
    mock_resp = MagicMock()
    mock_resp.status_code = status
    mock_resp.headers = {"content-type": "application/json"}
    mock_resp.text = resp_text
    engine = MagicMock()
    engine.send = AsyncMock(side_effect=lambda parsed, **kw: captured.append(parsed) or mock_resp)
    engine.close = AsyncMock()
    return engine


def _replay(scene, captured, payload, *, status=200, resp_text='{"ok": true}'):
    with patch("pwnproxy.transport.rest.flow_replay.RepeaterEngine",
               return_value=_mock_engine(captured, status=status, resp_text=resp_text)):
        return scene.post("/api/v1/repeater/replay-flow", json=payload)


class TestLoginFlowRefusedAsSession:
    def test_login_as_session_for_an_auth_template_is_422_and_names_a_later_flow(self, scene):
        captured: list = []
        # Template flow 2 (user 1, Authorization) with login flow 3 as session.
        r = _replay(scene, captured, {"flow_id": 2, "session_flow_id": 3})
        assert (r.status_code, captured) == (422, [])
        detail = r.json()["detail"]
        assert "no Authorization header" in detail
        assert "response body" in detail
        assert "flow 4" in detail  # the later flow of that user is named
        assert TOKEN_2 not in r.text
        assert TOKEN_1 not in r.text

    def test_login_as_session_names_the_users_later_flow(self, scene):
        captured: list = []
        r = _replay(scene, captured, {"flow_id": 4, "session_flow_id": 1})
        assert (r.status_code, captured) == (422, [])
        assert "flow 2" in r.json()["detail"]
        assert TOKEN_1 not in r.text

    def test_login_as_session_without_a_later_flow_still_refuses(self, scene):
        # Login flow 1 as session for flow 2 while flow 2 itself is the only
        # later flow -- the check finds flow 2 (it carries the token). To test
        # the "no later flow" branch, use a login whose token never recurs.
        traffic = app.state.session_manager.get_traffic_engine.return_value
        factory = sessionmaker(traffic, class_=AsyncSession, expire_on_commit=False)
        lonely = make_token({"id": 99, "email": "nobody@juice.com"})

        async def add():
            async with factory() as s:
                s.add(FlowRecord(
                    method="POST", url=f"{ORIGIN}/rest/user/login", status_code=200,
                    request_headers={"Host": "juice.test:3000"},
                    request_body=b"{}",
                    response_headers={},
                    response_body=json.dumps({"authentication": {"token": lonely}}).encode(),
                    timestamp=datetime.utcnow(),
                ))
                await s.commit()

        asyncio.run(add())
        captured: list = []
        r = _replay(scene, captured, {"flow_id": 2, "session_flow_id": 6})
        assert (r.status_code, captured) == (422, [])
        detail = r.json()["detail"]
        assert "no Authorization header" in detail
        assert "flow " not in detail.split("session_flow_id")[-1] or "flow 6" in detail
        assert lonely not in r.text

    def test_header_overrides_authorization_allows_the_login_session(self, scene):
        captured: list = []
        r = _replay(scene, captured, {
            "flow_id": 2, "session_flow_id": 3,
            "header_overrides": {"Authorization": "Bearer MANUAL-TOKEN"},
        })
        assert r.status_code == 200
        lowered = {k.lower(): v for k, v in captured[0]["headers"].items()}
        assert lowered["authorization"] == "Bearer MANUAL-TOKEN"

    def test_cookie_only_template_keeps_working(self, scene):
        # A template without Authorization: the refusal never fires.
        captured: list = []
        r = _replay(scene, captured, {"flow_id": 1, "session_flow_id": 2, "method": "GET"})
        assert r.status_code == 200
        lowered = {k.lower(): v for k, v in captured[0]["headers"].items()}
        assert lowered["authorization"] == f"Bearer {TOKEN_1}"


class TestIdentityInReplayAnswer:
    def test_owner_own_session_is_same_identity_true(self, scene):
        captured: list = []
        r = _replay(scene, captured, {"flow_id": 2, "session_flow_id": 2})
        assert r.status_code == 200
        body = r.json()
        assert body["session_flow_id"] == 2
        assert body["template_identity"] == {
            "subject": "26", "email": "juice-user@juice.com", "username": None, "expired": None,
        }
        assert body["used_identity"] == body["template_identity"]
        assert body["same_identity"] is True

    def test_cross_user_session_is_same_identity_false(self, scene):
        captured: list = []
        r = _replay(scene, captured, {"flow_id": 2, "session_flow_id": 4})
        assert r.status_code == 200
        body = r.json()
        assert body["template_identity"]["email"] == "juice-user@juice.com"
        assert body["used_identity"]["email"] == "juice-user2@juice.com"
        assert body["same_identity"] is False
        assert TOKEN_1 not in r.text
        assert TOKEN_2 not in r.text
        assert "cookie-user-1" not in r.text
        assert "cookie-user-2" not in r.text

    def test_opaque_template_identity_is_none_and_same_identity_unknown(self, scene):
        captured: list = []
        # Template flow 1 (login, no session) with user 2 session: template has
        # no identity -> same_identity is None, never "same".
        r = _replay(scene, captured, {"flow_id": 1, "session_flow_id": 4, "method": "GET"})
        assert r.status_code == 200
        body = r.json()
        assert body["template_identity"] is None
        assert body["used_identity"]["email"] == "juice-user2@juice.com"
        assert body["same_identity"] is None

    def test_task_result_keeps_identity_fields(self, scene):
        captured: list = []
        r = _replay(scene, captured, {"flow_id": 2, "session_flow_id": 4})
        assert r.status_code == 200
        task_id = r.json()["task_id"]
        task = scene.get(f"/api/v1/tasks/{task_id}").json()
        result = task["result"]
        assert result["used_identity"]["email"] == "juice-user2@juice.com"
        assert result["same_identity"] is False
        assert TOKEN_1 not in json.dumps(task)
        assert TOKEN_2 not in json.dumps(task)


class TestExistingRulesRunFirst:
    def test_out_of_scope_refused_before_the_login_check(self, scene):
        captured: list = []
        r = _replay(scene, captured,
                    {"flow_id": 2, "url": "http://evil.invalid/x", "session_flow_id": 3})
        assert (r.status_code, captured) == (422, [])
        assert r.json()["detail"]["reason"] == "out_of_scope"

    def test_other_origin_session_is_refused_by_same_origin_not_the_login_rule(self, scene):
        captured: list = []
        r = _replay(scene, captured, {"flow_id": 2, "session_flow_id": 5})
        assert (r.status_code, captured) == (422, [])
        assert "same origin" in r.json()["detail"]
