"""Security contract tests for ``/api/v1/cartographer/*`` (Lote 3A).

Covers, in order of the frozen contract:

- ``401`` without a token on both endpoints (the middleware is the only
  guard; these routes must never be reachable unauthenticated).
- ``403`` with an ``agent``-scope token sending ``extension_dir`` (the exact
  fixed body ``{"detail": FORBIDDEN_SCOPE_DETAIL}``), while the same token
  WITHOUT ``extension_dir`` is accepted (``202``): the filesystem path is the
  full-scope-only surface.
- ``409`` without an active session, ``409`` with ``fetch_static_assets``
  and a closed target gate (structured ``TargetBlockedDetail``), and ``409``
  when a run is already queued/running in the session — every refusal
  leaves no task row behind.
- ``422`` (full token) for an extension directory that does not exist, has
  no ``manifest.json``, references a script outside the root or contains a
  symlink escaping it — validated BEFORE any task row is created.
- **Zero secrets end-to-end**: traffic seeded with bearer tokens, session
  cookies and PII-bearing bodies must never surface in the map JSON, the
  ``cartographer.completed`` event or any text cell of ``cartographer.db``.
"""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.store import TaskStore
from pwnproxy.services.session.target_policy import build_target_blocked_message
from pwnproxy.shared.bus.topics import CARTOGRAPHER_COMPLETED
from pwnproxy.shared.db import Base as CoreBase
from pwnproxy.shared.db import FlowRecord
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.task_model import create_task_engine, init_task_db
from pwnproxy.transport.rest.app import app
from pwnproxy.transport.rest.auth import (
    FORBIDDEN_SCOPE_DETAIL,
    MISSING_TOKEN_DETAIL,
    WWW_AUTHENTICATE,
)

#: Secrets seeded into the traffic; NONE of them may ever surface.
SECRET_JWT = "super-secret-jwt"
SECRET_COOKIE = "top-secret-cookie"
SECRET_EMAIL = "alice@corp.test"
SECRET_API_KEY = "sk-live-999999"
SECRET_LEAK_KEY = "user@email.com"
ALL_SECRETS = (
    SECRET_JWT,
    SECRET_COOKIE,
    SECRET_EMAIL,
    SECRET_API_KEY,
    SECRET_LEAK_KEY,
)

_NO_SESSION_DETAIL = "No active session — select or create a session first"
_DUPLICATE_RUN_DETAIL = "A cartographer run is already active in this session"


# ── Harness (mirrors tests/api/test_cartographer.py; kept self-contained) ───


async def _seed_traffic(engine, flows: list[dict]) -> None:
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        for flow in flows:
            session.add(
                FlowRecord(
                    method=flow["method"],
                    url=flow["url"],
                    request_headers=flow.get("request_headers") or {},
                    request_body=flow.get("request_body"),
                    status_code=flow.get("status_code"),
                    response_headers=flow.get("response_headers") or {},
                    response_body=flow.get("response_body"),
                    response_body_truncated=flow.get("response_body_truncated", False),
                )
            )
        await session.commit()


def _wait_for_task(client, task_id: str, timeout_s: float = 30.0) -> dict:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        resp = client.get(f"/api/v1/tasks/{task_id}")
        assert resp.status_code == 200
        body = resp.json()
        if body["status"] in ("completed", "failed", "cancelled"):
            return body
        time.sleep(0.05)
    raise AssertionError(f"cartographer task {task_id} did not finish in {timeout_s}s")


@pytest.fixture
def cartographer_app(api_client, tmp_path):
    """Session manager + real engines + TaskStore on the API app (full token)."""
    traffic_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'traffic.db').as_posix()}"
    )
    cartographer_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'cartographer.db').as_posix()}"
    )
    task_engine = create_task_engine(str(tmp_path))

    async def _init() -> None:
        async with traffic_engine.begin() as conn:
            await conn.run_sync(CoreBase.metadata.create_all)
        await init_task_db(task_engine)

    asyncio.run(_init())

    task_store = TaskStore(task_engine)
    asyncio.run(task_store.init())

    sm = MagicMock()
    sm.has_active_session = True
    sm.active_name = "demo"
    sm.active_path = tmp_path / "session"
    sm.scope = ScopeConfig({"enabled": True, "in_scope": ["*://app.example.com/*"]})
    sm.get_traffic_engine.return_value = traffic_engine
    sm.get_cartographer_engine.return_value = cartographer_engine
    sm.task_store = task_store

    app.state.session_manager = sm
    app.state.hook_bus = HookBus()
    app.state.llm_client = None

    with api_client(app) as client:
        yield SimpleNamespace(
            client=client,
            sm=sm,
            tmp_path=tmp_path,
            task_store=task_store,
            hook_bus=app.state.hook_bus,
            traffic_engine=traffic_engine,
        )

    asyncio.run(traffic_engine.dispose())
    asyncio.run(cartographer_engine.dispose())
    asyncio.run(task_engine.dispose())
    for attribute in ("session_manager", "hook_bus", "llm_client",
                      "cartographer_engine", "traffic_engine", "task_store"):
        if hasattr(app.state, attribute):
            delattr(app.state, attribute)


def _dump_db_text(db_path: Path) -> str:
    """Every cell of every table of a SQLite file, stringified."""
    chunks: list[str] = []
    connection = sqlite3.connect(db_path)
    try:
        tables = connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
        for (table,) in tables:
            rows = connection.execute(f'SELECT * FROM "{table}"').fetchall()
            chunks.extend(repr(row) for row in rows)
    finally:
        connection.close()
    return "\n".join(chunks)


def _task_count(store: TaskStore) -> int:
    return asyncio.run(store.count(task_type="cartographer", session_name="demo"))


# ── 401: the middleware must guard both routes ──────────────────────────────


class TestUnauthenticated:
    def test_run_without_token_is_401(self):
        with TestClient(app) as client:
            resp = client.post("/api/v1/cartographer/run", json={})
            assert resp.status_code == 401
            assert resp.json() == {"detail": MISSING_TOKEN_DETAIL}
            assert resp.headers["www-authenticate"] == WWW_AUTHENTICATE

    def test_map_without_token_is_401(self):
        with TestClient(app) as client:
            resp = client.get("/api/v1/cartographer/map")
            assert resp.status_code == 401
            assert resp.json() == {"detail": MISSING_TOKEN_DETAIL}
            assert resp.headers["www-authenticate"] == WWW_AUTHENTICATE


# ── 403/202: extension_dir is the full-scope-only surface ───────────────────


class TestExtensionDirScope:
    def test_agent_token_with_extension_dir_is_403(self, agent_client):
        resp = agent_client.post(
            "/api/v1/cartographer/run", json={"extension_dir": "/some/path"}
        )
        assert resp.status_code == 403
        # The exact fixed body: the scope is never named, no oracle.
        assert resp.json() == {"detail": FORBIDDEN_SCOPE_DETAIL}

    def test_agent_token_without_extension_dir_is_accepted(
        self, cartographer_app, agent_client
    ):
        agent_client.__enter__()
        try:
            resp = agent_client.post("/api/v1/cartographer/run", json={})
            assert resp.status_code == 202, resp.text
            body = resp.json()
            assert body["status"] == "queued"
            task = _wait_for_task(agent_client, body["task_id"])
            assert task["status"] == "completed", task.get("error")
        finally:
            agent_client.__exit__(None, None, None)


# ── 409: session, target gate and the single-run slot ───────────────────────


class TestRunGates:
    def test_run_without_active_session_is_409(self, cartographer_app):
        cartographer_app.sm.has_active_session = False
        resp = cartographer_app.client.post("/api/v1/cartographer/run", json={})
        assert resp.status_code == 409
        assert resp.json() == {"detail": _NO_SESSION_DETAIL}
        assert _task_count(cartographer_app.task_store) == 0
        # The map endpoint is gated the same way.
        resp = cartographer_app.client.get("/api/v1/cartographer/map")
        assert resp.status_code == 409
        assert resp.json() == {"detail": _NO_SESSION_DETAIL}

    @pytest.mark.parametrize(
        ("scope_config", "expected_reason"),
        [
            ({"enabled": False, "in_scope": []}, "scope_off"),
            ({"enabled": True, "in_scope": []}, "scope_no_rules"),
        ],
    )
    def test_fetch_static_assets_with_closed_gate_is_409(
        self, cartographer_app, scope_config, expected_reason
    ):
        cartographer_app.sm.scope = ScopeConfig(scope_config)
        resp = cartographer_app.client.post(
            "/api/v1/cartographer/run", json={"fetch_static_assets": True}
        )
        assert resp.status_code == 409
        detail = resp.json()["detail"]
        assert detail["reason"] == expected_reason
        assert detail["message"]  # server-owned sentence, never empty
        assert detail["urls"] == []
        assert detail["message"] == build_target_blocked_message(
            expected_reason, job="Cartographer"
        )
        # A refusal must not leave a task row behind.
        assert _task_count(cartographer_app.task_store) == 0

    @pytest.mark.parametrize("seed_status", ["queued", "running"])
    def test_duplicate_active_run_is_409(self, cartographer_app, seed_status):
        async def _seed() -> None:
            task_id = await cartographer_app.task_store.create(
                "cartographer", {}, session_name="demo"
            )
            if seed_status == "running":
                await cartographer_app.task_store.update(task_id, status="running")

        asyncio.run(_seed())
        resp = cartographer_app.client.post("/api/v1/cartographer/run", json={})
        assert resp.status_code == 409
        assert resp.json() == {"detail": _DUPLICATE_RUN_DETAIL}
        # No second row was created.
        assert _task_count(cartographer_app.task_store) == 1

    def test_completed_run_does_not_block_a_new_one(self, cartographer_app):
        """The 409 is about ACTIVE runs: a finished one must not lock the slot."""

        async def _seed() -> None:
            task_id = await cartographer_app.task_store.create(
                "cartographer", {}, session_name="demo"
            )
            await cartographer_app.task_store.update(task_id, status="running")
            await cartographer_app.task_store.update(
                task_id, status="completed", result={"run_id": "old"}
            )

        asyncio.run(_seed())
        resp = cartographer_app.client.post("/api/v1/cartographer/run", json={})
        assert resp.status_code == 202, resp.text
        # Wait for the dispatched run so teardown never races a live task.
        task = _wait_for_task(cartographer_app.client, resp.json()["task_id"])
        assert task["status"] == "completed", task.get("error")


# ── orphan recovery: a crashed process must not lock the run slot ────────────


class TestOrphanTaskRecovery:
    def test_orphan_running_row_is_failed_on_restart_and_does_not_block(
        self, cartographer_app
    ):
        """A "running" row with no live task is a crash orphan, not an active run.

        Before the sweep, such a row blocked every new run with the 409
        duplicate guard until the 5-minute stale timeout fired; the fresh
        store's first ``init()`` fails it immediately and exactly.
        """

        async def _seed() -> str:
            task_id = await cartographer_app.task_store.create(
                "cartographer", {}, session_name="demo"
            )
            await cartographer_app.task_store.update(task_id, status="running")
            return task_id

        orphan_id = asyncio.run(_seed())
        assert _task_count(cartographer_app.task_store) == 1

        # A brand-new store over the same database: exactly what a server
        # restart (or a session reopen) does.
        fresh_store = TaskStore(create_task_engine(str(cartographer_app.tmp_path)))
        asyncio.run(fresh_store.init())

        record = asyncio.run(cartographer_app.task_store.get(orphan_id))
        assert record["status"] == "failed"
        assert record["error"] == "Interrupted — server restarted or session closed"

        # The duplicate-run guard no longer sees an active run: 202 and the
        # dispatched run completes.
        resp = cartographer_app.client.post("/api/v1/cartographer/run", json={})
        assert resp.status_code == 202, resp.text
        task = _wait_for_task(cartographer_app.client, resp.json()["task_id"])
        assert task["status"] == "completed", task.get("error")
        asyncio.run(fresh_store.dispose())

    def test_cancel_all_cancels_live_tasks_and_marks_records(self, cartographer_app):
        """``cancel_all`` cancels in-flight coroutines and terminalises rows.

        Called by the session manager before an engine is disposed: a task
        left "running" against a dead database is exactly what the sweep and
        the stale timeout were compensating for.
        """

        async def _scenario() -> dict:
            started = asyncio.Event()
            worker_cancelled = asyncio.Event()

            async def _worker() -> None:
                started.set()
                try:
                    await asyncio.sleep(60)  # never finishes on its own
                except asyncio.CancelledError:
                    worker_cancelled.set()
                    raise

            task_id = await cartographer_app.task_store.create(
                "cartographer", {}, session_name="demo"
            )
            await cartographer_app.task_store.update(task_id, status="running")
            cartographer_app.task_store.track(task_id, _worker())
            await started.wait()

            await cartographer_app.task_store.cancel_all()
            await asyncio.sleep(0.05)  # let the cancellation propagate

            record = await cartographer_app.task_store.get(task_id)
            return {
                "worker_cancelled": worker_cancelled.is_set(),
                "status": record["status"],
                "completed_at": record["completed_at"],
            }

        outcome = asyncio.run(_scenario())
        assert outcome["worker_cancelled"] is True
        assert outcome["status"] == "cancelled"
        assert outcome["completed_at"]  # terminal timestamp written
        # The store keeps no reference to the cancelled runner.
        assert cartographer_app.task_store._running_tasks == {}


# ── 422: extension_dir containment, validated before any task row ───────────


class TestExtensionDirValidation:
    def _post(self, cartographer_app, extension_dir: str):
        return cartographer_app.client.post(
            "/api/v1/cartographer/run", json={"extension_dir": extension_dir}
        )

    def test_empty_extension_dir_is_422(self, cartographer_app):
        resp = self._post(cartographer_app, "")
        assert resp.status_code == 422
        assert resp.json()["detail"] == "extension_dir must not be empty"
        assert _task_count(cartographer_app.task_store) == 0

    def test_missing_directory_is_422(self, cartographer_app, tmp_path):
        resp = self._post(cartographer_app, str(tmp_path / "does-not-exist"))
        assert resp.status_code == 422
        assert "does not exist" in resp.json()["detail"]
        assert _task_count(cartographer_app.task_store) == 0

    def test_directory_without_manifest_is_422(self, cartographer_app, tmp_path):
        root = tmp_path / "no-manifest"
        root.mkdir()
        resp = self._post(cartographer_app, str(root))
        assert resp.status_code == 422
        assert "manifest.json" in resp.json()["detail"]
        assert _task_count(cartographer_app.task_store) == 0

    def test_script_src_escaping_root_is_422(self, cartographer_app, tmp_path):
        root = tmp_path / "ext-escape"
        root.mkdir()
        (root / "manifest.json").write_text(
            json.dumps(
                {
                    "manifest_version": 3,
                    "name": "Escape",
                    "version": "1.0",
                    "web_accessible_resources": [
                        {"resources": ["*.html"], "matches": ["<all_urls>"]}
                    ],
                }
            ),
            encoding="utf-8",
        )
        (root / "index.html").write_text(
            '<script src="../../outside.js"></script>', encoding="utf-8"
        )
        (tmp_path / "outside.js").write_text("console.log('ESCAPED_SECRET');", encoding="utf-8")

        resp = self._post(cartographer_app, str(root))
        assert resp.status_code == 422
        detail = resp.json()["detail"]
        assert "escaping root" in detail
        assert "../../outside.js" in detail
        assert "ESCAPED_SECRET" not in detail  # the rejected path, not the content
        assert _task_count(cartographer_app.task_store) == 0

    def test_symlink_to_external_file_is_422(self, cartographer_app, tmp_path):
        root = tmp_path / "ext-symlink"
        root.mkdir()
        (root / "manifest.json").write_text(
            json.dumps({"manifest_version": 3, "name": "Link", "version": "1.0"}),
            encoding="utf-8",
        )
        outside = tmp_path / "outside-target.js"
        outside.write_text("console.log('SYMLINK_SECRET');", encoding="utf-8")
        os.symlink(outside, root / "linked.js")

        resp = self._post(cartographer_app, str(root))
        assert resp.status_code == 422
        detail = resp.json()["detail"]
        assert "escaping root" in detail
        assert "linked.js" in detail
        assert "SYMLINK_SECRET" not in detail
        assert _task_count(cartographer_app.task_store) == 0

    def test_valid_extension_dir_is_accepted(self, cartographer_app, tmp_path):
        root = tmp_path / "ext-valid"
        (root / "assets").mkdir(parents=True)
        (root / "manifest.json").write_text(
            json.dumps({"manifest_version": 3, "name": "Good", "version": "1.0"}),
            encoding="utf-8",
        )
        (root / "assets" / "app.js").write_text(
            'fetch("/api/reports", {method: "GET"});', encoding="utf-8"
        )

        resp = self._post(cartographer_app, str(root))
        assert resp.status_code == 202, resp.text
        task = _wait_for_task(cartographer_app.client, resp.json()["task_id"])
        assert task["status"] == "completed", task.get("error")


# ── Zero secrets end-to-end ─────────────────────────────────────────────────


class TestZeroSecrets:
    def test_no_secret_survives_run_event_or_database(self, cartographer_app):
        """The cartographer maps STRUCTURE, never payload values.

        Traffic is seeded with a bearer token, a session cookie and PII
        (email, live API key, an ``@``-bearing JSON key) in headers and
        bodies. After a full REST run, none of those strings may appear in
        the map JSON, the ``cartographer.completed`` event or ANY cell of
        ``cartographer.db`` (rule D8: values are never extracted).
        """
        client = cartographer_app.client
        flows = [
            {
                "method": "GET",
                "url": "https://app.example.com/static/app.js",
                "request_headers": {
                    "Authorization": f"Bearer {SECRET_JWT}",
                    "Cookie": f"sid={SECRET_COOKIE}",
                },
                "status_code": 200,
                "response_headers": {"Content-Type": "application/javascript"},
                "response_body": b'fetch("/api/admin/panel", {method: "GET"});',
                "response_body_truncated": False,
            },
            {
                "method": "POST",
                "url": "https://app.example.com/api/user",
                "request_headers": {
                    "Authorization": f"Bearer {SECRET_JWT}",
                    "Cookie": f"sid={SECRET_COOKIE}",
                    "Content-Type": "application/json",
                },
                "request_body": json.dumps(
                    {"email": SECRET_EMAIL, "apiToken": SECRET_API_KEY, "role": "user"}
                ).encode(),
                "status_code": 200,
                "response_headers": {"Content-Type": "application/json"},
                "response_body": b'{"ok": true}',
                "response_body_truncated": False,
            },
            {
                "method": "GET",
                "url": "https://app.example.com/api/user",
                "request_headers": {
                    "Authorization": f"Bearer {SECRET_JWT}",
                    "Cookie": f"sid={SECRET_COOKIE}",
                },
                "status_code": 200,
                "response_headers": {"Content-Type": "application/json"},
                "response_body": json.dumps(
                    {"role": "user", "institutionAdmin": True, SECRET_LEAK_KEY: "leak"}
                ).encode(),
                "response_body_truncated": False,
            },
        ]
        asyncio.run(_seed_traffic(cartographer_app.traffic_engine, flows))

        queue = cartographer_app.hook_bus.register(CARTOGRAPHER_COMPLETED)

        resp = client.post("/api/v1/cartographer/run", json={})
        assert resp.status_code == 202, resp.text
        task = _wait_for_task(client, resp.json()["task_id"])
        assert task["status"] == "completed", task.get("error")

        # The map must carry real content: scrubbing secrets from an empty
        # map would prove nothing.
        m = client.get("/api/v1/cartographer/map").json()
        assert m["has_run"] is True
        assert m["endpoints"]

        # 1. The raw map JSON, every section.
        raw_map = client.get("/api/v1/cartographer/map").text
        for secret in ALL_SECRETS:
            assert secret not in raw_map, f"secret {secret!r} leaked into the map"

        # 2. The cartographer.completed event payload.
        events = []
        while True:
            try:
                events.append(queue.get_nowait())
            except Exception:
                break
        assert events, "cartographer.completed was never published"
        raw_event = json.dumps(events)
        for secret in ALL_SECRETS:
            assert secret not in raw_event, f"secret {secret!r} leaked into the event"

        # 3. Every cell of every table of cartographer.db.
        db_text = _dump_db_text(cartographer_app.tmp_path / "cartographer.db")
        for secret in ALL_SECRETS:
            assert secret not in db_text, f"secret {secret!r} leaked into cartographer.db"


# ── 400: category validation never reaches storage (D13) ───────────────────


class TestMapCategoryValidation:
    """An unknown ``category`` is a worded 400 before any storage read."""

    @pytest.mark.parametrize(
        "value",
        ["banana", "", "in_scope' OR 1=1", "<script>alert(1)</script>"],
    )
    def test_invalid_category_is_400_and_never_touches_storage(
        self, cartographer_app, monkeypatch, value
    ):
        from pwnproxy.services.cartographer.storage import CartographerStorage

        async def _must_not_read(self, **kwargs):
            raise AssertionError(f"storage.get_map called for invalid category: {kwargs}")

        monkeypatch.setattr(CartographerStorage, "get_map", _must_not_read)

        resp = cartographer_app.client.get(
            "/api/v1/cartographer/map", params={"category": value}
        )

        assert resp.status_code == 400
        assert resp.json() == {
            "detail": (
                "category must be one of: in_scope, related, unknown, "
                "third_party, static, noise, out_of_scope, unconfirmed"
            )
        }
        assert "Traceback" not in resp.text
        assert "banana" not in resp.text and "OR 1=1" not in resp.text


# ── D17 (J1): /cartographer/tree keeps the same gates ───────────────────────


def _seed_tree_run(cartographer_app) -> None:
    """One in_scope endpoint on app.acme.example in the cartographer engine."""
    from pwnproxy.services.cartographer.schemas import CartographerRunSummary, EndpointEntry
    from pwnproxy.services.cartographer.storage import CartographerStorage

    engine = cartographer_app.sm.get_cartographer_engine.return_value
    storage = CartographerStorage(engine)

    async def _seed() -> None:
        await storage.create_table()
        await storage.save_run(
            CartographerRunSummary(run_id="run-1", session_id="demo", status="completed"),
            endpoints=[
                EndpointEntry(
                    kind="shadow",
                    method="GET",
                    host="app.acme.example",
                    path_template="/api/v1/users",
                    risk="high",
                    category="in_scope",
                    host_source="literal",
                )
            ],
        )

    asyncio.run(_seed())


class TestTreeSecurity:
    def test_tree_without_token_is_401(self):
        with TestClient(app) as client:
            resp = client.get("/api/v1/cartographer/tree")
            assert resp.status_code == 401
            assert resp.json() == {"detail": MISSING_TOKEN_DETAIL}
            assert resp.headers["www-authenticate"] == WWW_AUTHENTICATE

    def test_agent_token_can_read_the_tree(self, cartographer_app, agent_client):
        _seed_tree_run(cartographer_app)

        agent_client.__enter__()
        try:
            resp = agent_client.get("/api/v1/cartographer/tree")
        finally:
            agent_client.__exit__(None, None, None)

        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["has_run"] is True
        assert [child["id"] for child in body["children"]] == ["in_scope"]

    def test_tree_without_active_session_is_409(self, cartographer_app):
        cartographer_app.sm.has_active_session = False
        resp = cartographer_app.client.get("/api/v1/cartographer/tree")
        assert resp.status_code == 409
        assert resp.json() == {"detail": _NO_SESSION_DETAIL}

    @pytest.mark.parametrize(
        "value",
        ["banana", "", "in_scope' OR 1=1", "<script>alert(1)</script>"],
    )
    def test_invalid_category_is_400_and_never_touches_storage(
        self, cartographer_app, monkeypatch, value
    ):
        from pwnproxy.services.cartographer.storage import CartographerStorage

        async def _must_not_read(self, **kwargs):
            raise AssertionError(f"storage.get_tree called for invalid category: {kwargs}")

        monkeypatch.setattr(CartographerStorage, "get_tree", _must_not_read)

        resp = cartographer_app.client.get(
            "/api/v1/cartographer/tree", params={"category": value}
        )
        assert resp.status_code == 400
        assert resp.json() == {
            "detail": (
                "category must be one of: in_scope, related, unknown, "
                "third_party, static, noise, out_of_scope, unconfirmed"
            )
        }
        assert "Traceback" not in resp.text
        assert "banana" not in resp.text and "OR 1=1" not in resp.text

    def test_malformed_node_answers_400_without_echoing_the_payload(self, cartographer_app):
        payload = "in_scope|app.acme.example|/api|" + "x" * 64 + "<script>alert(1)</script>"
        resp = cartographer_app.client.get(
            "/api/v1/cartographer/tree", params={"node": payload}
        )
        assert resp.status_code == 400
        body = resp.json()
        assert body == {"detail": "node must be a tree node id"}
        assert "script" not in resp.text and "x" * 64 not in resp.text

    def test_node_deeper_than_the_cap_is_400_without_echoing_the_prefix(
        self, cartographer_app
    ):
        prefix = "/" + "/".join(f"secret{index}" for index in range(33))
        resp = cartographer_app.client.get(
            "/api/v1/cartographer/tree",
            params={"node": f"in_scope|app.acme.example|{prefix}"},
        )
        assert resp.status_code == 400
        assert resp.json() == {"detail": "node path prefix is invalid"}
        assert "secret0" not in resp.text

    def test_unknown_node_is_404_with_a_fixed_detail(self, cartographer_app):
        _seed_tree_run(cartographer_app)
        resp = cartographer_app.client.get(
            "/api/v1/cartographer/tree",
            params={"node": "in_scope|secret.acme.example"},
        )
        assert resp.status_code == 404
        assert resp.json() == {"detail": "node not found"}
        assert "secret.acme.example" not in resp.text

    def test_well_formed_node_before_any_run_is_the_empty_tree(self, cartographer_app):
        resp = cartographer_app.client.get(
            "/api/v1/cartographer/tree",
            params={"node": "in_scope|app.acme.example"},
        )
        assert resp.status_code == 200
        assert resp.json()["has_run"] is False
        assert resp.json()["children"] == []