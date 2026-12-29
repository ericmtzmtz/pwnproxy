"""``POST /api/v1/sessions/manage`` answers 400 for a name that leaves its folder.

The endpoint already turns ``ValueError`` into a 400; the tests pin that a bad
name produces that error (not a 500, not a deleted session) and that neither
the sessions folder nor a sibling folder next to it changes.
"""

from __future__ import annotations

import asyncio
import contextlib
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.session.manager import SessionManager
from pwnproxy.services.session.storage import TokenStorage
from pwnproxy.transport.rest.app import app


def _snapshot(path: Path) -> dict[str, bytes | None]:
    out: dict[str, bytes | None] = {}
    for entry in sorted(path.rglob("*")):
        rel = entry.relative_to(path).as_posix()
        out[rel] = entry.read_bytes() if entry.is_file() else None
    return out


@pytest.fixture
def sessions_api(monkeypatch, tmp_path, api_client):
    root = tmp_path / "sessions"
    root.mkdir()
    sibling = tmp_path / "sibling"
    sibling.mkdir()
    (sibling / "keep.txt").write_text("do not touch", encoding="utf-8")
    for name in ("alpha", "beta"):
        (root / name).mkdir()
        (root / name / "session.json").write_text(f'{{"name": "{name}"}}', encoding="utf-8")

    monkeypatch.setattr("pwnproxy.services.session.manager.SESSIONS_ROOT", root)
    monkeypatch.setattr(
        "pwnproxy.services.session.manager.LAST_SESSION_FILE", root / ".last_session"
    )

    engine_dir = tmp_path / "engines"
    engine_dir.mkdir()
    mgr = SessionManager(
        traffic_engine=create_async_engine(f"sqlite+aiosqlite:///{engine_dir / 'traffic.db'}"),
        scanner_engine=create_async_engine(f"sqlite+aiosqlite:///{engine_dir / 'scanner.db'}"),
        token_storage=TokenStorage(db_path=str(engine_dir / "tokens.db")),
    )
    app.state.hook_bus = None
    app.state.session_manager = mgr
    try:
        with api_client(app) as client:
            yield client, mgr, root, sibling
    finally:
        for engine in (
            mgr.get_traffic_engine(),
            mgr.get_scanner_engine(),
            mgr.get_crawler_engine(),
            mgr.get_cartographer_engine(),
        ):
            if engine is not None:
                asyncio.run(engine.dispose())
        if mgr.task_store is not None:
            asyncio.run(mgr.task_store.dispose())
        with contextlib.suppress(Exception):
            asyncio.run(mgr.get_token_storage().engine.dispose())
        for attribute in ("session_manager", "hook_bus"):
            if hasattr(app.state, attribute):
                delattr(app.state, attribute)


class TestSessionManageRejectsBadNames:
    @pytest.mark.parametrize(
        "body, expected_detail",
        [
            ({"action": "delete"}, "Session '' not found"),
            ({"action": "delete", "name": ".."}, "Session '..' not found"),
            ({"action": "delete", "name": "../sibling"}, "Session '../sibling' not found"),
            ({"action": "load", "name": "../sibling"}, "Session '../sibling' not found"),
            ({"action": "load", "name": "missing"}, "Session 'missing' not found"),
            ({"action": "create", "name": "../escape"}, "Session name cannot contain '/'"),
            ({"action": "create", "name": ""}, "Session name cannot be empty"),
            (
                {"action": "create", "name": "CON"},
                "Session name cannot be a reserved device name (CON) on Windows",
            ),
        ],
    )
    def test_400_and_nothing_on_disk_changes(self, sessions_api, body, expected_detail):
        client, _mgr, root, sibling = sessions_api
        before = (_snapshot(root), _snapshot(sibling))

        response = client.post("/api/v1/sessions/manage", json=body)

        assert (
            response.status_code,
            response.json(),
            _snapshot(root) == before[0],
            _snapshot(sibling) == before[1],
        ) == (400, {"detail": expected_detail}, True, True)

    @pytest.mark.parametrize(
        "body, expected_detail",
        [
            (
                {"action": "rename", "name": "alpha", "new_name": ".."},
                "Session name cannot be '.' or '..'",
            ),
            (
                {"action": "rename", "name": "alpha", "new_name": "beta"},
                "Session 'beta' already exists",
            ),
            (
                {"action": "rename", "name": "", "new_name": "renamed"},
                "Session '' not found",
            ),
        ],
    )
    def test_rename_answers_400_and_touches_nothing(self, sessions_api, body, expected_detail):
        client, _mgr, root, sibling = sessions_api
        before = (_snapshot(root), _snapshot(sibling))

        response = client.post("/api/v1/sessions/manage", json=body)

        assert (
            response.status_code,
            response.json(),
            _snapshot(root) == before[0],
            _snapshot(sibling) == before[1],
        ) == (400, {"detail": expected_detail}, True, True)

    def test_a_valid_create_still_works(self, sessions_api):
        client, mgr, root, _sibling = sessions_api

        response = client.post(
            "/api/v1/sessions/manage", json={"action": "create", "name": "cliente(a) 2"}
        )

        assert (
            response.status_code,
            response.json(),
            (root / "cliente(a) 2" / "session.json").exists(),
            mgr.active_name,
        ) == (
            200,
            {"status": "ok", "message": "Created session 'cliente(a) 2'"},
            True,
            "cliente(a) 2",
        )

    def test_a_valid_rename_still_works(self, sessions_api):
        client, _mgr, root, _sibling = sessions_api

        response = client.post(
            "/api/v1/sessions/manage",
            json={"action": "rename", "name": "alpha", "new_name": "gamma"},
        )

        assert (
            response.status_code,
            response.json(),
            sorted(p.name for p in root.iterdir() if p.is_dir()),
        ) == (
            200,
            {"status": "ok", "message": "Renamed session 'alpha' -> 'gamma'"},
            ["beta", "gamma"],
        )
