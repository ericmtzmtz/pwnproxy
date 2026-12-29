"""``POST /api/v1/sessions/manage`` with ``action=delete`` and the final copy.

Contract (design D5): deleting through the API makes the final verified copy
first; when that copy fails the session stays whole and the API answers ``409``
with the reason. There is no API way to skip the copy (``--no-backup`` is CLI
only).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import sqlite3
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.session.backup import BackupFailedError, list_session_copies
from pwnproxy.services.session.manager import SessionManager
from pwnproxy.services.session.storage import TokenStorage
from pwnproxy.transport.rest.app import app


def _snapshot(path: Path) -> dict[str, bytes | None]:
    out: dict[str, bytes | None] = {}
    for entry in sorted(path.rglob("*")):
        rel = entry.relative_to(path).as_posix()
        out[rel] = entry.read_bytes() if entry.is_file() else None
    return out


def _make_session(root: Path, name: str) -> Path:
    path = root / name
    path.mkdir(parents=True)
    (path / "session.json").write_text(json.dumps({"name": name}), encoding="utf-8")
    conn = sqlite3.connect(str(path / "traffic.db"))
    try:
        conn.execute("CREATE TABLE flows (id INTEGER PRIMARY KEY, url TEXT NOT NULL)")
        conn.execute("INSERT INTO flows (url) VALUES ('http://app.test/')")
        conn.commit()
    finally:
        conn.close()
    return path


@pytest.fixture
def sessions_api(monkeypatch, tmp_path, api_client):
    root = tmp_path / "sessions"
    root.mkdir()
    sibling = tmp_path / "sibling"
    sibling.mkdir()
    (sibling / "keep.txt").write_text("do not touch", encoding="utf-8")
    config = tmp_path / ".pwnproxy"
    config.mkdir()
    backups = tmp_path / ".pwnproxy-backup"
    _make_session(root, "alpha")
    _make_session(root, "beta")

    monkeypatch.setattr("pwnproxy.services.session.manager.SESSIONS_ROOT", root)
    monkeypatch.setattr(
        "pwnproxy.services.session.manager.LAST_SESSION_FILE", root / ".last_session"
    )
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config))
    monkeypatch.setenv("PWNPROXY_BACKUP_DIR", str(backups))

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
            yield client, mgr, root, sibling, backups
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


class TestDeleteThroughApi:
    def test_delete_makes_the_final_copy_and_removes_the_session(self, sessions_api):
        client, _mgr, root, sibling, _backups = sessions_api
        before_sibling = _snapshot(sibling)

        response = client.post(
            "/api/v1/sessions/manage", json={"action": "delete", "name": "alpha"}
        )

        copies = list_session_copies("alpha")
        assert (
            response.status_code,
            response.json(),
            (root / "alpha").exists(),
            [copy.reason for copy in copies],
            _snapshot(sibling) == before_sibling,
        ) == (
            200,
            {"status": "ok", "message": "Deleted session 'alpha'"},
            False,
            ["delete"],
            True,
        )

    def test_delete_answers_409_and_keeps_the_session_when_the_copy_fails(
        self, sessions_api, monkeypatch
    ):
        client, _mgr, root, sibling, backups = sessions_api
        before = (_snapshot(root / "alpha"), _snapshot(sibling))

        def _fail(_path, _reason, *, session_name=None, now=None):
            raise BackupFailedError("disk is on fire")

        monkeypatch.setattr("pwnproxy.services.session.manager.backup_session", _fail)

        response = client.post(
            "/api/v1/sessions/manage", json={"action": "delete", "name": "alpha"}
        )

        assert (
            response.status_code,
            response.json(),
            (root / "alpha").is_dir(),
            (_snapshot(root / "alpha"), _snapshot(sibling)) == before,
            list_session_copies("alpha"),
            (backups / "sessions" / "alpha").exists(),
        ) == (409, {"detail": "disk is on fire"}, True, True, [], False)

    def test_delete_of_a_missing_session_is_still_400(self, sessions_api):
        client, _mgr, _root, _sibling, _backups = sessions_api
        response = client.post(
            "/api/v1/sessions/manage", json={"action": "delete", "name": "ghost"}
        )
        assert (response.status_code, response.json()) == (
            400,
            {"detail": "Session 'ghost' not found"},
        )
