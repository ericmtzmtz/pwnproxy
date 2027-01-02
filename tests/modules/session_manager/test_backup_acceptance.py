"""Acceptance 3.1: capture, copy while writing, wipe the working folder, restore, compare.

A throwaway home holds the configuration folder (``~/.pwnproxy``) with its
``sessions/`` inside and the backup folder as its sibling
(``~/.pwnproxy-backup``). A real ``SessionManager`` creates the session so the
layout is authentic; flows, a finding, a cartographer map, the scope and
Repeater tabs are stored through the same code the product uses. A second
process keeps committing flows while the manual copy runs. Then the **whole**
configuration folder is deleted, the session is restored and every piece of
evidence is read back and compared.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import shutil
import sqlite3
import subprocess
import sys
import time

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from pwnproxy.plugins.core.base import Finding
from pwnproxy.services.cartographer.schemas import CartographerRunSummary, EndpointEntry
from pwnproxy.services.cartographer.storage import CartographerStorage
from pwnproxy.services.session.backup import REASON_MANUAL, backup_session, restore_session
from pwnproxy.services.session.manager import SessionManager
from pwnproxy.services.session.storage import TokenStorage
from pwnproxy.shared.db import FlowRecord
from pwnproxy.shared.findings.storage import FindingStorage

SESSION = "evidence"


@pytest.fixture
def throwaway_home(monkeypatch, tmp_path):
    """``(home, config, sessions, backups)`` with the sessions inside the config folder."""
    home = tmp_path / "home"
    home.mkdir()
    config = home / ".pwnproxy"
    config.mkdir()
    sessions = config / "sessions"
    sessions.mkdir()
    backups = home / ".pwnproxy-backup"
    monkeypatch.setattr("pwnproxy.services.session.manager.SESSIONS_ROOT", sessions)
    monkeypatch.setattr(
        "pwnproxy.services.session.manager.LAST_SESSION_FILE", sessions / ".last_session"
    )
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config))
    monkeypatch.setenv("PWNPROXY_BACKUP_DIR", str(backups))
    return home, config, sessions, backups


async def _dispose(mgr: SessionManager) -> None:
    for engine in (
        mgr.get_traffic_engine(),
        mgr.get_scanner_engine(),
        mgr.get_crawler_engine(),
        mgr.get_cartographer_engine(),
        mgr.get_hunt_engine(),
    ):
        if engine is not None:
            await engine.dispose()
    if mgr.task_store is not None:
        await mgr.task_store.dispose()
    with contextlib.suppress(Exception):
        await mgr.get_token_storage().engine.dispose()


async def _read_flows(engine) -> list[tuple]:
    async with AsyncSession(engine) as session:
        rows = (
            await session.execute(select(FlowRecord).order_by(FlowRecord.id))
        ).scalars().all()
        return [
            (row.method, row.url, row.status_code, row.request_headers, row.response_body)
            for row in rows
        ]


@pytest.mark.asyncio
async def test_capture_then_copy_while_writing_then_wipe_the_working_folder_and_restore(
    throwaway_home, tmp_path
):
    _home, config, sessions, backups = throwaway_home
    engines_dir = tmp_path / "engines"
    engines_dir.mkdir()
    mgr = SessionManager(
        traffic_engine=create_async_engine(f"sqlite+aiosqlite:///{engines_dir / 'traffic.db'}"),
        scanner_engine=create_async_engine(f"sqlite+aiosqlite:///{engines_dir / 'scanner.db'}"),
        token_storage=TokenStorage(db_path=str(engines_dir / "tokens.db")),
    )
    await mgr.create(SESSION)
    session_path = sessions / SESSION

    scope = {
        "in_scope": ["http://app.test/*"],
        "out_of_scope": ["http://app.test/logout"],
        "enabled": True,
        "request_headers": {},
    }
    await mgr.update_scope(scope)

    async with AsyncSession(mgr.get_traffic_engine()) as session:
        session.add_all(
            [
                FlowRecord(
                    method="GET",
                    url="http://app.test/api/users",
                    request_headers={"host": "app.test"},
                    request_body=None,
                    status_code=200,
                    response_headers={"content-type": "application/json"},
                    response_body=b'[{"id":1}]',
                    duration_ms=3.5,
                    error=None,
                    tls=False,
                ),
                FlowRecord(
                    method="POST",
                    url="http://app.test/login",
                    request_headers={"host": "app.test"},
                    request_body=b"user=a&pass=b",
                    status_code=302,
                    response_headers={"location": "/home"},
                    response_body=b"",
                    duration_ms=8.0,
                    error=None,
                    tls=False,
                ),
            ]
        )
        await session.commit()
    expected_flows = await _read_flows(mgr.get_traffic_engine())

    findings = FindingStorage(mgr.get_scanner_engine())
    await findings.save(
        Finding(
            scanner="sqli",
            url="http://app.test/api/users?id=1",
            method="GET",
            param_name="id",
            param_location="query",
            technique="error-based",
            severity="high",
            confidence="confirmed",
            payload="1' AND 1=1--",
            evidence="syntax error in response",
        )
    )
    expected_findings = await findings.list(scanner="sqli")

    cartographer = CartographerStorage(mgr.get_cartographer_engine())
    await cartographer.save_run(
        CartographerRunSummary(
            run_id="run-acceptance",
            session_id=SESSION,
            status="completed",
            started_at="2026-01-02T03:00:00Z",
            finished_at="2026-01-02T03:01:00Z",
        ),
        endpoints=[
            EndpointEntry(
                kind="observed",
                method="GET",
                host="app.test",
                path_template="/api/users",
                category="in_scope",
                hit_count=2,
            ),
            EndpointEntry(
                kind="shadow",
                method="POST",
                host="app.test",
                path_template="/api/internal/reset",
                category="in_scope",
            ),
        ],
    )
    expected_map = await cartographer.get_map(
        section="endpoints", session_id=SESSION, include_hidden=True
    )

    tabs = [
        {
            "id": 1,
            "name": "login attempt",
            "request": {"method": "POST", "url": "http://app.test/login", "body": "user=a"},
            "updated_at": "2026-01-02T03:00:00",
        }
    ]
    (session_path / "tabs.json").write_text(json.dumps(tabs, indent=2), encoding="utf-8")

    # A second process keeps committing flows while the copy runs.
    writer_code = (
        "import pathlib, sqlite3, sys, time\n"
        "db, started, stop = sys.argv[1], sys.argv[2], sys.argv[3]\n"
        "conn = sqlite3.connect(db, timeout=10)\n"
        "conn.execute('PRAGMA journal_mode=WAL')\n"
        "conn.execute('PRAGMA busy_timeout=5000')\n"
        "index = 0\n"
        "sql = (\n"
        "    'INSERT INTO flows (method, url, request_headers, request_body, '\n"
        "    'request_body_truncated, status_code, response_headers, response_body, '\n"
        "    'response_body_truncated, timestamp, duration_ms, error, tls) '\n"
        "    \"VALUES ('GET', ?, '{}', NULL, 0, 200, '{}', NULL, 0, ?, 1.0, NULL, 0)\"\n"
        ")\n"
        "while not pathlib.Path(stop).exists():\n"
        "    index += 1\n"
        "    conn.execute(sql, (f'http://app.test/live-{index}', '2026-01-02 03:00:00'))\n"
        "    conn.commit()\n"
        "    pathlib.Path(started).write_text('1', encoding='utf-8')\n"
        "    time.sleep(0.002)\n"
        "conn.close()\n"
    )
    script = tmp_path / "flow_writer.py"
    script.write_text(writer_code, encoding="utf-8")
    started = tmp_path / "writer-started"
    stop = tmp_path / "writer-stop"
    writer = subprocess.Popen(
        [sys.executable, str(script), str(session_path / "traffic.db"), str(started), str(stop)]
    )
    try:
        deadline = time.monotonic() + 15
        while not started.exists() and time.monotonic() < deadline:
            await asyncio.sleep(0.01)
        assert started.exists(), f"writer exited early: {writer.poll()}"
        result = await asyncio.to_thread(backup_session, session_path, REASON_MANUAL)
    finally:
        stop.write_text("1", encoding="utf-8")
        writer.wait(timeout=15)
    assert (result.created, result.copy is not None) == (True, True)

    await _dispose(mgr)
    shutil.rmtree(config)
    assert (config.exists(), sessions.exists(), backups.is_dir()) == (False, False, True)

    restored = restore_session(SESSION)

    assert restored == sessions / SESSION
    # Flows: the committed ones are intact and the copy holds at least them.
    restored_traffic = create_async_engine(f"sqlite+aiosqlite:///{restored / 'traffic.db'}")
    try:
        flows_after = await _read_flows(restored_traffic)
    finally:
        await restored_traffic.dispose()
    conn = sqlite3.connect(restored / "traffic.db")
    try:
        check = conn.execute("PRAGMA quick_check").fetchall()
    finally:
        conn.close()
    assert (
        flows_after[: len(expected_flows)],
        len(flows_after) >= len(expected_flows),
        check,
    ) == (expected_flows, True, [("ok",)])

    # Findings.
    restored_scanner = create_async_engine(f"sqlite+aiosqlite:///{restored / 'scanner_results.db'}")
    try:
        findings_after = await FindingStorage(restored_scanner).list(scanner="sqli")
    finally:
        await restored_scanner.dispose()
    assert findings_after == expected_findings

    # Map.
    restored_cart = create_async_engine(f"sqlite+aiosqlite:///{restored / 'cartographer.db'}")
    try:
        storage = CartographerStorage(restored_cart)
        run_after = await storage.get_latest_run(session_id=SESSION)
        map_after = await storage.get_map(
            section="endpoints", session_id=SESSION, include_hidden=True
        )
    finally:
        await restored_cart.dispose()

    def _endpoint_rows(proj: dict) -> list[tuple[str, str, str, str]]:
        return sorted(
            (row["method"], row["host"], row["path_template"], row["kind"])
            for row in proj["endpoints"]
        )

    assert (
        run_after is not None and (run_after.run_id, run_after.session_id, run_after.status),
        _endpoint_rows(map_after),
    ) == (
        ("run-acceptance", SESSION, "completed"),
        _endpoint_rows(expected_map),
    )
    assert len(_endpoint_rows(map_after)) == 2

    # Scope and Repeater tabs.
    assert (
        json.loads((restored / "scope.json").read_text(encoding="utf-8")),
        json.loads((restored / "tabs.json").read_text(encoding="utf-8")),
        json.loads((restored / "session.json").read_text(encoding="utf-8"))["name"],
    ) == (scope, tabs, SESSION)
