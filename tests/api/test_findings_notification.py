"""``finding_created``: ``POST /api/v1/findings`` from a PwnAgent specialist.

A finding saved for the first time by :data:`PWNAGENT_FINDING_SOURCE` records one
outbox row per enabled channel in the session's ``hunt.db``; the worker's sweep
sends it later. The notice is best effort and never breaks the ``201``.

Every negative case has a test: a repeated finding, another scanner, the event
switched off, and a notice that fails.
"""

from __future__ import annotations

import asyncio
from unittest.mock import MagicMock

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.pwnagent import notification_settings as ns
from pwnproxy.services.pwnagent.notification_settings import (
    EVENT_NAMES,
    ChannelSettings,
    NotificationSettings,
)
from pwnproxy.services.pwnagent.notifications import HuntNotificationORM, NotificationStorage
from pwnproxy.shared.findings.storage import FindingStorage
from pwnproxy.shared.hooks import HookBus
from pwnproxy.transport.rest.app import app

#: A valid body from a PwnAgent specialist. The URL carries a leading ``www.``
#: and a path with a query string: only the bare host may go out.
FINDING = {
    "scanner": "pwnagent",
    "url": "https://www.shop.example.test/api/orders/1042?expand=all",
    "method": "get",
    "param_name": "id",
    "param_location": "path",
    "technique": "BOLA on order detail",
    "severity": "high",
    "confidence": "confirmed",
    "payload": "GET /api/orders/1042",
    "evidence": "Owner header returns another account's order",
}


def _settings(*, enabled_events: dict[str, bool] | None = None) -> NotificationSettings:
    """A ready settings object with a single webhook channel."""
    events = {name: True for name in EVENT_NAMES}
    events.update(enabled_events or {})
    return NotificationSettings(
        enabled=True,
        include_details=True,
        events=events,
        channels={
            "webhook": ChannelSettings(
                name="webhook",
                enabled=True,
                webhook_url="https://alert.example.test/notify?key=CANARY",
            ),
            "discord": ChannelSettings(
                name="discord",
                enabled=True,
                webhook_url="https://discord.com/api/webhooks/111/CANARY",
            ),
        },
    )


@pytest.fixture
def api(monkeypatch, api_client, tmp_path):
    """A real findings table, a real hunt engine and the global settings stored."""
    hook_bus = HookBus()
    scanner_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'scanner_results.db').as_posix()}"
    )
    hunt_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}"
    )
    asyncio.run(FindingStorage(scanner_engine).create_table())
    asyncio.run(NotificationStorage(hunt_engine).create_table())

    folder = tmp_path / "config"
    folder.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(folder))
    ns._ENGINE = None  # noqa: SLF001 - fresh notifications.db in the tmp folder
    ns._ENGINE_PATH = ""  # noqa: SLF001 - fresh notifications.db in the tmp folder

    session_mgr = MagicMock()
    session_mgr.active_name = "session-7"
    session_mgr.get_scanner_engine.return_value = scanner_engine
    session_mgr.get_hunt_engine.return_value = hunt_engine

    app.state.hook_bus = hook_bus
    app.state.session_manager = session_mgr

    with api_client(app) as client:
        yield client, scanner_engine, hunt_engine, session_mgr

    asyncio.run(scanner_engine.dispose())
    asyncio.run(hunt_engine.dispose())
    ns._ENGINE = None  # noqa: SLF001 - test reset
    ns._ENGINE_PATH = ""  # noqa: SLF001 - test reset
    for attribute in ("hook_bus", "session_manager"):
        delattr(app.state, attribute)


def _outbox(engine) -> list[tuple[str, str, str, str]]:
    """``(channel, event_key, event_type, title)`` of every outbox row."""
    from sqlalchemy.ext.asyncio import async_sessionmaker

    async def _read():
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as session:
            rows = (
                await session.execute(
                    select(HuntNotificationORM).order_by(HuntNotificationORM.channel)
                )
            ).scalars().all()
            return [(r.channel, r.event_key, r.event_type, r.title) for r in rows]

    return asyncio.run(_read())


def _store_settings(settings: NotificationSettings | None = None) -> None:
    """Write the global settings row the route reads (sync helper for the test)."""
    saved = settings or _settings()
    asyncio.run(
        ns.save_patch(
            {
                "enabled": saved.enabled,
                "include_details": saved.include_details,
                "events": dict(saved.events),
                "channels": {
                    "webhook": {
                        "enabled": True,
                        "url": saved.channels["webhook"].webhook_url or "",
                    },
                    "discord": {
                        "enabled": True,
                        "webhook_url": saved.channels["discord"].webhook_url or "",
                    },
                },
            }
        )
    )


def test_a_new_pwnagent_finding_records_one_row_per_enabled_channel(api):
    """The 201 path also records the outbox rows; only host, severity, technique."""
    client, _scanner, hunt, _mgr = api
    _store_settings()

    response = client.post("/api/v1/findings", json=FINDING)

    assert (response.status_code, response.json()) == (
        201,
        {"id": 1, "scanner": "pwnagent", "session_id": "session-7"},
    )
    assert _outbox(hunt) == [
        (
            "discord",
            "finding_created:1",
            "finding_created",
            "High · shop.example.test · BOLA on order detail",
        ),
        (
            "webhook",
            "finding_created:1",
            "finding_created",
            "High · shop.example.test · BOLA on order detail",
        ),
    ]


def test_a_repeated_finding_does_not_record_a_second_notice(api):
    """Dedup answers 200 and writes nothing: the outbox keeps the first row."""
    client, _scanner, hunt, _mgr = api
    _store_settings()

    first = client.post("/api/v1/findings", json=FINDING)
    second = client.post("/api/v1/findings", json=FINDING)

    assert (first.status_code, second.status_code) == (201, 200)
    assert len(_outbox(hunt)) == 2


def test_another_scanner_records_no_notice(api):
    """Only :data:`PWNAGENT_FINDING_SOURCE` triggers ``finding_created``."""
    client, _scanner, hunt, _mgr = api
    _store_settings()

    response = client.post(
        "/api/v1/findings", json={**FINDING, "scanner": "sqli"}
    )

    assert response.status_code == 201
    assert _outbox(hunt) == []


def test_the_event_switched_off_records_no_notice(api):
    """``events.finding_created: false`` silences the alert."""
    client, _scanner, hunt, _mgr = api
    _store_settings(_settings(enabled_events={"finding_created": False}))

    response = client.post("/api/v1/findings", json=FINDING)

    assert response.status_code == 201
    assert _outbox(hunt) == []


def test_a_notice_failure_still_answers_201(api, monkeypatch):
    """A broken outbox never breaks a persisted finding."""
    client, _scanner, hunt, _mgr = api
    _store_settings()

    import pwnproxy.services.pwnagent.notifications as notif

    async def _boom(*_args, **_kwargs):
        raise RuntimeError("outbox unavailable")

    monkeypatch.setattr(notif, "notify_finding_created", _boom)

    response = client.post("/api/v1/findings", json=FINDING)

    assert (response.status_code, response.json()) == (
        201,
        {"id": 1, "scanner": "pwnagent", "session_id": "session-7"},
    )
    assert _outbox(hunt) == []


def test_a_stored_settings_row_without_the_new_key_keeps_it_on(api):
    """A settings row from before ``finding_created`` existed already has it on.

    The row is rewritten in the temp ``notifications.db`` to carry exactly the
    six old events (all true, no ``finding_created``); the stored JSON is
    checked to lack the key, then a PwnAgent finding still records its two
    outbox rows.
    """
    client, _scanner, hunt, _mgr = api
    _store_settings()

    old_events = {
        "approval_pending": True,
        "question": True,
        "brake": True,
        "candidate_upheld": True,
        "turn_failed": True,
        "run_closed": True,
    }
    import json
    import sqlite3

    db = ns.notifications_db_path()
    with sqlite3.connect(db) as conn:
        conn.execute(
            "UPDATE notification_settings SET events_json = ?",
            (json.dumps(old_events),),
        )
        stored = conn.execute(
            "SELECT events_json FROM notification_settings"
        ).fetchone()[0]
    assert json.loads(stored) == old_events
    assert "finding_created" not in json.loads(stored)
    # A fresh process would read this row through the cache-busting read.
    ns._ENGINE = None  # noqa: SLF001 - force re-read of the rewritten row
    ns._ENGINE_PATH = ""  # noqa: SLF001 - force re-read of the rewritten row

    response = client.post("/api/v1/findings", json=FINDING)

    assert response.status_code == 201
    assert _outbox(hunt) == [
        (
            "discord",
            "finding_created:1",
            "finding_created",
            "High · shop.example.test · BOLA on order detail",
        ),
        (
            "webhook",
            "finding_created:1",
            "finding_created",
            "High · shop.example.test · BOLA on order detail",
        ),
    ]


def test_no_hunt_engine_skips_the_notice_quietly(api):
    """A session without ``hunt.db`` still saves the finding (no 503)."""
    client, _scanner, hunt, mgr = api
    _store_settings()
    mgr.get_hunt_engine.return_value = None

    response = client.post("/api/v1/findings", json=FINDING)

    assert (response.status_code, response.json()) == (
        201,
        {"id": 1, "scanner": "pwnagent", "session_id": "session-7"},
    )
    assert _outbox(hunt) == []
