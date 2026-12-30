"""Tests for ``GET /api/v1/stats/summary``.

The numbers the Dashboard shows must be whole-session counts: the cards used
to read the length of a page capped at 200 flows and 500 findings, and the
severity split was computed in the browser over that same page. So the counts
here are proven with more rows than either cap, and with severities and
scanners the UI has never heard of.

Every expected value comes from the rows inserted in the test, never from what
the endpoint answers. Invented data only.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.shared.db import Base as CoreBase
from pwnproxy.shared.db import FlowRecord
from pwnproxy.shared.findings.storage import FindingORM
from pwnproxy.transport.rest.app import app

BASE = "/api/v1/stats/summary"
NOW = datetime(2026, 12, 30, 12, 0, 0, tzinfo=UTC)
_MISSING = object()


def _finding_rows(findings: list[tuple[str, str | None]]) -> list[dict[str, Any]]:
    return [
        {
            "scanner": scanner,
            "url": f"https://example-shop.test/item/{index}",
            "severity": severity,
            "fingerprint": f"fp-{index}",
            "occurrences": 1,
            "timestamp": NOW,
            "last_seen": NOW,
        }
        for index, (scanner, severity) in enumerate(findings)
    ]


def _flow_rows(count: int) -> list[dict[str, Any]]:
    return [
        {
            "method": "GET",
            "url": f"https://example-shop.test/flow/{index}",
            "request_headers": {"Host": "example-shop.test"},
            "status_code": 200,
            "duration_ms": 12.0,
            "timestamp": NOW,
            "tls": False,
        }
        for index in range(count)
    ]


@pytest.fixture
def stats_client(api_client, tmp_path):
    """Factory: an API client over fresh session databases.

    ``stats_client(findings=[("sqli", "high")], flows=3)`` inserts exactly that
    and returns the started client. ``scanner_table=False`` or
    ``traffic_table=False`` leaves that database without its table, which is
    how a storage failure is produced without mocking the endpoint itself.
    """
    opened: list[Any] = []
    engines: list[Any] = []
    previous: dict[str, object] = {}
    builds = 0

    def build(
        findings: list[tuple[str, str | None]] | None = None,
        flows: int = 0,
        *,
        scanner_table: bool = True,
        traffic_table: bool = True,
    ):
        nonlocal builds
        builds += 1
        traffic_engine = create_async_engine(
            f"sqlite+aiosqlite:///{tmp_path / f'traffic-{builds}.db'}"
        )
        scanner_engine = create_async_engine(
            f"sqlite+aiosqlite:///{tmp_path / f'scanners-{builds}.db'}"
        )
        engines.extend([traffic_engine, scanner_engine])

        async def _init() -> None:
            if traffic_table:
                async with traffic_engine.begin() as conn:
                    await conn.run_sync(CoreBase.metadata.create_all)
                if flows:
                    async with traffic_engine.begin() as conn:
                        await conn.execute(FlowRecord.__table__.insert(), _flow_rows(flows))
            if scanner_table:
                async with scanner_engine.begin() as conn:
                    await conn.run_sync(CoreBase.metadata.create_all)
                if findings:
                    async with scanner_engine.begin() as conn:
                        await conn.execute(FindingORM.__table__.insert(), _finding_rows(findings))

        asyncio.run(_init())

        manager = MagicMock()
        manager.get_traffic_engine.return_value = traffic_engine
        manager.get_scanner_engine.return_value = scanner_engine
        previous.setdefault(
            "session_manager", getattr(app.state, "session_manager", _MISSING)
        )
        app.state.session_manager = manager

        client = api_client(app)
        client.__enter__()
        opened.append(client)
        return client

    yield build

    for client in opened:
        client.__exit__(None, None, None)
    for engine in engines:
        asyncio.run(engine.dispose())
    for name, value in previous.items():
        if value is _MISSING:
            if hasattr(app.state, name):
                delattr(app.state, name)
        else:
            setattr(app.state, name, value)


def _distribution() -> list[tuple[str, str | None]]:
    """512 findings: past the 500 rows the old Dashboard page could fetch."""
    return (
        [("sqli", "critical")] * 10
        + [("sqli", "high")] * 90
        + [("sqli", "medium")] * 60
        + [("sqli", "low")] * 40
        + [("xss", "high")] * 10
        + [("xss", "medium")] * 90
        + [("xss", "low")] * 60
        + [("xss", "info")] * 40
        + [("lfi", "medium")] * 50
        + [("lfi", "low")] * 60
        + [("lfi", "info")] * 2
    )


class TestCounts:
    def test_whole_session_counts_past_the_page_caps(self, stats_client):
        client = stats_client(_distribution(), flows=230)
        response = client.get(BASE)
        assert (response.status_code, response.json()) == (
            200,
            {
                "flow_count": 230,
                "finding_count": 512,
                "findings_by_severity": {
                    "critical": 10,
                    "high": 100,
                    "medium": 200,
                    "low": 160,
                    "info": 42,
                },
                "findings_by_scanner": [
                    {"scanner": "sqli", "count": 200},
                    {"scanner": "xss", "count": 200},
                    {"scanner": "lfi", "count": 112},
                ],
            },
        )

    def test_equal_scanner_counts_come_out_alphabetical(self, stats_client):
        rows: list[tuple[str, str | None]] = (
            [("zeta", "low")] * 2 + [("alpha", "low")] * 2 + [("mid", "low")] * 2
        )
        client = stats_client(rows)
        response = client.get(BASE)
        assert (response.status_code, response.json()["findings_by_scanner"]) == (
            200,
            [
                {"scanner": "alpha", "count": 2},
                {"scanner": "mid", "count": 2},
                {"scanner": "zeta", "count": 2},
            ],
        )

    def test_unknown_severity_is_counted_not_dropped(self, stats_client):
        rows: list[tuple[str, str | None]] = [
            ("sqli", "none"),
            ("sqli", "none"),
            ("sqli", None),
            ("xss", "low"),
        ]
        client = stats_client(rows)
        response = client.get(BASE)
        body = response.json()
        assert (
            response.status_code,
            body,
            list(body["findings_by_severity"]),
            sum(body["findings_by_severity"].values()),
        ) == (
            200,
            {
                "flow_count": 0,
                "finding_count": 4,
                "findings_by_severity": {"low": 1, "none": 2, "unknown": 1},
                "findings_by_scanner": [
                    {"scanner": "sqli", "count": 3},
                    {"scanner": "xss", "count": 1},
                ],
            },
            ["low", "none", "unknown"],
            4,
        )

    def test_a_session_with_nothing_in_it_is_a_real_zero(self, stats_client):
        client = stats_client()
        response = client.get(BASE)
        assert (response.status_code, response.json()) == (
            200,
            {
                "flow_count": 0,
                "finding_count": 0,
                "findings_by_severity": {},
                "findings_by_scanner": [],
            },
        )


class TestFailures:
    @pytest.mark.parametrize(
        "tables",
        [{"traffic_table": False}, {"scanner_table": False}],
        ids=["missing-flows-table", "missing-findings-table"],
    )
    def test_storage_failure_is_503_with_a_fixed_detail(self, stats_client, tables):
        client = stats_client(**tables)
        response = client.get(BASE)
        text = response.text.lower()
        assert (
            response.status_code,
            response.json(),
            "no such table" in text,
            "sqlite" in text,
            "flows" in text,
            "findings" in text,
        ) == (503, {"detail": "Stats are unavailable"}, False, False, False, False)

    def test_no_session_manager_is_the_same_503(self, stats_client):
        client = stats_client()
        delattr(app.state, "session_manager")
        response = client.get(BASE)
        assert (response.status_code, response.json()) == (
            503,
            {"detail": "Stats are unavailable"},
        )

    def test_no_token_is_401(self, stats_client):
        stats_client()
        response = TestClient(app).get(BASE)
        assert (response.status_code, response.json()) == (
            401,
            {"detail": "Missing or invalid API token"},
        )
