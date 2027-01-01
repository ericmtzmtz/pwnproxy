"""Self-cleanup memory: remember what a run created with a POST.

Covers :mod:`pwnproxy.services.pwnagent.self_cleanup` over a REAL SQLite
database (temp dir per test): the pure id extraction, the storage rule (2xx +
id only), the exact-match consume (one-shot, atomic across two concurrent
consumers) and the no-match cases (another id, host, port, run; query string;
``..``; encoded slash; extra segments).

HOME/USERPROFILE/PWNPROXY_CONFIG_DIR are redirected to a temp dir by
``tests/home_guard.py`` (imported by ``conftest``) before any product import:
nothing here touches ``~/.pwnproxy``.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from pwnproxy.services.pwnagent.self_cleanup import (
    ConsumedResource,
    consume_match,
    created_resource_id,
    discard_run,
    list_created,
    record_created,
)
from pwnproxy.services.pwnagent.storage import PwnAgentStorage

BASE = "https://api.example.test/api/v1/items"


class Lab:
    """One temp ``hunt.db`` with the self-cleanup table."""

    def __init__(self, tmp_path: Path) -> None:
        self.engine: AsyncEngine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}"
        )

    async def open(self) -> Lab:
        await PwnAgentStorage(self.engine).create_table()
        return self

    async def close(self) -> None:
        await self.engine.dispose()


@pytest_asyncio.fixture
async def lab(tmp_path):
    instance = await Lab(tmp_path).open()
    try:
        yield instance
    finally:
        await instance.close()


async def _post_and_record(
    lab: Lab,
    *,
    run_id: str = "run-1",
    task_id: str | None = "task-1",
    url: str = BASE,
    status: int = 201,
    headers: dict[str, str] | None = None,
    body: object = None,
    origin: str | None = None,
) -> int | None:
    return await record_created(
        lab.engine,
        run_id=run_id,
        task_id=task_id,
        url=url,
        status=status,
        headers=headers if headers is not None else {"location": "/api/v1/items/7"},
        body=body,
        origin=origin,
    )


# ── created_resource_id (pure) ─────────────────────────────────────────────────


class TestCreatedResourceId:
    """Location wins over body; nested id; boolean or missing id => None."""

    def test_location_header_wins_over_body(self):
        assert created_resource_id(
            headers={"Location": "/api/v1/items/42"},
            body=json.dumps({"id": 7}).encode(),
        ) == "42"

    def test_location_relative_and_absolute(self):
        assert created_resource_id(headers=[("location", "http://h:8080/a/b/9")], body=None) == "9"
        assert created_resource_id(headers={"LOCATION": "items/9"}, body=None) == "9"

    def test_body_top_level_id_when_no_location(self):
        assert created_resource_id(headers={}, body={"id": "abc"}) == "abc"
        assert created_resource_id(headers={}, body={"Id": 11}) == "11"
        assert created_resource_id(headers={}, body={"ID": "  "}) is None

    def test_nested_under_data_and_result(self):
        assert created_resource_id(headers={}, body={"data": {"id": 3}}) == "3"
        assert created_resource_id(headers={}, body={"result": {"Id": "x1"}}) == "x1"
        assert created_resource_id(
            headers={}, body=json.dumps({"data": {"ID": "y2"}})
        ) == "y2"

    def test_bool_or_missing_id_yields_none(self):
        assert created_resource_id(headers={}, body={"id": True}) is None
        assert created_resource_id(headers={}, body={"data": {"id": False}}) is None
        assert created_resource_id(headers={}, body={"data": {}}) is None
        assert created_resource_id(headers={}, body={"name": "no id"}) is None
        assert created_resource_id(headers={}, body="not json") is None
        assert created_resource_id(headers={}, body=None) is None
        assert created_resource_id(headers={}, body=[1, 2]) is None

    def test_id_with_slash_or_too_long_or_wrong_type_is_rejected(self):
        assert created_resource_id(headers={}, body={"id": "a/b"}) is None
        assert created_resource_id(headers={"location": "/items/a%2Fb"}) is None
        assert created_resource_id(headers={}, body={"id": "x" * 200}) == "x" * 200
        assert created_resource_id(headers={}, body={"id": "x" * 201}) is None
        assert created_resource_id(headers={}, body={"id": 1.5}) is None
        assert created_resource_id(headers={}, body={"id": ""}) is None


# ── record_created ─────────────────────────────────────────────────────────────


class TestRecordCreated:
    @pytest.mark.asyncio
    async def test_2xx_with_id_stores_one_row(self, lab):
        inserted = await _post_and_record(
            lab, headers={"location": "/api/v1/items/7"}, body={"id": 999}, origin="https://api.example.test"
        )
        assert inserted is not None
        rows = await list_created(lab.engine, "run-1")
        assert rows == [
            ConsumedResource(
                run_id="run-1",
                task_id="task-1",
                origin="https://api.example.test:443",
                collection_path="/api/v1/items",
                resource_id="7",
                origin_ref="https://api.example.test",
            )
        ]

    @pytest.mark.asyncio
    async def test_non_2xx_stores_nothing(self, lab):
        for status in (199, 301, 400, 404, 500):
            assert await _post_and_record(lab, status=status, body={"id": "7"}) is None
        assert await list_created(lab.engine) == []

    @pytest.mark.asyncio
    async def test_boolean_or_missing_id_stores_nothing(self, lab):
        assert await _post_and_record(lab, headers={}, body={"id": True}) is None
        assert await _post_and_record(lab, headers={}, body={"name": "x"}) is None
        assert await list_created(lab.engine) == []

    @pytest.mark.asyncio
    async def test_trailing_slash_collection_url_is_normalized(self, lab):
        inserted = await _post_and_record(lab, url=BASE + "/", headers={}, body={"id": "8"})
        assert inserted is not None
        consumed = await consume_match(lab.engine, "run-1", BASE + "/8")
        assert consumed is not None
        assert consumed.resource_id == "8"


# ── consume_match ──────────────────────────────────────────────────────────────


class TestConsumeMatch:
    @pytest.mark.asyncio
    async def test_exact_match_consumed_once(self, lab):
        await _post_and_record(lab, body={"id": "7"})
        first = await consume_match(lab.engine, "run-1", BASE + "/7")
        assert first == ConsumedResource(
            run_id="run-1",
            task_id="task-1",
            origin="https://api.example.test:443",
            collection_path="/api/v1/items",
            resource_id="7",
            origin_ref=BASE,
        )
        assert await consume_match(lab.engine, "run-1", BASE + "/7") is None

    @pytest.mark.asyncio
    async def test_two_concurrent_consumers_one_wins(self, lab):
        await _post_and_record(lab, body={"id": "7"})
        results = await asyncio.gather(
            consume_match(lab.engine, "run-1", BASE + "/7"),
            consume_match(lab.engine, "run-1", BASE + "/7"),
        )
        assert [r.resource_id if r is not None else None for r in results].count("7") == 1
        assert results.count(None) == 1

    @pytest.mark.asyncio
    async def test_non_matching_targets_yield_none(self, lab):
        await _post_and_record(lab, body={"id": "7"})
        misses = [
            # another id
            await consume_match(lab.engine, "run-1", BASE + "/8"),
            await consume_match(lab.engine, "run-1", "/api/v1/items"),
            # another host
            await consume_match(lab.engine, "run-1", "https://other.example.test/api/v1/items/7"),
            # another port
            await consume_match(lab.engine, "run-1", "https://api.example.test:8443/api/v1/items/7"),
            # another scheme
            await consume_match(lab.engine, "run-1", "http://api.example.test/api/v1/items/7"),
            # another run
            await consume_match(lab.engine, "run-2", BASE + "/7"),
            # a query string, even when it is harmless
            await consume_match(lab.engine, "run-1", BASE + "/7?x=1"),
            await consume_match(lab.engine, "run-1", BASE + "/7?"),
            await consume_match(lab.engine, "run-1", BASE + "/7#frag"),
            # dot segments and traversal
            await consume_match(lab.engine, "run-1", BASE + "/../items/7"),
            await consume_match(lab.engine, "run-1", "/api/v1/items/./7"),
            await consume_match(lab.engine, "run-1", "/api/v1/items/../items/7"),
            # encoded slash / encoded dot
            await consume_match(lab.engine, "run-1", "/api/v1/items/%2F7"),
            await consume_match(lab.engine, "run-1", "/api/v1/items/%2e%2e/7"),
            await consume_match(lab.engine, "run-1", BASE + "/%37"),
            # extra segments
            await consume_match(lab.engine, "run-1", BASE + "/7/extra"),
            await consume_match(lab.engine, "run-1", BASE + "/x/7"),
            await consume_match(lab.engine, "run-1", BASE + "/77"),
        ]
        assert misses == [None] * len(misses)
        # The row was never consumed by any of the misses: the exact DELETE still wins.
        exact = await consume_match(lab.engine, "run-1", BASE + "/7")
        assert exact is not None
        assert exact.resource_id == "7"

    @pytest.mark.asyncio
    async def test_default_port_forms_share_an_origin(self, lab):
        await _post_and_record(lab, url="http://api.example.test:80/api/v1/items", body={"id": "7"})
        consumed = await consume_match(lab.engine, "run-1", "http://api.example.test/api/v1/items/7")
        assert consumed is not None
        assert consumed.origin == "http://api.example.test:80"

    @pytest.mark.asyncio
    async def test_origin_reference_is_stored_verbatim(self, lab):
        await _post_and_record(
            lab, body={"id": "7"}, origin="https://redirect.example.test/real/items"
        )
        consumed = await consume_match(lab.engine, "run-1", BASE + "/7")
        assert consumed is not None
        assert consumed.origin_ref == "https://redirect.example.test/real/items"


# ── discard_run ────────────────────────────────────────────────────────────────


class TestDiscardRun:
    @pytest.mark.asyncio
    async def test_discard_removes_only_that_run(self, lab):
        await _post_and_record(lab, run_id="run-1", headers={}, body={"id": "1"})
        await _post_and_record(lab, run_id="run-1", headers={}, body={"id": "2"})
        await _post_and_record(lab, run_id="run-2", headers={}, body={"id": "3"})
        assert await discard_run(lab.engine, "run-1") == 2
        assert [r.run_id for r in await list_created(lab.engine)] == ["run-2"]
        assert await consume_match(lab.engine, "run-1", BASE + "/1") is None
        assert await discard_run(lab.engine, "run-1") == 0
        still = await consume_match(lab.engine, "run-2", BASE + "/3")
        assert still is not None
        assert still.task_id == "task-1"
