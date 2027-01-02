"""REST contract tests for hunt run tracking (D1-D12, tasks 2.5/2.6).

Thirteen routes under ``/api/v1/hunt`` over the active session's ``hunt.db``
(:mod:`pwnproxy.transport.rest.hunt`). Error order, same as the sibling
cartographer-discards routes (``cartographer_discards.py:129-139``): body
``422`` -> session/engine ``409``/``503`` -> scope ``403`` -> not-found
``404`` -> conflict ``409``.

Three extra concerns beyond the plain REST contract:

- Vocabulary drift guard: the ``Literal`` tuples hardcoded in
  ``pwnproxy/transport/rest/hunt.py`` (basedpyright rejects a non-``Literal``
  runtime value inside ``Literal[...]``) must stay equal to the
  authoritative frozensets of :mod:`pwnproxy.services.hunt.contracts`.
- Live recovery (D5, task 2.6): the database is authoritative regardless of
  what the live ``hunt.event`` bus channel does — a failing bus still
  answers the request normally and every event stays recoverable through
  ``GET /events?after_id=``; reconnecting never loses or duplicates an
  event; ``run_id`` is optional and mixes several runs' events into one
  monotonic cursor; the six ``system``-role event types fire as a side
  effect of ordinary operations, with no separate client action.
- Room routing (task 2.4): ``hunt.event`` reaches the ``hunt:<session>``
  room, exactly like :class:`tests.api.test_comments.TestCommentRoomDispatcher`
  tests ``comment.*`` -> ``traffic:<session>``.
"""

from __future__ import annotations

import asyncio
import json
import typing
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from pydantic import BaseModel
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import sessionmaker
from starlette.websockets import WebSocketState

from pwnproxy.services.hunt.contracts import (
    CANDIDATE_STATUSES,
    CLIENT_EVENT_TYPES,
    CLIENT_ROLES,
)
from pwnproxy.services.hunt.service import (
    APPROVAL_ALREADY_PENDING_DETAIL,
    APPROVAL_NOT_FOUND_DETAIL,
    APPROVAL_NOT_PENDING_DETAIL,
    CANDIDATE_NOT_FOUND_DETAIL,
    EVIDENCE_EMPTY_DETAIL,
    OUTCOME_FINDING_MISSING_CVSS_DETAIL,
    OUTCOME_FINDING_REQUIRED_DETAIL,
    RUN_NOT_FOUND_DETAIL,
    RUN_TERMINAL_DETAIL,
    TRIAGE_LIKELY_NA_DETAIL,
    TRIAGE_MISSING_DETAIL,
)
from pwnproxy.services.hunt.storage import HuntRunORM, HuntStorage
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.shared.bus.topics import HUNT_EVENT, TOPIC_QOS
from pwnproxy.shared.findings.storage import FindingORM, FindingStorage
from pwnproxy.shared.hooks import HookBus
from pwnproxy.transport.rest.app import app
from pwnproxy.transport.rest.auth import FORBIDDEN_SCOPE_DETAIL, WWW_AUTHENTICATE
from pwnproxy.transport.rest.hunt import CandidateUpdateRequest, EventCreateRequest

BASE = "/api/v1/hunt"
AGENT_TOKEN = "test-agent-token-hunt-5a7c9e1b3d2f"
NO_SESSION = "No active session — select or create a session first"
NO_ENGINE = "Hunt storage engine not available"


# ── Helpers ──────────────────────────────────────────────────────────────────


def _literal_values(model: type[BaseModel], field: str) -> frozenset[str]:
    """Runtime values of a hardcoded ``Literal[...]`` field annotation."""
    return frozenset(typing.get_args(model.model_fields[field].annotation))


def _is_utc_iso(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return False
    return parsed.utcoffset() == timedelta(0)


def _masked(item: dict, *keys: str) -> dict:
    """*item* with the given timestamp keys replaced by ``"<ts>"`` once
    confirmed to be a valid UTC ISO 8601 string; their exact value is never
    asserted, only that they ARE one (mirrors ``test_cartographer_discards``'s
    ``_normalized``, generalized to hunt's per-item-type timestamp names)."""
    out = dict(item)
    for key in keys:
        if out.get(key) is not None:
            out[key] = "<ts>" if _is_utc_iso(out[key]) else out[key]
    return out


def _create_run(client, **body) -> dict:
    response = client.post(f"{BASE}/runs", json=body)
    assert response.status_code == 201, response.text
    return response.json()


def _candidate_body(**overrides) -> dict:
    body = {
        "shared_key": "urlId",
        "hypothesis": "shared_id_key across tenants",
        "write_endpoint": {"method": "POST", "host": "a.test", "route_template": "/orders"},
        "read_endpoint": {"method": "GET", "host": "a.test", "route_template": "/orders/{id}"},
    }
    body.update(overrides)
    return body


def _approval_body(reason: str = "needs a human before a destructive write") -> dict:
    return {
        "action": {
            "method": "POST",
            "host": "a.test",
            "route_template": "/admin/delete",
            "reason": reason,
        }
    }


async def _new_hunt_engine(tmp_path, name: str = "hunt-other.db"):
    """A second, independent ``hunt.db`` — stands in for another session."""
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / name).as_posix()}")
    await HuntStorage(engine).create_table()
    return engine


def _backdate_run(engine, run_id: str, *, minutes: int) -> None:
    """Push a run's ``started_at`` back so the lazy sweep (D3.1) treats it as stale."""

    async def _update() -> None:
        factory = async_sessionmaker(engine, expire_on_commit=False)
        stale = (datetime.now(UTC) - timedelta(minutes=minutes)).isoformat()
        async with factory() as session:
            await session.execute(
                update(HuntRunORM).where(HuntRunORM.id == run_id).values(started_at=stale)
            )
            await session.commit()

    asyncio.run(_update())


CVSS_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def _seed_finding(hunt_app, *, with_cvss: bool) -> str:
    """One real finding in the session's findings store; returns its id as str.

    With ``with_cvss`` the CVSS is assigned through the same storage writer
    the ``PATCH /findings/{id}/cvss`` endpoint uses, so the D20 gate sees
    exactly the state a validated finding carries.
    """

    async def _seed() -> int:
        factory = sessionmaker(
            hunt_app.findings_engine, class_=AsyncSession, expire_on_commit=False
        )
        async with factory() as session:
            row = FindingORM(
                scanner="sqli",
                url="https://a.test/item?id=1",
                method="GET",
                param_name="id",
                param_location="query",
                technique="error-based",
                severity="high",
                confidence="confirmed",
                payload="' OR 1=1-- -",
                evidence="SQL syntax error in the response body",
            )
            session.add(row)
            await session.commit()
            return row.id

    finding_id = asyncio.run(_seed())
    if with_cvss:
        asyncio.run(
            FindingStorage(hunt_app.findings_engine).set_cvss(
                finding_id,
                cvss_vector=CVSS_VECTOR,
                cvss_score=9.8,
                cvss_severity="critical",
            )
        )
    return str(finding_id)


class _RecordingBus:
    """Sync bus double that records every ``publish`` call (mirrors
    ``tests/api/test_cartographer_discards.py``)."""

    def __init__(self) -> None:
        self.published: list[tuple[str, dict]] = []

    def publish(self, channel: str, data: dict) -> None:
        self.published.append((channel, data))


class _ExplodingBus:
    """Sync bus double whose ``publish`` always fails (D5: a failing bus must
    never break the request — the database stays authoritative, task 2.6)."""

    def publish(self, channel: str, data: dict) -> None:
        raise RuntimeError("bus down")


class _FakeWebSocket:
    """Minimal stand-in accepted by :meth:`RoomManager.connect` (already
    ``CONNECTED``, so it skips the real handshake) that records sent text."""

    client_state = WebSocketState.CONNECTED

    def __init__(self) -> None:
        self.sent: list[str] = []

    async def send_text(self, message: str) -> None:
        self.sent.append(message)


# ── Fixtures ─────────────────────────────────────────────────────────────────


@pytest.fixture
def hunt_app(api_client, tmp_path):
    """The real API app over a fresh ``hunt.db`` of session ``demo``.

    The stub manager also hands out a real findings (scanner) engine, so the
    D20 gate wired in the hunt REST layer resolves outcome findings against
    an actual findings table instead of skipping its CVSS half.
    """
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    asyncio.run(HuntStorage(engine).create_table())
    findings_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'scanner_results.db').as_posix()}"
    )
    asyncio.run(FindingStorage(findings_engine).create_table())
    sm = MagicMock()
    sm.has_active_session = True
    sm.active_name = "demo"
    sm.get_hunt_engine.return_value = engine
    sm.get_scanner_engine.return_value = findings_engine
    hook_bus = HookBus()
    app.state.session_manager = sm
    app.state.hook_bus = hook_bus
    # No role-catalog storage: a leftover one from a previous test would point
    # at that test's temporary agents.db.
    if hasattr(app.state, "agents_storage"):
        delattr(app.state, "agents_storage")
    with api_client(app) as client:
        yield SimpleNamespace(
            client=client,
            sm=sm,
            engine=engine,
            findings_engine=findings_engine,
            bus=hook_bus,
            tmp_path=tmp_path,
        )
    asyncio.run(engine.dispose())
    asyncio.run(findings_engine.dispose())
    for attribute in ("session_manager", "hook_bus", "hunt_engine", "agents_storage"):
        if hasattr(app.state, attribute):
            delattr(app.state, attribute)


@pytest.fixture
def agent_headers(tmp_path, monkeypatch):
    """Headers of an ``agent`` token (the MCP's) written to a temporary config dir."""
    config_dir = tmp_path / "agent-config"
    config_dir.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    write_token(SCOPE_AGENT, AGENT_TOKEN)
    return {"Authorization": f"Bearer {AGENT_TOKEN}"}


# ── Vocabulary drift guard ───────────────────────────────────────────────────


class TestVocabularyDriftGuard:
    """The REST layer hardcodes ``Literal`` tuples (basedpyright rejects a
    non-``Literal`` runtime value inside ``Literal[...]``); they must stay
    equal to the authoritative frozensets of
    :mod:`pwnproxy.services.hunt.contracts`."""

    def test_event_role_matches_client_roles(self):
        assert _literal_values(EventCreateRequest, "role") == CLIENT_ROLES

    def test_event_type_matches_client_event_types(self):
        assert _literal_values(EventCreateRequest, "event_type") == CLIENT_EVENT_TYPES

    def test_candidate_status_matches_candidate_statuses(self):
        assert _literal_values(CandidateUpdateRequest, "status") == CANDIDATE_STATUSES


# ── Runs ─────────────────────────────────────────────────────────────────────


class TestRuns:
    def test_create_list_get_happy_path(self, hunt_app):
        client = hunt_app.client
        created = client.post(f"{BASE}/runs", json={"host_request_budget": 100}).json()
        listed = client.get(f"{BASE}/runs").json()
        fetched = client.get(f"{BASE}/runs/{created['id']}").json()
        assert (_masked(created, "started_at"), listed, fetched) == (
            {
                "id": created["id"],
                "origin": "external",
                "status": "running",
                "started_at": "<ts>",
                "ended_at": None,
                "model_policy": {},
                "host_request_budget": 100,
                "summary": None,
                "last_event_id": None,
                "pause_by": None,
                "pause_reason": None,
                "pause_since": None,
                "end_reason": None,
                "run_mode": None,
                "run_limits": None,
                "same_app": False,
                "ignore_history": False,
            },
            {"runs": [created], "total": 1},
            created,
        )

    def test_create_default_body(self, hunt_app):
        """An empty body (``{}``) is legal: ``model_policy`` defaults to
        ``{}``, ``host_request_budget`` to ``null``."""
        response = hunt_app.client.post(f"{BASE}/runs", json={})
        body = response.json()
        assert (response.status_code, body["model_policy"], body["host_request_budget"]) == (
            201, {}, None,
        )

    def test_create_with_client_supplied_origin_is_422(self, hunt_app):
        """``origin`` is server-decided: a client may not declare itself
        ``pwnagent`` (``RunCreateRequest`` forbids extra fields)."""
        response = hunt_app.client.post(
            f"{BASE}/runs", json={"origin": "pwnagent", "host_request_budget": 10}
        )
        assert response.status_code == 422
        assert hunt_app.client.get(f"{BASE}/runs").json() == {"runs": [], "total": 0}

    def test_get_run_not_found(self, hunt_app):
        response = hunt_app.client.get(f"{BASE}/runs/does-not-exist")
        assert (response.status_code, response.json()) == (404, {"detail": RUN_NOT_FOUND_DETAIL})

    def test_run_of_another_session_is_not_found(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        other_engine = asyncio.run(_new_hunt_engine(hunt_app.tmp_path))
        hunt_app.sm.get_hunt_engine.return_value = other_engine
        response = client.get(f"{BASE}/runs/{run_id}")
        asyncio.run(other_engine.dispose())
        assert (response.status_code, response.json()) == (404, {"detail": RUN_NOT_FOUND_DETAIL})

    def test_no_active_session(self, hunt_app):
        hunt_app.sm.has_active_session = False
        response = hunt_app.client.post(f"{BASE}/runs", json={})
        assert (response.status_code, response.json()) == (409, {"detail": NO_SESSION})

    def test_no_hunt_engine(self, hunt_app):
        hunt_app.sm.get_hunt_engine.return_value = None
        response = hunt_app.client.get(f"{BASE}/runs/anything")
        assert (response.status_code, response.json()) == (503, {"detail": NO_ENGINE})

    def test_body_validation_wins_over_missing_session(self, hunt_app):
        """D7 error order: body ``422`` is checked before the no-session ``409``."""
        hunt_app.sm.has_active_session = False
        response = hunt_app.client.post(f"{BASE}/runs", json={"host_request_budget": -1})
        assert response.status_code == 422

    def test_close_happy_path(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        closed = client.post(
            f"{BASE}/runs/{run_id}/close", json={"status": "completed", "summary": "done"}
        )
        body = closed.json()
        assert (
            closed.status_code,
            body["status"],
            body["summary"],
            body["ended_at"] is not None,
            body["end_reason"],
        ) == (200, "completed", "done", True, "closed_by_person")

    def test_close_with_the_agent_token_leaves_end_reason_null(self, hunt_app, agent_headers):
        """Only a person's close records ``closed_by_person``: an external
        agent closing its own run (``agent`` token) leaves ``end_reason`` null,
        while the same call with the ``full`` token keeps the code."""
        client = hunt_app.client
        agent_run = _create_run(client)["id"]
        person_run = _create_run(client)["id"]
        agent_closed = client.post(
            f"{BASE}/runs/{agent_run}/close",
            json={"status": "completed"},
            headers=agent_headers,
        )
        person_closed = client.post(
            f"{BASE}/runs/{person_run}/close", json={"status": "completed"}
        )
        assert (
            agent_closed.status_code,
            agent_closed.json()["status"],
            agent_closed.json()["end_reason"],
            person_closed.status_code,
            person_closed.json()["status"],
            person_closed.json()["end_reason"],
        ) == (200, "completed", None, 200, "completed", "closed_by_person")

    def test_close_rejects_non_terminal_status(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        response = client.post(f"{BASE}/runs/{run_id}/close", json={"status": "running"})
        assert response.status_code == 422

    def test_close_an_already_closed_run_is_conflict(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        client.post(f"{BASE}/runs/{run_id}/close", json={"status": "failed"})
        response = client.post(f"{BASE}/runs/{run_id}/close", json={"status": "failed"})
        assert (response.status_code, response.json()) == (409, {"detail": RUN_TERMINAL_DETAIL})

    def test_list_runs_status_filter_does_not_validate_vocabulary(self, hunt_app):
        """Independently-made call (not in D7): ``status=`` is a plain SQL
        equality filter with no ``Literal`` — an unknown value answers ``200``
        with an empty page, never ``400``/``422``."""
        client = hunt_app.client
        _create_run(client)
        response = client.get(f"{BASE}/runs", params={"status": "not-a-real-status"})
        assert (response.status_code, response.json()) == (200, {"runs": [], "total": 0})

    def test_list_runs_pagination_bounds(self, hunt_app):
        """Independently-made call (not explicit in D7): ``limit``/``offset``
        are bounded (``1 <= limit <= 500``, ``offset >= 0``)."""
        client = hunt_app.client
        too_big = client.get(f"{BASE}/runs", params={"limit": 501})
        negative_offset = client.get(f"{BASE}/runs", params={"offset": -1})
        zero_limit = client.get(f"{BASE}/runs", params={"limit": 0})
        assert (too_big.status_code, negative_offset.status_code, zero_limit.status_code) == (
            422, 422, 422,
        )


# ── Client events ────────────────────────────────────────────────────────────


class TestClientEvents:
    def test_happy_path(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        response = client.post(
            f"{BASE}/runs/{run_id}/events", json={"role": "orchestrator", "event_type": "started"}
        )
        body = response.json()
        assert (response.status_code, _masked(body, "ts")) == (
            201,
            {
                "id": body["id"],
                "run_id": run_id,
                "ts": "<ts>",
                "role": "orchestrator",
                "event_type": "started",
                "target_host": None,
                "payload": None,
                "model_used": None,
                "request_count": 0,
            },
        )

    def test_reserved_event_type_is_422(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        response = client.post(
            f"{BASE}/runs/{run_id}/events",
            json={"role": "orchestrator", "event_type": "run_closed"},
        )
        assert (response.status_code, response.json()["detail"][0]["loc"]) == (
            422, ["body", "event_type"],
        )

    def test_system_role_is_422(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        response = client.post(
            f"{BASE}/runs/{run_id}/events", json={"role": "system", "event_type": "progress"}
        )
        assert (response.status_code, response.json()["detail"][0]["loc"]) == (
            422, ["body", "role"],
        )

    def test_request_count_positive_requires_target_host(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        response = client.post(
            f"{BASE}/runs/{run_id}/events",
            json={"role": "orchestrator", "event_type": "budget_spent", "request_count": 5},
        )
        assert (response.status_code, "target_host is required" in response.json()["detail"][0]["msg"]) == (
            422, True,
        )

    @pytest.mark.parametrize("request_count", [-1, 100_001])
    def test_request_count_out_of_range(self, hunt_app, request_count):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        response = client.post(
            f"{BASE}/runs/{run_id}/events",
            json={
                "role": "orchestrator",
                "event_type": "budget_spent",
                "target_host": "a.test",
                "request_count": request_count,
            },
        )
        assert response.status_code == 422

    def test_write_on_terminal_run_is_conflict(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        client.post(f"{BASE}/runs/{run_id}/close", json={"status": "completed"})
        response = client.post(
            f"{BASE}/runs/{run_id}/events", json={"role": "orchestrator", "event_type": "progress"}
        )
        assert (response.status_code, response.json()) == (409, {"detail": RUN_TERMINAL_DETAIL})

    def test_run_not_found(self, hunt_app):
        response = hunt_app.client.post(
            f"{BASE}/runs/does-not-exist/events",
            json={"role": "orchestrator", "event_type": "progress"},
        )
        assert (response.status_code, response.json()) == (404, {"detail": RUN_NOT_FOUND_DETAIL})

    def test_secret_in_payload_is_redacted(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        response = client.post(
            f"{BASE}/runs/{run_id}/events",
            json={
                "role": "orchestrator",
                "event_type": "progress",
                "payload": {"cookie": "acme_sess=SECRETVALUE"},
            },
        )
        assert (response.status_code, response.json()["payload"]) == (201, {"cookie": "[redacted]"})

    def test_oversized_payload_is_422(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        response = client.post(
            f"{BASE}/runs/{run_id}/events",
            json={
                "role": "orchestrator",
                "event_type": "progress",
                "payload": {"note": "a" * 9000},
            },
        )
        assert (response.status_code, response.json()) == (
            422, {"detail": "payload exceeds the 8192-byte limit"},
        )


# ── Events cursor (D5, D7 GET /events) ───────────────────────────────────────


class TestEventsCursor:
    def test_after_id_pagination_without_loss_or_duplication(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        for i in range(5):
            client.post(
                f"{BASE}/runs/{run_id}/events",
                json={"role": "orchestrator", "event_type": "progress", "payload": {"i": i}},
            )
        first_page = client.get(f"{BASE}/events").json()
        ids = [e["id"] for e in first_page["events"]]
        reconnect = client.get(
            f"{BASE}/events", params={"after_id": first_page["next_after_id"]}
        ).json()
        middle = client.get(f"{BASE}/events", params={"after_id": ids[1]}).json()
        assert (
            len(first_page["events"]),
            first_page["next_after_id"],
            reconnect,
            [e["id"] for e in middle["events"]],
        ) == (5, ids[-1], {"events": [], "next_after_id": ids[-1]}, ids[2:])

    def test_run_id_optional_mixes_runs_with_monotonic_ids(self, hunt_app):
        client = hunt_app.client
        run1 = _create_run(client)["id"]
        run2 = _create_run(client)["id"]

        def _event(run_id: str) -> dict:
            return client.post(
                f"{BASE}/runs/{run_id}/events",
                json={"role": "orchestrator", "event_type": "progress"},
            ).json()

        first = _event(run1)
        second = _event(run2)
        third = _event(run1)

        only_run1 = client.get(f"{BASE}/events", params={"run_id": run1}).json()
        everything = client.get(f"{BASE}/events").json()
        assert (
            [e["id"] for e in only_run1["events"]],
            [e["id"] for e in everything["events"]],
            first["id"] < second["id"] < third["id"],
        ) == ([first["id"], third["id"]], [first["id"], second["id"], third["id"]], True)

    def test_run_id_of_another_session_is_not_found(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        other_engine = asyncio.run(_new_hunt_engine(hunt_app.tmp_path))
        hunt_app.sm.get_hunt_engine.return_value = other_engine
        response = client.get(f"{BASE}/events", params={"run_id": run_id})
        asyncio.run(other_engine.dispose())
        assert (response.status_code, response.json()) == (404, {"detail": RUN_NOT_FOUND_DETAIL})


# ── Chain candidates ─────────────────────────────────────────────────────────


class TestCandidates:
    def test_create_list_happy_path(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        created = client.post(f"{BASE}/runs/{run_id}/candidates", json=_candidate_body()).json()
        listed = client.get(f"{BASE}/runs/{run_id}/candidates").json()
        assert (_masked(created, "created_at", "updated_at"), listed) == (
            {
                "id": created["id"],
                "run_id": run_id,
                "created_at": "<ts>",
                "updated_at": "<ts>",
                "status": "proposed",
                "shared_key": "urlId",
                "write_endpoint": {
                    "method": "POST", "host": "a.test", "route_template": "/orders",
                },
                "read_endpoint": {
                    "method": "GET", "host": "a.test", "route_template": "/orders/{id}",
                },
                "hypothesis": "shared_id_key across tenants",
                "evidence_flow_ids": [],
                "outcome_finding_id": None,
                "triage_verdict": None,
                "triage_note": None,
            },
            {"candidates": [created]},
        )

    def test_legal_transition_chain(self, hunt_app):
        # D18+D20: confirming needs recorded evidence, a confirmable triage
        # verdict and a linked finding with CVSS assigned first; the triage
        # PATCH annotates without moving status.
        client = hunt_app.client
        finding_id = _seed_finding(hunt_app, with_cvss=True)
        run_id = _create_run(client)["id"]
        candidate_id = client.post(
            f"{BASE}/runs/{run_id}/candidates",
            json=_candidate_body(evidence_flow_ids=[11]),
        ).json()["id"]
        triaged = client.patch(
            f"{BASE}/runs/{run_id}/candidates/{candidate_id}/triage",
            json={"verdict": "will_pay", "note": "pays"},
        )
        testing = client.patch(
            f"{BASE}/runs/{run_id}/candidates/{candidate_id}", json={"status": "testing"}
        )
        confirmed = client.patch(
            f"{BASE}/runs/{run_id}/candidates/{candidate_id}",
            json={"status": "confirmed", "outcome_finding_id": finding_id},
        )
        assert (
            triaged.status_code,
            triaged.json()["triage_verdict"],
            triaged.json()["status"],
            testing.status_code,
            testing.json()["status"],
            confirmed.status_code,
            confirmed.json()["status"],
            confirmed.json()["outcome_finding_id"],
        ) == (200, "will_pay", "proposed", 200, "testing", 200, "confirmed", finding_id)

    def test_proposed_to_confirmed_directly_is_conflict(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        candidate_id = client.post(
            f"{BASE}/runs/{run_id}/candidates", json=_candidate_body()
        ).json()["id"]
        response = client.patch(
            f"{BASE}/runs/{run_id}/candidates/{candidate_id}", json={"status": "confirmed"}
        )
        assert (response.status_code, response.json()) == (
            409, {"detail": "Cannot transition candidate from 'proposed' to 'confirmed'"},
        )

    def test_leaving_confirmed_is_conflict(self, hunt_app):
        client = hunt_app.client
        finding_id = _seed_finding(hunt_app, with_cvss=True)
        run_id = _create_run(client)["id"]
        candidate_id = client.post(
            f"{BASE}/runs/{run_id}/candidates",
            json=_candidate_body(evidence_flow_ids=[11]),
        ).json()["id"]
        client.patch(
            f"{BASE}/runs/{run_id}/candidates/{candidate_id}/triage",
            json={"verdict": "gray_area"},
        )
        client.patch(f"{BASE}/runs/{run_id}/candidates/{candidate_id}", json={"status": "testing"})
        client.patch(
            f"{BASE}/runs/{run_id}/candidates/{candidate_id}",
            json={"status": "confirmed", "outcome_finding_id": finding_id},
        )
        response = client.patch(
            f"{BASE}/runs/{run_id}/candidates/{candidate_id}", json={"status": "rejected"}
        )
        assert (response.status_code, response.json()) == (
            409, {"detail": "Cannot transition candidate from 'confirmed' to 'rejected'"},
        )

    def test_candidate_not_found(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        response = client.patch(
            f"{BASE}/runs/{run_id}/candidates/999", json={"status": "testing"}
        )
        assert (response.status_code, response.json()) == (
            404, {"detail": CANDIDATE_NOT_FOUND_DETAIL},
        )

    # ── D18+D20 confirmation gates (evidence + triage + finding/CVSS) ──

    def _testing_candidate(self, client, *, evidence_flow_ids, verdict=None, outcome_finding_id=None):
        run_id = _create_run(client)["id"]
        candidate_id = client.post(
            f"{BASE}/runs/{run_id}/candidates",
            json=_candidate_body(evidence_flow_ids=evidence_flow_ids),
        ).json()["id"]
        if verdict is not None:
            client.patch(
                f"{BASE}/runs/{run_id}/candidates/{candidate_id}/triage",
                json={"verdict": verdict},
            )
        client.patch(
            f"{BASE}/runs/{run_id}/candidates/{candidate_id}",
            json={"status": "testing", "outcome_finding_id": outcome_finding_id},
        )
        return run_id, candidate_id

    def test_confirm_without_evidence_is_conflict(self, hunt_app):
        client = hunt_app.client
        run_id, candidate_id = self._testing_candidate(
            client, evidence_flow_ids=[], verdict="will_pay"
        )
        response = client.patch(
            f"{BASE}/runs/{run_id}/candidates/{candidate_id}", json={"status": "confirmed"}
        )
        assert (response.status_code, response.json()) == (
            409, {"detail": EVIDENCE_EMPTY_DETAIL},
        )

    def test_confirm_without_triage_is_conflict(self, hunt_app):
        client = hunt_app.client
        run_id, candidate_id = self._testing_candidate(client, evidence_flow_ids=[11])
        response = client.patch(
            f"{BASE}/runs/{run_id}/candidates/{candidate_id}", json={"status": "confirmed"}
        )
        assert (response.status_code, response.json()) == (
            409, {"detail": TRIAGE_MISSING_DETAIL},
        )

    def test_confirm_with_likely_na_is_conflict(self, hunt_app):
        client = hunt_app.client
        run_id, candidate_id = self._testing_candidate(
            client, evidence_flow_ids=[11], verdict="likely_na"
        )
        response = client.patch(
            f"{BASE}/runs/{run_id}/candidates/{candidate_id}", json={"status": "confirmed"}
        )
        assert (response.status_code, response.json()) == (
            409, {"detail": TRIAGE_LIKELY_NA_DETAIL},
        )

    def test_confirm_without_outcome_finding_is_conflict(self, hunt_app):
        client = hunt_app.client
        run_id, candidate_id = self._testing_candidate(
            client, evidence_flow_ids=[11], verdict="will_pay"
        )
        response = client.patch(
            f"{BASE}/runs/{run_id}/candidates/{candidate_id}", json={"status": "confirmed"}
        )
        assert (response.status_code, response.json()) == (
            409, {"detail": OUTCOME_FINDING_REQUIRED_DETAIL},
        )

    def test_confirm_with_finding_missing_cvss_is_conflict(self, hunt_app):
        client = hunt_app.client
        finding_id = _seed_finding(hunt_app, with_cvss=False)
        run_id, candidate_id = self._testing_candidate(
            client, evidence_flow_ids=[11], verdict="will_pay"
        )
        response = client.patch(
            f"{BASE}/runs/{run_id}/candidates/{candidate_id}",
            json={"status": "confirmed", "outcome_finding_id": finding_id},
        )
        assert (response.status_code, response.json()) == (
            409, {"detail": OUTCOME_FINDING_MISSING_CVSS_DETAIL},
        )

    def test_confirm_with_unknown_finding_is_conflict(self, hunt_app):
        client = hunt_app.client
        run_id, candidate_id = self._testing_candidate(
            client, evidence_flow_ids=[11], verdict="will_pay"
        )
        response = client.patch(
            f"{BASE}/runs/{run_id}/candidates/{candidate_id}",
            json={"status": "confirmed", "outcome_finding_id": "999999"},
        )
        assert (response.status_code, response.json()) == (
            409,
            {
                "detail": "Cannot confirm candidate: outcome finding 999999 "
                "does not exist in this session"
            },
        )

    def test_confirm_with_finding_and_cvss_confirms(self, hunt_app):
        client = hunt_app.client
        finding_id = _seed_finding(hunt_app, with_cvss=True)
        run_id, candidate_id = self._testing_candidate(
            client,
            evidence_flow_ids=[11],
            verdict="will_pay",
            outcome_finding_id=finding_id,
        )
        response = client.patch(
            f"{BASE}/runs/{run_id}/candidates/{candidate_id}", json={"status": "confirmed"}
        )
        assert (response.status_code, response.json()["status"], response.json()["outcome_finding_id"]) == (
            200, "confirmed", finding_id,
        )

    def test_triage_unknown_candidate_is_404(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        response = client.patch(
            f"{BASE}/runs/{run_id}/candidates/999/triage", json={"verdict": "will_pay"}
        )
        assert (response.status_code, response.json()) == (
            404, {"detail": CANDIDATE_NOT_FOUND_DETAIL},
        )

    def test_triage_invalid_verdict_is_422(self, hunt_app):
        client = hunt_app.client
        run_id, candidate_id = self._testing_candidate(client, evidence_flow_ids=[11])
        response = client.patch(
            f"{BASE}/runs/{run_id}/candidates/{candidate_id}/triage",
            json={"verdict": "bogus"},
        )
        assert response.status_code == 422

    def test_create_on_terminal_run_is_conflict(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        client.post(f"{BASE}/runs/{run_id}/close", json={"status": "completed"})
        response = client.post(f"{BASE}/runs/{run_id}/candidates", json=_candidate_body())
        assert (response.status_code, response.json()) == (409, {"detail": RUN_TERMINAL_DETAIL})

    def test_update_on_terminal_run_is_conflict(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        candidate_id = client.post(
            f"{BASE}/runs/{run_id}/candidates", json=_candidate_body()
        ).json()["id"]
        client.post(f"{BASE}/runs/{run_id}/close", json={"status": "completed"})
        response = client.patch(
            f"{BASE}/runs/{run_id}/candidates/{candidate_id}", json={"status": "testing"}
        )
        assert (response.status_code, response.json()) == (409, {"detail": RUN_TERMINAL_DETAIL})

    def test_oversized_shared_key_is_422(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        response = client.post(
            f"{BASE}/runs/{run_id}/candidates", json=_candidate_body(shared_key="a" * 257)
        )
        assert (response.status_code, response.json()) == (
            422, {"detail": "shared_key exceeds the 256-byte limit"},
        )

    def test_list_candidates_status_filter_does_not_validate_vocabulary(self, hunt_app):
        """Independently-made call, same as :meth:`TestRuns.test_list_runs_status_filter_does_not_validate_vocabulary`."""
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        client.post(f"{BASE}/runs/{run_id}/candidates", json=_candidate_body())
        response = client.get(
            f"{BASE}/runs/{run_id}/candidates", params={"status": "not-a-real-status"}
        )
        assert (response.status_code, response.json()) == (200, {"candidates": []})


# ── Approvals (D4: quien pide no decide) ─────────────────────────────────────


class TestApprovals:
    def test_create_list_decide_happy_path(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        created = client.post(f"{BASE}/runs/{run_id}/approvals", json=_approval_body()).json()
        run_awaiting = client.get(f"{BASE}/runs/{run_id}").json()
        listed = client.get(f"{BASE}/runs/{run_id}/approvals").json()
        decided = client.post(
            f"{BASE}/approvals/{created['id']}/decision", json={"decision": "approved"}
        ).json()
        run_after = client.get(f"{BASE}/runs/{run_id}").json()
        assert (
            created["status"],
            run_awaiting["status"],
            listed,
            _masked(decided, "requested_at", "decided_at"),
            run_after["status"],
        ) == (
            "pending",
            "awaiting_approval",
            {"approvals": [created]},
            {
                "id": created["id"],
                "run_id": run_id,
                "action": created["action"],
                "status": "approved",
                "requested_at": "<ts>",
                "decided_at": "<ts>",
                "decider": "person",
                "decider_reason": None,
                "decider_label": "Person",
                "decided_by": "person",
                "decided_by_label": "Person",
                "can_decide": False,
                "decision_reason": None,
            },
            "running",
        )

    def test_agent_token_cannot_decide(self, hunt_app, agent_headers):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        approval_id = client.post(
            f"{BASE}/runs/{run_id}/approvals", json=_approval_body()
        ).json()["id"]
        response = client.post(
            f"{BASE}/approvals/{approval_id}/decision",
            json={"decision": "approved"},
            headers=agent_headers,
        )
        assert (
            response.status_code, response.json(), response.headers.get("www-authenticate"),
        ) == (403, {"detail": FORBIDDEN_SCOPE_DETAIL}, WWW_AUTHENTICATE)

    def test_agent_token_can_create_an_approval(self, hunt_app, agent_headers):
        """Only *deciding* is restricted (D4) — any token scope may request one."""
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        response = client.post(
            f"{BASE}/runs/{run_id}/approvals", json=_approval_body(), headers=agent_headers
        )
        assert response.status_code == 201

    def test_second_pending_approval_is_conflict(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        client.post(f"{BASE}/runs/{run_id}/approvals", json=_approval_body())
        response = client.post(
            f"{BASE}/runs/{run_id}/approvals", json=_approval_body("another reason")
        )
        assert (response.status_code, response.json()) == (
            409, {"detail": APPROVAL_ALREADY_PENDING_DETAIL},
        )

    def test_deciding_a_cancelled_approval_is_conflict(self, hunt_app):
        """Closing the run while an approval is pending cancels it (D3);
        deciding a ``cancelled`` approval afterwards answers ``409``."""
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        approval_id = client.post(
            f"{BASE}/runs/{run_id}/approvals", json=_approval_body()
        ).json()["id"]
        client.post(f"{BASE}/runs/{run_id}/close", json={"status": "failed"})
        response = client.post(
            f"{BASE}/approvals/{approval_id}/decision", json={"decision": "approved"}
        )
        assert (response.status_code, response.json()) == (
            409, {"detail": APPROVAL_NOT_PENDING_DETAIL},
        )

    def test_deciding_an_already_decided_approval_is_conflict(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        approval_id = client.post(
            f"{BASE}/runs/{run_id}/approvals", json=_approval_body()
        ).json()["id"]
        client.post(f"{BASE}/approvals/{approval_id}/decision", json={"decision": "rejected"})
        response = client.post(
            f"{BASE}/approvals/{approval_id}/decision", json={"decision": "approved"}
        )
        assert (response.status_code, response.json()) == (
            409, {"detail": APPROVAL_NOT_PENDING_DETAIL},
        )

    def test_approval_of_another_session_is_not_found(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        client.post(f"{BASE}/runs/{run_id}/approvals", json=_approval_body())
        other_engine = asyncio.run(_new_hunt_engine(hunt_app.tmp_path))
        hunt_app.sm.get_hunt_engine.return_value = other_engine
        response = client.post(f"{BASE}/approvals/1/decision", json={"decision": "approved"})
        asyncio.run(other_engine.dispose())
        assert (response.status_code, response.json()) == (
            404, {"detail": APPROVAL_NOT_FOUND_DETAIL},
        )

    def test_create_on_terminal_run_is_conflict(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        client.post(f"{BASE}/runs/{run_id}/close", json={"status": "completed"})
        response = client.post(f"{BASE}/runs/{run_id}/approvals", json=_approval_body())
        assert (response.status_code, response.json()) == (409, {"detail": RUN_TERMINAL_DETAIL})

    def test_secret_in_reason_is_redacted(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        response = client.post(
            f"{BASE}/runs/{run_id}/approvals", json=_approval_body("token: SECRETVALUE123")
        )
        assert (response.status_code, response.json()["action"]["reason"]) == (
            201, "token: [redacted]",
        )

    def test_oversized_action_is_422(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        response = client.post(f"{BASE}/runs/{run_id}/approvals", json=_approval_body("r" * 3000))
        assert (response.status_code, response.json()) == (
            422, {"detail": "action exceeds the 2048-byte limit"},
        )

    def test_can_decide_is_false_for_the_agent_token_and_true_for_full(
        self, hunt_app, agent_headers
    ):
        """The same pending request, listed by the agent token and by a person:
        ``can_decide`` is the server's answer, and the agent token cannot
        decide (403) even though the list says a person could."""
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        created = client.post(f"{BASE}/runs/{run_id}/approvals", json=_approval_body()).json()
        by_agent = client.get(f"{BASE}/runs/{run_id}/approvals", headers=agent_headers).json()
        by_person = client.get(f"{BASE}/runs/{run_id}/approvals").json()
        agent_decision = client.post(
            f"{BASE}/approvals/{created['id']}/decision",
            json={"decision": "approved"},
            headers=agent_headers,
        )
        assert (
            created["can_decide"],
            by_agent["approvals"][0]["can_decide"],
            by_person["approvals"][0]["can_decide"],
            agent_decision.status_code,
        ) == (True, False, True, 403)


# ── Budget (D6: declared, not measured or enforced) ─────────────────────────


class TestBudget:
    def test_happy_path(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client, host_request_budget=10)["id"]
        for count in (7, 5):
            client.post(
                f"{BASE}/runs/{run_id}/events",
                json={
                    "role": "orchestrator",
                    "event_type": "budget_spent",
                    "target_host": "a.test",
                    "request_count": count,
                },
            )
        response = client.get(f"{BASE}/runs/{run_id}/budget")
        assert (response.status_code, response.json()) == (
            200,
            {
                "run_id": run_id,
                "budget": 10,
                "hosts": [{"host": "a.test", "spent": 12, "over_budget": True}],
                "total_spent": 12,
            },
        )

    def test_run_not_found(self, hunt_app):
        response = hunt_app.client.get(f"{BASE}/runs/does-not-exist/budget")
        assert (response.status_code, response.json()) == (404, {"detail": RUN_NOT_FOUND_DETAIL})


# ── Event publishing (D5, D8, task 2.3/2.6) ──────────────────────────────────


class TestEventPublishing:
    """Every committed mutation publishes ``hunt.event`` exactly once with the
    exact payload; a failing bus never breaks the request and every event
    stays recoverable through ``GET /events`` (task 2.6: "evento descartado
    por el bus... recuperado...")."""

    def test_each_committed_mutation_publishes_once_with_the_exact_payload(self, hunt_app):
        bus = _RecordingBus()
        app.state.hook_bus = bus
        client = hunt_app.client
        run_id = _create_run(client)["id"]  # create_run never publishes (D7 notes)
        bus.published.clear()
        event = client.post(
            f"{BASE}/runs/{run_id}/events", json={"role": "orchestrator", "event_type": "started"}
        ).json()
        assert bus.published == [(HUNT_EVENT, {"session_id": "demo", **event})]

    def test_refused_requests_publish_nothing(self, hunt_app):
        bus = _RecordingBus()
        app.state.hook_bus = bus
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        bus.published.clear()
        client.post(
            f"{BASE}/runs/{run_id}/events", json={"role": "system", "event_type": "progress"}
        )
        client.post(
            f"{BASE}/runs/does-not-exist/events",
            json={"role": "orchestrator", "event_type": "progress"},
        )
        assert bus.published == []

    def test_a_failing_bus_is_logged_and_events_stay_recoverable_through_get_events(self, hunt_app):
        """D5 'evento descartado por el bus' (task 2.6): even when every
        single publish attempt raises, the database stays authoritative and
        every event is still readable through ``GET /events``."""
        app.state.hook_bus = _ExplodingBus()
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        posted = [
            client.post(
                f"{BASE}/runs/{run_id}/events",
                json={"role": "orchestrator", "event_type": "progress", "payload": {"i": i}},
            )
            for i in range(3)
        ]
        recovered = client.get(f"{BASE}/events").json()
        assert (
            [r.status_code for r in posted],
            [e["payload"] for e in recovered["events"]],
        ) == ([201, 201, 201], [{"i": 0}, {"i": 1}, {"i": 2}])


class TestSystemEventsFireWithoutClientAction:
    """The six ``system``-role event types (D2, D5) are a SIDE EFFECT of
    ordinary operations — a client can never POST one directly (reserved,
    ``TestClientEvents.test_reserved_event_type_is_422``) — and land in
    ``GET /events`` right after the operation's own commit, with no separate
    client action (task 2.6)."""

    def test_all_six_system_event_types(self, hunt_app):
        client = hunt_app.client
        run_id = _create_run(client)["id"]
        candidate_id = client.post(
            f"{BASE}/runs/{run_id}/candidates", json=_candidate_body()
        ).json()["id"]
        client.patch(f"{BASE}/runs/{run_id}/candidates/{candidate_id}", json={"status": "testing"})
        approval_id = client.post(
            f"{BASE}/runs/{run_id}/approvals", json=_approval_body()
        ).json()["id"]
        client.post(f"{BASE}/approvals/{approval_id}/decision", json={"decision": "approved"})
        client.post(f"{BASE}/runs/{run_id}/close", json={"status": "completed"})

        stale_run_id = _create_run(client)["id"]
        _backdate_run(hunt_app.engine, stale_run_id, minutes=70)
        client.get(f"{BASE}/runs")  # triggers the lazy abandonment sweep (D3.1)

        events = client.get(f"{BASE}/events").json()["events"]
        assert [(e["role"], e["event_type"]) for e in events] == [
            ("system", "chain_proposed"),
            ("system", "chain_updated"),
            ("system", "awaiting_approval"),
            ("system", "approval_decided"),
            ("system", "run_closed"),
            ("system", "run_abandoned"),
        ]


# ── Room routing (task 2.4) ──────────────────────────────────────────────────


class TestHuntRoomDispatcher:
    """``hunt.event`` routes to ``hunt:<session>`` (task 2.4), exactly like
    :class:`tests.api.test_comments.TestCommentRoomDispatcher` tests
    ``comment.*`` -> ``traffic:<session>``. Same-thread, no ``TestClient``:
    a plain ``HookBus.publish`` and a real ``RoomDispatcher``/``RoomManager``
    on ONE event loop, avoiding any cross-thread timing concern."""

    def test_room_for_maps_hunt_event_to_hunt_prefixed_room(self):
        from pwnproxy.transport.ws.events import RoomDispatcher, RoomManager

        bus = HookBus()
        mgr = RoomManager()
        disp = RoomDispatcher(bus, mgr)
        assert disp._room_for(HUNT_EVENT, "demo", None) == "hunt:demo"
        assert disp._room_for(HUNT_EVENT, None, None) is None

    def test_a_published_event_reaches_the_room(self):
        from pwnproxy.transport.ws.events import RoomDispatcher, RoomManager

        async def _run() -> list[str]:
            bus = HookBus()
            mgr = RoomManager()
            disp = RoomDispatcher(bus, mgr)
            await disp.start()
            fake_ws = _FakeWebSocket()
            await mgr.connect("hunt:demo", fake_ws)
            bus.publish(HUNT_EVENT, {"session_id": "demo", "id": 1, "event_type": "run_closed"})
            for _ in range(20):
                if fake_ws.sent:
                    break
                await asyncio.sleep(0.02)
            await disp.stop()
            return fake_ws.sent

        received = asyncio.run(_run())
        assert len(received) == 1
        envelope = json.loads(received[0])
        assert (envelope["type"], envelope["session_id"], envelope["data"]["event_type"]) == (
            HUNT_EVENT, "demo", "run_closed",
        )

    def test_untagged_event_not_fanned_out(self):
        from pwnproxy.transport.ws.events import RoomDispatcher, RoomManager

        async def _run() -> int:
            bus = HookBus()
            mgr = RoomManager()
            disp = RoomDispatcher(bus, mgr)
            await disp.start()
            bus.publish(HUNT_EVENT, {"id": 1, "event_type": "run_closed"})  # no session_id
            await asyncio.sleep(0.05)
            untagged = disp._untagged
            await disp.stop()
            return untagged

        assert asyncio.run(_run()) >= 1


class TestLiveBusWiring:
    """The REST layer's ``_publish_hunt_events`` reaches the REAL ``HookBus``
    (not a test double) with the documented ``{session_id, **event}`` shape —
    confirms the ``HUNT_EVENT``/``QoSClass.CRITICAL`` wiring end to end, using
    the established ``client.portal.call`` idiom (``test_findings_dedup.py``)
    so registration/publish/retrieval all run on the app's own event loop."""

    def test_event_reaches_the_real_bus(self, hunt_app):
        client = hunt_app.client
        queue = client.portal.call(lambda: hunt_app.bus.register(HUNT_EVENT))
        run_id = _create_run(client)["id"]
        posted = client.post(
            f"{BASE}/runs/{run_id}/events", json={"role": "orchestrator", "event_type": "started"}
        ).json()

        async def _get() -> dict:
            return await asyncio.wait_for(queue.get(), timeout=2.0)

        published = client.portal.call(_get)
        assert published == {"session_id": "demo", **posted}


class TestEventQoS:
    """Dedicated QoS-table assertion (task 2.4/5.4): ``hunt.event`` has no
    coalesce key (``_coalesce_key`` only merges ``*progress*``/``triage.updated``,
    see ``qos.py``), so ``IMPORTANT`` would drop it outright on a full queue
    instead of coalescing — it must stay ``CRITICAL``. Mirrors
    ``tests/core/test_findings_events.py::TestChannelIsCritical``; kept apart
    from :class:`TestLiveBusWiring` because an uncongested end-to-end publish
    would still succeed even if the topic were downgraded to ``IMPORTANT``."""

    def test_the_bus_classifies_it_as_critical(self):
        from pwnproxy.shared.bus.topics import QoSClass

        assert TOPIC_QOS[HUNT_EVENT] is QoSClass.CRITICAL
