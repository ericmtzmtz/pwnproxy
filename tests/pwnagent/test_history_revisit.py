"""An exhausted line may be retaken when traffic was captured after it.

``session_history.newer_flow_ids`` (pure) and ``past_refusal`` (pure) judge a
``revisit_flow_ids`` citation; the orchestrator reads the session's captured
flows through ``PwnAgentService.flows_since`` and applies it. Real
``HuntService``, ``PwnAgentService``, ``FindingStorage`` and real
``FlowRecord`` rows on temporary SQLite databases.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.contracts import HuntRunOrigin
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.checkers import build_flows_since_reader
from pwnproxy.services.pwnagent.orchestrator import (
    AppliedAction,
    OrchestratorDeps,
    RejectedAction,
    run_orchestrator_turn,
)
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.session_history import (
    PastLine,
    newer_flow_ids,
    past_refusal,
)
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.db import FlowRecord, init_db
from pwnproxy.shared.findings.storage import FindingStorage
from pwnproxy.shared.scan.finding import Finding
from pwnproxy.shared.scan.urls import endpoint_pattern

SCOPE = ScopeConfig({"in_scope": ["*.example.com"], "out_of_scope": [], "enabled": True})

_ACC = [{"id": "c1", "text": "the answer is recorded"}]

_KEY = ("GET", "api.example.com", "/api/BasketItems/{id}", "access_control")

_TITLE = "IDOR on /api/BasketItems/5 of another user"
_REQUEST = "GET /api/BasketItems/5"
_HOST = "api.example.com"

_EXHAUSTED = "line already exhausted by an earlier run of this session"
_FALSE_POSITIVE = "line already marked as a false positive in this session"
_CONFIRMED = "line already confirmed by an earlier run of this session"
_CITE_BAD = "revisit_flow_ids must cite a flow captured on this line after it was exhausted"
_INVALID_REVISIT = "invalid action: revisit_flow_ids must be a list of flow ids"


def _citation_text(flow_ids: list[int]) -> str:
    listed = ", ".join(str(flow_id) for flow_id in flow_ids)
    return (
        f"{_EXHAUSTED}; new traffic was captured since: cite it in "
        f"revisit_flow_ids (flows {listed})"
    )


# ── 1. the pure table ────────────────────────────────────────────────────────


class TestPastRefusalRevisit:
    def test_exhausted_citation_of_a_newer_flow_is_allowed(self):
        past = _past(state="exhausted")
        assert (
            past_refusal(
                past,
                role="api-audit",
                builds_on_finding_id=None,
                line_used_in_run=False,
                revisit_flow_ids=[12],
                newer_flow_ids=[12, 15],
            ),
            past_refusal(
                past,
                role="api-audit",
                builds_on_finding_id=None,
                line_used_in_run=False,
                revisit_flow_ids=[99, 15],
                newer_flow_ids=[12, 15],
            ),
        ) == (None, None)

    def test_exhausted_citation_of_a_flow_not_newer_is_refused(self):
        past = _past(state="exhausted")
        assert past_refusal(
            past,
            role="api-audit",
            builds_on_finding_id=None,
            line_used_in_run=False,
            revisit_flow_ids=[12],
            newer_flow_ids=[15],
        ) == _CITE_BAD

    def test_exhausted_without_citation_names_the_new_flows(self):
        past = _past(state="exhausted")
        assert (
            past_refusal(
                _past(state="exhausted"),
                role="api-audit",
                builds_on_finding_id=None,
                line_used_in_run=False,
                newer_flow_ids=[12, 15],
            ),
            past_refusal(
                past,
                role="api-audit",
                builds_on_finding_id=None,
                line_used_in_run=False,
            ),
        ) == (_EXHAUSTED + "; new traffic was captured since: cite it in revisit_flow_ids (flows 12, 15)", _EXHAUSTED)

    @pytest.mark.parametrize("state", ["confirmed", "false_positive"])
    def test_other_states_ignore_both_arguments(self, state: str):
        past = _past(state=state, finding_id=7 if state == "confirmed" else None)
        assert (
            past_refusal(
                past,
                role="api-audit",
                builds_on_finding_id=None,
                line_used_in_run=False,
            ),
            past_refusal(
                past,
                role="api-audit",
                builds_on_finding_id=None,
                line_used_in_run=False,
                revisit_flow_ids=[12],
                newer_flow_ids=[12],
            ),
        ) == (
            _CONFIRMED + " (finding 7); to use it as a step towards another flaw, cite builds_on_finding_id"
            if state == "confirmed"
            else _FALSE_POSITIVE,
            _CONFIRMED + " (finding 7); to use it as a step towards another flaw, cite builds_on_finding_id"
            if state == "confirmed"
            else _FALSE_POSITIVE,
        )


class TestNewerFlowIds:
    STAMP = "2026-01-01T00:00:00+00:00"

    def _past(self, key=_KEY, stamp: str | None = STAMP) -> PastLine:
        return PastLine(
            key=key,
            state="exhausted",
            run_id="run-1",
            task_ids=("t1", "t2", "t3"),
            finding_id=None,
            stamp=stamp,
            has_report=False,
        )

    def test_keeps_only_matching_route_and_later_stamp(self):
        flows = [
            # same route, other id in the url: belongs to the line, newer
            {
                "id": 15,
                "method": "GET",
                "url": "http://api.example.com/api/BasketItems/9?x=1",
                "timestamp": datetime(2026, 1, 1, 0, 0, 5),
            },
            # before the stamp: not new traffic
            {
                "id": 14,
                "method": "GET",
                "url": "http://api.example.com/api/BasketItems/9",
                "timestamp": datetime(2025, 12, 31, 23, 59, 59),
            },
            # same instant: not strictly later
            {
                "id": 13,
                "method": "GET",
                "url": "http://api.example.com/api/BasketItems/9",
                "timestamp": datetime(2026, 1, 1, 0, 0, 0),
            },
            # other method
            {
                "id": 16,
                "method": "POST",
                "url": "http://api.example.com/api/BasketItems/9",
                "timestamp": datetime(2026, 1, 1, 0, 0, 6),
            },
            # other path
            {
                "id": 17,
                "method": "GET",
                "url": "http://api.example.com/api/BasketItems/9/x",
                "timestamp": datetime(2026, 1, 1, 0, 0, 7),
            },
            # other host
            {
                "id": 18,
                "method": "GET",
                "url": "http://web.example.com/api/BasketItems/9",
                "timestamp": datetime(2026, 1, 1, 0, 0, 8),
            },
            # second valid flow, newer than 15
            {
                "id": 12,
                "method": "get",
                "url": "http://API.example.com:80/api/BasketItems/12",
                "timestamp": datetime(2026, 1, 1, 0, 0, 9),
            },
        ]
        assert newer_flow_ids(self._past(), flows) == [12, 15]
        assert newer_flow_ids(self._past(), flows, limit=1) == [12]

    def test_a_past_line_without_stamp_confirms_nothing(self):
        flows = [
            {
                "id": 15,
                "method": "GET",
                "url": "http://api.example.com/api/BasketItems/9",
                "timestamp": datetime(2026, 1, 1, 0, 0, 5),
            }
        ]
        assert newer_flow_ids(self._past(stamp=None), flows) == []

    def test_a_non_default_port_belongs_to_the_host_of_the_line(self):
        flows = [
            {
                "id": 21,
                "method": "GET",
                "url": "http://localhost:3000/api/BasketItems/9",
                "timestamp": datetime(2026, 1, 1, 0, 0, 5),
            },
            {
                "id": 22,
                "method": "GET",
                "url": "http://localhost:8080/api/BasketItems/9",
                "timestamp": datetime(2026, 1, 1, 0, 0, 6),
            },
            {
                "id": 23,
                "method": "GET",
                "url": "http://localhost/api/BasketItems/9",
                "timestamp": datetime(2026, 1, 1, 0, 0, 7),
            },
        ]
        local_line = ("GET", "localhost:3000", _KEY[2], "access_control")
        assert (
            newer_flow_ids(self._past(key=local_line), flows),
            newer_flow_ids(self._past(key=("GET", "localhost", _KEY[2], "access_control")), flows),
        ) == ([21], [23])

    def test_only_the_default_port_is_dropped(self):
        flows = [
            {
                "id": 31,
                "method": "GET",
                "url": "http://api.example.com:80/api/BasketItems/9",
                "timestamp": datetime(2026, 1, 1, 0, 0, 5),
            },
            {
                "id": 32,
                "method": "GET",
                "url": "https://api.example.com:443/api/BasketItems/9",
                "timestamp": datetime(2026, 1, 1, 0, 0, 6),
            },
            {
                "id": 33,
                "method": "GET",
                "url": "http://api.example.com:8080/api/BasketItems/9",
                "timestamp": datetime(2026, 1, 1, 0, 0, 7),
            },
        ]
        assert newer_flow_ids(self._past(), flows) == [32, 31]

    def test_the_route_normalizer_of_line_of_is_the_one_used(self):
        # an identifier segment collapses exactly as endpoint_pattern does
        flow_id = 77
        route = "/api/BasketItems/9"
        assert endpoint_pattern(route) == _KEY[2]
        flows = [
            {
                "id": flow_id,
                "method": "GET",
                "url": f"http://api.example.com{route}",
                "timestamp": datetime(2026, 1, 1, 0, 0, 5),
            }
        ]
        assert newer_flow_ids(self._past(), flows) == [flow_id]


# ── 2. the orchestrator applies it (real services) ───────────────────────────


def _past(
    *,
    state: str,
    finding_id: int | None = None,
    has_report: bool = False,
    task_ids: tuple[str, ...] = (),
) -> PastLine:
    return PastLine(
        key=_KEY,
        state=state,
        run_id="run-1",
        task_ids=task_ids,
        finding_id=finding_id,
        stamp="2026-01-01T00:00:00+00:00",
        has_report=has_report,
    )


async def _seed_agents(storage: AgentsStorage) -> None:
    await storage.create_agent(
        "orchestrator",
        name="Orchestrator",
        description="coordinates the run",
        system_prompt="ORCHESTRATOR-PROMPT-MARKER",
        enabled=True,
        version=1,
    )
    await storage.create_agent(
        "api-audit", name="API Audit", description="checks APIs", enabled=True, version=1
    )
    await storage.create_agent(
        "pentest-report", name="Report", description="reports", enabled=True, version=1
    )


class _Env:
    """Temporary hunt.db + scanner.db + agents.db + traffic.db, real services."""

    def __init__(self, hunt_engine, scanner_engine, agents_engine, traffic_engine, service):
        self.hunt_engine = hunt_engine
        self.scanner_engine = scanner_engine
        self.agents_engine = agents_engine
        self.traffic_engine = traffic_engine
        self.hunt = HuntService(hunt_engine)
        self.pwnagent = service
        self.agents = AgentsStorage(agents_engine)
        self.findings = FindingStorage(scanner_engine)
        self.deps = OrchestratorDeps(
            pwnagent=self.pwnagent,
            hunt=self.hunt,
            agents=self.agents,
            get_scope=lambda: SCOPE,
            list_finding_evidence=self.findings.evidence_rows,
        )

    async def close(self) -> None:
        await self.hunt_engine.dispose()
        await self.scanner_engine.dispose()
        await self.agents_engine.dispose()
        await self.traffic_engine.dispose()

    async def make_run(self, **kwargs) -> str:
        return (await self.hunt.create_run(**kwargs)).item["id"]


async def _make_env(tmp_path) -> _Env:
    hunt_engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    await HuntStorage(hunt_engine).create_table()
    await PwnAgentStorage(hunt_engine).create_table()
    scanner_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'scanner.db').as_posix()}"
    )
    findings = FindingStorage(scanner_engine)
    await findings.create_table()
    agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}")
    storage = AgentsStorage(agents_engine)
    await storage.create_table()
    await _seed_agents(storage)
    traffic_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'traffic.db').as_posix()}"
    )
    await init_db(traffic_engine)
    service = PwnAgentService(
        hunt_engine,
        flows_since_reader=build_flows_since_reader(_Manager(traffic_engine)),
    )
    return _Env(hunt_engine, scanner_engine, agents_engine, traffic_engine, service)


class _Manager:
    """The one thing ``build_flows_since_reader`` asks of the session manager."""

    def __init__(self, traffic_engine) -> None:
        self._traffic_engine = traffic_engine

    def get_traffic_engine(self):
        return self._traffic_engine


def _reply(actions: list) -> str:
    return json.dumps({"actions": actions})


def _create_payload(*, extra: dict | None = None) -> dict:
    payload = {
        "action": "create_task",
        "acceptance": _ACC,
        "role": "api-audit",
        "title": _TITLE,
        "host": _HOST,
        "request": _REQUEST,
    }
    if extra:
        payload.update(extra)
    return payload


async def _turn(env: _Env, reply: str, run_id: str):
    return await run_orchestrator_turn(
        env.deps,
        FakeLLMClient([reply]),
        run_id=run_id,
        trigger="manual",
        trigger_ref=None,
        max_parallel_tasks=3,
    )


async def _db_tasks(env: _Env, run_id: str) -> list[dict]:
    return (await env.pwnagent.list_tasks(run_id)).item["tasks"]


async def _seed_three_done_tasks(env: _Env, run_id: str) -> None:
    """Three ``done`` tasks answering nothing: the line is exhausted."""
    for _ in range(3):
        created = (
            await env.pwnagent.create_task(
                run_id,
                title=_TITLE,
                role="api-audit",
                host=_HOST,
                request=_REQUEST,
                created_by="agent:orchestrator",
            )
        ).item
        await env.pwnagent.patch_task(created["id"], status="in_progress")
        await env.pwnagent.patch_task(created["id"], status="done")


async def _seed_confirmed_finding(env: _Env) -> int:
    return await env.findings.save(
        Finding(
            scanner="pwnagent",
            url=f"http://{_HOST}/api/BasketItems/5",
            method="GET",
            param_name="",
            param_location="",
            technique="Cross-tenant object read (BOLA)",
            severity="high",
            confidence="confirmed",
            payload="",
            evidence="",
        )
    )


async def _seed_false_positive_finding(env: _Env) -> int:
    finding_id = await env.findings.save(
        Finding(
            scanner="pwnagent",
            url=f"http://{_HOST}/api/BasketItems/5",
            method="GET",
            param_name="",
            param_location="",
            technique="Cross-tenant object read (BOLA)",
            severity="low",
            confidence="tentative",
            payload="",
            evidence="",
        )
    )
    await env.findings.set_triage(finding_id, "false_positive", "test", reason="not a flaw")
    return finding_id


async def _add_flow(
    env: _Env,
    *,
    url: str,
    method: str,
    timestamp: datetime,
    flow_id: int | None = None,
) -> int:
    """One real ``FlowRecord`` row in the session's traffic.db."""
    async with env.traffic_engine.begin() as connection:
        if flow_id is None:
            result = await connection.execute(
                FlowRecord.__table__.insert().values(
                    method=method,
                    url=url,
                    request_headers={},
                    timestamp=timestamp,
                    status_code=200,
                )
            )
            return int(result.inserted_primary_key[0])
        await connection.execute(
            FlowRecord.__table__.insert().values(
                id=flow_id,
                method=method,
                url=url,
                request_headers={},
                timestamp=timestamp,
                status_code=200,
            )
        )
        return flow_id


async def _exhausted_env(tmp_path) -> tuple[_Env, str]:
    """An earlier closed run exhausted the line; the current run is open."""
    env = await _make_env(tmp_path)
    previous = await env.make_run(origin=HuntRunOrigin.PWNAGENT)
    await _seed_three_done_tasks(env, previous)
    await env.hunt.close_run(previous, status="completed")
    current = await env.make_run(origin=HuntRunOrigin.PWNAGENT)
    return env, current


class TestFlowsSincePorts:
    @pytest.mark.asyncio
    async def test_flows_since_keeps_the_port_of_the_host(self, tmp_path):
        """flows_since(host="localhost:3000") reads only that port, and
        flows_since(host="api.example.com") never answers a :8080 flow."""
        env = await _make_env(tmp_path)
        try:
            since = datetime(2026, 1, 1, tzinfo=UTC)
            after = datetime.now(UTC).replace(tzinfo=None) + timedelta(hours=1)
            wanted = await _add_flow(
                env,
                url="http://localhost:3000/api/BasketItems/9",
                method="GET",
                timestamp=after,
            )
            other_port = await _add_flow(
                env,
                url="http://localhost:8080/api/BasketItems/9",
                method="GET",
                timestamp=after,
            )
            bare = await _add_flow(
                env,
                url="http://localhost/api/BasketItems/9",
                method="GET",
                timestamp=after,
            )
            default_port = await _add_flow(
                env,
                url="http://api.example.com:80/api/BasketItems/9",
                method="GET",
                timestamp=after,
            )
            non_default_port = await _add_flow(
                env,
                url="http://api.example.com:8080/api/BasketItems/9",
                method="GET",
                timestamp=after,
            )
            assert (
                [
                    flow["id"]
                    for flow in await env.pwnagent.flows_since(host="localhost:3000", since=since)
                ],
                [
                    flow["id"]
                    for flow in await env.pwnagent.flows_since(host="localhost", since=since)
                ],
                [
                    flow["id"]
                    for flow in await env.pwnagent.flows_since(
                        host="api.example.com", since=since
                    )
                ],
                [
                    flow["id"]
                    for flow in await env.pwnagent.flows_since(
                        host="api.example.com:8080", since=since
                    )
                ],
                [wanted, other_port, bare, default_port, non_default_port],
            ) == ([wanted], [bare], [default_port], [non_default_port], sorted([wanted, other_port, bare, default_port, non_default_port]))
        finally:
            await env.close()


class TestOrchestratorRevisit:
    @pytest.mark.asyncio
    async def test_a_newer_flow_of_the_line_allows_the_task_only_cited(self, tmp_path):
        """a/f: traffic captured on the line after it was exhausted is cited
        and the task is created; without the citation the refusal names it."""
        env, current = await _exhausted_env(tmp_path)
        try:
            # The line was exhausted by the previous run; the proxy kept
            # capturing the same route (another id) long after.
            after = datetime.now(UTC).replace(tzinfo=None) + timedelta(hours=1)
            flow_id = await _add_flow(
                env,
                url=f"http://{_HOST}/api/BasketItems/9",
                method="GET",
                timestamp=after,
            )
            # This flow is on the traffic.db (a DIFFERENT file from the
            # service's own hunt.db) and only the wired reader sees it.
            assert (
                await env.pwnagent.flows_since(
                    host=_HOST,
                    since=datetime(2026, 1, 1, tzinfo=UTC),
                    limit=50,
                )
            ) == [
                {
                    "id": flow_id,
                    "method": "GET",
                    "url": f"http://{_HOST}/api/BasketItems/9",
                    "timestamp": after,
                }
            ]

            without = await _turn(env, _reply([_create_payload()]), current)
            tasks_after_refusal = await _db_tasks(env, current)

            cited = await _turn(
                env,
                _reply([_create_payload(extra={"revisit_flow_ids": [flow_id]})]),
                current,
            )
            created = await _db_tasks(env, current)

            assert (
                without.rejected,
                tasks_after_refusal,
                cited.applied,
                [(task["role"], task["title"]) for task in created],
            ) == (
                (RejectedAction(0, "create_task", _citation_text([flow_id])),),
                [],
                (AppliedAction(0, "create_task", created[0]["id"]),),
                [("api-audit", _TITLE)],
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_an_earlier_flow_or_another_line_or_host_is_not_new_traffic(self, tmp_path):
        """b: a flow approved before the exhaustion, on another route, on
        another host or a missing one is refused with the exact text and no
        row is written."""
        env, current = await _exhausted_env(tmp_path)
        try:
            after = datetime.now(UTC).replace(tzinfo=None) + timedelta(hours=1)
            before = datetime.now(UTC).replace(tzinfo=None) - timedelta(hours=1)
            earlier = await _add_flow(
                env, url=f"http://{_HOST}/api/BasketItems/9", method="GET", timestamp=before
            )
            other_path = await _add_flow(
                env, url=f"http://{_HOST}/api/Other/9", method="GET", timestamp=after
            )
            other_host = await _add_flow(
                env, url="http://web.example.com/api/BasketItems/9", method="GET", timestamp=after
            )
            newer = await _add_flow(
                env, url=f"http://{_HOST}/api/BasketItems/9", method="GET", timestamp=after
            )
            missing = newer + 1000

            results = []
            for cited in ([earlier], [other_path], [other_host], [missing]):
                result = await _turn(
                    env, _reply([_create_payload(extra={"revisit_flow_ids": cited})]), current
                )
                results.append(result.rejected)

            assert (
                results,
                await _db_tasks(env, current),
            ) == (
                [
                    (RejectedAction(0, "create_task", _CITE_BAD),),
                    (RejectedAction(0, "create_task", _CITE_BAD),),
                    (RejectedAction(0, "create_task", _CITE_BAD),),
                    (RejectedAction(0, "create_task", _CITE_BAD),),
                ],
                [],
            )
            # And the line's own newer flow, cited, does pass: the guard
            # refuses the wrong citations, not every citation.
            admitted = await _turn(
                env,
                _reply([_create_payload(extra={"revisit_flow_ids": [newer]})]),
                current,
            )
            created = await _db_tasks(env, current)
            assert (
                admitted.applied,
                [(task["role"], task["title"]) for task in created],
            ) == (
                (AppliedAction(0, "create_task", created[0]["id"]),),
                [("api-audit", _TITLE)],
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_confirmed_and_false_positive_lines_ignore_a_valid_citation(self, tmp_path):
        """c: a confirmed line and a false-positive line keep their own text
        even when the citation names a newer flow of the line."""
        env = await _make_env(tmp_path)
        try:
            after = datetime.now(UTC).replace(tzinfo=None) + timedelta(hours=1)
            finding_id = await _seed_confirmed_finding(env)
            previous = await env.make_run(origin=HuntRunOrigin.PWNAGENT)
            await env.hunt.close_run(previous, status="completed")
            current = await env.make_run(origin=HuntRunOrigin.PWNAGENT)
            newer = await _add_flow(
                env, url=f"http://{_HOST}/api/BasketItems/9", method="GET", timestamp=after
            )
            payload = _create_payload(extra={"revisit_flow_ids": [newer]})

            confirmed = await _turn(env, _reply([payload]), current)
            confirmed_text = (
                f"{_CONFIRMED} (finding {finding_id}); to use it as a step towards "
                "another flaw, cite builds_on_finding_id"
            )
            await env.hunt.close_run(current, status="completed")
        finally:
            await env.close()

        second_round = tmp_path / "false_positive"
        second_round.mkdir()
        env = await _make_env(second_round)
        try:
            await _seed_false_positive_finding(env)
            previous = await env.make_run(origin=HuntRunOrigin.PWNAGENT)
            await env.hunt.close_run(previous, status="completed")
            current = await env.make_run(origin=HuntRunOrigin.PWNAGENT)
            await _add_flow(
                env, url=f"http://{_HOST}/api/BasketItems/9", method="GET", timestamp=after
            )
            payload = _create_payload(extra={"revisit_flow_ids": [1]})
            false_positive = await _turn(env, _reply([payload]), current)

            assert (
                confirmed.rejected,
                false_positive.rejected,
                await _db_tasks(env, current),
            ) == (
                (RejectedAction(0, "create_task", confirmed_text),),
                (RejectedAction(0, "create_task", _FALSE_POSITIVE),),
                [],
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("value", "reason"),
        [
            ([], "invalid action: revisit_flow_ids allows 1 to 5 flow ids"),
            ([1, 2, 3, 4, 5, 6], "invalid action: revisit_flow_ids allows 1 to 5 flow ids"),
            ([True], _INVALID_REVISIT),
            (["12"], _INVALID_REVISIT),
            ([0], "invalid action: revisit_flow_ids must be positive integers"),
            ([1, -2], "invalid action: revisit_flow_ids must be positive integers"),
            ("12", _INVALID_REVISIT),
        ],
        ids=["empty", "six_ids", "true", "string", "zero", "negative", "not_a_list"],
    )
    async def test_an_invalid_citation_is_rejected(self, tmp_path, value, reason):
        """d: an invalid revisit_flow_ids rejects the action and no row is
        written."""
        env, current = await _exhausted_env(tmp_path)
        try:
            result = await _turn(
                env,
                _reply([_create_payload(extra={"revisit_flow_ids": value})]),
                current,
            )
            assert (
                result.rejected,
                await _db_tasks(env, current),
            ) == (
                (RejectedAction(0, "create_task", reason),),
                [],
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_a_failing_flows_read_refuses_with_the_current_text(self, tmp_path):
        """e: when flows_since raises, the newer list is empty: the exhausted
        refusal keeps its current text and the turn does not fail."""
        env, current = await _exhausted_env(tmp_path)
        try:
            async def _boom(**_kwargs):
                raise RuntimeError("flows_since exploded")

            env.pwnagent.flows_since = _boom  # type: ignore[method-assign]
            result = await _turn(env, _reply([_create_payload()]), current)

            assert (
                result.rejected,
                await _db_tasks(env, current),
            ) == (
                (RejectedAction(0, "create_task", _EXHAUSTED),),
                [],
            )
        finally:
            await env.close()
