"""Contract tests for the session-history refusal of the orchestrator.

:func:`past_refusal` (pure) and the two places the orchestrator applies it
(:func:`_create_task` for a task it creates, :func:`_dispatch_task` for a
specialist's lead), against real ``HuntService``, ``PwnAgentService`` and
``FindingStorage`` on temporary SQLite databases.
"""

from __future__ import annotations

import json

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.contracts import HuntRunOrigin
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.orchestrator import (
    AppliedAction,
    OrchestratorDeps,
    RejectedAction,
    run_orchestrator_turn,
)
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.session_history import PastLine, past_refusal
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.findings.storage import FindingStorage
from pwnproxy.shared.scan.finding import Finding

SCOPE = ScopeConfig({"in_scope": ["*.example.com"], "out_of_scope": [], "enabled": True})

_ACC = [{"id": "c1", "text": "the answer is recorded"}]

_KEY = ("GET", "api.example.com", "/api/BasketItems/{id}", "access_control")

#: The line's task, as the orchestrator would create it (class from the title).
_TITLE = "IDOR on /api/BasketItems/5 of another user"
_REQUEST = "GET /api/BasketItems/5"
_HOST = "api.example.com"

#: The exact literal texts of ``past_refusal``.
_FALSE_POSITIVE = "line already marked as a false positive in this session"
_EXHAUSTED = "line already exhausted by an earlier run of this session"
_CONFIRMED_REPORTED = "line already confirmed and reported in an earlier run of this session"
_CONFIRMED_USED = "line already confirmed: it was already used as a step once in this run"
_CONFIRMED_MISMATCH = "builds_on_finding_id does not match the confirmed finding of this line"
_CONFIRMED = "line already confirmed by an earlier run of this session"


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


# ── 1. past_refusal: the pure table ──────────────────────────────────────────


class TestPastRefusal:
    def test_none_and_partial_are_allowed(self):
        assert (
            past_refusal(None, role="api-audit", builds_on_finding_id=None, line_used_in_run=False),
            past_refusal(
                _past(state="partial"),
                role="api-audit",
                builds_on_finding_id=None,
                line_used_in_run=False,
            ),
        ) == (None, None)

    def test_false_positive_and_exhausted_always_refuse(self):
        assert (
            past_refusal(
                _past(state="false_positive"),
                role="api-audit",
                builds_on_finding_id=None,
                line_used_in_run=False,
            ),
            past_refusal(
                _past(state="exhausted"),
                role="pentest-report",
                builds_on_finding_id=None,
                line_used_in_run=False,
            ),
        ) == (_FALSE_POSITIVE, _EXHAUSTED)

    def test_confirmed_report_role_without_report_is_allowed(self):
        assert (
            past_refusal(
                _past(state="confirmed", finding_id=7, has_report=False),
                role="pentest-report",
                builds_on_finding_id=None,
                line_used_in_run=False,
            ),
            past_refusal(
                _past(state="confirmed", finding_id=7, has_report=True),
                role="pentest-report",
                builds_on_finding_id=None,
                line_used_in_run=False,
            ),
        ) == (None, _CONFIRMED_REPORTED)

    def test_confirmed_with_matching_finding_id_once(self):
        past = _past(state="confirmed", finding_id=7)
        assert (
            past_refusal(past, role="api-audit", builds_on_finding_id=7, line_used_in_run=False),
            past_refusal(past, role="api-audit", builds_on_finding_id=7, line_used_in_run=True),
            past_refusal(past, role="api-audit", builds_on_finding_id=8, line_used_in_run=False),
        ) == (None, _CONFIRMED_USED, _CONFIRMED_MISMATCH)

    def test_confirmed_mismatch_when_the_past_line_has_no_finding_id(self):
        assert (
            past_refusal(
                _past(state="confirmed", finding_id=None),
                role="api-audit",
                builds_on_finding_id=7,
                line_used_in_run=False,
            ),
            past_refusal(
                _past(state="confirmed", finding_id=7),
                role="api-audit",
                builds_on_finding_id=None,
                line_used_in_run=False,
            ),
        ) == (
            _CONFIRMED_MISMATCH,
            _CONFIRMED
            + " (finding 7); to use it as a step towards another flaw, cite builds_on_finding_id",
        )

    def test_confirmed_with_no_finding_id_has_no_suffix(self):
        assert past_refusal(
            _past(state="confirmed", finding_id=None),
            role="api-audit",
            builds_on_finding_id=None,
            line_used_in_run=False,
        ) == _CONFIRMED


# ── 2-6. the orchestrator applies it ─────────────────────────────────────────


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
    """One temporary hunt.db + agents.db + scanner.db with real services."""

    def __init__(self, hunt_engine, scanner_engine, agents_engine):
        self.hunt_engine = hunt_engine
        self.scanner_engine = scanner_engine
        self.agents_engine = agents_engine
        self.hunt = HuntService(hunt_engine)
        self.pwnagent = PwnAgentService(hunt_engine)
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
    return _Env(hunt_engine, scanner_engine, agents_engine)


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


class TestOrchestratorRefusal:
    @pytest.mark.asyncio
    async def test_confirmed_line_is_refused_with_the_literal_text(self, tmp_path):
        """b: an earlier closed run confirmed the line; the new run cannot
        create a task on it and no row is written."""
        env = await _make_env(tmp_path)
        try:
            finding_id = await _seed_confirmed_finding(env)
            previous = await env.make_run(origin=HuntRunOrigin.PWNAGENT)
            await env.hunt.close_run(previous, status="completed")
            current = await env.make_run(origin=HuntRunOrigin.PWNAGENT)

            reply = _reply([_create_payload()])
            result = await _turn(env, reply, current)

            expected_text = (
                f"{_CONFIRMED} (finding {finding_id}); to use it as a step towards another "
                "flaw, cite builds_on_finding_id"
            )
            assert (
                result.rejected,
                [task for task in await _db_tasks(env, current)],
            ) == (
                (RejectedAction(0, "create_task", expected_text),),
                [],
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_builds_on_finding_id_allows_once_then_refuses(self, tmp_path):
        """c: the correct builds_on_finding_id creates the task; a second
        task of the same line in the same run (the first already done) is
        refused."""
        env = await _make_env(tmp_path)
        try:
            finding_id = await _seed_confirmed_finding(env)
            previous = await env.make_run(origin=HuntRunOrigin.PWNAGENT)
            await env.hunt.close_run(previous, status="completed")
            current = await env.make_run(origin=HuntRunOrigin.PWNAGENT)

            first_reply = _reply(
                [_create_payload(extra={"builds_on_finding_id": finding_id})]
            )
            first = await _turn(env, first_reply, current)
            created = await _db_tasks(env, current)
            # Close the created task as done so it is a used step of the line.
            await env.pwnagent.patch_task(created[0]["id"], status="in_progress")
            await env.pwnagent.patch_task(created[0]["id"], status="done")

            second_reply = _reply(
                [_create_payload(extra={"builds_on_finding_id": finding_id})]
            )
            second = await _turn(env, second_reply, current)

            assert (
                first.applied,
                [(task["role"], task["title"]) for task in created],
                second.rejected,
                len(await _db_tasks(env, current)),
            ) == (
                (AppliedAction(0, "create_task", created[0]["id"]),),
                [("api-audit", _TITLE)],
                (RejectedAction(0, "create_task", _CONFIRMED_USED),),
                1,
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_exhausted_line_refused_unless_ignore_history(self, tmp_path):
        """d: three done tasks of an earlier run exhausted the line; the new
        run refuses it, and with ignore_history=True it creates the task."""
        env = await _make_env(tmp_path)
        try:
            previous = await env.make_run(origin=HuntRunOrigin.PWNAGENT)
            await _seed_three_done_tasks(env, previous)
            await env.hunt.close_run(previous, status="completed")
            current = await env.make_run(origin=HuntRunOrigin.PWNAGENT)
            reply = _reply([_create_payload()])
            refused = await _turn(env, reply, current)
            await env.hunt.close_run(current, status="completed")

            ignored = await env.make_run(origin=HuntRunOrigin.PWNAGENT, ignore_history=True)
            admitted = await _turn(env, reply, ignored)
            admitted_tasks = await _db_tasks(env, ignored)

            assert (
                refused.rejected,
                await _db_tasks(env, current),
                admitted.applied,
                [(task["role"], task["title"]) for task in admitted_tasks],
            ) == (
                (RejectedAction(0, "create_task", _EXHAUSTED),),
                [],
                (AppliedAction(0, "create_task", admitted_tasks[0]["id"]),),
                [("api-audit", _TITLE)],
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_same_app_host_is_refused_only_with_same_app_true(self, tmp_path):
        """e: the confirmation is on a sibling host of the same app; with
        same_app=True the line is refused, with same_app=False it is not."""
        env = await _make_env(tmp_path)
        try:
            confirmed_host = "estate-a1b14433eeefd5f8705b.example.com"
            local_host = "estate-ff00ff00cc1122334455.example.com"
            finding_id = await env.findings.save(
                Finding(
                    scanner="pwnagent",
                    url=f"http://{confirmed_host}/api/BasketItems/5",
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
            previous = await env.make_run(origin=HuntRunOrigin.PWNAGENT)
            await env.hunt.close_run(previous, status="completed")

            local = await env.make_run(origin=HuntRunOrigin.PWNAGENT, same_app=False)
            reply = _reply([_create_payload(extra={"host": local_host})])
            admitted = await _turn(env, reply, local)
            local_tasks = await _db_tasks(env, local)
            await env.hunt.close_run(local, status="completed")

            shared = await env.make_run(origin=HuntRunOrigin.PWNAGENT, same_app=True)
            refused = await _turn(env, reply, shared)

            assert (
                admitted.applied,
                [(task["host"], task["title"]) for task in local_tasks],
                refused.rejected,
                await _db_tasks(env, shared),
            ) == (
                (AppliedAction(0, "create_task", local_tasks[0]["id"]),),
                [(local_host, _TITLE)],
                (
                    RejectedAction(
                        0,
                        "create_task",
                        f"{_CONFIRMED} (finding {finding_id}); to use it as a step towards "
                        "another flaw, cite builds_on_finding_id",
                    ),
                ),
                [],
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_dispatch_of_a_lead_on_a_confirmed_line_is_refused(self, tmp_path):
        """The dispatch of a specialist's lead (created_by agent:proposal) is
        refused on a confirmed line, with no builds_on way past it."""
        env = await _make_env(tmp_path)
        try:
            finding_id = await _seed_confirmed_finding(env)
            previous = await env.make_run(origin=HuntRunOrigin.PWNAGENT)
            await env.hunt.close_run(previous, status="completed")
            current = await env.make_run(origin=HuntRunOrigin.PWNAGENT)
            origin = (
                await env.pwnagent.create_task(
                    current,
                    title="map the app",
                    role="web-vulns",
                    created_by="person-1",
                )
            ).item
            await env.pwnagent.patch_task(origin["id"], status="in_progress")
            lead = (
                await env.pwnagent.propose_task(
                    current,
                    origin_task_id=origin["id"],
                    suggested_role="api-audit",
                    title=f"GET {_REQUEST.removeprefix('GET ')} IDOR of another basket",
                    reason="saw a lead on this line",
                    question="does it read another user's basket?",
                    host=_HOST,
                )
            ).item
            reply = _reply([{"action": "dispatch_task", "task_id": lead["id"]}])
            result = await _turn(env, reply, current)
            tasks = await _db_tasks(env, current)

            # The refusal carries the same discard hint as the D11 cutoff, so
            # the lead can be closed with close_task and the run can finish.
            discard_reply = _reply(
                [
                    {
                        "action": "close_task",
                        "task_id": lead["id"],
                        "status": "discarded",
                        "summary": "line already confirmed by an earlier run",
                    }
                ]
            )
            discarded = await _turn(env, discard_reply, current)
            after = await _db_tasks(env, current)

            assert (
                result.rejected,
                [(task["id"], task["status"]) for task in tasks if task["id"] == lead["id"]],
                discarded.rejected,
                [
                    (task["id"], task["status"])
                    for task in after
                    if task["id"] in (origin["id"], lead["id"])
                ],
            ) == (
                (
                    RejectedAction(
                        0,
                        "dispatch_task",
                        f"{_CONFIRMED} (finding {finding_id}); to use it as a step towards "
                        "another flaw, cite builds_on_finding_id. Discard this lead with "
                        "close_task status=discarded and a reason instead.",
                    ),
                ),
                [(lead["id"], "proposed")],
                (),
                [(origin["id"], "in_progress"), (lead["id"], "discarded")],
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_a_failing_history_read_does_not_block_creation(self, tmp_path):
        """f: when list_runs raises, the history is empty and the task is
        created."""
        env = await _make_env(tmp_path)
        try:
            current = await env.make_run(origin=HuntRunOrigin.PWNAGENT)

            async def _boom(*_args, **_kwargs):
                raise RuntimeError("list_runs exploded")

            env.hunt.list_runs = _boom  # type: ignore[method-assign]
            reply = _reply([_create_payload()])
            result = await _turn(env, reply, current)
            tasks = await _db_tasks(env, current)

            assert (
                result.rejected,
                [(task["role"], task["title"]) for task in tasks],
            ) == (
                (),
                [("api-audit", _TITLE)],
            )
        finally:
            await env.close()
