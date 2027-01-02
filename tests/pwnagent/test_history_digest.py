"""Contract tests for the session-history section of the orchestrator digest.

``past_lines`` is what earlier runs of the session left on each line, read
ONCE per kick by :func:`read_session_history` and rendered pure by
:func:`past_lines_digest`. Against real ``HuntService``, ``PwnAgentService``
and ``FindingStorage`` on temporary SQLite databases, and the orchestrator
turn built from the same modules.
"""

from __future__ import annotations

import json

import pytest
from sqlalchemy import update
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.contracts import HuntRunOrigin
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.orchestrator import (
    DIGEST_MAX_BYTES,
    DigestInputs,
    OrchestratorDeps,
    RejectedAction,
    build_digest,
    collect_digest_inputs,
    run_orchestrator_turn,
)
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.session_history import (
    PastLine,
    SessionHistory,
    past_lines_digest,
    read_session_history,
)
from pwnproxy.services.pwnagent.storage import HuntTaskORM, PwnAgentStorage
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.findings.storage import FindingStorage
from pwnproxy.shared.scan.finding import Finding

SCOPE = ScopeConfig({"in_scope": ["*.example.com"], "out_of_scope": [], "enabled": True})

_ACC = [{"id": "c1", "text": "the answer is recorded"}]

_HOST = "api.example.com"
_TITLE = "IDOR on /api/BasketItems/5 of another user"
_REQUEST = "GET /api/BasketItems/5"

#: The line the tests build: GET api.example.com /api/BasketItems/{id}.
_LINE = "GET api.example.com /api/BasketItems/{id} access_control"


def _past_line(
    *,
    method: str = "GET",
    host: str = _HOST,
    route: str = "/api/BasketItems/{id}",
    failure_class: str = "access_control",
    state: str = "partial",
    finding_id: int | None = None,
    has_report: bool = False,
    stamp: str | None = "2026-12-30T10:00:00+00:00",
) -> PastLine:
    return PastLine(
        key=(method, host, route, failure_class),
        state=state,
        run_id="run-earlier",
        task_ids=("11111111-0000-4000-8000-000000000000",),
        finding_id=finding_id,
        stamp=stamp,
        has_report=has_report,
    )


def _always_allowed(_host: str) -> bool:
    return True


# ── the pure renderer ────────────────────────────────────────────────────────


class TestPastLinesDigestPure:
    def test_rows_split_in_partial_and_settled_with_confirmed_first(self):
        """The exact section: partial lines, then the settled ones with a
        confirmed line first even when an exhausted one is newer; a row
        carries its key spelled as ``lines`` spells it, its state, and
        ``finding_id``/``has_report`` only when they have something to say."""
        history = SessionHistory(
            lines=(
                _past_line(state="exhausted", stamp="2026-12-30T12:00:00+00:00"),
                _past_line(
                    state="confirmed",
                    finding_id=7,
                    has_report=True,
                    stamp="2026-12-30T11:00:00+00:00",
                ),
                _past_line(state="partial", stamp="2026-12-30T10:00:00+00:00"),
                _past_line(
                    state="false_positive",
                    finding_id=9,
                    stamp="2026-12-30T13:00:00+00:00",
                ),
            ),
            same_app=False,
        )
        assert past_lines_digest(history, host_allowed=_always_allowed) == {
            "partial": [{"line": _LINE, "state": "partial"}],
            "settled": [
                {"line": _LINE, "state": "confirmed", "finding_id": 7, "has_report": True},
                {"line": _LINE, "state": "exhausted"},
                {"line": _LINE, "state": "false_positive", "finding_id": 9},
            ],
        }

    def test_newest_stamp_first_inside_each_group(self):
        newer = _past_line(route="/api/Orders/{id}", stamp="2026-12-30T20:00:00+00:00")
        older = _past_line(route="/api/BasketItems/{id}", stamp="2026-12-30T09:00:00+00:00")
        section = past_lines_digest(
            SessionHistory(lines=(older, newer), same_app=True),
            host_allowed=_always_allowed,
        )
        assert section == {
            "partial": [
                {"line": "GET api.example.com /api/Orders/{id} access_control", "state": "partial"},
                {"line": _LINE, "state": "partial"},
            ],
            "settled": [],
        }

    def test_no_line_at_all_is_none(self):
        assert (
            past_lines_digest(None, host_allowed=_always_allowed),
            past_lines_digest(SessionHistory(lines=(), same_app=False), host_allowed=_always_allowed),
        ) == (None, None)

    def test_a_host_the_scope_refuses_is_hidden_unless_same_app(self):
        hidden = past_lines_digest(
            SessionHistory(lines=(_past_line(host="other.test"),), same_app=False),
            host_allowed=lambda host: host != "other.test",
        )
        shown = past_lines_digest(
            SessionHistory(lines=(_past_line(host="other.test"),), same_app=True),
            host_allowed=lambda host: False,
        )
        assert (hidden, shown) == (
            None,
            {
                "partial": [
                    {
                        "line": "GET other.test /api/BasketItems/{id} access_control",
                        "state": "partial",
                    }
                ],
                "settled": [],
            },
        )

    def test_groups_cap_at_eight_rows_and_the_rest_is_counted(self):
        partial = tuple(
            _past_line(route=f"/api/BasketItems/{index}", stamp=f"2026-12-30T10:{index:02d}:00+00:00")
            for index in range(10)
        )
        settled = tuple(
            _past_line(
                route=f"/api/Orders/{index}",
                state="exhausted",
                stamp=f"2026-12-30T10:{index:02d}:00+00:00",
            )
            for index in range(10)
        )
        section = past_lines_digest(
            SessionHistory(lines=partial + settled, same_app=True),
            host_allowed=_always_allowed,
        )
        assert section is not None
        assert (
            [row["line"] for row in section["partial"]],
            [row["line"] for row in section["settled"]][:2],
            len(section["settled"]),
            section["omitted"],
        ) == (
            [f"GET api.example.com /api/BasketItems/{index} access_control" for index in range(9, 1, -1)],
            [
                "GET api.example.com /api/Orders/9 access_control",
                "GET api.example.com /api/Orders/8 access_control",
            ],
            8,
            4,
        )


# ── the real services ────────────────────────────────────────────────────────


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


async def _make_env(tmp_path, *, name: str = "") -> _Env:
    """One isolated set of temp databases.

    *name* puts the databases in their own subdirectory (created first): one
    pytest ``tmp_path`` is shared by a whole test, so a second env in the
    same test names its own directory instead of reusing the first one's.
    """
    here = tmp_path / name if name else tmp_path
    here.mkdir(parents=True, exist_ok=True)
    hunt_engine = create_async_engine(f"sqlite+aiosqlite:///{(here / 'hunt.db').as_posix()}")
    await HuntStorage(hunt_engine).create_table()
    await PwnAgentStorage(hunt_engine).create_table()
    scanner_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(here / 'scanner.db').as_posix()}"
    )
    findings = FindingStorage(scanner_engine)
    await findings.create_table()
    agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(here / 'agents.db').as_posix()}")
    storage = AgentsStorage(agents_engine)
    await storage.create_table()
    await _seed_agents(storage)
    return _Env(hunt_engine, scanner_engine, agents_engine)


async def _pin_task_stamp(env: _Env, task_id: str, when: str) -> None:
    """Pin one task row's instants: the services stamp every write with the
    wall clock, and the tests order the digest rows themselves."""
    async with env.hunt_engine.begin() as conn:
        await conn.execute(
            update(HuntTaskORM)
            .where(HuntTaskORM.id == task_id)
            .values(created_at=when, updated_at=when, closed_at=when)
        )


async def _done_task(env: _Env, run_id: str, *, request: str, when: str) -> str:
    """One ``done`` task on the line of *request*, finished at *when*."""
    created = (
        await env.pwnagent.create_task(
            run_id,
            title="IDOR on " + request.split(" ", 1)[1],
            role="api-audit",
            host=_HOST,
            request=request,
            created_by="agent:orchestrator",
        )
    ).item
    await env.pwnagent.patch_task(created["id"], status="in_progress")
    await env.pwnagent.patch_task(created["id"], status="done")
    await _pin_task_stamp(env, created["id"], when)
    return str(created["id"])


async def _open_task(env: _Env, run_id: str, *, request: str, when: str) -> str:
    """One open task (never closed) on the line of *request*: partial."""
    created = (
        await env.pwnagent.create_task(
            run_id,
            title="IDOR on " + request.split(" ", 1)[1],
            role="api-audit",
            host=_HOST,
            request=request,
            created_by="agent:orchestrator",
        )
    ).item
    await _pin_task_stamp(env, created["id"], when)
    return str(created["id"])


async def _open_task_at(env: _Env, run_id: str, *, route: str, when: str) -> str:
    """One open task on the line ``GET api.example.com {route} access_control``.

    The route is its own (not the ``/api/{Name}/{id}`` family): the repeat
    cutoff collapses a numbered route to ``{id}``, so two families would be
    one line. A plain word segment keeps every route a line of its own.
    """
    created = (
        await env.pwnagent.create_task(
            run_id,
            title="IDOR on " + route,
            role="api-audit",
            host=_HOST,
            request=f"GET {route}",
            created_by="agent:orchestrator",
        )
    ).item
    await _pin_task_stamp(env, created["id"], when)
    return str(created["id"])


async def _exhaust_line_at(env: _Env, run_id: str, *, route: str, when: str) -> None:
    """Three ``done`` tasks on the line ``GET api.example.com {route}``."""
    for attempt in range(3):
        created = (
            await env.pwnagent.create_task(
                run_id,
                title="IDOR on " + route,
                role="api-audit",
                host=_HOST,
                request=f"GET {route}",
                created_by="agent:orchestrator",
            )
        ).item
        await env.pwnagent.patch_task(created["id"], status="in_progress")
        await env.pwnagent.patch_task(created["id"], status="done")
        await _pin_task_stamp(
            env, created["id"], f"{when}:{attempt:02d}+00:00"
        )


async def _confirmed_finding(env: _Env, *, host: str = _HOST) -> int:
    return await env.findings.save(
        Finding(
            scanner="pwnagent",
            url=f"http://{host}/api/BasketItems/5",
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


async def _digest(env: _Env, run_id: str) -> dict:
    inputs = await collect_digest_inputs(
        env.deps, run_id=run_id, trigger="manual", trigger_ref=None, max_parallel_tasks=3
    )
    return json.loads(build_digest(inputs))


class TestPastLinesInTheDigest:
    @pytest.mark.asyncio
    async def test_an_earlier_run_leaves_confirmed_exhausted_and_partial(self, tmp_path):
        """a: one earlier run confirmed a line (a real finding), exhausted a
        second one with three finished attempts and left a third open. The
        digest carries all three under ``past_lines``, exact shape."""
        env = await _make_env(tmp_path)
        try:
            finding_id = await _confirmed_finding(env)
            previous = await env.make_run(origin=HuntRunOrigin.PWNAGENT)
            for _ in range(3):
                await _done_task(env, previous, request="GET /api/Orders/1", when="2026-12-29T11:00:00+00:00")
            await _open_task(env, previous, request="GET /api/Cart/1", when="2026-12-29T13:00:00+00:00")
            await env.hunt.close_run(previous, status="completed")
            current = await env.make_run(origin=HuntRunOrigin.PWNAGENT)

            assert (await _digest(env, current))["past_lines"] == {
                "partial": [
                    {"line": "GET api.example.com /api/Cart/{id} access_control", "state": "partial"}
                ],
                "settled": [
                    {"line": _LINE, "state": "confirmed", "finding_id": finding_id},
                    {"line": "GET api.example.com /api/Orders/{id} access_control", "state": "exhausted"},
                ],
            }
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_ignore_history_or_no_earlier_run_has_no_key(self, tmp_path):
        """b: ``ignore_history=True`` and a session without earlier runs
        render no ``past_lines`` key at all; the same env ratio shows the key
        is there when the past does say something."""
        env = await _make_env(tmp_path)
        try:
            previous = await env.make_run(origin=HuntRunOrigin.PWNAGENT)
            await _open_task(env, previous, request=_REQUEST, when="2026-12-29T13:00:00+00:00")
            await env.hunt.close_run(previous, status="completed")
            ignored = await env.make_run(origin=HuntRunOrigin.PWNAGENT, ignore_history=True)
            ignored_digest = await _digest(env, ignored)
            await env.hunt.close_run(ignored, status="completed")
            with_past = await env.make_run(origin=HuntRunOrigin.PWNAGENT)
            with_past_digest = await _digest(env, with_past)

            empty = await _make_env(tmp_path, name="alone")
            try:
                alone = await empty.make_run(origin=HuntRunOrigin.PWNAGENT)
                no_history = await _digest(empty, alone)
            finally:
                await empty.close()

            assert (
                "past_lines" in ignored_digest,
                "past_lines" in no_history,
                with_past_digest["past_lines"],
            ) == (
                False,
                False,
                {"partial": [{"line": _LINE, "state": "partial"}], "settled": []},
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_a_host_out_of_scope_is_hidden_and_same_app_shows_it(self, tmp_path):
        """c: the earlier run worked a host the scope refuses. Without
        ``same_app`` the line does not travel; with ``same_app`` it does."""
        env = await _make_env(tmp_path)
        try:
            previous = await env.make_run(origin=HuntRunOrigin.PWNAGENT)
            created = (
                await env.pwnagent.create_task(
                    previous,
                    title=_TITLE,
                    role="api-audit",
                    host="evil.test",
                    request=_REQUEST,
                    created_by="agent:orchestrator",
                )
            ).item
            await _pin_task_stamp(env, created["id"], "2026-12-29T13:00:00+00:00")
            await env.hunt.close_run(previous, status="completed")

            local = await env.make_run(origin=HuntRunOrigin.PWNAGENT, same_app=False)
            local_digest = await _digest(env, local)
            await env.hunt.close_run(local, status="completed")
            shared = await env.make_run(origin=HuntRunOrigin.PWNAGENT, same_app=True)

            assert (
                "past_lines" in local_digest,
                (await _digest(env, shared))["past_lines"],
            ) == (
                False,
                {
                    "partial": [
                        {
                            "line": "GET evil.test /api/BasketItems/{id} access_control",
                            "state": "partial",
                        }
                    ],
                    "settled": [],
                },
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_groups_cap_at_eight_and_the_byte_cap_drops_settled_first(self, tmp_path):
        """d: a session with 10 partial lines and 9 settled ones (10 rows a
        group at most, the rest in ``omitted``); padded with 20 bulky
        messages the digest goes over the byte cap: the final size fits,
        every settled row goes before any partial one and ``omitted``
        matches exactly what was dropped."""
        env = await _make_env(tmp_path)
        try:
            earlier = await env.make_run(origin=HuntRunOrigin.PWNAGENT)
            for index in range(10):
                await _open_task_at(
                    env,
                    earlier,
                    route=f"/cart-n{index}",
                    when=f"2026-12-29T12:{index:02d}:00+00:00",
                )
            for index in range(9):
                await _exhaust_line_at(
                    env, earlier, route=f"/orders-n{index}", when=f"2026-12-29T11:{index:02d}"
                )
            await env.hunt.close_run(earlier, status="completed")
            current = await env.make_run(origin=HuntRunOrigin.PWNAGENT)

            collected = await collect_digest_inputs(
                env.deps, run_id=current, trigger="manual", trigger_ref=None, max_parallel_tasks=3
            )
            history = collected.session_history
            assert history is not None
            unfiltered = past_lines_digest(history, host_allowed=_always_allowed)
            assert unfiltered is not None
            assert (
                len(unfiltered["partial"]),
                len(unfiltered["settled"]),
                unfiltered.get("omitted"),
                unfiltered["partial"][0]["line"],
                unfiltered["settled"][0]["line"],
            ) == (
                8,
                8,
                3,
                "GET api.example.com /cart-n9 access_control",
                "GET api.example.com /orders-n8 access_control",
            )

            def _padded(*, filler: int) -> DigestInputs:
                return DigestInputs(
                    run_id=collected.run_id,
                    run_status=collected.run_status,
                    started_at=collected.started_at,
                    scope_in=collected.scope_in,
                    scope_out=collected.scope_out,
                    trigger_type=collected.trigger_type,
                    trigger_ref=collected.trigger_ref,
                    trigger_text=collected.trigger_text,
                    tasks=collected.tasks,
                    pending_approvals=collected.pending_approvals,
                    messages=tuple(
                        {"author": "person-1", "kind": "text", "body": f"m{i:02d}:" + "x" * 290}
                        for i in range(filler)
                    ),
                    candidates=collected.candidates,
                    budget=collected.budget,
                    session_history=history,
                )

            # The premise: with no filler the whole past_lines fits (the loop
            # did nothing), and the filler alone (20 rows of 300 chars) is
            # far over the cap -- it is what forces the trimming loop.
            bare = json.loads(build_digest(_padded(filler=0)))
            trimmed = build_digest(_padded(filler=20))
            parsed = json.loads(trimmed)
            assert (
                bare["past_lines"]["settled"] == unfiltered["settled"],
                bare["past_lines"]["partial"] == unfiltered["partial"],
                len(json.dumps(_padded(filler=20).messages)) > DIGEST_MAX_BYTES,
                len(trimmed.encode("utf-8")) <= DIGEST_MAX_BYTES,
                parsed["past_lines"]["settled"],
                parsed["past_lines"]["partial"],
                parsed["past_lines"]["omitted"],
            ) == (
                True,
                True,
                True,
                True,
                [],
                unfiltered["partial"],
                unfiltered["omitted"] + len(unfiltered["settled"]),
            )
        finally:
            await env.close()


class TestTheSharedRead:
    @pytest.mark.asyncio
    async def test_a_rejected_create_task_reads_the_history_once(self, tmp_path):
        """e: a whole turn whose ``create_task`` is refused by the session
        history calls ``hunt.list_runs`` ONCE: the digest's read is reused by
        the refusal guard, not read a second time."""
        env = await _make_env(tmp_path)
        try:
            finding_id = await _confirmed_finding(env)
            previous = await env.make_run(origin=HuntRunOrigin.PWNAGENT)
            await env.hunt.close_run(previous, status="completed")
            current = await env.make_run(origin=HuntRunOrigin.PWNAGENT)

            real_list_runs = env.hunt.list_runs
            calls: list[int] = []

            async def _counting_list_runs(*args, **kwargs):
                calls.append(len(calls) + 1)
                return await real_list_runs(*args, **kwargs)

            env.hunt.list_runs = _counting_list_runs  # type: ignore[method-assign]
            reply = json.dumps(
                {
                    "actions": [
                        {
                            "action": "create_task",
                            "acceptance": _ACC,
                            "role": "api-audit",
                            "title": _TITLE,
                            "host": _HOST,
                            "request": _REQUEST,
                        }
                    ]
                }
            )
            result = await run_orchestrator_turn(
                env.deps,
                FakeLLMClient([reply]),
                run_id=current,
                trigger="manual",
                trigger_ref=None,
                max_parallel_tasks=3,
            )
            tasks = (await env.pwnagent.list_tasks(current)).item["tasks"]

            assert (
                len(calls),
                result.rejected,
                tasks,
            ) == (
                1,
                (
                    RejectedAction(
                        0,
                        "create_task",
                        f"line already confirmed by an earlier run of this session (finding "
                        f"{finding_id}); to use it as a step towards another flaw, cite "
                        "builds_on_finding_id",
                    ),
                ),
                [],
            )
        finally:
            await env.close()

    @pytest.mark.asyncio
    async def test_the_read_honours_ignore_history_and_swallows_a_failure(self, tmp_path):
        """The shared read: ``ignore_history`` empties the past, a missing
        finding reader reads no findings, a real reader confirms the line and
        a failing ``list_runs`` becomes a "no history, same_app False" answer."""
        env = await _make_env(tmp_path)
        try:
            finding_id = await _confirmed_finding(env)
            previous = await env.make_run(origin=HuntRunOrigin.PWNAGENT)
            await env.hunt.close_run(previous, status="completed")
            ignored = await env.make_run(origin=HuntRunOrigin.PWNAGENT, ignore_history=True)
            await env.hunt.close_run(ignored, status="completed")
            current = await env.make_run(origin=HuntRunOrigin.PWNAGENT, same_app=True)

            ignored_history = await read_session_history(
                hunt=env.hunt,
                pwnagent=env.pwnagent,
                finding_reader=env.findings.evidence_rows,
                run_id=ignored,
            )
            without_reader = await read_session_history(
                hunt=env.hunt,
                pwnagent=env.pwnagent,
                finding_reader=None,
                run_id=current,
            )
            with_reader = await read_session_history(
                hunt=env.hunt,
                pwnagent=env.pwnagent,
                finding_reader=env.findings.evidence_rows,
                run_id=current,
            )

            async def _boom(*_args, **_kwargs):
                raise RuntimeError("list_runs exploded")

            env.hunt.list_runs = _boom  # type: ignore[method-assign]
            failed = await read_session_history(
                hunt=env.hunt,
                pwnagent=env.pwnagent,
                finding_reader=env.findings.evidence_rows,
                run_id=current,
            )

            assert (
                ignored_history,
                without_reader,
                [(line.state, line.finding_id) for line in with_reader.lines],
                with_reader.same_app,
                failed,
            ) == (
                SessionHistory(lines=(), same_app=False),
                SessionHistory(lines=(), same_app=True),
                [("confirmed", finding_id)],
                True,
                SessionHistory(lines=(), same_app=True),
            )
        finally:
            await env.close()
