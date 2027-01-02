"""Contract tests for :mod:`pwnproxy.services.pwnagent.hooks` (D17, task 2.5).

Unlike hunt's own split between ``tests/hunt/test_hooks.py`` (pure registry
mechanics only) and ``tests/hunt/test_service.py`` (integration, task 1.7),
this single module covers both levels for pwnagent's own hooks, since there
is no separate "pwnagent orchestrator service" test module yet that would
naturally host the integration-level cases -- closing/abandoning a run is
hunt's own action, not one of pwnagent's four tables' own mutations:

- ``TestPwnagentCanAbandon`` / ``TestOnCloseDiscardsOpenWork`` /
  ``TestOnAbandonUsesItsOwnSummary`` call the three hook FUNCTIONS directly
  (:func:`~pwnproxy.services.pwnagent.hooks.pwnagent_can_abandon`,
  :func:`~pwnproxy.services.pwnagent.hooks.pwnagent_on_close`,
  :func:`~pwnproxy.services.pwnagent.hooks.pwnagent_on_abandon`), with no
  registry involved at all.
- ``TestRegisteredThroughHunt`` registers them via
  :func:`~pwnproxy.services.pwnagent.hooks.register_pwnagent_hooks` and
  triggers them through hunt's REAL ``close_run``/lazy-sweep machinery, to
  confirm the wiring itself (not the effect mechanism, already covered by
  the classes above).

Every test runs over a real temporary SQLite ``hunt.db`` shared by BOTH
:class:`~pwnproxy.services.hunt.service.HuntService` and
:class:`~pwnproxy.services.pwnagent.service.PwnAgentService` -- the same
one-file, two-schema arrangement D1 requires in production (mirrors
``tests/pwnagent/test_service.py``'s own ``_make_service`` helper, duplicated
here rather than imported: a leading underscore is this codebase's own "do
not import this elsewhere" signal).
"""

from __future__ import annotations

import pytest
from sqlalchemy import update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.services.hunt import hooks as hunt_hooks
from pwnproxy.services.hunt.contracts import HuntRunOrigin
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntEventORM, HuntRunORM, HuntStorage
from pwnproxy.services.pwnagent import hooks as pwnagent_hooks
from pwnproxy.services.pwnagent.contracts import TaskStatus
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage

#: Unambiguously more than hunt's own ``HUNT_STALE_MINUTES`` in the past,
#: whatever the real wall clock is when the suite runs -- same literal value
#: as ``tests/hunt/test_service.py``'s own ``ANCIENT_ISO``.
ANCIENT_ISO = "2000-01-01T00:00:00+00:00"


@pytest.fixture(autouse=True)
def _clean_registry():
    """Every test starts and ends with an empty registry -- mirrors
    ``tests/hunt/test_hooks.py``'s own fixture exactly: this module registers
    against the SAME process-global
    :data:`pwnproxy.services.hunt.hooks._REGISTRY`, so a leaked registration
    here would silently contaminate hunt's own test module too (and vice
    versa) if either forgot to clean up."""
    assert hunt_hooks.registered_names() == ()
    yield
    for name in hunt_hooks.registered_names():
        hunt_hooks.unregister_run_hooks(name)


async def _make_service(tmp_path) -> tuple[PwnAgentService, HuntService, object]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    await HuntStorage(engine).create_table()
    await PwnAgentStorage(engine).create_table()
    return PwnAgentService(engine), HuntService(engine), engine


async def _advance_task(pwnagent: PwnAgentService, task_id: str, target: TaskStatus) -> None:
    """Drive a freshly created (``proposed``) task to *target* via the
    shortest legal D3 transition path (``contracts._LEGAL_TASK_TRANSITIONS``:
    every non-``proposed`` status here is reachable through ``in_progress``)."""
    if target is TaskStatus.PROPOSED:
        return
    await pwnagent.patch_task(task_id, status=TaskStatus.IN_PROGRESS.value)
    if target is TaskStatus.IN_PROGRESS:
        return
    await pwnagent.patch_task(task_id, status=target.value)


async def _backdate_run_activity(engine, run_id: str, iso: str) -> None:
    """Backdate a run's ENTIRE D3.1 activity clock, not just ``started_at``.

    pwnagent's own mutations mirror a fresh ``hunt_events`` row (via
    :meth:`~pwnproxy.services.pwnagent.service.PwnAgentService._emit_hunt_event`)
    at call time, and hunt's own lazy-sweep activity clock
    (:meth:`~pwnproxy.services.hunt.service.HuntService._activity_clock`) is
    ``max(started_at, last event ts, ...)`` -- so a test that creates a task
    (or patches one) and THEN backdates only ``started_at`` would find the
    run still looks recently active, because that earlier mutation's own
    just-mirrored event ``ts`` still reads as "now". Backdating every
    ``hunt_events`` row for *run_id* too closes that gap.
    """
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        run = await session.get(HuntRunORM, run_id)
        assert run is not None
        run.started_at = iso
        await session.execute(update(HuntEventORM).where(HuntEventORM.run_id == run_id).values(ts=iso))
        await session.commit()


class TestPwnagentCanAbandon:
    @pytest.mark.asyncio
    async def test_no_active_engine_does_not_veto(self):
        allowed = await pwnagent_hooks.pwnagent_can_abandon(
            "run-does-not-matter", get_hunt_engine=lambda: None
        )
        assert allowed is True

    @pytest.mark.asyncio
    async def test_no_tasks_at_all_does_not_veto(self, tmp_path):
        _pwnagent, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = (await hunt.create_run()).item["id"]
            allowed = await pwnagent_hooks.pwnagent_can_abandon(run_id, get_hunt_engine=lambda: engine)
            assert allowed is True
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("origin", "run_mode", "expected"),
        [
            (HuntRunOrigin.PWNAGENT, "ask_me", False),
            (HuntRunOrigin.PWNAGENT, "yolo", False),
            (HuntRunOrigin.PWNAGENT, "supervised", True),
            (HuntRunOrigin.PWNAGENT, None, True),
            (HuntRunOrigin.EXTERNAL, "yolo", True),
        ],
        ids=[
            "pwnagent-ask_me",
            "pwnagent-yolo",
            "pwnagent-supervised",
            "pwnagent-no-mode",
            "external-yolo",
        ],
    )
    async def test_supervised_autonomous_run_is_never_abandoned(
        self, tmp_path, origin, run_mode, expected
    ):
        """A pwnagent run in a mode the supervisor drives (``ask_me``/``yolo``)
        is the supervisor's to pause, never hunt's inactivity sweep; supervised
        / mode-less / external runs keep the pre-existing answer."""
        _pwnagent, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = (
                await hunt.create_run(origin=origin, run_mode=run_mode)
            ).item["id"]
            allowed = await pwnagent_hooks.pwnagent_can_abandon(
                run_id, get_hunt_engine=lambda: engine
            )
            assert allowed is expected
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_awaiting_human_with_agent_state_vetoes(self, tmp_path):
        pwnagent, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = (await hunt.create_run()).item["id"]
            task_id = (
                await pwnagent.create_task(run_id, title="t", role="checker", created_by="agent:orchestrator")
            ).item["id"]
            await pwnagent.patch_task(task_id, status="in_progress")
            await pwnagent.patch_task(task_id, status="awaiting_human", agent_state={"step": 1})
            allowed = await pwnagent_hooks.pwnagent_can_abandon(run_id, get_hunt_engine=lambda: engine)
            assert allowed is False
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_awaiting_human_without_agent_state_does_not_veto(self, tmp_path):
        """A question with no saved ``agent_state`` is not D17's veto case."""
        pwnagent, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = (await hunt.create_run()).item["id"]
            task_id = (
                await pwnagent.create_task(run_id, title="t", role="checker", created_by="agent:orchestrator")
            ).item["id"]
            await pwnagent.patch_task(task_id, status="in_progress")
            await pwnagent.patch_task(task_id, status="awaiting_human")
            allowed = await pwnagent_hooks.pwnagent_can_abandon(run_id, get_hunt_engine=lambda: engine)
            assert allowed is True
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_blocking_task_of_a_different_run_in_the_same_session_still_vetoes(self, tmp_path):
        """D17 (verbatim): the veto looks for a task ``awaiting_human`` "en
        una corrida de **esa sesión**" (in a run OF THAT SESSION), not only
        in *run_id* itself -- see ``hooks.py``'s own module docstring "Veto"
        section for the full textual argument. ``run_a``'s open question
        must still veto an abandonment check against ``run_b``, because both
        runs share the ONE engine this test's single ``_make_service`` call
        hands them (one ``hunt.db``, one session, D1).

        (This test used to assert the OPPOSITE -- ``allowed is True`` under
        the name ``..._does_not_veto`` -- encoding a per-``run_id`` scoping
        that a careful re-read of D17's own canonical bullet does not
        support; see the session notes for this lot.)
        """
        pwnagent, hunt, engine = await _make_service(tmp_path)
        try:
            run_a = (await hunt.create_run()).item["id"]
            run_b = (await hunt.create_run()).item["id"]
            task_id = (
                await pwnagent.create_task(run_a, title="t", role="checker", created_by="agent:orchestrator")
            ).item["id"]
            await pwnagent.patch_task(task_id, status="in_progress")
            await pwnagent.patch_task(task_id, status="awaiting_human", agent_state={"step": 1})
            allowed = await pwnagent_hooks.pwnagent_can_abandon(run_b, get_hunt_engine=lambda: engine)
            assert allowed is False
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_blocking_task_in_a_different_sessions_engine_does_not_veto(self, tmp_path):
        """The session-wide veto above is scoped by ENGINE, not by a
        ``session_id`` column: a task ``awaiting_human`` that lives in a
        completely different session's own ``hunt.db`` (a second
        ``_make_service`` call over a sibling directory, so a different
        ``AsyncEngine``) can never be seen by a query that only ever reads
        the one engine ``get_hunt_engine`` hands it -- so it can never veto a
        DIFFERENT session's own abandonment."""
        session_a_dir = tmp_path / "session_a"
        session_b_dir = tmp_path / "session_b"
        session_a_dir.mkdir()
        session_b_dir.mkdir()
        pwnagent_a, hunt_a, engine_a = await _make_service(session_a_dir)
        pwnagent_b, hunt_b, engine_b = await _make_service(session_b_dir)
        try:
            run_a = (await hunt_a.create_run()).item["id"]
            run_b = (await hunt_b.create_run()).item["id"]
            task_id = (
                await pwnagent_a.create_task(run_a, title="t", role="checker", created_by="agent:orchestrator")
            ).item["id"]
            await pwnagent_a.patch_task(task_id, status="in_progress")
            await pwnagent_a.patch_task(task_id, status="awaiting_human", agent_state={"step": 1})
            allowed = await pwnagent_hooks.pwnagent_can_abandon(run_b, get_hunt_engine=lambda: engine_b)
            assert allowed is True
        finally:
            await engine_a.dispose()
            await engine_b.dispose()


class TestOnCloseDiscardsOpenWork:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "open_status",
        [TaskStatus.PROPOSED, TaskStatus.IN_PROGRESS, TaskStatus.AWAITING_HUMAN, TaskStatus.BLOCKED],
        ids=lambda s: s.value,
    )
    async def test_every_open_task_status_is_discarded(self, tmp_path, open_status):
        pwnagent, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = (await hunt.create_run()).item["id"]
            task_id = (
                await pwnagent.create_task(run_id, title="t", role="checker", created_by="agent:orchestrator")
            ).item["id"]
            await _advance_task(pwnagent, task_id, open_status)
            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                await pwnagent_hooks.pwnagent_on_close(session, run_id, "completed")
                await session.commit()
            item = (await pwnagent.get_task(task_id)).item
            assert (item["status"], item["summary"], item["closed_at"] is not None) == (
                "discarded",
                pwnagent_hooks.ON_CLOSE_SUMMARY,
                True,
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "terminal_status", [TaskStatus.DONE, TaskStatus.DISCARDED], ids=lambda s: s.value
    )
    async def test_already_terminal_tasks_are_left_alone(self, tmp_path, terminal_status):
        pwnagent, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = (await hunt.create_run()).item["id"]
            task_id = (
                await pwnagent.create_task(run_id, title="t", role="checker", created_by="agent:orchestrator")
            ).item["id"]
            await _advance_task(pwnagent, task_id, terminal_status)
            before = (await pwnagent.get_task(task_id)).item
            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                await pwnagent_hooks.pwnagent_on_close(session, run_id, "completed")
                await session.commit()
            after = (await pwnagent.get_task(task_id)).item
            assert after == before
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_queued_running_and_terminal_turns(self, tmp_path):
        """One ``on_close`` call against a run carrying all three interesting
        turn shapes at once: a historical ``done`` turn (terminal, must stay
        untouched), the current ``running`` turn (flagged, state unchanged)
        and a freshly re-``queued`` one (cancelled outright)."""
        pwnagent, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = (await hunt.create_run()).item["id"]
            first = (await pwnagent.enqueue_turn(run_id, trigger="kickoff")).item
            await pwnagent.claim_turn()
            await pwnagent.finish_turn(first["id"], state="done")
            second = (await pwnagent.enqueue_turn(run_id, trigger="human_message")).item
            claimed = await pwnagent.claim_turn()
            assert claimed is not None
            assert claimed.item["id"] == second["id"]
            third = (await pwnagent.enqueue_turn(run_id, trigger="human_message")).item

            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                await pwnagent_hooks.pwnagent_on_close(session, run_id, "completed")
                await session.commit()

            done_after = (await pwnagent.get_turn(first["id"])).item
            running_after = (await pwnagent.get_turn(second["id"])).item
            queued_after = (await pwnagent.get_turn(third["id"])).item
            assert (done_after["state"], done_after["cancel_requested"]) == ("done", False)
            assert (running_after["state"], running_after["cancel_requested"]) == ("running", True)
            assert (queued_after["state"], queued_after["cancel_requested"]) == ("cancelled", False)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_another_runs_turn_and_task_are_untouched(self, tmp_path):
        pwnagent, hunt, engine = await _make_service(tmp_path)
        try:
            run_a = (await hunt.create_run()).item["id"]
            run_b = (await hunt.create_run()).item["id"]
            turn_b = (await pwnagent.enqueue_turn(run_b, trigger="kickoff")).item
            task_b = (
                await pwnagent.create_task(run_b, title="t", role="checker", created_by="agent:orchestrator")
            ).item

            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                await pwnagent_hooks.pwnagent_on_close(session, run_a, "completed")
                await session.commit()

            turn_b_after = (await pwnagent.get_turn(turn_b["id"])).item
            task_b_after = (await pwnagent.get_task(task_b["id"])).item
            assert turn_b_after["state"] == "queued"
            assert task_b_after["status"] == "proposed"
        finally:
            await engine.dispose()


class TestOnAbandonUsesItsOwnSummary:
    """The shared discard mechanism is already fully covered by
    ``TestOnCloseDiscardsOpenWork`` above; this only confirms
    :func:`~pwnproxy.services.pwnagent.hooks.pwnagent_on_abandon` wires the
    SAME effect with its OWN fixed summary."""

    @pytest.mark.asyncio
    async def test_discards_with_the_abandon_summary(self, tmp_path):
        pwnagent, hunt, engine = await _make_service(tmp_path)
        try:
            run_id = (await hunt.create_run()).item["id"]
            task_id = (
                await pwnagent.create_task(run_id, title="t", role="checker", created_by="agent:orchestrator")
            ).item["id"]
            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                await pwnagent_hooks.pwnagent_on_abandon(session, run_id)
                await session.commit()
            item = (await pwnagent.get_task(task_id)).item
            assert (item["status"], item["summary"]) == ("discarded", pwnagent_hooks.ON_ABANDON_SUMMARY)
        finally:
            await engine.dispose()


class TestRegisteredThroughHunt:
    """End-to-end: :func:`~pwnproxy.services.pwnagent.hooks.register_pwnagent_hooks`
    wired into hunt's OWN registry, triggered by hunt's real ``close_run``/
    lazy-sweep machinery -- not called directly."""

    @pytest.mark.asyncio
    async def test_close_run_triggers_the_registered_on_close_hook(self, tmp_path):
        pwnagent, hunt, engine = await _make_service(tmp_path)
        pwnagent_hooks.register_pwnagent_hooks(lambda: engine)
        try:
            run_id = (await hunt.create_run()).item["id"]
            task_id = (
                await pwnagent.create_task(run_id, title="t", role="checker", created_by="agent:orchestrator")
            ).item["id"]
            await hunt.close_run(run_id, status="completed")
            item = (await pwnagent.get_task(task_id)).item
            assert (item["status"], item["summary"]) == ("discarded", "run closed")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_lazy_sweep_abandons_and_triggers_the_registered_on_abandon_hook(self, tmp_path):
        pwnagent, hunt, engine = await _make_service(tmp_path)
        pwnagent_hooks.register_pwnagent_hooks(lambda: engine)
        try:
            run_id = (await hunt.create_run()).item["id"]
            task_id = (
                await pwnagent.create_task(run_id, title="t", role="checker", created_by="agent:orchestrator")
            ).item["id"]
            await _backdate_run_activity(engine, run_id, ANCIENT_ISO)
            change = await hunt.get_run(run_id)  # triggers the lazy sweep (D3.1)
            assert change.item["status"] == "abandoned"
            item = (await pwnagent.get_task(task_id)).item
            assert (item["status"], item["summary"]) == ("discarded", "run abandoned")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_an_open_question_vetoes_the_registered_lazy_sweep(self, tmp_path):
        pwnagent, hunt, engine = await _make_service(tmp_path)
        pwnagent_hooks.register_pwnagent_hooks(lambda: engine)
        try:
            run_id = (await hunt.create_run()).item["id"]
            task_id = (
                await pwnagent.create_task(run_id, title="t", role="checker", created_by="agent:orchestrator")
            ).item["id"]
            await pwnagent.patch_task(task_id, status="in_progress")
            await pwnagent.patch_task(task_id, status="awaiting_human", agent_state={"step": 1})
            await _backdate_run_activity(engine, run_id, ANCIENT_ISO)
            change = await hunt.get_run(run_id)  # the lazy sweep is vetoed
            assert change.item["status"] == "running"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("run_mode", "expected"),
        [("yolo", "running"), ("supervised", "abandoned")],
        ids=["yolo-kept-running", "supervised-abandoned"],
    )
    async def test_a_stale_autonomous_run_is_not_abandoned_by_the_registered_sweep(
        self, tmp_path, run_mode, expected
    ):
        """A pwnagent run in a supervised mode (``ask_me``/``yolo``) is the
        supervisor's to pause: hunt's real lazy sweep must leave it ``running``
        with no ``run_abandoned`` event; a ``supervised`` run is abandoned as
        before, with ``end_reason == "inactive"``."""
        pwnagent, hunt, engine = await _make_service(tmp_path)
        pwnagent_hooks.register_pwnagent_hooks(lambda: engine)
        try:
            run_id = (
                await hunt.create_run(origin=HuntRunOrigin.PWNAGENT, run_mode=run_mode)
            ).item["id"]
            await _backdate_run_activity(engine, run_id, ANCIENT_ISO)
            # Real HuntService.list_runs triggers the lazy sweep (D3.1).
            listed = (await hunt.list_runs()).item["runs"]
            run = next(item for item in listed if item["id"] == run_id)
            events = (await hunt.list_events(run_id=run_id)).item["events"]
            event_types = [event["event_type"] for event in events]
            assert (run["status"], run["end_reason"], "run_abandoned" in event_types) == (
                expected,
                None if expected == "running" else "inactive",
                expected != "running",
            )
        finally:
            await engine.dispose()
