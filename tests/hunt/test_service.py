"""Contract tests for :mod:`pwnproxy.services.hunt.service` (D2-D7, D12, tasks 1.4/1.7).

Every test runs over a real temporary SQLite ``hunt.db`` through
:class:`~pwnproxy.services.hunt.service.HuntService`. Expected values come
from D3 (status machine), D5 (events), D6 (budget), D7 (REST shared shapes)
and D12 (hooks) of ``openspec/changes/hunt-session-tracking``.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from pwnproxy.services.hunt import hooks
from pwnproxy.services.hunt import service as service_module
from pwnproxy.services.hunt.contracts import InvalidCandidateTransition
from pwnproxy.services.hunt.service import (
    EVIDENCE_EMPTY_DETAIL,
    OUTCOME_FINDING_MISSING_CVSS_DETAIL,
    OUTCOME_FINDING_REQUIRED_DETAIL,
    TRIAGE_LIKELY_NA_DETAIL,
    TRIAGE_MISSING_DETAIL,
    CandidateConfirmationBlocked,
    HuntApprovalConflict,
    HuntApprovalNotFound,
    HuntCandidateNotFound,
    HuntRunNotFound,
    HuntRunTerminal,
    HuntService,
    can_decide_approval,
)
from pwnproxy.services.hunt.storage import HuntApprovalORM, HuntRunORM, HuntStorage

WRITE_ENDPOINT = {"method": "POST", "host": "a.test", "route_template": "/users/{id}"}
READ_ENDPOINT = {"method": "GET", "host": "a.test", "route_template": "/users/{id}/profile"}

#: Unambiguously more than HUNT_STALE_MINUTES (60) in the past, whatever the
#: real wall clock is when the suite runs.
ANCIENT_ISO = "2000-01-01T00:00:00+00:00"


class _Clock:
    """Deterministic ``utc_now_iso`` so full items can be asserted verbatim.

    Anchored to the REAL wall clock at fixture setup (never a hardcoded
    literal date): :meth:`HuntService._sweep_stale_runs` compares
    ``run.started_at`` against ``datetime.now(UTC)``, not against this mocked
    ``utc_now_iso`` (see ``_backdate_started_at`` below), so a fixed-in-time
    base would eventually drift more than ``HUNT_STALE_MINUTES`` away from
    the real clock and start the lazy sweep abandoning every run these
    happy-path tests create. One call per second keeps every value strictly
    ascending and reproducible; :meth:`iso` lets a test spell out the exact
    Nth value without redoing this arithmetic inline.
    """

    def __init__(self) -> None:
        self.calls = 0
        self._base = datetime.now(UTC).replace(microsecond=0)

    def __call__(self) -> str:
        self.calls += 1
        return self.iso(self.calls)

    def iso(self, n: int) -> str:
        """The exact string the ``n``-th call returned (or will return)."""
        return (self._base + timedelta(seconds=n)).isoformat()


@pytest.fixture
def frozen_clock(monkeypatch):
    clock = _Clock()
    monkeypatch.setattr(service_module, "utc_now_iso", clock)
    return clock


async def _make_service(
    tmp_path, flow_exists=None, finding_cvss_is_set=None
) -> tuple[HuntService, object]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    await HuntStorage(engine).create_table()
    return (
        HuntService(
            engine, flow_exists=flow_exists, finding_cvss_is_set=finding_cvss_is_set
        ),
        engine,
    )


async def _backdate_started_at(engine, run_id: str, iso: str) -> None:
    """Directly rewrite a run's ``started_at`` — simulates a long-idle run
    without needing to freeze ``datetime.now()`` (the sweep reads real wall
    clock time, not ``utc_now_iso``)."""
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        run = await session.get(HuntRunORM, run_id)
        assert run is not None
        run.started_at = iso
        await session.commit()


def _recent_iso(minutes_ago: float) -> str:
    return (datetime.now(UTC) - timedelta(minutes=minutes_ago)).isoformat()


async def _approvals_of(service: HuntService, run_id: str) -> list[dict]:
    change = await service.list_approvals(run_id)
    return change.item["approvals"]


# ── Runs ─────────────────────────────────────────────────────────────────────


class TestCreateRun:
    @pytest.mark.asyncio
    async def test_defaults_to_empty_policy_and_running_with_no_events(
        self, tmp_path, frozen_clock
    ):
        service, engine = await _make_service(tmp_path)
        try:
            change = await service.create_run()
            assert (change.item, change.events) == (
                {
                    "id": change.item["id"],
                    "origin": "external",
                    "status": "running",
                    "started_at": frozen_clock.iso(1),
                    "ended_at": None,
                    "model_policy": {},
                    "host_request_budget": None,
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
                (),
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_origin_defaults_to_external(self, tmp_path, frozen_clock):
        from pwnproxy.services.hunt.contracts import HuntRunOrigin

        service, engine = await _make_service(tmp_path)
        try:
            change = await service.create_run()
            assert change.item["origin"] == HuntRunOrigin.EXTERNAL.value
            assert change.item["origin"] == "external"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_create_run_with_pwnagent_origin(self, tmp_path, frozen_clock):
        from pwnproxy.services.hunt.contracts import HuntRunOrigin

        service, engine = await _make_service(tmp_path)
        try:
            change = await service.create_run(origin=HuntRunOrigin.PWNAGENT)
            assert change.item["origin"] == "pwnagent"
            fetched = await service.get_run(change.item["id"])
            assert fetched.item["origin"] == "pwnagent"
            listed = await service.list_runs()
            assert [run["origin"] for run in listed.item["runs"]] == ["pwnagent"]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_explicit_policy_and_budget_are_stored(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            change = await service.create_run(
                model_policy={"model": "gpt-5"}, host_request_budget=500
            )
            assert (change.item["model_policy"], change.item["host_request_budget"]) == (
                {"model": "gpt-5"},
                500,
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_model_policy_is_sanitized_before_storing(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            change = await service.create_run(model_policy={"api_key": "SECRET"})
            assert change.item["model_policy"] == {"api_key": "[redacted]"}
        finally:
            await engine.dispose()


class TestGetRun:
    @pytest.mark.asyncio
    async def test_unknown_run_id_raises_not_found(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            with pytest.raises(HuntRunNotFound):
                await service.get_run("no-such-run")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_last_event_id_reflects_the_newest_event(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            assert (await service.get_run(run_id)).item["last_event_id"] is None
            first = await service.add_client_event(run_id, role="discovery", event_type="started")
            assert (await service.get_run(run_id)).item["last_event_id"] == first.item["id"]
            second = await service.add_client_event(run_id, role="discovery", event_type="progress")
            assert (await service.get_run(run_id)).item["last_event_id"] == second.item["id"]
        finally:
            await engine.dispose()


class TestListRuns:
    @pytest.mark.asyncio
    async def test_newest_started_first(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            first_id = (await service.create_run()).item["id"]
            second_id = (await service.create_run()).item["id"]
            change = await service.list_runs()
            assert [run["id"] for run in change.item["runs"]] == [second_id, first_id]
            assert change.item["total"] == 2
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_status_filter(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            running_id = (await service.create_run()).item["id"]
            closed_id = (await service.create_run()).item["id"]
            await service.close_run(closed_id, status="completed")
            change = await service.list_runs(status="running")
            assert ([run["id"] for run in change.item["runs"]], change.item["total"]) == (
                [running_id],
                1,
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_limit_and_offset_paginate_but_total_counts_everything(
        self, tmp_path, frozen_clock
    ):
        service, engine = await _make_service(tmp_path)
        try:
            ids = [(await service.create_run()).item["id"] for _ in range(5)]
            change = await service.list_runs(limit=2, offset=1)
            assert ([run["id"] for run in change.item["runs"]], change.item["total"]) == (
                [ids[3], ids[2]],
                5,
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_last_event_id_is_batched_per_run_on_the_page(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            run_a = (await service.create_run()).item["id"]
            run_b = (await service.create_run()).item["id"]
            event = await service.add_client_event(run_a, role="discovery", event_type="started")
            change = await service.list_runs()
            by_id = {run["id"]: run["last_event_id"] for run in change.item["runs"]}
            assert by_id == {run_a: event.item["id"], run_b: None}
        finally:
            await engine.dispose()


class TestCloseRun:
    @pytest.mark.asyncio
    async def test_running_to_completed_sets_ended_at_and_summary_and_publishes_run_closed(
        self, tmp_path, frozen_clock
    ):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            change = await service.close_run(
                run_id,
                status="completed",
                summary="done",
                end_reason="closed_by_person",
            )
            assert (
                change.item["status"],
                change.item["ended_at"],
                change.item["summary"],
                change.item["end_reason"],
            ) == (
                "completed",
                frozen_clock.iso(2),
                "done",
                "closed_by_person",
            )
            assert len(change.events) == 1
            assert (change.events[0]["event_type"], change.events[0]["role"]) == (
                "run_closed",
                "system",
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_summary_is_sanitized(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            change = await service.close_run(
                run_id, status="failed", summary="leaked api_key: VALOR"
            )
            assert change.item["summary"] == "leaked api_key: [redacted]"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_unknown_run_id_raises_not_found(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            with pytest.raises(HuntRunNotFound):
                await service.close_run("no-such-run", status="completed")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_closing_an_already_terminal_run_is_409(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            await service.close_run(run_id, status="completed")
            with pytest.raises(HuntRunTerminal):
                await service.close_run(run_id, status="failed")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_closing_from_awaiting_approval_cancels_the_pending_approval(
        self, tmp_path, frozen_clock
    ):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            approval_id = (
                await service.create_approval(
                    run_id, action={**WRITE_ENDPOINT, "reason": "looks sensitive"}
                )
            ).item["id"]
            await service.close_run(run_id, status="stopped_on_proof")
            approvals = await _approvals_of(service, run_id)
            assert [a["status"] for a in approvals] == ["cancelled"]

            # Deciding the now-cancelled approval fails (task 1.4).
            with pytest.raises(HuntApprovalConflict):
                await service.decide_approval(
                    approval_id, decision="approved", decided_by="full"
                )
        finally:
            await engine.dispose()


# ── Client events: pure log, never transitions the run ──────────────────────


class TestClientEvents:
    @pytest.mark.asyncio
    async def test_events_never_change_run_status(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            for event_type in (
                "started",
                "progress",
                "budget_spent",
                "finding_candidate",
                "discarded",
                "stopped_on_proof",
                "error",
            ):
                await service.add_client_event(
                    run_id, role="discovery", event_type=event_type
                )
            assert (await service.get_run(run_id)).item["status"] == "running"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_target_host_is_lowercased_through_normalize_host(self, tmp_path, frozen_clock):
        """``normalize_host`` only strips the DEFAULT port when a scheme is
        present (``://``); a bare ``host:port`` (no scheme, as a client would
        send it here) keeps its port and only gets lowercased."""
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            change = await service.add_client_event(
                run_id,
                role="checker",
                event_type="progress",
                target_host="APP.Acme.example:443",
            )
            assert change.item["target_host"] == "app.acme.example:443"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_payload_and_model_used_round_trip(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            change = await service.add_client_event(
                run_id,
                role="scorer",
                event_type="progress",
                payload={"note": "looking good"},
                model_used="claude-sonnet-5",
                request_count=3,
            )
            assert (
                change.item["payload"],
                change.item["model_used"],
                change.item["request_count"],
            ) == ({"note": "looking good"}, "claude-sonnet-5", 3)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_unknown_run_id_raises_not_found(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            with pytest.raises(HuntRunNotFound):
                await service.add_client_event(
                    "no-such-run", role="discovery", event_type="started"
                )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_writing_on_a_terminal_run_is_409(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            await service.close_run(run_id, status="completed")
            with pytest.raises(HuntRunTerminal):
                await service.add_client_event(
                    run_id, role="discovery", event_type="started"
                )
        finally:
            await engine.dispose()


class TestListEvents:
    @pytest.mark.asyncio
    async def test_after_id_cursor_is_ascending_without_duplicates(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            ids = [
                (
                    await service.add_client_event(
                        run_id, role="discovery", event_type="progress"
                    )
                ).item["id"]
                for _ in range(4)
            ]
            first_page = await service.list_events(after_id=0, limit=2)
            second_page = await service.list_events(
                after_id=first_page.item["next_after_id"], limit=2
            )
            seen = [e["id"] for e in first_page.item["events"]] + [
                e["id"] for e in second_page.item["events"]
            ]
            assert seen == ids  # ascending, each id exactly once
            assert second_page.item["next_after_id"] == ids[-1]

            # Re-reading past the last id returns an empty page, cursor unmoved.
            third_page = await service.list_events(after_id=ids[-1])
            assert (third_page.item["events"], third_page.item["next_after_id"]) == ([], ids[-1])
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_run_id_filter_mixes_runs_with_monotonic_ids(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            run_a = (await service.create_run()).item["id"]
            run_b = (await service.create_run()).item["id"]
            event_a1 = (
                await service.add_client_event(run_a, role="discovery", event_type="started")
            ).item["id"]
            await service.add_client_event(run_b, role="discovery", event_type="started")
            event_a2 = (
                await service.add_client_event(run_a, role="discovery", event_type="progress")
            ).item["id"]

            only_a = await service.list_events(run_id=run_a)
            assert [e["id"] for e in only_a.item["events"]] == [event_a1, event_a2]

            whole_session = await service.list_events()
            assert [e["run_id"] for e in whole_session.item["events"]] == [run_a, run_b, run_a]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_unknown_run_id_filter_raises_not_found(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            with pytest.raises(HuntRunNotFound):
                await service.list_events(run_id="no-such-run")
        finally:
            await engine.dispose()


# ── Budget (D6) ──────────────────────────────────────────────────────────────


class TestBudget:
    @pytest.mark.asyncio
    async def test_declared_spend_grouped_by_host_with_over_budget_flag(
        self, tmp_path, frozen_clock
    ):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (
                await service.create_run(host_request_budget=10)
            ).item["id"]
            await service.add_client_event(
                run_id,
                role="discovery",
                event_type="budget_spent",
                target_host="a.test",
                request_count=7,
            )
            await service.add_client_event(
                run_id,
                role="discovery",
                event_type="budget_spent",
                target_host="a.test",
                request_count=6,
            )
            await service.add_client_event(
                run_id,
                role="discovery",
                event_type="budget_spent",
                target_host="b.test",
                request_count=2,
            )
            change = await service.hunt_budget(run_id)
            assert change.item == {
                "run_id": run_id,
                "budget": 10,
                "hosts": [
                    {"host": "a.test", "spent": 13, "over_budget": True},
                    {"host": "b.test", "spent": 2, "over_budget": False},
                ],
                "total_spent": 15,
            }
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_null_budget_is_never_over_budget(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            await service.add_client_event(
                run_id,
                role="discovery",
                event_type="budget_spent",
                target_host="a.test",
                request_count=99_999,
            )
            change = await service.hunt_budget(run_id)
            assert change.item["hosts"][0]["over_budget"] is False
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_events_without_a_host_are_excluded_from_the_breakdown(
        self, tmp_path, frozen_clock
    ):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            await service.add_client_event(run_id, role="discovery", event_type="started")
            change = await service.hunt_budget(run_id)
            assert (change.item["hosts"], change.item["total_spent"]) == ([], 0)
        finally:
            await engine.dispose()


# ── Chain candidates ─────────────────────────────────────────────────────────


class TestChainCandidates:
    @pytest.mark.asyncio
    async def test_create_is_proposed_and_endpoints_are_cleaned(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            change = await service.create_candidate(
                run_id,
                shared_key="urlId",
                write_endpoint={**WRITE_ENDPOINT, "route_template": "/users/{id}?x=1"},
                read_endpoint=READ_ENDPOINT,
                hypothesis="write sets urlId, read exposes it",
                evidence_flow_ids=[1, 2, 3],
            )
            assert (
                change.item["status"],
                change.item["write_endpoint"],
                change.item["evidence_flow_ids"],
                change.item["outcome_finding_id"],
            ) == (
                "proposed",
                {"method": "POST", "host": "a.test", "route_template": "/users/{id}"},
                [1, 2, 3],
                None,
            )
            assert len(change.events) == 1
            assert change.events[0]["event_type"] == "chain_proposed"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_evidence_flow_ids_defaults_to_empty(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            change = await service.create_candidate(
                run_id,
                shared_key="urlId",
                write_endpoint=WRITE_ENDPOINT,
                read_endpoint=READ_ENDPOINT,
                hypothesis="h",
            )
            assert change.item["evidence_flow_ids"] == []
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_create_on_terminal_run_is_409(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            await service.close_run(run_id, status="completed")
            with pytest.raises(HuntRunTerminal):
                await service.create_candidate(
                    run_id,
                    shared_key="k",
                    write_endpoint=WRITE_ENDPOINT,
                    read_endpoint=READ_ENDPOINT,
                    hypothesis="h",
                )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_proposed_to_testing_then_confirmed_with_outcome_finding(
        self, tmp_path, frozen_clock
    ):
        # D18+D20: confirmation needs recorded evidence, a confirmable
        # triage verdict AND a linked finding with CVSS already assigned;
        # this happy path records all three before confirming (see
        # TestConfirmationGates for the blocked cases). The finding is
        # linked in the very call that confirms it.
        service, engine = await _make_service(
            tmp_path,
            finding_cvss_is_set=_session_finding_cvss_is_set({"F-1": True}),
        )
        try:
            run_id = (await service.create_run()).item["id"]
            candidate_id = (
                await service.create_candidate(
                    run_id,
                    shared_key="k",
                    write_endpoint=WRITE_ENDPOINT,
                    read_endpoint=READ_ENDPOINT,
                    hypothesis="h",
                    evidence_flow_ids=[1],
                )
            ).item["id"]
            await service.triage_candidate(run_id, candidate_id, verdict="will_pay", note="pays")
            testing = await service.update_candidate(run_id, candidate_id, status="testing")
            assert testing.item["status"] == "testing"
            confirmed = await service.update_candidate(
                run_id, candidate_id, status="confirmed", outcome_finding_id="F-1"
            )
            assert (confirmed.item["status"], confirmed.item["outcome_finding_id"]) == (
                "confirmed",
                "F-1",
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_outcome_finding_id_is_required_on_confirm(self, tmp_path, frozen_clock):
        """D20 replaces Q3: confirming WITHOUT any linked outcome finding is
        blocked even when evidence and triage both clear — and the candidate
        stays in ``testing`` with no outcome linked."""
        service, engine = await _make_service(
            tmp_path,
            finding_cvss_is_set=_session_finding_cvss_is_set({"F-1": True}),
        )
        try:
            run_id = (await service.create_run()).item["id"]
            candidate_id = (
                await service.create_candidate(
                    run_id,
                    shared_key="k",
                    write_endpoint=WRITE_ENDPOINT,
                    read_endpoint=READ_ENDPOINT,
                    hypothesis="h",
                    evidence_flow_ids=[1],
                )
            ).item["id"]
            await service.triage_candidate(run_id, candidate_id, verdict="gray_area")
            await service.update_candidate(run_id, candidate_id, status="testing")
            with pytest.raises(CandidateConfirmationBlocked) as excinfo:
                await service.update_candidate(run_id, candidate_id, status="confirmed")
            assert str(excinfo.value) == OUTCOME_FINDING_REQUIRED_DETAIL
            listed = await service.list_candidates(run_id)
            assert [
                (c["status"], c["outcome_finding_id"]) for c in listed.item["candidates"]
            ] == [("testing", None)]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_proposed_to_confirmed_direct_is_409(self, tmp_path, frozen_clock):
        """Explicitly named in task 1.4: skipping ``testing`` is illegal."""
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            candidate_id = (
                await service.create_candidate(
                    run_id,
                    shared_key="k",
                    write_endpoint=WRITE_ENDPOINT,
                    read_endpoint=READ_ENDPOINT,
                    hypothesis="h",
                )
            ).item["id"]
            with pytest.raises(InvalidCandidateTransition):
                await service.update_candidate(run_id, candidate_id, status="confirmed")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_leaving_a_terminal_candidate_status_is_409(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            candidate_id = (
                await service.create_candidate(
                    run_id,
                    shared_key="k",
                    write_endpoint=WRITE_ENDPOINT,
                    read_endpoint=READ_ENDPOINT,
                    hypothesis="h",
                )
            ).item["id"]
            await service.update_candidate(run_id, candidate_id, status="testing")
            await service.update_candidate(run_id, candidate_id, status="rejected")
            with pytest.raises(InvalidCandidateTransition):
                await service.update_candidate(run_id, candidate_id, status="testing")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_update_on_terminal_run_is_409(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            candidate_id = (
                await service.create_candidate(
                    run_id,
                    shared_key="k",
                    write_endpoint=WRITE_ENDPOINT,
                    read_endpoint=READ_ENDPOINT,
                    hypothesis="h",
                )
            ).item["id"]
            await service.close_run(run_id, status="completed")
            with pytest.raises(HuntRunTerminal):
                await service.update_candidate(run_id, candidate_id, status="testing")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_unknown_candidate_id_is_404(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            with pytest.raises(HuntCandidateNotFound):
                await service.update_candidate(run_id, 999_999, status="testing")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_candidate_belonging_to_a_different_run_is_404(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            run_a = (await service.create_run()).item["id"]
            run_b = (await service.create_run()).item["id"]
            candidate_id = (
                await service.create_candidate(
                    run_a,
                    shared_key="k",
                    write_endpoint=WRITE_ENDPOINT,
                    read_endpoint=READ_ENDPOINT,
                    hypothesis="h",
                )
            ).item["id"]
            with pytest.raises(HuntCandidateNotFound):
                await service.update_candidate(run_b, candidate_id, status="testing")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_list_filters_by_status(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            proposed_id = (
                await service.create_candidate(
                    run_id,
                    shared_key="k1",
                    write_endpoint=WRITE_ENDPOINT,
                    read_endpoint=READ_ENDPOINT,
                    hypothesis="h1",
                )
            ).item["id"]
            testing_id = (
                await service.create_candidate(
                    run_id,
                    shared_key="k2",
                    write_endpoint=WRITE_ENDPOINT,
                    read_endpoint=READ_ENDPOINT,
                    hypothesis="h2",
                )
            ).item["id"]
            await service.update_candidate(run_id, testing_id, status="testing")
            change = await service.list_candidates(run_id, status="proposed")
            assert [c["id"] for c in change.item["candidates"]] == [proposed_id]
        finally:
            await engine.dispose()


# ── Confirmation gates (D18: evidence flows + triage verdict; D20: finding+CVSS) ──


def _session_flow_exists(session_flow_ids):
    """``flow_exists`` double: the ids THIS session's traffic store holds.

    An id outside the set stands in for a flow of another session (or one
    that never existed) — the gate must reject it identically.
    """

    async def _exists(flow_id: int) -> bool:
        return flow_id in session_flow_ids

    return _exists


def _session_finding_cvss_is_set(findings):
    """``finding_cvss_is_set`` double (D20), keyed by finding id string.

    ``True``/``False`` say whether that finding exists in THIS session with
    its CVSS already assigned or not; an id absent from the mapping stands
    in for a finding that does not exist here at all (answered ``None``) —
    the gate must reject it exactly like a nonexistent evidence flow.
    """

    async def _is_set(finding_id: str) -> bool | None:
        return findings.get(finding_id)

    return _is_set


async def _testing_candidate(service, run_id, evidence_flow_ids, outcome_finding_id=None):
    candidate_id = (
        await service.create_candidate(
            run_id,
            shared_key="k",
            write_endpoint=WRITE_ENDPOINT,
            read_endpoint=READ_ENDPOINT,
            hypothesis="h",
            evidence_flow_ids=evidence_flow_ids,
        )
    ).item["id"]
    await service.update_candidate(
        run_id, candidate_id, status="testing", outcome_finding_id=outcome_finding_id
    )
    return candidate_id


class TestConfirmationGates:
    """D18+D20: ``testing -> confirmed`` needs (a) non-empty evidence flows
    that exist in THIS session, (b) a confirmable triage verdict and (c) a
    linked outcome finding of THIS session with its CVSS already assigned.
    The finding gate (D20) replaces Q3's exemption: a finding living
    outside pwnproxy no longer confirms anything."""

    @pytest.mark.asyncio
    async def test_empty_evidence_is_blocked_even_with_triage(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path, flow_exists=_session_flow_exists({1}))
        try:
            run_id = (await service.create_run()).item["id"]
            candidate_id = await _testing_candidate(service, run_id, [])
            await service.triage_candidate(run_id, candidate_id, verdict="will_pay")
            with pytest.raises(CandidateConfirmationBlocked) as excinfo:
                await service.update_candidate(run_id, candidate_id, status="confirmed")
            assert str(excinfo.value) == EVIDENCE_EMPTY_DETAIL
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_evidence_from_another_session_is_blocked(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path, flow_exists=_session_flow_exists({1, 2}))
        try:
            run_id = (await service.create_run()).item["id"]
            candidate_id = await _testing_candidate(service, run_id, [1, 3])
            await service.triage_candidate(run_id, candidate_id, verdict="will_pay")
            with pytest.raises(CandidateConfirmationBlocked) as excinfo:
                await service.update_candidate(run_id, candidate_id, status="confirmed")
            assert str(excinfo.value) == (
                "Cannot confirm candidate: evidence flow 3 does not exist in this session"
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_missing_triage_verdict_is_blocked(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path, flow_exists=_session_flow_exists({1}))
        try:
            run_id = (await service.create_run()).item["id"]
            candidate_id = await _testing_candidate(service, run_id, [1])
            with pytest.raises(CandidateConfirmationBlocked) as excinfo:
                await service.update_candidate(run_id, candidate_id, status="confirmed")
            assert str(excinfo.value) == TRIAGE_MISSING_DETAIL
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_likely_na_verdict_is_blocked(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path, flow_exists=_session_flow_exists({1}))
        try:
            run_id = (await service.create_run()).item["id"]
            candidate_id = await _testing_candidate(service, run_id, [1])
            await service.triage_candidate(run_id, candidate_id, verdict="likely_na")
            with pytest.raises(CandidateConfirmationBlocked) as excinfo:
                await service.update_candidate(run_id, candidate_id, status="confirmed")
            assert str(excinfo.value) == TRIAGE_LIKELY_NA_DETAIL
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("verdict", ["will_pay", "gray_area"])
    async def test_valid_evidence_and_confirmable_verdict_confirms(
        self, tmp_path, frozen_clock, verdict
    ):
        service, engine = await _make_service(
            tmp_path,
            flow_exists=_session_flow_exists({1, 2}),
            finding_cvss_is_set=_session_finding_cvss_is_set({"F-1": True}),
        )
        try:
            run_id = (await service.create_run()).item["id"]
            candidate_id = await _testing_candidate(
                service, run_id, [1, 2], outcome_finding_id="F-1"
            )
            await service.triage_candidate(run_id, candidate_id, verdict=verdict)
            confirmed = await service.update_candidate(
                run_id, candidate_id, status="confirmed"
            )
            assert (
                confirmed.item["status"],
                confirmed.item["triage_verdict"],
                confirmed.item["outcome_finding_id"],
            ) == ("confirmed", verdict, "F-1")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_missing_outcome_finding_is_blocked(self, tmp_path, frozen_clock):
        """D20: evidence + triage clear, but no outcome finding is linked
        (neither stored nor incoming) — confirmation is blocked and the
        candidate stays in ``testing``."""
        service, engine = await _make_service(
            tmp_path,
            flow_exists=_session_flow_exists({1}),
            finding_cvss_is_set=_session_finding_cvss_is_set({"F-1": True}),
        )
        try:
            run_id = (await service.create_run()).item["id"]
            candidate_id = await _testing_candidate(service, run_id, [1])
            await service.triage_candidate(run_id, candidate_id, verdict="will_pay")
            with pytest.raises(CandidateConfirmationBlocked) as excinfo:
                await service.update_candidate(run_id, candidate_id, status="confirmed")
            assert str(excinfo.value) == OUTCOME_FINDING_REQUIRED_DETAIL
            listed = await service.list_candidates(run_id)
            assert [c["status"] for c in listed.item["candidates"]] == ["testing"]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_outcome_finding_without_cvss_is_blocked(self, tmp_path, frozen_clock):
        """D20: the linked finding exists in this session but nobody has
        assigned its CVSS yet — blocked until ``set_finding_cvss`` runs."""
        service, engine = await _make_service(
            tmp_path,
            flow_exists=_session_flow_exists({1}),
            finding_cvss_is_set=_session_finding_cvss_is_set({"F-1": False}),
        )
        try:
            run_id = (await service.create_run()).item["id"]
            candidate_id = await _testing_candidate(
                service, run_id, [1], outcome_finding_id="F-1"
            )
            await service.triage_candidate(run_id, candidate_id, verdict="will_pay")
            with pytest.raises(CandidateConfirmationBlocked) as excinfo:
                await service.update_candidate(run_id, candidate_id, status="confirmed")
            assert str(excinfo.value) == OUTCOME_FINDING_MISSING_CVSS_DETAIL
            listed = await service.list_candidates(run_id)
            assert [c["status"] for c in listed.item["candidates"]] == ["testing"]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_outcome_finding_with_cvss_confirms(self, tmp_path, frozen_clock):
        """D20 happy path: the stored outcome finding already carries its
        CVSS, so confirming without re-linking succeeds."""
        service, engine = await _make_service(
            tmp_path,
            flow_exists=_session_flow_exists({1}),
            finding_cvss_is_set=_session_finding_cvss_is_set({"F-1": True}),
        )
        try:
            run_id = (await service.create_run()).item["id"]
            candidate_id = await _testing_candidate(
                service, run_id, [1], outcome_finding_id="F-1"
            )
            await service.triage_candidate(run_id, candidate_id, verdict="gray_area")
            confirmed = await service.update_candidate(
                run_id, candidate_id, status="confirmed"
            )
            assert (confirmed.item["status"], confirmed.item["outcome_finding_id"]) == (
                "confirmed",
                "F-1",
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_confirm_linking_outcome_in_same_call_confirms(
        self, tmp_path, frozen_clock
    ):
        """D20 effective-id trap: no outcome was stored beforehand; the
        finding linked BY the confirming call itself (incoming
        ``outcome_finding_id``, CVSS already assigned) must count — the
        gates run before the row is updated, so reading only the stored
        row would wrongly block this."""
        service, engine = await _make_service(
            tmp_path,
            flow_exists=_session_flow_exists({1}),
            finding_cvss_is_set=_session_finding_cvss_is_set({"F-9": True}),
        )
        try:
            run_id = (await service.create_run()).item["id"]
            candidate_id = await _testing_candidate(service, run_id, [1])
            await service.triage_candidate(run_id, candidate_id, verdict="will_pay")
            confirmed = await service.update_candidate(
                run_id, candidate_id, status="confirmed", outcome_finding_id="F-9"
            )
            assert (confirmed.item["status"], confirmed.item["outcome_finding_id"]) == (
                "confirmed",
                "F-9",
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_unknown_outcome_finding_is_blocked(self, tmp_path, frozen_clock):
        """D20: an outcome id that resolves to NO finding of this session is
        rejected exactly like a nonexistent evidence flow — ``409`` naming
        the id, not a silent pass."""
        service, engine = await _make_service(
            tmp_path,
            flow_exists=_session_flow_exists({1}),
            finding_cvss_is_set=_session_finding_cvss_is_set({}),
        )
        try:
            run_id = (await service.create_run()).item["id"]
            candidate_id = await _testing_candidate(service, run_id, [1])
            await service.triage_candidate(run_id, candidate_id, verdict="will_pay")
            with pytest.raises(CandidateConfirmationBlocked) as excinfo:
                await service.update_candidate(
                    run_id, candidate_id, status="confirmed", outcome_finding_id="ghost-1"
                )
            assert str(excinfo.value) == (
                "Cannot confirm candidate: outcome finding ghost-1 "
                "does not exist in this session"
            )
            listed = await service.list_candidates(run_id)
            assert [
                (c["status"], c["outcome_finding_id"]) for c in listed.item["candidates"]
            ] == [("testing", None)]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_rejected_needs_no_evidence_or_triage(self, tmp_path, frozen_clock):
        """The gates guard only ``confirmed``: rejecting stays unconditional."""
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            candidate_id = await _testing_candidate(service, run_id, [])
            rejected = await service.update_candidate(
                run_id, candidate_id, status="rejected"
            )
            assert rejected.item["status"] == "rejected"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_triage_records_fields_without_changing_status(
        self, tmp_path, frozen_clock
    ):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            created = await service.create_candidate(
                run_id,
                shared_key="k",
                write_endpoint=WRITE_ENDPOINT,
                read_endpoint=READ_ENDPOINT,
                hypothesis="h",
            )
            assert (created.item["triage_verdict"], created.item["triage_note"]) == (
                None,
                None,
            )
            triaged = await service.triage_candidate(
                run_id, created.item["id"], verdict="gray_area", note="worth a look"
            )
            assert (
                triaged.item["status"],
                triaged.item["triage_verdict"],
                triaged.item["triage_note"],
            ) == ("proposed", "gray_area", "worth a look")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_triage_unknown_or_foreign_candidate_is_404(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            run_a = (await service.create_run()).item["id"]
            run_b = (await service.create_run()).item["id"]
            candidate_id = (
                await service.create_candidate(
                    run_a,
                    shared_key="k",
                    write_endpoint=WRITE_ENDPOINT,
                    read_endpoint=READ_ENDPOINT,
                    hypothesis="h",
                )
            ).item["id"]
            with pytest.raises(HuntCandidateNotFound):
                await service.triage_candidate(run_a, 999_999, verdict="will_pay")
            with pytest.raises(HuntCandidateNotFound):
                await service.triage_candidate(run_b, candidate_id, verdict="will_pay")
        finally:
            await engine.dispose()


# ── Approvals ────────────────────────────────────────────────────────────────


class TestApprovals:
    @pytest.mark.asyncio
    async def test_create_moves_the_run_to_awaiting_approval(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            change = await service.create_approval(
                run_id, action={**WRITE_ENDPOINT, "reason": "mutating action on target"}
            )
            assert (change.item["status"], change.item["action"]) == (
                "pending",
                {
                    "method": "POST",
                    "host": "a.test",
                    "route_template": "/users/{id}",
                    "reason": "mutating action on target",
                },
            )
            assert (await service.get_run(run_id)).item["status"] == "awaiting_approval"
            assert len(change.events) == 1
            assert change.events[0]["event_type"] == "awaiting_approval"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_action_reason_is_sanitized(self, tmp_path, frozen_clock):
        """``reason`` is a free-text leaf, redacted by the generic
        ``key=value`` pass in :func:`pwnproxy.ai.reports.redact.redact_secrets`
        (a bare ``token=`` is NOT in that pass's vocabulary — only compound
        forms like ``access_token``/``auth_token`` are — so ``api_key=`` is
        used here as the known-covered case)."""
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            change = await service.create_approval(
                run_id, action={**WRITE_ENDPOINT, "reason": "api_key=SECRET123"}
            )
            assert change.item["action"]["reason"] == "api_key=[redacted]"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_second_pending_approval_for_the_same_run_is_409(
        self, tmp_path, frozen_clock
    ):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            await service.create_approval(run_id, action={**WRITE_ENDPOINT, "reason": "r1"})
            with pytest.raises(HuntApprovalConflict):
                await service.create_approval(
                    run_id, action={**WRITE_ENDPOINT, "reason": "r2"}
                )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_create_on_terminal_run_is_409(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            await service.close_run(run_id, status="completed")
            with pytest.raises(HuntRunTerminal):
                await service.create_approval(
                    run_id, action={**WRITE_ENDPOINT, "reason": "r"}
                )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_create_on_unknown_run_is_404(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            with pytest.raises(HuntRunNotFound):
                await service.create_approval(
                    "no-such-run", action={**WRITE_ENDPOINT, "reason": "r"}
                )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("decision", ["approved", "rejected"])
    async def test_both_decisions_return_the_run_to_running(
        self, tmp_path, frozen_clock, decision
    ):
        """D3 table: both approved and rejected go awaiting_approval -> running."""
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            approval_id = (
                await service.create_approval(
                    run_id, action={**WRITE_ENDPOINT, "reason": "r"}
                )
            ).item["id"]
            change = await service.decide_approval(
                approval_id, decision=decision, decided_by="full", decision_reason="looked fine"
            )
            assert (
                change.item["status"],
                change.item["decided_by"],
                change.item["decided_by_label"],
                change.item["decider"],
                change.item["decision_reason"],
            ) == (decision, "person", "Person", "person", "looked fine")
            assert (await service.get_run(run_id)).item["status"] == "running"
            assert change.events[0]["event_type"] == "approval_decided"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_unknown_approval_id_is_404(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            with pytest.raises(HuntApprovalNotFound):
                await service.decide_approval(
                    999_999, decision="approved", decided_by="full"
                )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_deciding_an_already_decided_approval_is_409(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            approval_id = (
                await service.create_approval(
                    run_id, action={**WRITE_ENDPOINT, "reason": "r"}
                )
            ).item["id"]
            await service.decide_approval(approval_id, decision="approved", decided_by="full")
            with pytest.raises(HuntApprovalConflict):
                await service.decide_approval(
                    approval_id, decision="rejected", decided_by="full"
                )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_list_approvals_of_a_run(self, tmp_path, frozen_clock):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            approval_id = (
                await service.create_approval(
                    run_id, action={**WRITE_ENDPOINT, "reason": "r"}
                )
            ).item["id"]
            change = await service.list_approvals(run_id)
            assert [a["id"] for a in change.item["approvals"]] == [approval_id]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_person_cannot_decide_a_request_the_orchestrator_is_deciding(
        self, tmp_path, frozen_clock
    ):
        """A person (``full`` token) is refused while the orchestrator owns
        the decision; the request stays pending and the run awaiting."""
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            approval_id = (
                await service.create_approval(
                    run_id,
                    action={**WRITE_ENDPOINT, "reason": "r"},
                    decider="orchestrator",
                    decider_reason="within what the goal allows",
                )
            ).item["id"]
            with pytest.raises(HuntApprovalConflict) as exc_info:
                await service.decide_approval(
                    approval_id, decision="approved", decided_by="person"
                )
            assert str(exc_info.value) == "The orchestrator is deciding this request."
            assert (await service.list_approvals(run_id)).item["approvals"] == [
                {
                    "id": approval_id,
                    "run_id": run_id,
                    "action": {
                        "method": "POST",
                        "host": "a.test",
                        "route_template": "/users/{id}",
                        "reason": "r",
                    },
                    "status": "pending",
                    "requested_at": frozen_clock.iso(2),
                    "decided_at": None,
                    "decider": "orchestrator",
                    "decider_reason": "within what the goal allows",
                    "decider_label": "Orchestrator",
                    "decided_by": None,
                    "decided_by_label": None,
                    "decision_reason": None,
                }
            ]
            assert (await service.get_run(run_id)).item["status"] == "awaiting_approval"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_orchestrator_cannot_decide_a_request_waiting_for_a_person(
        self, tmp_path, frozen_clock
    ):
        """Created with the default decider (person): the orchestrator is
        refused and the request stays pending."""
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            approval_id = (
                await service.create_approval(
                    run_id, action={**WRITE_ENDPOINT, "reason": "r"}
                )
            ).item["id"]
            with pytest.raises(HuntApprovalConflict) as exc_info:
                await service.decide_approval(
                    approval_id, decision="approved", decided_by="orchestrator"
                )
            assert str(exc_info.value) == "This request is waiting for a person."
            listed = (await service.list_approvals(run_id)).item["approvals"]
            assert (listed[0]["status"], listed[0]["decider"]) == ("pending", "person")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_hand_over_then_a_person_decides_and_a_second_hand_over_conflicts(
        self, tmp_path, frozen_clock
    ):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            approval_id = (
                await service.create_approval(
                    run_id,
                    action={**WRITE_ENDPOINT, "reason": "r"},
                    decider="orchestrator",
                )
            ).item["id"]
            handed = await service.hand_over_approval(
                approval_id, reason="too broad for the goal"
            )
            assert (
                handed.item,
                [e["event_type"] for e in handed.events],
                handed.events[0]["payload"],
                (await service.get_run(run_id)).item["status"],
            ) == (
                {
                    "id": approval_id,
                    "run_id": run_id,
                    "action": {
                        "method": "POST",
                        "host": "a.test",
                        "route_template": "/users/{id}",
                        "reason": "r",
                    },
                    "status": "pending",
                    "requested_at": frozen_clock.iso(2),
                    "decided_at": None,
                    "decider": "person",
                    "decider_reason": "too broad for the goal",
                    "decider_label": "Person",
                    "decided_by": None,
                    "decided_by_label": None,
                    "decision_reason": None,
                },
                ["approval_handed_over"],
                {"approval_id": approval_id, "decider": "person",
                 "decider_reason": "too broad for the goal"},
                "awaiting_approval",
            )
            with pytest.raises(HuntApprovalConflict) as exc_info:
                await service.hand_over_approval(approval_id, reason="again")
            assert str(exc_info.value) == (
                "Only a request the orchestrator is deciding can be handed over to a person"
            )
            decided = await service.decide_approval(
                approval_id, decision="approved", decided_by="person"
            )
            assert (
                decided.item["status"],
                decided.item["decider"],
                decided.item["decided_by"],
                decided.item["decided_by_label"],
                (await service.get_run(run_id)).item["status"],
            ) == ("approved", "person", "person", "Person", "running")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_hand_over_of_unknown_id_is_404_and_of_a_persons_request_conflicts(
        self, tmp_path, frozen_clock
    ):
        service, engine = await _make_service(tmp_path)
        try:
            with pytest.raises(HuntApprovalNotFound):
                await service.hand_over_approval(999_999, reason="r")
            run_id = (await service.create_run()).item["id"]
            approval_id = (
                await service.create_approval(
                    run_id, action={**WRITE_ENDPOINT, "reason": "r"}
                )
            ).item["id"]
            with pytest.raises(HuntApprovalConflict):
                await service.hand_over_approval(approval_id, reason="r")
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_self_cleanup_is_not_a_deciding_actor(self, tmp_path, frozen_clock):
        """``self_cleanup`` is reserved for an automatic path that does not
        exist yet: it never decides (ValueError) and the row is untouched."""
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            approval_id = (
                await service.create_approval(
                    run_id,
                    action={**WRITE_ENDPOINT, "reason": "r"},
                    decider="orchestrator",
                )
            ).item["id"]
            with pytest.raises(ValueError):
                await service.decide_approval(
                    approval_id, decision="approved", decided_by="self_cleanup"
                )
            listed = (await service.list_approvals(run_id)).item["approvals"]
            assert (
                listed[0]["status"],
                listed[0]["decider"],
                listed[0]["decided_by"],
            ) == ("pending", "orchestrator", None)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_create_approval_refuses_a_decider_that_cannot_decide(
        self, tmp_path, frozen_clock
    ):
        """Only :data:`ACTING_APPROVAL_DECIDERS` may be created: a pending
        request with ``self_cleanup`` (or a typo) would be decidable by nobody."""
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            outcomes = []
            for decider in ("self_cleanup", "nobody", ""):
                try:
                    await service.create_approval(
                        run_id,
                        action={**WRITE_ENDPOINT, "reason": "r"},
                        decider=decider,
                    )
                except ValueError:
                    outcomes.append("ValueError")
                else:
                    outcomes.append("created")
            listed = (await service.list_approvals(run_id)).item["approvals"]
            assert (outcomes, listed, (await service.get_run(run_id)).item["status"]) == (
                ["ValueError", "ValueError", "ValueError"],
                [],
                "running",
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_not_pending_answers_before_the_decider_check(
        self, tmp_path, frozen_clock
    ):
        """A request the orchestrator already decided answers ``Approval is
        not pending`` to a person — never "The orchestrator is deciding"."""
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            approval_id = (
                await service.create_approval(
                    run_id,
                    action={**WRITE_ENDPOINT, "reason": "r"},
                    decider="orchestrator",
                )
            ).item["id"]
            await service.decide_approval(
                approval_id, decision="approved", decided_by="orchestrator"
            )
            with pytest.raises(HuntApprovalConflict) as exc_info:
                await service.decide_approval(
                    approval_id, decision="approved", decided_by="person"
                )
            assert str(exc_info.value) == "Approval is not pending"
            # The mirror: an orchestrator asking about a request a person
            # already decided also reads "not pending", not "waiting for a person".
            other_run_id = (await service.create_run()).item["id"]
            other_id = (
                await service.create_approval(
                    other_run_id, action={**WRITE_ENDPOINT, "reason": "r"}
                )
            ).item["id"]
            await service.decide_approval(
                other_id, decision="rejected", decided_by="person"
            )
            with pytest.raises(HuntApprovalConflict) as exc_info:
                await service.decide_approval(
                    other_id, decision="approved", decided_by="orchestrator"
                )
            assert str(exc_info.value) == "Approval is not pending"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_hand_over_between_read_and_update_cannot_be_decided_by_the_orchestrator(
        self, tmp_path, frozen_clock, monkeypatch
    ):
        """A hand-over commits between ``decide_approval``'s SELECT and its
        conditional UPDATE: the in-memory decider check passed on
        ``orchestrator``, yet the UPDATE's ``WHERE decider = 'orchestrator'``
        must reject it — the decision never lands and the request stays a
        person's. A second connection commits the hand-over just before the
        first ``UPDATE hunt_approvals`` runs."""
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            approval_id = (
                await service.create_approval(
                    run_id,
                    action={**WRITE_ENDPOINT, "reason": "r"},
                    decider="orchestrator",
                )
            ).item["id"]
            other_engine = create_async_engine(
                f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}"
            )
            other_factory = async_sessionmaker(other_engine, expire_on_commit=False)
            original_execute = AsyncSession.execute
            fired = {"done": False}

            async def racing_execute(
                self: AsyncSession, statement: Any, *args: Any, **kwargs: Any
            ) -> Any:
                # The hand-over commits right before ``decide_approval``'s
                # conditional UPDATE: the service's SELECT already saw
                # ``orchestrator``. Only the first UPDATE hunt_approvals fires
                # it, once.
                if (
                    not fired["done"]
                    and getattr(statement, "is_update", False)
                    and "hunt_approvals" in str(statement)
                ):
                    # `statement` is an `Update` over HuntApprovalORM; the
                    # string check narrows to THIS table (the service only
                    # issues one UPDATE there on this path).
                    fired["done"] = True
                    async with other_factory() as other:
                        await original_execute(
                            other,
                            update(HuntApprovalORM)
                            .where(HuntApprovalORM.id == approval_id)
                            .values(
                                decider="person",
                                decider_reason="handed over mid-read",
                            ),
                        )
                        await other.commit()
                return await original_execute(self, statement, *args, **kwargs)

            monkeypatch.setattr(AsyncSession, "execute", racing_execute)
            with pytest.raises(HuntApprovalConflict) as exc_info:
                await service.decide_approval(
                    approval_id, decision="approved", decided_by="orchestrator"
                )
            await other_engine.dispose()
            assert (fired["done"], str(exc_info.value)) == (True, "Approval is not pending")
            listed = (await service.list_approvals(run_id)).item["approvals"]
            assert (
                listed[0]["status"],
                listed[0]["decider"],
                listed[0]["decider_reason"],
                listed[0]["decided_by"],
            ) == ("pending", "person", "handed over mid-read", None)
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_old_hunt_db_without_decider_columns_reads_person(
        self, tmp_path, frozen_clock
    ):
        """A pre-existing ``hunt_approvals`` without ``decider`` /
        ``decider_reason`` and with an old ``decided_by`` (``"tester"``): the
        additive migration adds the columns, the old rows read as a person's
        and the old decider normalises to ``person``."""
        engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'old.db').as_posix()}")
        try:
            async with engine.begin() as conn:
                await conn.execute(
                    text(
                        """
                        CREATE TABLE hunt_runs (
                            id VARCHAR(36) NOT NULL,
                            status VARCHAR(20) NOT NULL DEFAULT 'running',
                            started_at VARCHAR(40) NOT NULL DEFAULT '',
                            ended_at VARCHAR(40),
                            model_policy TEXT NOT NULL DEFAULT '{}',
                            PRIMARY KEY (id)
                        )
                        """
                    )
                )
                await conn.execute(
                    text(
                        """
                        CREATE TABLE hunt_approvals (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            run_id VARCHAR(36) NOT NULL DEFAULT '',
                            action TEXT NOT NULL DEFAULT '{}',
                            status VARCHAR(20) NOT NULL DEFAULT 'pending',
                            requested_at VARCHAR(40) NOT NULL DEFAULT '',
                            decided_at VARCHAR(40),
                            decided_by VARCHAR(10),
                            decision_reason TEXT
                        )
                        """
                    )
                )
                await conn.execute(
                    text(
                        "INSERT INTO hunt_runs (id, status, started_at, ended_at) VALUES "
                        "('old-run', 'completed', '2026-01-01T00:00:00+00:00', "
                        "'2026-01-01T00:01:00+00:00')"
                    )
                )
                await conn.execute(
                    text(
                        "INSERT INTO hunt_approvals "
                        "(run_id, action, status, requested_at, decided_at, decided_by, "
                        "decision_reason) VALUES ('old-run', '{}', 'approved', "
                        "'2026-01-01T00:00:10+00:00', '2026-01-01T00:00:20+00:00', "
                        "'tester', 'ok')"
                    )
                )
            await HuntStorage(engine).create_table()
            async with engine.connect() as conn:
                columns = {
                    row[1]
                    for row in (
                        await conn.execute(text("PRAGMA table_info(hunt_approvals)"))
                    ).fetchall()
                }
            assert {"decider", "decider_reason", "decided_by"} <= columns
            service = HuntService(engine)
            assert (await service.list_approvals("old-run")).item == {
                "approvals": [
                    {
                        "id": 1,
                        "run_id": "old-run",
                        "action": {},
                        "status": "approved",
                        "requested_at": "2026-01-01T00:00:10+00:00",
                        "decided_at": "2026-01-01T00:00:20+00:00",
                        "decider": "person",
                        "decider_reason": None,
                        "decider_label": "Person",
                        "decided_by": "person",
                        "decided_by_label": "Person",
                        "decision_reason": "ok",
                    }
                ]
            }
        finally:
            await engine.dispose()

    def test_can_decide_approval_only_for_a_pending_persons_request(self):
        base = {"id": 1, "status": "pending", "decider": "person"}
        assert (
            can_decide_approval(base, is_person=True),
            can_decide_approval(base, is_person=False),
            can_decide_approval({**base, "decider": "orchestrator"}, is_person=True),
            can_decide_approval({**base, "decider": "self_cleanup"}, is_person=True),
            can_decide_approval({**base, "decider": "tester"}, is_person=True),
            can_decide_approval({**base, "status": "approved"}, is_person=True),
        ) == (True, False, False, False, True, False)


# ── Lazy abandonment sweep (D3.1) ────────────────────────────────────────────


class TestLazyAbandonmentSweep:
    @pytest.mark.asyncio
    async def test_stale_running_run_is_abandoned_on_next_contact(self, tmp_path):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            await _backdate_started_at(engine, run_id, ANCIENT_ISO)
            change = await service.get_run(run_id)
            assert (change.item["status"], change.item["ended_at"] is not None) == (
                "abandoned",
                True,
            )
            assert [e["event_type"] for e in change.events] == ["run_abandoned"]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_recently_active_running_run_is_left_alone(self, tmp_path):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            await _backdate_started_at(engine, run_id, _recent_iso(5))
            change = await service.get_run(run_id)
            assert (change.item["status"], change.events) == ("running", ())
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_swept_run_records_the_inactive_end_reason(self, tmp_path):
        """The sweep ends the run as ``abandoned`` AND writes ``inactive`` in
        the same transaction."""
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            await _backdate_started_at(engine, run_id, ANCIENT_ISO)
            change = await service.get_run(run_id)
            assert (change.item["status"], change.item["end_reason"]) == (
                "abandoned",
                "inactive",
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_active_run_has_no_end_reason(self, tmp_path):
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            await _backdate_started_at(engine, run_id, _recent_iso(5))
            change = await service.get_run(run_id)
            assert change.item["status"] == "running"
            assert change.item["end_reason"] is None
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_awaiting_approval_is_never_swept_however_stale(self, tmp_path):
        """D3.1: 'Solo running se abandona' — a pending decision waits forever."""
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            await service.create_approval(run_id, action={**WRITE_ENDPOINT, "reason": "r"})
            await _backdate_started_at(engine, run_id, ANCIENT_ISO)
            change = await service.get_run(run_id)
            assert change.item["status"] == "awaiting_approval"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_deciding_resets_the_activity_clock(self, tmp_path):
        """D3.1: 'Al decidir, el reloj se reinicia' — a decision just now keeps
        an ancient-``started_at`` run alive even back in ``running``."""
        service, engine = await _make_service(tmp_path)
        try:
            run_id = (await service.create_run()).item["id"]
            approval_id = (
                await service.create_approval(
                    run_id, action={**WRITE_ENDPOINT, "reason": "r"}
                )
            ).item["id"]
            await _backdate_started_at(engine, run_id, ANCIENT_ISO)
            await service.decide_approval(approval_id, decision="approved", decided_by="full")
            change = await service.get_run(run_id)
            assert change.item["status"] == "running"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_other_stale_runs_of_the_session_are_swept_as_a_side_effect(
        self, tmp_path
    ):
        service, engine = await _make_service(tmp_path)
        try:
            stale_id = (await service.create_run()).item["id"]
            fresh_id = (await service.create_run()).item["id"]
            await _backdate_started_at(engine, stale_id, ANCIENT_ISO)
            # Contact through an unrelated run: the sweep still runs session-wide.
            change = await service.get_run(fresh_id)
            assert [e["event_type"] for e in change.events] == ["run_abandoned"]
            assert (await service.get_run(stale_id)).item["status"] == "abandoned"
        finally:
            await engine.dispose()


# ── D12 lifecycle hooks, integration level (task 1.7) ───────────────────────


@pytest.fixture(autouse=True)
def _clean_hook_registry():
    assert hooks.registered_names() == ()
    yield
    for name in hooks.registered_names():
        hooks.unregister_run_hooks(name)


class TestHooksIntegration:
    @pytest.mark.asyncio
    async def test_can_abandon_veto_blocks_the_sweep(self, tmp_path):
        service, engine = await _make_service(tmp_path)
        try:
            hooks.register_run_hooks("pwnagent", can_abandon=lambda run_id: False)
            run_id = (await service.create_run()).item["id"]
            await _backdate_started_at(engine, run_id, ANCIENT_ISO)
            change = await service.get_run(run_id)
            assert (change.item["status"], change.item["ended_at"], change.events) == (
                "running",
                None,
                (),
            )
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_on_close_hook_effects_land_in_the_same_transaction(self, tmp_path):
        service, engine = await _make_service(tmp_path)
        try:
            async with engine.begin() as conn:
                await conn.execute(text("CREATE TABLE consumer_marks (run_id TEXT)"))

            async def _on_close(session, run_id, status) -> None:
                await session.execute(
                    text("INSERT INTO consumer_marks (run_id) VALUES (:run_id)"),
                    {"run_id": run_id},
                )

            hooks.register_run_hooks("pwnagent", on_close=_on_close)
            run_id = (await service.create_run()).item["id"]
            await service.close_run(run_id, status="completed")

            async with engine.connect() as conn:
                marks = [
                    row[0]
                    for row in (
                        await conn.execute(text("SELECT run_id FROM consumer_marks"))
                    ).fetchall()
                ]
            assert marks == [run_id]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_on_close_hook_raising_reverts_the_close(self, tmp_path):
        service, engine = await _make_service(tmp_path)
        try:
            def _broken(session, run_id, status) -> None:
                raise RuntimeError("consumer exploded")

            hooks.register_run_hooks("pwnagent", on_close=_broken)
            run_id = (await service.create_run()).item["id"]
            with pytest.raises(RuntimeError, match="consumer exploded"):
                await service.close_run(run_id, status="completed")

            reread = await service.get_run(run_id)
            assert (reread.item["status"], reread.item["ended_at"]) == ("running", None)
            events = await service.list_events(run_id=run_id)
            assert events.item["events"] == []  # run_closed never committed either
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_on_abandon_hook_runs_alongside_the_abandonment(self, tmp_path):
        service, engine = await _make_service(tmp_path)
        try:
            async with engine.begin() as conn:
                await conn.execute(text("CREATE TABLE consumer_marks (run_id TEXT)"))

            async def _on_abandon(session, run_id) -> None:
                await session.execute(
                    text("INSERT INTO consumer_marks (run_id) VALUES (:run_id)"),
                    {"run_id": run_id},
                )

            hooks.register_run_hooks("pwnagent", on_abandon=_on_abandon)
            run_id = (await service.create_run()).item["id"]
            await _backdate_started_at(engine, run_id, ANCIENT_ISO)
            await service.get_run(run_id)

            async with engine.connect() as conn:
                marks = [
                    row[0]
                    for row in (
                        await conn.execute(text("SELECT run_id FROM consumer_marks"))
                    ).fetchall()
                ]
            assert marks == [run_id]
            assert (await service.get_run(run_id)).item["status"] == "abandoned"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_on_abandon_hook_raising_reverts_and_retries_next_contact(self, tmp_path):
        service, engine = await _make_service(tmp_path)
        try:
            attempts: list[str] = []

            def _flaky(session, run_id) -> None:
                attempts.append(run_id)
                if len(attempts) == 1:
                    raise RuntimeError("first contact fails")

            hooks.register_run_hooks("pwnagent", on_abandon=_flaky)
            run_id = (await service.create_run()).item["id"]
            await _backdate_started_at(engine, run_id, ANCIENT_ISO)

            first = await service.get_run(run_id)
            assert (first.item["status"], first.events) == ("running", ())

            second = await service.get_run(run_id)
            assert second.item["status"] == "abandoned"
            assert attempts == [run_id, run_id]
        finally:
            await engine.dispose()
