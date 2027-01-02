"""Contract tests for :mod:`pwnproxy.services.pwnagent.session_history`.

The module folds what the earlier runs of a session left behind, per
investigation line: a confirmed finding (any date), a false-positive triage,
an exhausted line of ONE run, or a partial line. The line vocabulary is
:mod:`pwnproxy.services.pwnagent.task_lines` (not redefined here).
"""

from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.session_history import (
    PastLine,
    find_past,
    host_shape,
    load_past_lines,
    past_lines,
)
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.pwnagent.task_lines import line_of

_HOST = "api.example.com"
_ROUTE = "/api/BasketItems/{id}"


def _task(
    *,
    title: str = "IDOR on /api/BasketItems/5 of another user",
    request: str = "GET /api/BasketItems/5",
    host: str = _HOST,
    status: str = "done",
    task_id: str = "t1",
    role: str = "api-audit",
    created_at: str = "2026-01-01T00:00:00+00:00",
    closed_at: str = "2026-01-01T00:01:00+00:00",
    criteria_result: list | None = None,
    result: str | None = None,
    report_id: int | None = None,
    candidate_id: int | None = None,
) -> dict:
    task: dict = {
        "id": task_id,
        "title": title,
        "request": request,
        "host": host,
        "role": role,
        "status": status,
        "created_at": created_at,
        "closed_at": closed_at,
        "kind": "work",
        "result": result,
        "report_id": report_id,
        "candidate_id": candidate_id,
    }
    if criteria_result is not None:
        task["criteria_result"] = criteria_result
    return task


def _finding(
    *,
    finding_id: int | None = 7,
    scanner: str = "pwnagent",
    method: str = "GET",
    url: str = f"http://{_HOST}/api/BasketItems/5",
    technique: str = "Cross-tenant object read (BOLA)",
    confidence: str = "confirmed",
    triage_verdict: str | None = None,
    timestamp: str = "2026-01-01T00:05:00+00:00",
) -> dict:
    return {
        "id": finding_id,
        "scanner": scanner,
        "method": method,
        "url": url,
        "severity": "high",
        "confidence": confidence,
        "triage_verdict": triage_verdict,
        "technique": technique,
        "timestamp": timestamp,
        "last_seen": timestamp,
    }


def _run(run_id: str, tasks: list[dict], **extra) -> dict:
    return {
        "run_id": run_id,
        "tasks": tasks,
        "candidates": [],
        "reopened_lines": None,
        **extra,
    }


_KEY = ("GET", _HOST, _ROUTE, "access_control")


# ── host shape ───────────────────────────────────────────────────────────────


class TestHostShape:
    def test_long_hex_machine_name_collapses_to_id(self):
        assert host_shape("estate-a1b14433eeefd5f8705b.ctfbox.net") == (
            "estate-{id}.ctfbox.net"
        )

    def test_plain_host_is_unchanged(self):
        assert host_shape("api.example.com") == "api.example.com"

    def test_hex_run_without_a_digit_is_kept(self):
        # 12+ hex chars with no digit (a word) is not a machine id.
        assert host_shape("estate-deadbeefdeadbeef.ctfbox.net") == (
            "estate-deadbeefdeadbeef.ctfbox.net"
        )

    def test_hex_run_inside_a_longer_word_is_kept(self):
        """Only whole ``.-``-delimited labels collapse, never a chunk of a word."""
        assert host_shape("xyzabcdef123456.example.com") == "xyzabcdef123456.example.com"


# ── past lines from findings ─────────────────────────────────────────────────


class TestConfirmedByFinding:
    def test_confirmed_by_a_finding_of_another_run(self):
        """A confirmed finding stored before these runs still confirms the line."""
        lines = past_lines(
            [_run("run-a", [_task(task_id="t1")])],
            [_finding(finding_id=42)],
        )
        assert [(line.key, line.state, line.finding_id) for line in lines] == [
            (
                ("GET", _HOST, _ROUTE, "access_control"),
                "confirmed",
                42,
            )
        ]

    def test_pwnagent_finding_matches_its_class_through_technique(self):
        """``scanner='pwnagent'`` names no class: it comes from ``technique``."""
        finding = _finding(scanner="pwnagent", technique="Cross-tenant object read (BOLA)")
        lines = past_lines([], [finding])
        assert [(line.key, line.state) for line in lines] == [
            (("GET", _HOST, _ROUTE, "access_control"), "confirmed")
        ]
        assert find_past(lines, _KEY, same_app=False).state == "confirmed"

    def test_confirmed_finding_with_no_task_still_makes_its_line(self):
        lines = past_lines([], [_finding(finding_id=9)])
        assert lines == [
            PastLine(
                key=_KEY,
                state="confirmed",
                run_id=None,
                task_ids=(),
                finding_id=9,
                stamp="2026-01-01T00:05:00+00:00",
                has_report=False,
            )
        ]


class TestFalsePositiveAndExhaustion:
    def test_false_positive_when_nothing_confirmed_the_line(self):
        lines = past_lines(
            [_run("run-a", [_task(task_id="t1")])],
            [_finding(finding_id=3, confidence="tentative", triage_verdict="false_positive")],
        )
        assert [(line.key, line.state, line.finding_id) for line in lines] == [
            (_KEY, "false_positive", 3)
        ]

    def test_exhausted_with_three_finished_tasks(self):
        tasks = [
            _task(task_id=f"t{i}", host=_HOST, closed_at=f"2026-01-01T00:0{i}:00+00:00")
            for i in (1, 2, 3)
        ]
        lines = past_lines([_run("run-a", tasks)], [])
        assert [(line.key, line.state, line.task_ids) for line in lines] == [
            (_KEY, "exhausted", ("t1", "t2", "t3"))
        ]

    def test_same_three_with_one_unknown_are_partial(self):
        tasks = [
            _task(task_id=f"t{i}", closed_at=f"2026-01-01T00:0{i}:00+00:00")
            for i in (1, 2, 3)
        ]
        tasks[1] = _task(
            task_id="t2",
            closed_at="2026-01-01T00:02:00+00:00",
            criteria_result=[{"id": "c1", "met": "unknown", "evidence": ""}],
        )
        lines = past_lines([_run("run-a", tasks)], [])
        assert [(line.key, line.state) for line in lines] == [(_KEY, "partial")]

    def test_exhaustion_does_not_add_up_across_runs(self):
        """2 tasks in one run and 1 in another is not 3 of one run."""
        first = [
            _task(task_id="t1", closed_at="2026-01-01T00:01:00+00:00"),
            _task(task_id="t2", closed_at="2026-01-01T00:02:00+00:00"),
        ]
        second = [_task(task_id="t3", closed_at="2026-01-02T00:01:00+00:00")]
        lines = past_lines([_run("run-a", first), _run("run-b", second)], [])
        assert [(line.key, line.state) for line in lines] == [(_KEY, "partial")]

    def test_three_attempts_plus_the_free_validation_are_still_exhausted(self):
        """``line_states`` excludes the free validation: it must not make 4."""
        tasks = [
            _task(task_id=f"t{i}", closed_at=f"2026-01-01T00:0{i}:00+00:00")
            for i in (1, 2, 3)
        ]
        tasks.append(
            _task(
                task_id="v1",
                role="exploit-validator",
                closed_at="2026-01-01T00:09:00+00:00",
            )
        )
        lines = past_lines([_run("run-a", tasks)], [])
        assert [(line.key, line.state, line.task_ids) for line in lines] == [
            (_KEY, "exhausted", ("t1", "t2", "t3"))
        ]

    def test_a_partial_result_does_not_exhaust_the_line(self):
        tasks = [
            _task(task_id="t1", closed_at="2026-01-01T00:01:00+00:00"),
            _task(task_id="t2", closed_at="2026-01-01T00:02:00+00:00"),
            _task(task_id="t3", closed_at="2026-01-01T00:03:00+00:00", result="partial"),
        ]
        lines = past_lines([_run("run-a", tasks)], [])
        assert [(line.key, line.state) for line in lines] == [(_KEY, "partial")]

    def test_reopened_line_with_one_task_after_the_reopen_is_partial(self):
        """The 3 exhaustion tasks were reopened; only the new one counts."""
        tasks = [
            _task(task_id=f"t{i}", closed_at=f"2026-01-01T00:0{i}:00+00:00")
            for i in (1, 2, 3)
        ]
        tasks.append(
            _task(
                task_id="t4",
                created_at="2026-01-01T00:10:00+00:00",
                closed_at="2026-01-01T00:11:00+00:00",
            )
        )
        reopened = {_KEY: "2026-01-01T00:05:00+00:00"}
        lines = past_lines([_run("run-a", tasks, reopened_lines=reopened)], [])
        assert [(line.key, line.state, line.task_ids) for line in lines] == [
            (_KEY, "partial", ("t1", "t2", "t3", "t4"))
        ]

    def test_has_report_survives_a_confirmed_finding(self):
        """A saved report of the run is kept when a finding confirms the line."""
        tasks = [
            _task(task_id="t1"),
            _task(task_id="t2", role="pentest-report", report_id=5),
        ]
        lines = past_lines([_run("run-a", tasks)], [_finding(finding_id=8)])
        assert [(line.key, line.state, line.has_report) for line in lines] == [
            (_KEY, "confirmed", True)
        ]

    def test_a_report_task_without_a_saved_report_does_not_count(self):
        tasks = [_task(task_id="t2", role="pentest-report", report_id=None)]
        lines = past_lines([_run("run-a", tasks)], [])
        assert [(line.key, line.state, line.has_report) for line in lines] == [
            (_KEY, "partial", False)
        ]

    def test_three_candidate_done_tasks_with_a_live_candidate_are_partial(self):
        """A ``done`` task closed with ``result="candidate"`` and a live
        ``candidate_id`` is evidence: it resets the unproductive counter, so
        three of them leave the line ``partial``, never ``exhausted``."""
        tasks = [
            _task(
                task_id=f"t{i}",
                closed_at=f"2026-01-01T00:0{i}:00+00:00",
                result="candidate",
                candidate_id=4,
            )
            for i in (1, 2, 3)
        ]
        candidate = {"id": 4, "status": "testing"}
        lines = past_lines([_run("run-a", tasks, candidates=[candidate])], [])
        assert [(line.key, line.state) for line in lines] == [(_KEY, "partial")]


class TestAbandonedRun:
    def test_abandoned_run_three_discarded_tasks_stay_partial(self):
        """A close/abandon hook discards open tasks with a system summary."""
        tasks = [
            _task(
                task_id=f"t{i}",
                status="discarded",
                created_at=f"2026-01-01T00:0{i}:00+00:00",
                closed_at=f"2026-01-01T00:0{i}:30+00:00",
            )
            for i in (1, 2, 3)
        ]
        lines = past_lines([_run("run-a", tasks)], [])
        assert [(line.key, line.state) for line in lines] == [(_KEY, "partial")]


# ── lookup ───────────────────────────────────────────────────────────────────


class TestFindPast:
    def test_same_app_matches_both_ctfbox_hosts_and_off_matches_only_one(self):
        line = PastLine(
            key=("GET", "estate-a1b14433eeefd5f8705b.ctfbox.net", "/x", "access_control"),
            state="confirmed",
            run_id="run-a",
            task_ids=("t1",),
            finding_id=1,
            stamp="2026-01-01T00:05:00+00:00",
            has_report=False,
        )
        other = ("GET", "estate-b2c25544ff00e6f98160b.ctfbox.net", "/x", "access_control")
        found = find_past([line], other, same_app=True)
        assert (found is not None, found.state if found else None) == (True, "confirmed")
        assert find_past([line], other, same_app=False) is None

    def test_confirmed_beats_a_newer_partial(self):
        lines = [
            PastLine(
                key=_KEY,
                state="partial",
                run_id="run-b",
                task_ids=("t9",),
                finding_id=None,
                stamp="2026-02-01T00:00:00+00:00",
                has_report=False,
            ),
            PastLine(
                key=_KEY,
                state="confirmed",
                run_id="run-a",
                task_ids=(),
                finding_id=5,
                stamp="2026-01-01T00:00:00+00:00",
                has_report=False,
            ),
        ]
        assert find_past(lines, _KEY, same_app=False).state == "confirmed"

    def test_same_app_has_report_from_any_match_not_only_the_winner(self):
        """Two hosts of one app are two lines: the confirmed winner has no
        report, the partial one does. ``has_report`` is true anyway."""
        winner = PastLine(
            key=("GET", "estate-a1b14433eeefd5f8705b.ctfbox.net", "/x", "access_control"),
            state="confirmed",
            run_id="run-a",
            task_ids=(),
            finding_id=1,
            stamp="2026-01-01T00:05:00+00:00",
            has_report=False,
        )
        sibling = PastLine(
            key=("GET", "estate-b2c25544ff00e6f98160b.ctfbox.net", "/x", "access_control"),
            state="partial",
            run_id="run-b",
            task_ids=("t9",),
            finding_id=None,
            stamp="2026-01-02T00:00:00+00:00",
            has_report=True,
        )
        found = find_past(
            [winner, sibling],
            ("GET", "estate-c3d36655aa11f770926c.ctfbox.net", "/x", "access_control"),
            same_app=True,
        )
        assert (found.state, found.has_report) == ("confirmed", True)


# ── async reader ─────────────────────────────────────────────────────────────


class TestLoadPastLines:
    @pytest.mark.asyncio
    async def test_reads_previous_pwnagent_runs_and_skips_the_current_one(self, tmp_path):
        from pwnproxy.services.hunt.contracts import HuntRunOrigin
        from pwnproxy.services.pwnagent.service import PwnAgentService

        engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}"
        )
        try:
            await HuntStorage(engine).create_table()
            await PwnAgentStorage(engine).create_table()
            hunt = HuntService(engine)
            service = PwnAgentService(engine)

            previous = await hunt.create_run(origin=HuntRunOrigin.PWNAGENT)
            previous_id = previous.item["id"]
            await service.create_task(
                previous_id,
                title="IDOR on /api/BasketItems/5 of another user",
                role="api-audit",
                host=_HOST,
                request="GET /api/BasketItems/5",
                created_by="agent:orchestrator",
            )
            await hunt.close_run(previous_id, status="completed")
            current = await hunt.create_run(origin=HuntRunOrigin.PWNAGENT)
            current_id = current.item["id"]
            await service.create_task(
                current_id,
                title="SQLi on /api/orders/1",
                role="api-audit",
                host="orders.example.com",
                request="GET /api/orders/1",
                created_by="agent:orchestrator",
            )

            async def _findings(_limit: int) -> list[dict]:
                return []

            lines = await load_past_lines(
                hunt=hunt,
                pwnagent=service,
                finding_reader=_findings,
                current_run_id=current_id,
            )
            assert [(line.key, line.state, line.run_id) for line in lines] == [
                (_KEY, "partial", previous_id)
            ]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_real_finding_storage_confirms_through_technique(self, tmp_path):
        """The real ``evidence_rows`` carries ``technique``: a pwnagent finding
        (``scanner = "pwnagent"``) still names its class and confirms the line."""
        from pwnproxy.services.hunt.contracts import HuntRunOrigin
        from pwnproxy.services.pwnagent.service import PwnAgentService
        from pwnproxy.shared.findings.storage import FindingStorage

        hunt_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}"
        )
        scanner_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'scanner.db').as_posix()}"
        )
        try:
            await HuntStorage(hunt_engine).create_table()
            await PwnAgentStorage(hunt_engine).create_table()
            hunt = HuntService(hunt_engine)
            service = PwnAgentService(hunt_engine)
            findings = FindingStorage(scanner_engine)
            await findings.create_table()
            await findings.save_or_merge(
                _finding_schema(
                    scanner="pwnagent",
                    technique="Cross-tenant object read (BOLA)",
                    confidence="confirmed",
                    url=f"http://{_HOST}/api/BasketItems/5",
                )
            )

            current = await hunt.create_run(origin=HuntRunOrigin.PWNAGENT)
            current_id = current.item["id"]

            lines = await load_past_lines(
                hunt=hunt,
                pwnagent=service,
                finding_reader=findings.evidence_rows,
                current_run_id=current_id,
            )
            assert [(line.key, line.state, line.has_report) for line in lines] == [
                (_KEY, "confirmed", False)
            ]
        finally:
            await hunt_engine.dispose()
            await scanner_engine.dispose()

    @pytest.mark.asyncio
    async def test_real_confirmed_candidate_of_an_earlier_run_confirms(self, tmp_path):
        """``hunt.list_candidates`` carries the endpoints a confirmed candidate
        names: the run that proposes one confirms the line."""
        from pwnproxy.services.hunt.contracts import HuntRunOrigin
        from pwnproxy.services.pwnagent.service import PwnAgentService

        async def _flow_exists(_flow_id: int) -> bool:
            return True

        async def _cvss_is_set(_finding_id: str) -> bool:
            return True

        engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}"
        )
        try:
            await HuntStorage(engine).create_table()
            await PwnAgentStorage(engine).create_table()
            hunt = HuntService(
                engine,
                flow_exists=_flow_exists,
                finding_cvss_is_set=_cvss_is_set,
            )
            service = PwnAgentService(engine)

            previous = await hunt.create_run(origin=HuntRunOrigin.PWNAGENT)
            previous_id = previous.item["id"]
            created = await hunt.create_candidate(
                previous_id,
                write_endpoint={"method": "GET", "host": _HOST, "route_template": _ROUTE},
                read_endpoint={"method": "GET", "host": _HOST, "route_template": _ROUTE},
                hypothesis="cross-tenant object read (BOLA)",
                evidence_flow_ids=[1],
                shared_key="k",
            )
            candidate_id = int(created.item["id"])
            await hunt.triage_candidate(previous_id, candidate_id, verdict="will_pay", note="pays")
            await hunt.update_candidate(previous_id, candidate_id, status="testing")
            await hunt.update_candidate(
                previous_id,
                candidate_id,
                status="confirmed",
                outcome_finding_id="F-1",
            )
            await hunt.close_run(previous_id, status="completed")
            current = await hunt.create_run(origin=HuntRunOrigin.PWNAGENT)
            current_id = current.item["id"]

            async def _findings(_limit: int) -> list[dict]:
                return []

            lines = await load_past_lines(
                hunt=hunt,
                pwnagent=service,
                finding_reader=_findings,
                current_run_id=current_id,
            )
            assert [(line.key, line.state, line.run_id) for line in lines] == [
                (_KEY, "confirmed", previous_id)
            ]
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_confirmation_of_the_current_run_is_not_history(self, tmp_path):
        """A finding confirmed at/after ``started_at`` of the current run is
        dropped; a ``false_positive`` triage is kept whatever its date."""
        from pwnproxy.services.hunt.contracts import HuntRunOrigin
        from pwnproxy.services.pwnagent.service import PwnAgentService

        engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}"
        )
        try:
            await HuntStorage(engine).create_table()
            await PwnAgentStorage(engine).create_table()
            hunt = HuntService(engine)
            service = PwnAgentService(engine)

            current = await hunt.create_run(origin=HuntRunOrigin.PWNAGENT)
            current_id = current.item["id"]
            started = current.item["started_at"]

            async def _findings(_limit: int) -> list[dict]:
                return [
                    _finding(
                        finding_id=1,
                        timestamp=started,
                        confidence="confirmed",
                        technique="Cross-tenant object read (BOLA)",
                    ),
                    _finding(
                        finding_id=2,
                        timestamp="2020-01-01T00:00:00+00:00",
                        confidence="tentative",
                        triage_verdict="false_positive",
                        technique="SQL injection",
                        url=f"http://{_HOST}/api/orders/1",
                    ),
                ]

            lines = await load_past_lines(
                hunt=hunt,
                pwnagent=service,
                finding_reader=_findings,
                current_run_id=current_id,
            )
            assert [(line.key, line.state, line.finding_id) for line in lines] == [
                (
                    ("GET", _HOST, "/api/orders/{id}", "injection"),
                    "false_positive",
                    2,
                )
            ]
        finally:
            await engine.dispose()


    @pytest.mark.asyncio
    async def test_a_real_stored_reopen_keeps_the_line_partial(self, tmp_path):
        """A previous run exhausted the line, reopened it once, and a single
        done task followed. ``load_past_lines`` reads the stored
        ``hunt_line_reopens`` row and counts only the task after the reopen:
        the line is ``partial``. Without that row the same three tasks would
        read as ``exhausted``."""
        from sqlalchemy import delete

        from pwnproxy.services.hunt.contracts import HuntRunOrigin
        from pwnproxy.services.pwnagent.service import PwnAgentService
        from pwnproxy.services.pwnagent.storage import HuntLineReopenORM
        from pwnproxy.services.pwnagent.task_lines import line_key_digest

        engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}"
        )
        try:
            await HuntStorage(engine).create_table()
            await PwnAgentStorage(engine).create_table()
            hunt = HuntService(engine)
            service = PwnAgentService(engine)

            previous = await hunt.create_run(origin=HuntRunOrigin.PWNAGENT)
            previous_id = previous.item["id"]
            created: list[dict] = []
            for i in (1, 2, 3):
                created.append(
                    (
                        await service.create_task(
                            previous_id,
                            title=f"IDOR on /api/BasketItems/{i}",
                            role="api-audit",
                            host=_HOST,
                            request=f"GET /api/BasketItems/{i}",
                            created_by="agent:orchestrator",
                        )
                    ).item
                )
            for task in created:
                await service.patch_task(task["id"], status="in_progress")
                await service.patch_task(task["id"], status="done", summary="no luck")
            lines = await load_past_lines(
                hunt=hunt,
                pwnagent=service,
                finding_reader=_no_findings,
                current_run_id=None,
            )
            assert [(line.key, line.state) for line in lines] == [(_KEY, "exhausted")]

            # A real reopen: the create_task that uses it also opens the next
            # task of the line, so the row and the task are one transaction.
            reopened_task = (
                await service.create_task(
                    previous_id,
                    title="IDOR on /api/BasketItems/4",
                    role="api-audit",
                    host=_HOST,
                    request="GET /api/BasketItems/4",
                    created_by="agent:orchestrator",
                    reopen_line_key=line_key_digest(_KEY),
                    reopen_evidence_task_ids=[created[0]["id"]],
                )
            ).item
            await service.patch_task(reopened_task["id"], status="in_progress")
            await service.patch_task(reopened_task["id"], status="done", summary="no luck")
            await hunt.close_run(previous_id, status="completed")
            current = await hunt.create_run(origin=HuntRunOrigin.PWNAGENT)
            current_id = current.item["id"]

            lines = await load_past_lines(
                hunt=hunt,
                pwnagent=service,
                finding_reader=_no_findings,
                current_run_id=current_id,
            )
            assert [(line.key, line.state, line.run_id) for line in lines] == [
                (_KEY, "partial", previous_id)
            ]

            # The same rows with the reopen row gone would read exhausted.
            async with engine.begin() as conn:
                await conn.execute(
                    delete(HuntLineReopenORM).where(
                        HuntLineReopenORM.run_id == previous_id
                    )
                )
            lines_without = await load_past_lines(
                hunt=hunt,
                pwnagent=service,
                finding_reader=_no_findings,
                current_run_id=current_id,
            )
            assert [(line.key, line.state, line.run_id) for line in lines_without] == [
                (_KEY, "exhausted", previous_id)
            ]
        finally:
            await engine.dispose()


async def _no_findings(_limit: int) -> list[dict]:
    return []


def _finding_schema(**overrides):
    """A :class:`~pwnproxy.shared.scan.finding.Finding` for a real save."""
    from pwnproxy.shared.scan.finding import Finding

    payload = {
        "scanner": "pwnagent",
        "url": f"http://{_HOST}/api/BasketItems/5",
        "method": "GET",
        "param_name": "",
        "param_location": "",
        "technique": "Cross-tenant object read (BOLA)",
        "severity": "high",
        "confidence": "confirmed",
        "payload": "",
        "evidence": "",
    }
    payload.update(overrides)
    return Finding(**payload)


# ── the line vocabulary is task_lines', not a copy ───────────────────────────


def test_line_key_comes_from_task_lines():
    task = _task()
    assert line_of(task) == _KEY
