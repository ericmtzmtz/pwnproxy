"""Run supervisor (``pwnproxy.services.pwnagent.supervisor``): the code decides.

Rules under test:

- ``classify_turn``: ``done`` / idle ``failed`` -> ``ok``; ``cancelled`` and
  the restart-recovery ``failed`` -> ``neutral``; a bad key/model ->
  ``definitive``; anything else (timeout, 429, 5xx, network, mixed chain) ->
  ``transient``;
- ``backoff_s``: 30 s, doubling, capped at 900 s;
- ``observe``: one idle turn per ``ok`` answer without progress, a fresh
  count after a person/kickoff trigger, retries reset by an ``ok`` turn, and
  idempotency by turn id;
- ``decide``: the seven rules in order, with their priority;
- ``only_person_left``: a person pending and nothing else;
- the persisted state: round trip, old database without the table, one row
  per run after two saves.

Every SQLite database is under ``tmp_path``; never ``~/.pwnproxy``. No
network, no LLM.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent import autonomy as autonomy_module
from pwnproxy.services.pwnagent.run_progress import ProgressMark
from pwnproxy.services.pwnagent.storage import PwnAgentStorage, pwnagent_supervisor
from pwnproxy.services.pwnagent.supervisor import (
    CLASS_DEFINITIVE,
    CLASS_NEUTRAL,
    CLASS_OK,
    CLASS_TRANSIENT,
    PAUSE_BY_ERROR,
    PAUSE_BY_LIMIT,
    REASON_CONFIGURATION_ERROR,
    REASON_IDLE_TURNS,
    REASON_INTERRUPTED,
    REASON_NEW_WORK,
    REASON_PROVIDER_ERROR,
    REASON_PROVIDER_FAILED,
    Decision,
    SupervisorState,
    backoff_s,
    classify_turn,
    decide,
    load_state,
    next_attempt_object,
    observe,
    only_person_left,
    reset_state,
    save_state,
)

NOW = datetime(2027, 1, 1, 12, 0, 0, tzinfo=UTC)


def _turn(turn_id: int = 1, state: str = "done", error: str | None = None, **extra):
    """A turn dict in the shape ``hunt_turns`` is published."""
    base = {
        "id": turn_id,
        "run_id": "r-1",
        "state": state,
        "error": error,
        "trigger": "task_result",
    }
    base.update(extra)
    return base


# ── classify_turn ────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "state,error,expected",
    [
        # done: the turn finished
        ("done", None, CLASS_OK),
        ("done", "", CLASS_OK),
        # failed, but the turn only ended with nothing applied -> idle turn
        ("failed", "all actions rejected", CLASS_OK),
        ("failed", "invalid orchestrator output", CLASS_OK),
        ("failed", "turn cost cap", CLASS_OK),
        ("failed", "run closed", CLASS_OK),
        # cancelled (pause, session switch, cancellation) -> neutral
        ("cancelled", None, CLASS_NEUTRAL),
        ("cancelled", "cancelled by person", CLASS_NEUTRAL),
        # failed by the restart recovery -> neutral
        ("failed", "interrupted by restart", CLASS_NEUTRAL),
        # a bad key or model -> definitive
        ("failed", "HTTP 401 from openai", CLASS_DEFINITIVE),
        ("failed", "HTTP 402 from deepseek", CLASS_DEFINITIVE),
        ("failed", "HTTP 403 from anthropic", CLASS_DEFINITIVE),
        ("failed", "HTTP 404 from openai: model not found", CLASS_DEFINITIVE),
        ("failed", "model not usable: No API key configured", CLASS_DEFINITIVE),
        ("failed", "Invalid model 'x#y#z': only one '#' effort suffix is allowed", CLASS_DEFINITIVE),
        ("failed", "Invalid reasoning effort 'max'; expected one of: none, low", CLASS_DEFINITIVE),
        ("failed", "Invalid model_ids 'x'; expected one of: prefixed, bare", CLASS_DEFINITIVE),
        # no provider / pinned provider not configured -> a configuration problem
        (
            "failed",
            "no LLM provider configured (set an api_key or install/run Ollama)",
            CLASS_DEFINITIVE,
        ),
        ("failed", "pinned provider 'openai' is not configured", CLASS_DEFINITIVE),
        (
            "failed",
            "HTTP 401 from openai; no LLM provider configured (set an api_key or install/run Ollama)",
            CLASS_DEFINITIVE,
        ),
        # transient: timeout, 429, 5xx, network, unknown
        ("failed", "provider 'openai' timed out", CLASS_TRANSIENT),
        ("failed", "turn timeout", CLASS_TRANSIENT),
        ("failed", "HTTP 429 from openai", CLASS_TRANSIENT),
        ("failed", "HTTP 500 from openai", CLASS_TRANSIENT),
        ("failed", "HTTP 503 from openai", CLASS_TRANSIENT),
        ("failed", "ConnectError: all connection attempts failed", CLASS_TRANSIENT),
        ("failed", "something nobody wrote before", CLASS_TRANSIENT),
        # a mixed chain: one transient failure makes the whole error transient
        ("failed", "HTTP 401 from openai; HTTP 429 from anthropic", CLASS_TRANSIENT),
        ("failed", "HTTP 500 from openai; HTTP 401 from anthropic", CLASS_TRANSIENT),
        # a chain where every failure is definite stays definitive
        ("failed", "HTTP 401 from openai; HTTP 403 from anthropic", CLASS_DEFINITIVE),
        # a rate-limited wrapper carries the provider's status inside it
        ("failed", "rate limited after 3 attempts (HTTP 429 from openai)", CLASS_TRANSIENT),
    ],
)
def test_classify_turn(state, error, expected):
    assert classify_turn(state, error) == expected


# ── backoff_s ────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "n,expected",
    [
        (0, 30),
        (1, 30),
        (2, 60),
        (3, 120),
        (6, 900),
        (100, 900),
    ],
)
def test_backoff_s(n, expected):
    assert backoff_s(n) == expected


# ── observe ──────────────────────────────────────────────────────────────────


class TestObserve:
    def test_ok_with_progress_resets_idle_and_retries(self):
        state = SupervisorState(run_id="r-1", evaluated_turn_id=1, idle_turns=4, retries=2)
        result = observe(
            state, turn=_turn(turn_id=2, state="done"), progressed=True, now=NOW
        )
        assert result == SupervisorState(
            run_id="r-1",
            evaluated_turn_id=2,
            idle_turns=0,
            retries=0,
            next_kind="continue",
            next_at=(NOW + timedelta(seconds=30)).isoformat(),
            next_reason=REASON_NEW_WORK,
            waiting=False,
            progress_mark=None,
        )

    def test_ok_without_progress_counts_idle_turn(self):
        state = SupervisorState(run_id="r-1", evaluated_turn_id=1, idle_turns=1, retries=3)
        result = observe(
            state, turn=_turn(turn_id=2, state="done"), progressed=False, now=NOW
        )
        assert result.idle_turns == 2
        assert result.retries == 0
        assert result.next_kind == "continue"
        assert result.next_at == (NOW + timedelta(seconds=60)).isoformat()
        assert result.next_reason == REASON_NEW_WORK

    @pytest.mark.parametrize("trigger", ["human_message", "manual", "kickoff"])
    def test_fresh_trigger_counts_one_idle_turn(self, trigger):
        state = SupervisorState(run_id="r-1", evaluated_turn_id=5, idle_turns=3, retries=0)
        result = observe(
            state,
            turn=_turn(turn_id=6, state="done", trigger=trigger),
            progressed=False,
            now=NOW,
        )
        assert result.idle_turns == 1
        assert result.next_at == (NOW + timedelta(seconds=30)).isoformat()

    def test_neutral_keeps_counters_and_continues_at_30s(self):
        state = SupervisorState(run_id="r-1", evaluated_turn_id=1, idle_turns=3, retries=2)
        result = observe(
            state,
            turn=_turn(turn_id=2, state="cancelled"),
            progressed=False,
            now=NOW,
        )
        assert result.idle_turns == 3
        assert result.retries == 2
        assert result.next_kind == "continue"
        assert result.next_at == (NOW + timedelta(seconds=30)).isoformat()
        assert result.next_reason == REASON_INTERRUPTED

    def test_transient_increments_retries_and_backs_off(self):
        state = SupervisorState(run_id="r-1", evaluated_turn_id=1, idle_turns=3, retries=1)
        result = observe(
            state,
            turn=_turn(turn_id=2, state="failed", error="provider 'openai' timed out"),
            progressed=False,
            now=NOW,
        )
        assert result.retries == 2
        assert result.idle_turns == 3
        assert result.next_kind == "retry"
        assert result.next_at == (NOW + timedelta(seconds=60)).isoformat()
        assert result.next_reason == REASON_PROVIDER_FAILED

    def test_definitive_clears_the_next_step(self):
        state = SupervisorState(
            run_id="r-1",
            evaluated_turn_id=1,
            idle_turns=2,
            retries=4,
            next_kind="continue",
            next_at=NOW.isoformat(),
            next_reason=REASON_NEW_WORK,
        )
        result = observe(
            state,
            turn=_turn(turn_id=2, state="failed", error="HTTP 401 from openai"),
            progressed=False,
            now=NOW,
        )
        assert result == SupervisorState(
            run_id="r-1",
            evaluated_turn_id=2,
            idle_turns=2,
            retries=4,
            next_kind=None,
            next_at=None,
            next_reason=None,
            waiting=False,
            progress_mark=None,
        )

    def test_idempotent_for_an_already_evaluated_turn(self):
        state = SupervisorState(run_id="r-1", evaluated_turn_id=7, idle_turns=2, retries=1)
        result = observe(
            state, turn=_turn(turn_id=7, state="done"), progressed=True, now=NOW
        )
        assert result is state
        older = observe(state, turn=_turn(turn_id=3, state="done"), progressed=True, now=NOW)
        assert older is state

    def test_progress_mark_and_waiting_survive_observe(self):
        mark = ProgressMark(evidence_tasks=("t-1",)).to_json()
        state = SupervisorState(run_id="r-1", progress_mark=mark, waiting=True)
        result = observe(state, turn=_turn(turn_id=1), progressed=False, now=NOW)
        assert result.progress_mark == mark
        assert result.waiting is True


# ── decide ───────────────────────────────────────────────────────────────────


def _decide_args(**overrides):
    base = {
        "last_class": CLASS_OK,
        "idle_limit": None,
        "mode": "ask_me",
        "status": "running",
        "has_active_turn": False,
        "needs_person_only": False,
        "now": NOW,
    }
    base.update(overrides)
    return base


class TestDecide:
    def test_rule_1_mode_other_than_ask_me_or_yolo(self):
        state = SupervisorState(run_id="r-1", next_kind="continue", next_at=NOW.isoformat())
        for mode in ("supervised", None, "", "AUTO"):
            assert decide(state, **_decide_args(mode=mode)) == Decision("none")

    def test_rule_1_status_not_active(self):
        state = SupervisorState(run_id="r-1", next_kind="continue", next_at=NOW.isoformat())
        for status in ("paused", "completed", "failed", None):
            assert decide(state, **_decide_args(status=status)) == Decision("none")

    def test_rule_2_definitive_pauses_for_configuration_error(self):
        state = SupervisorState(run_id="r-1", idle_turns=99)
        result = decide(
            state,
            **_decide_args(last_class=CLASS_DEFINITIVE, idle_limit=1, needs_person_only=True),
        )
        assert result == Decision(
            "pause", by=PAUSE_BY_ERROR, reason=REASON_CONFIGURATION_ERROR
        )

    def test_rule_3_transient_pauses_after_more_than_five_retries(self):
        state = SupervisorState(run_id="r-1", retries=6)
        assert decide(state, **_decide_args(last_class=CLASS_TRANSIENT)) == Decision(
            "pause", by=PAUSE_BY_ERROR, reason=REASON_PROVIDER_ERROR
        )
        # At exactly 5 retries the pause has not happened yet: the due
        # ``next_at`` of that retry would still wake the orchestrator.
        still_moving = SupervisorState(
            run_id="r-1",
            retries=5,
            next_at=(NOW - timedelta(seconds=1)).isoformat(),
            next_reason=REASON_PROVIDER_FAILED,
        )
        assert decide(still_moving, **_decide_args(last_class=CLASS_TRANSIENT)) == Decision(
            "enqueue", reason=REASON_PROVIDER_FAILED
        )

    def test_rule_4_idle_limit_pauses(self):
        state = SupervisorState(run_id="r-1", idle_turns=3, next_at=NOW.isoformat())
        assert decide(state, **_decide_args(idle_limit=3, has_active_turn=True)) == Decision(
            "pause", by=PAUSE_BY_LIMIT, reason=REASON_IDLE_TURNS
        )
        under_limit = SupervisorState(run_id="r-1", idle_turns=2, next_at=NOW.isoformat())
        assert decide(under_limit, **_decide_args(idle_limit=3)) == Decision(
            "enqueue", reason=None
        )

    def test_rule_5_active_turn_answers_none(self):
        state = SupervisorState(run_id="r-1", next_at=NOW.isoformat(), next_reason=REASON_NEW_WORK)
        assert decide(state, **_decide_args(has_active_turn=True)) == Decision("none")

    def test_rule_6_needs_person_only_waits(self):
        state = SupervisorState(run_id="r-1", next_at=NOW.isoformat(), next_reason=REASON_NEW_WORK)
        assert decide(state, **_decide_args(needs_person_only=True)) == Decision("wait")

    def test_rule_7_due_next_at_enqueues_with_reason(self):
        state = SupervisorState(
            run_id="r-1", next_at=(NOW - timedelta(seconds=1)).isoformat(),
            next_reason=REASON_NEW_WORK,
        )
        assert decide(state, **_decide_args()) == Decision(
            "enqueue", reason=REASON_NEW_WORK
        )

    def test_rule_7_not_due_or_no_next_at_answers_none(self):
        later = SupervisorState(run_id="r-1", next_at=(NOW + timedelta(seconds=1)).isoformat())
        assert decide(later, **_decide_args()) == Decision("none")
        nothing = SupervisorState(run_id="r-1")
        assert decide(nothing, **_decide_args()) == Decision("none")

    def test_idle_limit_none_never_pauses_for_idle(self):
        state = SupervisorState(run_id="r-1", idle_turns=1000, next_at=NOW.isoformat())
        assert decide(state, **_decide_args(idle_limit=None)) == Decision(
            "enqueue", reason=None
        )

    def test_priority_2_beats_3_4_5_6_7(self):
        state = SupervisorState(run_id="r-1", idle_turns=99, retries=99, next_at=NOW.isoformat())
        assert decide(
            state,
            **_decide_args(
                last_class=CLASS_DEFINITIVE,
                idle_limit=1,
                has_active_turn=True,
                needs_person_only=True,
            ),
        ) == Decision("pause", by=PAUSE_BY_ERROR, reason=REASON_CONFIGURATION_ERROR)

    def test_priority_3_beats_4_5_6_7(self):
        state = SupervisorState(run_id="r-1", idle_turns=99, retries=6, next_at=NOW.isoformat())
        assert decide(
            state,
            **_decide_args(
                last_class=CLASS_TRANSIENT,
                idle_limit=1,
                has_active_turn=True,
                needs_person_only=True,
            ),
        ) == Decision("pause", by=PAUSE_BY_ERROR, reason=REASON_PROVIDER_ERROR)

    def test_priority_4_beats_5_6_7(self):
        state = SupervisorState(run_id="r-1", idle_turns=3, next_at=NOW.isoformat())
        assert decide(
            state,
            **_decide_args(idle_limit=3, has_active_turn=True, needs_person_only=True),
        ) == Decision("pause", by=PAUSE_BY_LIMIT, reason=REASON_IDLE_TURNS)

    def test_priority_5_beats_6_7(self):
        state = SupervisorState(run_id="r-1", next_at=NOW.isoformat())
        assert decide(
            state,
            **_decide_args(has_active_turn=True, needs_person_only=True),
        ) == Decision("none")

    def test_priority_6_beats_7(self):
        state = SupervisorState(run_id="r-1", next_at=NOW.isoformat())
        assert decide(state, **_decide_args(needs_person_only=True)) == Decision("wait")

    def test_yolo_mode_is_evaluated_like_ask_me(self):
        state = SupervisorState(run_id="r-1", next_at=NOW.isoformat())
        assert decide(state, **_decide_args(mode="yolo")) == Decision(
            "enqueue", reason=None
        )

    def test_awaiting_approval_status_is_active(self):
        state = SupervisorState(run_id="r-1", next_at=NOW.isoformat())
        assert decide(state, **_decide_args(status="awaiting_approval")) == Decision(
            "enqueue", reason=None
        )


# ── only_person_left ─────────────────────────────────────────────────────────


def _task(task_id: str, status: str, kind: str = "work", **extra):
    base = {
        "id": task_id,
        "status": status,
        "kind": kind,
        "verdict": None,
        "review": None,
    }
    base.update(extra)
    return base


def test_only_person_left_with_pending_approval():
    approval = {"id": 1, "decider": "person"}
    assert only_person_left(tasks=[], approvals=[approval], questions=[], coverage=None) is True


def test_only_person_left_with_open_question():
    assert only_person_left(
        tasks=[], approvals=[], questions=[{"id": 3}], coverage=None
    ) is True


def test_only_person_left_with_awaiting_human_task():
    task = _task("t-1", "awaiting_human")
    assert only_person_left(tasks=[task], approvals=[], questions=[], coverage=None) is True


def test_only_person_left_proposed_task_is_work():
    task = _task("t-1", "proposed")
    assert only_person_left(
        tasks=[task], approvals=[{"id": 1, "decider": "person"}], questions=[], coverage=None
    ) is False


def test_only_person_left_in_progress_task_is_work():
    task = _task("t-1", "in_progress")
    assert only_person_left(
        tasks=[task], approvals=[{"id": 1, "decider": "person"}], questions=[], coverage=None
    ) is False


def test_only_person_left_blocked_task_is_work():
    task = _task("t-1", "blocked")
    assert only_person_left(
        tasks=[task], approvals=[{"id": 1, "decider": "person"}], questions=[], coverage=None
    ) is False


def test_only_person_left_pending_review_is_work():
    # A ``candidate`` close owes a review and has none yet: the review row is
    # work the board still has to do, so a person question does not make the
    # run "only a person left".
    task = _task("t-1", "done", kind="work", result="candidate", review=None)
    assert only_person_left(
        tasks=[task], approvals=[], questions=[{"id": 3}], coverage=None
    ) is False


def test_only_person_left_coverage_gap_is_work():
    coverage = {
        "available": True,
        "gaps_total": 1,
        "gaps": [{"host": "api.example.com"}],
    }
    assert only_person_left(
        tasks=[], approvals=[], questions=[{"id": 3}], coverage=coverage
    ) is False


def test_only_person_left_orchestrator_approval_is_work():
    approval = {"id": 1, "decider": "orchestrator"}
    assert only_person_left(
        tasks=[], approvals=[approval], questions=[], coverage=None
    ) is False


def test_only_person_left_no_pending_answers_false():
    assert only_person_left(tasks=[], approvals=[], questions=[], coverage=None) is False


def test_only_person_left_unknown_decider_reads_as_person():
    approval = {"id": 1}
    assert only_person_left(tasks=[], approvals=[approval], questions=[], coverage=None) is True


def test_only_person_left_awaiting_human_plus_orchestrator_approval_is_work():
    task = _task("t-1", "awaiting_human")
    approval = {"id": 1, "decider": "orchestrator"}
    assert only_person_left(
        tasks=[task], approvals=[approval], questions=[], coverage=None
    ) is False


def test_only_person_left_awaiting_human_plus_person_approval_is_person_only():
    task = _task("t-1", "awaiting_human")
    approval = {"id": 1, "decider": "person"}
    assert only_person_left(
        tasks=[task], approvals=[approval], questions=[], coverage=None
    ) is True


# ── next_attempt_object ──────────────────────────────────────────────────────


def test_next_attempt_object_continue():
    state = SupervisorState(
        run_id="r-1",
        idle_turns=2,
        next_kind="continue",
        next_at="2027-01-01T12:01:00+00:00",
        next_reason=REASON_NEW_WORK,
    )
    assert next_attempt_object(state) == {
        "at": "2027-01-01T12:01:00+00:00",
        "attempt": 2,
        "max_attempts": None,
        "kind": "continue",
        "reason": REASON_NEW_WORK,
    }


def test_next_attempt_object_retry():
    state = SupervisorState(
        run_id="r-1",
        retries=0,
        next_kind="retry",
        next_at="2027-01-01T12:00:30+00:00",
        next_reason=REASON_PROVIDER_FAILED,
    )
    assert next_attempt_object(state) == {
        "at": "2027-01-01T12:00:30+00:00",
        "attempt": 1,
        "max_attempts": 5,
        "kind": "retry",
        "reason": REASON_PROVIDER_FAILED,
    }


def test_next_attempt_object_none_without_next_at():
    assert next_attempt_object(SupervisorState(run_id="r-1")) is None
    assert next_attempt_object(
        SupervisorState(run_id="r-1", next_kind="continue", next_at=None)
    ) is None


# ── Persisted state ──────────────────────────────────────────────────────────


def _engine(tmp_path):
    return create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")


@pytest.mark.asyncio
async def test_state_round_trip_in_temporary_sqlite(tmp_path):
    engine = _engine(tmp_path)
    try:
        state = SupervisorState(
            run_id="run-1",
            evaluated_turn_id=7,
            idle_turns=2,
            retries=1,
            next_kind="retry",
            next_at="2027-01-01T12:01:00+00:00",
            next_reason=REASON_PROVIDER_FAILED,
            waiting=True,
            progress_mark=ProgressMark(coverage=("api.example.com|GET /x|sqli",)).to_json(),
        )
        await save_state(engine, state)
        loaded = await load_state(engine, "run-1")
        assert loaded == state
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_load_state_defaults_when_no_row(tmp_path):
    engine = _engine(tmp_path)
    try:
        await PwnAgentStorage(engine).create_table()
        assert await load_state(engine, "never-seen") == SupervisorState(run_id="never-seen")
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_load_state_raises_and_read_state_answers_none_without_the_table(tmp_path):
    """The table is never created by a read: ``load_state`` raises on an old
    database and the tolerant ``read_state`` answers ``None`` (unknown, not a
    zero the run never had). The database is left exactly as it was."""
    from sqlalchemy.exc import OperationalError

    from pwnproxy.services.pwnagent.supervisor import read_state

    engine = _engine(tmp_path)
    try:
        async with engine.begin() as conn:
            await conn.execute(text("CREATE TABLE hunt_tasks (id VARCHAR(36) PRIMARY KEY)"))
        with pytest.raises(OperationalError):
            await load_state(engine, "run-old")
        assert await read_state(engine, "run-old") is None
        async with engine.connect() as conn:
            tables = (
                await conn.execute(
                    text("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
                )
            ).scalars().all()
        assert tables == ["hunt_tasks"]
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_read_state_answers_none_for_an_unmeasured_run(tmp_path):
    """No row yet (with the table present): the run was never measured, so the
    read answers ``None`` and the caller publishes a null counter, not a zero."""
    from pwnproxy.services.pwnagent.supervisor import read_state

    engine = _engine(tmp_path)
    try:
        await PwnAgentStorage(engine).create_table()
        assert await read_state(engine, "never-seen") is None
        await save_state(engine, SupervisorState(run_id="run-1", idle_turns=0))
        assert await read_state(engine, "run-1") == SupervisorState(run_id="run-1")
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_save_state_creates_the_table_on_an_old_database(tmp_path):
    """The write path is the one that creates the table (additive)."""
    engine = _engine(tmp_path)
    try:
        async with engine.begin() as conn:
            await conn.execute(text("CREATE TABLE hunt_tasks (id VARCHAR(36) PRIMARY KEY)"))
        saved = await save_state(engine, SupervisorState(run_id="run-old", idle_turns=2))
        async with engine.connect() as conn:
            count = await conn.scalar(
                text(
                    "SELECT COUNT(*) FROM sqlite_master "
                    "WHERE type = 'table' AND name = 'pwnagent_supervisor'"
                )
            )
        assert (count, await load_state(engine, "run-old")) == (1, saved)
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_ensure_supervisor_table_creates_once_per_engine(tmp_path, monkeypatch):
    """The poller reads often: the ``create checkfirst`` runs once per engine
    and a failure is not remembered (the next call retries)."""
    from sqlalchemy import inspect as sa_inspect

    from pwnproxy.services.pwnagent import supervisor as supervisor_module

    engine = _engine(tmp_path)
    try:
        calls = 0
        original = supervisor_module.pwnagent_supervisor.create

        def counting_create(*args, **kwargs):
            nonlocal calls
            calls += 1
            return original(*args, **kwargs)

        monkeypatch.setattr(supervisor_module.pwnagent_supervisor, "create", counting_create)
        await supervisor_module.ensure_supervisor_table(engine)
        await supervisor_module.ensure_supervisor_table(engine)
        await supervisor_module.save_state(engine, SupervisorState(run_id="run-1"))
        await supervisor_module.ensure_supervisor_table(engine)
        assert calls == 1
        async with engine.connect() as conn:
            names = await conn.run_sync(lambda c: sa_inspect(c).get_table_names())
        assert names == ["pwnagent_supervisor"]
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_ensure_supervisor_table_retries_after_a_failure(tmp_path, monkeypatch):
    """An engine whose creation failed is not marked ensured: the next call
    tries again (and succeeds once the database accepts it)."""
    from pwnproxy.services.pwnagent import supervisor as supervisor_module

    engine = _engine(tmp_path)
    try:
        attempts = 0
        original = supervisor_module.pwnagent_supervisor.create

        def failing_once(*args, **kwargs):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise RuntimeError("database is locked")
            return original(*args, **kwargs)

        monkeypatch.setattr(supervisor_module.pwnagent_supervisor, "create", failing_once)
        await supervisor_module.ensure_supervisor_table(engine)
        await supervisor_module.ensure_supervisor_table(engine)
        await supervisor_module.ensure_supervisor_table(engine)
        async with engine.connect() as conn:
            count = await conn.scalar(
                text(
                    "SELECT COUNT(*) FROM sqlite_master "
                    "WHERE type = 'table' AND name = 'pwnagent_supervisor'"
                )
            )
        assert (attempts, count) == (2, 1)
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_save_state_twice_leaves_one_row(tmp_path):
    engine = _engine(tmp_path)
    try:
        first = SupervisorState(run_id="run-1", idle_turns=1)
        await save_state(engine, first)
        second = SupervisorState(run_id="run-1", idle_turns=3, next_kind="continue")
        await save_state(engine, second)
        async with engine.connect() as conn:
            rows = (
                await conn.execute(
                    text("SELECT run_id, idle_turns FROM pwnagent_supervisor")
                )
            ).fetchall()
        assert [tuple(row) for row in rows] == [("run-1", 3)]
        assert await load_state(engine, "run-1") == second
    finally:
        await engine.dispose()


async def _add_turns(engine, run_id: str, states: list[str]) -> list[int]:
    """Insert one turn per state for *run_id* (ids assigned in order)."""
    from sqlalchemy.ext.asyncio import async_sessionmaker

    from pwnproxy.services.pwnagent.storage import HuntTurnORM, PwnAgentStorage

    await PwnAgentStorage(engine).create_table()
    factory = async_sessionmaker(engine, expire_on_commit=False)
    ids: list[int] = []
    async with factory() as session:
        for state in states:
            row = HuntTurnORM(
                run_id=run_id,
                state=state,
                trigger="kickoff",
                created_at="2027-01-01T12:00:00+00:00",
            )
            session.add(row)
            await session.flush()
            ids.append(int(row.id))
        await session.commit()
    return ids


@pytest.mark.asyncio
async def test_reset_state_advances_the_cursor_to_the_highest_finished_turn(tmp_path):
    """A resume must not re-judge the paused turn: the cursor moves forward to
    the highest finished (done/failed/cancelled) turn of the run."""
    engine = _engine(tmp_path)
    try:
        finished = await _add_turns(
            engine, "run-1", ["done", "failed", "cancelled", "queued", "running"]
        )
        await save_state(engine, SupervisorState(run_id="run-1", evaluated_turn_id=1))
        result = await reset_state(engine, "run-1")
        # The highest FINISHED turn, never the queued/running ones after it.
        assert result == SupervisorState(
            run_id="run-1", evaluated_turn_id=finished[2]
        )
        assert await load_state(engine, "run-1") == result
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_reset_state_never_moves_the_cursor_backwards(tmp_path):
    """A cursor already past the run's finished turns stays where it is."""
    engine = _engine(tmp_path)
    try:
        await _add_turns(engine, "run-1", ["done"])
        await save_state(engine, SupervisorState(run_id="run-1", evaluated_turn_id=50))
        result = await reset_state(engine, "run-1")
        assert result == SupervisorState(run_id="run-1", evaluated_turn_id=50)
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_reset_state_with_no_finished_turns_keeps_the_cursor(tmp_path):
    """No row yet (or only queued/running turns): the cursor stays at 0."""
    engine = _engine(tmp_path)
    try:
        await _add_turns(engine, "run-1", ["queued", "running"])
        assert await reset_state(engine, "run-1") == SupervisorState(run_id="run-1")
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_reset_state_clears_counters_but_keeps_cursor_and_mark(tmp_path):
    engine = _engine(tmp_path)
    try:
        mark = ProgressMark(evidence_tasks=("t-1",)).to_json()
        await save_state(
            engine,
            SupervisorState(
                run_id="run-1",
                evaluated_turn_id=9,
                idle_turns=4,
                retries=2,
                next_kind="continue",
                next_at="2027-01-01T12:01:00+00:00",
                next_reason=REASON_NEW_WORK,
                waiting=True,
                progress_mark=mark,
            ),
        )
        result = await reset_state(engine, "run-1")
        assert result == SupervisorState(
            run_id="run-1", evaluated_turn_id=9, progress_mark=mark
        )
        assert await load_state(engine, "run-1") == result
    finally:
        await engine.dispose()


def test_table_is_registered_on_pwnagent_metadata():
    assert pwnagent_supervisor.name == "pwnagent_supervisor"
    assert [column.name for column in pwnagent_supervisor.primary_key] == ["run_id"]
    assert {column.name for column in pwnagent_supervisor.columns} == {
        "run_id",
        "evaluated_turn_id",
        "idle_turns",
        "retries",
        "next_kind",
        "next_at",
        "next_reason",
        "waiting",
        "progress_mark",
    }


# ── The autonomy object read by the Web (supervisor ↔ autonomy) ──────────────

NEXT_AT = "2027-01-01T12:01:00+00:00"


def _run(**overrides):
    """A hunt run dict in the shape ``HuntService.get_run().item`` publishes."""
    base = {
        "id": "run-1",
        "origin": "pwnagent",
        "status": "running",
        "pause_by": None,
        "pause_reason": None,
        "pause_since": None,
        "end_reason": None,
        "run_mode": "ask_me",
        "run_limits": None,
    }
    base.update(overrides)
    return base


def _expected_autonomy(**overrides):
    base = {
        "state": "running",
        "state_label": "Running",
        "can_pause": True,
        "can_resume": False,
        "resume_blocked_reason": None,
        "pause": None,
        "end_reason": None,
        "mode": "ask_me",
        "next_attempt": None,
        "limits": None,
        "usage": None,
    }
    base.update(overrides)
    return base


CONTINUE_STATE = SupervisorState(
    run_id="run-1",
    idle_turns=2,
    next_kind="continue",
    next_at=NEXT_AT,
    next_reason=REASON_NEW_WORK,
)

RETRY_STATE = SupervisorState(
    run_id="run-1",
    retries=3,
    next_kind="retry",
    next_at=NEXT_AT,
    next_reason=REASON_PROVIDER_FAILED,
)


class TestAutonomyNextAttempt:
    def test_continue_publishes_the_wait_object_when_running_and_idle(self):
        autonomy = autonomy_module.build_autonomy(
            _run(), state="running", supervisor=CONTINUE_STATE
        )
        assert autonomy == _expected_autonomy(
            next_attempt={
                "at": NEXT_AT,
                "attempt": 2,
                "max_attempts": None,
                "kind": "continue",
                "reason": REASON_NEW_WORK,
            }
        )

    def test_retry_publishes_the_wait_object_with_its_cap(self):
        autonomy = autonomy_module.build_autonomy(
            _run(), state="running", supervisor=RETRY_STATE
        )
        assert autonomy == _expected_autonomy(
            next_attempt={
                "at": NEXT_AT,
                "attempt": 3,
                "max_attempts": 5,
                "kind": "retry",
                "reason": REASON_PROVIDER_FAILED,
            }
        )

    def test_yolo_mode_publishes_it_too(self):
        autonomy = autonomy_module.build_autonomy(
            _run(run_mode="yolo"), state="running", supervisor=CONTINUE_STATE
        )
        assert (autonomy["mode"], autonomy["next_attempt"]["kind"]) == ("yolo", "continue")

    @pytest.mark.parametrize(
        "state", ["waiting", "pausing", "paused", "closed"]
    )
    def test_never_published_outside_running(self, state):
        run = _run(
            status="paused" if state in ("paused", "pausing") else "running",
            pause_by="person",
            pause_reason="requested",
        )
        autonomy = autonomy_module.build_autonomy(
            run, state=state, supervisor=CONTINUE_STATE
        )
        assert (autonomy["state"], autonomy["next_attempt"]) == (state, None)

    def test_never_published_with_a_queued_or_running_turn(self):
        autonomy = autonomy_module.build_autonomy(
            _run(), state="running", supervisor=CONTINUE_STATE, has_active_turn=True
        )
        assert autonomy["next_attempt"] is None

    @pytest.mark.parametrize("mode", ["supervised", None, "", "auto"])
    def test_never_published_without_a_supervised_mode(self, mode):
        autonomy = autonomy_module.build_autonomy(
            _run(run_mode=mode), state="running", supervisor=CONTINUE_STATE
        )
        assert (autonomy["mode"], autonomy["next_attempt"]) == (mode, None)


class TestAutonomyIdleTurns:
    @pytest.mark.parametrize("idle", [0, 3])
    def test_publishes_the_supervisor_idle_turns_for_ask_me_and_yolo(self, idle):
        state = SupervisorState(run_id="run-1", idle_turns=idle)
        for mode in ("ask_me", "yolo"):
            autonomy = autonomy_module.build_autonomy(
                _run(run_mode=mode),
                state="running",
                usage=autonomy_module.RunUsage(0.0, 0, 0, 0),
                supervisor=state,
            )
            assert autonomy["usage"] == {
                "cost_usd": 0.0,
                "cost_unknown_calls": 0,
                "llm_calls": 0,
                "duration_s": 0,
                "idle_turns": idle,
                "requests": None,
            }

    def test_null_for_supervised_without_mode_and_without_a_supervisor_state(self):
        usage = autonomy_module.RunUsage(0.0, 0, 0, 0)
        supervised = autonomy_module.build_autonomy(
            _run(run_mode="supervised"),
            state="running",
            usage=usage,
            supervisor=SupervisorState(run_id="run-1", idle_turns=4),
        )
        no_mode = autonomy_module.build_autonomy(
            _run(run_mode=None),
            state="running",
            usage=usage,
            supervisor=SupervisorState(run_id="run-1", idle_turns=4),
        )
        unread = autonomy_module.build_autonomy(
            _run(), state="running", usage=usage, supervisor=None
        )
        assert (
            supervised["usage"]["idle_turns"],
            no_mode["usage"]["idle_turns"],
            unread["usage"]["idle_turns"],
        ) == (None, None, None)

    def test_requests_stays_null(self):
        autonomy = autonomy_module.build_autonomy(
            _run(),
            state="running",
            usage=autonomy_module.RunUsage(0.0, 0, 0, 0),
            supervisor=SupervisorState(run_id="run-1", idle_turns=1),
        )
        assert autonomy["usage"]["requests"] is None


class TestDerivedWaitingState:
    def test_running_with_the_waiting_flag_and_no_turn_is_waiting(self):
        autonomy = autonomy_module.build_autonomy(
            _run(),
            state=autonomy_module.derive_state_for(
                "running", running_turn=False, has_active_turn=False, waiting=True
            ),
            supervisor=SupervisorState(run_id="run-1", waiting=True),
        )
        assert autonomy == _expected_autonomy(state="waiting", state_label="Waiting for a person")

    def test_running_with_a_turn_in_flight_stays_running(self):
        assert autonomy_module.derive_state_for(
            "running", running_turn=False, has_active_turn=True, waiting=True
        ) == "running"

    def test_running_without_the_flag_stays_running(self):
        assert autonomy_module.derive_state_for(
            "running", running_turn=False, has_active_turn=False, waiting=False
        ) == "running"

    def test_derive_state_without_the_waiting_facts_is_unchanged(self):
        assert autonomy_module.derive_state("running", running_turn=False) == "running"


class TestSupervisorPauseTexts:
    @pytest.mark.parametrize(
        "reason,text",
        [
            ("idle_turns", "No progress limit reached"),
            ("provider_error", "The model provider keeps failing"),
            ("configuration_error", "The model configuration is not valid"),
        ],
    )
    def test_pause_text_and_label_and_can_resume(self, reason, text):
        autonomy = autonomy_module.build_autonomy(
            _run(status="paused", pause_by="error", pause_reason=reason),
            state="paused",
            usage=autonomy_module.RunUsage(0.0, 0, 0, 0),
        )
        assert (
            autonomy["state_label"],
            autonomy["pause"]["text"],
            autonomy["pause"]["reason"],
            autonomy["can_resume"],
            autonomy["resume_blocked_reason"],
        ) == (f"Paused: {text}", text, reason, True, None)

    def test_idle_limit_pause_is_a_limit_pause(self):
        autonomy = autonomy_module.build_autonomy(
            _run(status="paused", pause_by="limit", pause_reason="idle_turns"),
            state="paused",
        )
        assert (
            autonomy["state_label"],
            autonomy["pause"]["text"],
            autonomy["can_resume"],
        ) == ("Paused: No progress limit reached", "No progress limit reached", True)


# ── autonomy_for_run against a real database ─────────────────────────────────


async def _pwnagent_run(engine, **overrides) -> str:
    from pwnproxy.services.hunt.contracts import HuntRunOrigin
    from pwnproxy.services.hunt.service import HuntService

    run_id = (
        await HuntService(engine).create_run(origin=HuntRunOrigin.PWNAGENT, **overrides)
    ).item["id"]
    return str(run_id)


@pytest.mark.asyncio
async def test_autonomy_for_run_publishes_next_attempt_and_idle_turns(tmp_path):
    """The read path: a running ask_me run with no turn and a supervisor row
    publishes both the wait object and the idle counter."""

    engine = _engine(tmp_path)
    try:
        await HuntStorage(engine).create_table()
        await PwnAgentStorage(engine).create_table()
        run_id = await _pwnagent_run(engine, run_mode="ask_me")
        await save_state(
            engine,
            SupervisorState(
                run_id=run_id,
                idle_turns=3,
                next_kind="continue",
                next_at=NEXT_AT,
                next_reason=REASON_NEW_WORK,
            ),
        )
        run_item = (await HuntService(engine).get_run(run_id)).item
        autonomy = await autonomy_module.autonomy_for_run(engine, run_item)
        assert (
            autonomy["state"],
            autonomy["next_attempt"],
            autonomy["usage"]["idle_turns"],
        ) == (
            "running",
            {
                "at": NEXT_AT,
                "attempt": 3,
                "max_attempts": None,
                "kind": "continue",
                "reason": REASON_NEW_WORK,
            },
            3,
        )
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_autonomy_for_run_hides_next_attempt_while_a_turn_is_queued(tmp_path):

    engine = _engine(tmp_path)
    try:
        await HuntStorage(engine).create_table()
        run_id = await _pwnagent_run(engine, run_mode="ask_me")
        await _add_turns(engine, run_id, ["queued"])
        await save_state(
            engine,
            SupervisorState(
                run_id=run_id,
                next_kind="continue",
                next_at=NEXT_AT,
                next_reason=REASON_NEW_WORK,
            ),
        )
        run_item = (await HuntService(engine).get_run(run_id)).item
        autonomy = await autonomy_module.autonomy_for_run(engine, run_item)
        assert (autonomy["state"], autonomy["next_attempt"]) == ("running", None)
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_autonomy_for_run_derives_waiting_from_the_supervisor_flag(tmp_path):

    engine = _engine(tmp_path)
    try:
        await HuntStorage(engine).create_table()
        run_id = await _pwnagent_run(engine, run_mode="ask_me")
        await save_state(engine, SupervisorState(run_id=run_id, waiting=True))
        run_item = (await HuntService(engine).get_run(run_id)).item
        autonomy = await autonomy_module.autonomy_for_run(engine, run_item)
        assert (autonomy["state"], autonomy["state_label"], autonomy["can_pause"]) == (
            "waiting",
            "Waiting for a person",
            True,
        )
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_autonomy_for_run_on_an_old_database_reads_without_writing(tmp_path):
    """The old hunt.db without ``pwnagent_supervisor``: the read publishes no
    next_attempt and a null idle counter, and the table is never created."""

    engine = _engine(tmp_path)
    try:
        await HuntStorage(engine).create_table()
        await PwnAgentStorage(engine).create_table()
        run_id = await _pwnagent_run(engine, run_mode="ask_me")
        await _add_turns(engine, run_id, ["done"])
        async with engine.begin() as conn:
            await conn.execute(text("DROP TABLE pwnagent_supervisor"))
        run_item = (await HuntService(engine).get_run(run_id)).item
        autonomy = await autonomy_module.autonomy_for_run(engine, run_item)
        async with engine.connect() as conn:
            tables = (
                await conn.execute(
                    text("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
                )
            ).scalars().all()
        assert (
            autonomy["state"],
            autonomy["next_attempt"],
            autonomy["usage"]["idle_turns"],
            "pwnagent_supervisor" in tables,
        ) == ("running", None, None, False)
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_resume_run_resets_the_supervisor_counters_and_advances_the_cursor(tmp_path):
    """A real resume clears the pause's counters and moves the cursor past the
    turn that caused the pause, so the supervisor does not judge it again."""

    engine = _engine(tmp_path)
    try:
        await HuntStorage(engine).create_table()
        await PwnAgentStorage(engine).create_table()
        run_id = await _pwnagent_run(engine, run_mode="ask_me")
        turns = await _add_turns(engine, run_id, ["failed", "queued"])
        await save_state(
            engine,
            SupervisorState(
                run_id=run_id,
                evaluated_turn_id=0,
                idle_turns=4,
                retries=2,
                next_kind="continue",
                next_at=NEXT_AT,
                next_reason=REASON_NEW_WORK,
                waiting=True,
                progress_mark=ProgressMark(evidence_tasks=("t-1",)).to_json(),
            ),
        )
        await HuntService(engine).pause_run(
            run_id, pause_by="error", pause_reason="configuration_error"
        )
        await autonomy_module.resume_run(engine, run_id)
        after = await load_state(engine, run_id)
        assert after == SupervisorState(
            run_id=run_id,
            evaluated_turn_id=turns[0],
            progress_mark=ProgressMark(evidence_tasks=("t-1",)).to_json(),
        )
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_resume_of_an_already_active_run_does_not_reset_the_supervisor(tmp_path):
    """A resume that did nothing (the run was already active) never touches the
    supervisor's counters or its cursor."""

    engine = _engine(tmp_path)
    try:
        await HuntStorage(engine).create_table()
        await PwnAgentStorage(engine).create_table()
        run_id = await _pwnagent_run(engine, run_mode="ask_me")
        await _add_turns(engine, run_id, ["failed"])
        before = SupervisorState(
            run_id=run_id, evaluated_turn_id=1, idle_turns=4, retries=2, waiting=True
        )
        await save_state(engine, before)
        await autonomy_module.resume_run(engine, run_id)
        assert await load_state(engine, run_id) == before
    finally:
        await engine.dispose()
