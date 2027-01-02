"""SQLite persistence for pwnagent's work board (D1, D3).

Adds four tables to the SAME per-session ``hunt.db`` a hunt run already
lives in (D1: an additive pass -- one engagement is still one ``hunt_runs``
row; pwnagent never gets its own database file):

- ``hunt_tasks``        -- the work board: one row per task an orchestrator
  (or a human) proposes, dispatches to a specialist subagent and closes.
- ``hunt_messages``     -- the bilateral chat; ``id`` is a single
  AUTOINCREMENT cursor shared by every run of the session, like hunt's own
  ``hunt_events``.
- ``hunt_turns``        -- one row per orchestrator turn; at most one
  ``running`` and one ``queued`` turn per run at a time, enforced by two
  partial unique indexes (D4, mirrors ``hunt_approvals``' own
  one-pending-per-run index).
- ``hunt_participants`` -- who is in the room: the first participant of a
  session is its ``owner``, every later one a ``tester`` (D10).
- ``hunt_schedules``  -- the session's schedules (D9, task 6.1): ``interval``
  (>= 15 min), ``daily`` or ``weekly``, with their ``next_run_at`` and
  ``last_result``. Additive on pre-existing databases, like every table here.
- ``hunt_line_reopens`` -- one reopen of an exhausted investigation line
  (D11, ``task_lines.py``): the only repeat-cutoff state stored; the line
  itself is derived on read.
- ``pwnagent_background_jobs`` -- the ``TaskStore`` task ids a run launched,
  so a pause cancels exactly those (declared here, not in ``autonomy.py``, so
  ``create_table`` always creates it).
- ``hunt_host_requests`` -- requests measured per run and host, with a cap
  (``host_requests.py``): ``sent`` plus ``reserved`` against the run's budget.
- ``pwnagent_task_steps`` -- what a specialist task did, one row per assistant
  message of an attempt (``task_steps.py``): kept after the conversation in
  ``hunt_tasks.agent_state`` is dropped. Unique ``(task_id, attempt, step)``.
- ``pwnagent_supervisor`` -- one row per run: the supervisor's idle/retry
  counters and the next action it scheduled (``supervisor.py``).

Patterns follow :mod:`pwnproxy.services.hunt.storage` exactly: dedicated
metadata (:class:`PwnAgentBase`, never shares the app's own ``Base.metadata``
nor hunt's own ``HuntBase.metadata``), ``PRAGMA journal_mode=WAL`` on
creation and an additive ``PRAGMA table_info`` migration pass for
pre-existing databases.
:func:`pwnproxy.services.hunt.storage.utc_now_iso` is reused as-is by
:mod:`pwnproxy.services.pwnagent.service` (a small, public, schema-agnostic
helper -- this schema module has no need for a clock itself, same as hunt's
own storage.py); the private ``_column_ddl`` migration helper IS mirrored
here rather than imported, since a leading underscore is this codebase's own
"do not import this elsewhere" signal.

This module only manages the schema (table creation, WAL, migration). Every
read and write to these tables lives in
:mod:`pwnproxy.services.pwnagent.service` -- pwnagent's own single mutation
point, mirroring hunt's own rule for its four tables.
"""

from __future__ import annotations

import logging
from typing import Any, cast

from sqlalchemy import Boolean, Column, Float, Index, Integer, Table
from sqlalchemy.ext.asyncio import AsyncEngine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.sql import text
from sqlalchemy.types import String, Text

from pwnproxy.services.pwnagent.contracts import TaskStatus, TurnState

logger = logging.getLogger(__name__)


class PwnAgentBase(DeclarativeBase):
    """Dedicated metadata: pwnagent tables never share the app's own
    ``Base.metadata`` nor hunt's ``HuntBase.metadata`` -- even though all
    three coexist in the SAME ``hunt.db`` file (D1), created against the
    SAME engine, through two separate ``create_all`` calls."""


# ── ORM ──────────────────────────────────────────────────────────────────────


class HuntTaskORM(PwnAgentBase):
    """One work-board task (D3).

    ``status``/``closed_at``/``summary`` are written ONLY by
    :mod:`pwnproxy.services.pwnagent.service`'s single mutation point; no
    other code may update this table.
    """

    __tablename__ = "hunt_tasks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    run_id: Mapped[str] = mapped_column(String(36), default="")
    title: Mapped[str] = mapped_column(String(300), default="")
    #: Role-catalog key (a subagent name); validated against the live
    #: catalog by a later lot (``tasks.md`` 3.2) -- this column only bounds
    #: storage.
    role: Mapped[str] = mapped_column(String(64), default="")
    role_version: Mapped[int | None] = mapped_column(Integer, nullable=True, default=None)
    #: Normalized with ``normalize_host`` (hunt's D8 helper, reused as-is).
    host: Mapped[str | None] = mapped_column(String(253), nullable=True, default=None)
    question: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    hypothesis: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    request: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    expected: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    #: ``None`` = the run's own global cap applies; ``0`` = read-only task.
    budget: Mapped[int | None] = mapped_column(Integer, nullable=True, default=None)
    status: Mapped[str] = mapped_column(String(20), default=TaskStatus.PROPOSED.value)
    #: Lower = more urgent; ``50`` is the neutral default (D3).
    priority: Mapped[int] = mapped_column(Integer, default=50)
    parent_id: Mapped[str | None] = mapped_column(String(36), nullable=True, default=None)
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[str] = mapped_column(String(40), default="")
    updated_at: Mapped[str] = mapped_column(String(40), default="")
    closed_at: Mapped[str | None] = mapped_column(String(40), nullable=True, default=None)
    #: The task's result, or a fixed blocked-reason string (D3, for example
    #: ``"turn cost cap"``/``"approval queue busy"``/``"agent_state too
    #: large"``). Written at every close, not only a successful one.
    summary: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    #: JSON; ``None`` unless the task is mid-flight and paused (D7). Pruned
    #: to stay under its byte cap -- see
    #: :mod:`pwnproxy.services.pwnagent.service`.
    agent_state: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    #: JSON list of earlier BOARD task ids of the SAME run whose stored results
    #: this task depends on (``evidence_task_ids`` on ``create_task``). Plain
    #: task-level field (survives a close, unlike ``agent_state``), read by
    #: the specialist's first prompt. ``None`` when no evidence was cited.
    evidence_task_ids: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # -- Verification (D4, D5; board contract section 1) ---------------------
    #: JSON list of 1..6 ``{"id", "text"}`` acceptance criteria (D4); ``None``
    #: for a task created without them (human task, legacy row).
    acceptance: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    #: JSON list ``[{"id", "met", "evidence"}]`` the specialist answered in
    #: ``finish_task.criteria``; ``None`` until closed.
    criteria_result: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    #: ``"work"`` (default) or ``"review"`` (D5, board contract). The SQL
    #: server default keeps raw INSERTs of the old shape (and the additive
    #: migration of an existing table) valid without the column.
    kind: Mapped[str] = mapped_column(String(10), default="work", server_default="work")
    #: Hunt candidate this task is tied to, or ``None``.
    candidate_id: Mapped[str | None] = mapped_column(String(36), nullable=True, default=None)
    #: ``1`` when the task asked to be reviewed even on a ``clean`` close (D5).
    review_requested: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("0")
    )
    #: How the specialist closed it: ``candidate`` / ``clean`` / ``partial`` /
    #: ``blocked``; ``None`` when open, a review, or not recorded (legacy).
    result: Mapped[str | None] = mapped_column(String(16), nullable=True, default=None)
    #: Reviewer's verdict on a ``kind = "review"`` row (D5).
    verdict: Mapped[str | None] = mapped_column(String(16), nullable=True, default=None)
    #: The reviewer's reasons text (D5); ``None`` until it closes.
    verdict_reasons: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # -- Collaboration (D18; board contract sections 1 and 2) ----------------
    #: ``0`` with no origin (orchestrator/person task); a proposed task is its
    #: origin's depth plus 1. Max 2 (D18).
    depth: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    #: JSON ``{"by_role", "reason", "evidence": [{"type", "id"}]}`` of a task
    #: proposed by a specialist; ``None`` for any other task.
    proposal: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    #: Explicit waiting kind of an ``awaiting_human`` task (``account`` for
    #: "needs your account", ``approval``); ``None`` reads as ``question``.
    waiting_kind: Mapped[str | None] = mapped_column(String(16), nullable=True, default=None)
    #: The reason given when the task was discarded (board contract 1).
    discard_reason: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    #: Server-recorded outcome of a proposal (task 2b.7), plain JSON
    #: ``{"dispatched", "discarded", "discard_reason", "useful", "closed_result"}``.
    proposal_decision: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)

    __table_args__ = (Index("ix_hunt_tasks_run_id_status", "run_id", "status"),)


class HuntMessageORM(PwnAgentBase):
    """One chat entry (D3, D9).

    ``id`` is a single AUTOINCREMENT cursor shared by every run of the
    session, like hunt's own ``hunt_events``.
    """

    __tablename__ = "hunt_messages"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    #: ``None`` = a session-level message (not tied to one engagement/run).
    run_id: Mapped[str | None] = mapped_column(String(36), nullable=True, default=None)
    ts: Mapped[str] = mapped_column(String(40), default="")
    author_kind: Mapped[str] = mapped_column(String(10), default="")
    #: Participant id (human), role-catalog key (agent), or ``"system"``.
    author: Mapped[str] = mapped_column(String(64), default="")
    kind: Mapped[str] = mapped_column(String(20), default="")
    body: Mapped[str] = mapped_column(Text, default="")
    #: JSON, shape validated per ``kind`` (D9, a later lot's REST layer).
    payload: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    in_reply_to: Mapped[int | None] = mapped_column(Integer, nullable=True, default=None)
    task_id: Mapped[str | None] = mapped_column(String(36), nullable=True, default=None)

    __table_args__ = (Index("ix_hunt_messages_run_id_id", "run_id", "id"),)


class HuntTurnORM(PwnAgentBase):
    """One orchestrator turn (D4).

    At most one ``running`` and one ``queued`` turn may exist per run at a
    time -- the two partial unique indexes below, the same race-free trick
    as hunt's own ``hunt_approvals`` (:class:`pwnproxy.services.hunt.storage.HuntApprovalORM`):
    a second concurrent attempt collides on ``IntegrityError`` instead of
    racing a prior ``SELECT``.
    """

    __tablename__ = "hunt_turns"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(String(36), default="")
    state: Mapped[str] = mapped_column(String(20), default=TurnState.QUEUED.value)
    trigger: Mapped[str] = mapped_column(String(20), default="")
    #: Stringified id of whatever triggered this turn -- a message id, task
    #: id or approval id (mixed underlying types), kept as text.
    trigger_ref: Mapped[str | None] = mapped_column(String(64), nullable=True, default=None)
    created_at: Mapped[str] = mapped_column(String(40), default="")
    started_at: Mapped[str | None] = mapped_column(String(40), nullable=True, default=None)
    ended_at: Mapped[str | None] = mapped_column(String(40), nullable=True, default=None)
    cost: Mapped[float | None] = mapped_column(Float, nullable=True, default=None)
    #: How many of this turn's LLM calls reported no cost (``cost_usd is
    #: None`` on the response). ``cost`` alone cannot say whether it is a
    #: total or a partial sum, so a brake/report that reads it must also
    #: look here: together they distinguish "spent $X" from "spent at least
    #: $X, plus N unpriced calls". Added after the original D3 table (an
    #: additive migration, like ``cancel_requested`` below).
    cost_unknown_calls: Mapped[int] = mapped_column(Integer, default=0)
    #: How many model calls this turn sent (counted right before sending,
    #: so failed/cancelled/timed-out calls are included). Added after the
    #: original D3 table (an additive migration, like
    #: ``cost_unknown_calls`` above).
    llm_calls: Mapped[int] = mapped_column(Integer, default=0)
    model: Mapped[str | None] = mapped_column(String(128), nullable=True, default=None)
    error: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    #: NOT in design.md's D3 table spec: this change's own addition. D4/D17
    #: need a way to ask a ``running`` turn to stop without a direct status
    #: write (the orchestrator loop is still executing that row when the
    #: request arrives) -- a cooperative flag the loop checks between steps,
    #: the same shape as a ``threading.Event`` would be in-process, but
    #: durable across the request that set it and whatever later reads it.
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    #: ISO 8601 UTC instant of the last mid-turn checkpoint (``None`` until
    #: the worker's first one). While a turn runs the worker periodically
    #: lands its metered figures here so a crash mid-turn keeps them; the
    #: cold-start recovery then stamps ``ended_at`` with this value so the
    #: downtime is not counted as working time. Additive migration.
    last_seen_at: Mapped[str | None] = mapped_column(String(40), nullable=True, default=None)

    __table_args__ = (
        Index(
            "uq_hunt_turns_running_per_run",
            "run_id",
            unique=True,
            sqlite_where=text("state = 'running'"),
        ),
        Index(
            "uq_hunt_turns_queued_per_run",
            "run_id",
            unique=True,
            sqlite_where=text("state = 'queued'"),
        ),
    )


class HuntScheduleORM(PwnAgentBase):
    """One schedule of the session (D9, ``tasks.md`` 6.1).

    ``kind`` is ``interval``/``daily``/``weekly``; ``spec`` is the JSON the
    kind needs (``{"minutes": 60}``, ``{"time": "03:30"}``,
    ``{"time": "03:30", "weekdays": [1, 3]}``); ``tz`` is the IANA zone name
    the wall-clock kinds resolve in; ``action`` is what a due run does
    (``turn``/``cartographer``/``kick``); ``last_result`` is the explanation
    of the last run (or refusal) in one short sentence.

    ``next_run_at`` is what the clock claims on and what it advances after a
    run: ``system``-owned, so no API body can set it.
    """

    __tablename__ = "hunt_schedules"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    kind: Mapped[str] = mapped_column(String(16), default="interval")
    spec: Mapped[str] = mapped_column(Text, default="{}")
    tz: Mapped[str] = mapped_column(String(64), default="UTC")
    action: Mapped[str] = mapped_column(String(20), default="turn")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    #: Server-owned: ISO 8601 UTC instant of the next due run (``None`` while
    #: disabled). The clock claims on it with one conditional ``UPDATE``.
    next_run_at: Mapped[str | None] = mapped_column(String(40), nullable=True, default=None)
    #: Short explanation of the last run or refusal (``None`` until then).
    last_result: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    last_run_at: Mapped[str | None] = mapped_column(String(40), nullable=True, default=None)
    created_at: Mapped[str] = mapped_column(String(40), default="")
    updated_at: Mapped[str] = mapped_column(String(40), default="")


class HuntParticipantORM(PwnAgentBase):
    """One person in the room (D10).

    The first participant of a session is its ``owner``; every later one is
    a ``tester`` (``auditor`` exists in the vocabulary but is never assigned
    automatically). This is a cooperative attribution label, not a
    cryptographic permission in v1 -- REST-layer enforcement is a later lot.
    """

    __tablename__ = "hunt_participants"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    cap: Mapped[str] = mapped_column(String(20), default="")
    joined_at: Mapped[str] = mapped_column(String(40), default="")
    last_seen_at: Mapped[str] = mapped_column(String(40), default="")


class HuntLineReopenORM(PwnAgentBase):
    """One reopen of an exhausted investigation line (design D11).

    D11: "Solo el orquestador la reabre, una vez, citando evidencia posterior
    al cierre." The reopen is the ONE thing the repeat cutoff stores, because
    the state of a line is otherwise derived on read from the run's rows
    (:mod:`pwnproxy.services.pwnagent.task_lines`). One row per line per
    run: the unique index makes a second reopen a conflict, not a race.

    ``line_key`` is the normalized line (``method|host|route|class`` as the
    cutoff's :func:`task_lines.line_key_text` joins them, lower-cased host
    and route); ``evidence_task_ids`` is the JSON list of task ids of this
    run the server validated as later than the exhaustion.
    """

    __tablename__ = "hunt_line_reopens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(String(36), default="")
    line_key: Mapped[str] = mapped_column(Text, default="")
    evidence_task_ids: Mapped[str] = mapped_column(Text, default="[]")
    reopened_at: Mapped[str] = mapped_column(String(40), default="")

    __table_args__ = (
        Index("uq_hunt_line_reopens_run_line", "run_id", "line_key", unique=True),
    )


# ── Background-job registry ──────────────────────────────────────────────────
#: Table of ``TaskStore`` task ids a run launched (scans, Cartographer runs,
#: plugin actions). A plain Core table on the pwnagent metadata so
#: ``PwnAgentStorage.create_table`` creates it; old databases get it from the
#: lazy :func:`ensure_background_jobs_table` (called before every record/read).
pwnagent_background_jobs = Table(
    "pwnagent_background_jobs",
    PwnAgentBase.metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("run_id", String(36), nullable=False, default=""),
    Column("task_id", String(64), nullable=False, default=""),
    Index("uq_pwnagent_background_jobs_run_task", "run_id", "task_id", unique=True),
)


# ── Task steps ──────────────────────────────────────────────────────────────
#: What a specialist task did, one row per assistant message of one attempt
#: (see :mod:`pwnproxy.services.pwnagent.task_steps`). A plain Core table on
#: the pwnagent metadata so ``PwnAgentStorage.create_table`` creates it; old
#: databases get it on the first WRITE from the lazy
#: :func:`pwnproxy.services.pwnagent.task_steps.ensure_task_steps_table` (a
#: read of a database without it answers an empty list and writes nothing).
#: ``step`` is the 1-based ordinal of the message inside that attempt's
#: conversation; ``at`` is the ISO 8601 UTC instant of the first write of the
#: step; ``text`` is the assistant's own words (``NULL`` when empty); ``calls``
#: is the JSON list of the step's tool calls. ``seq`` is the only ordering the
#: reader uses (it is stable across attempts and tasks).
pwnagent_task_steps = Table(
    "pwnagent_task_steps",
    PwnAgentBase.metadata,
    Column("seq", Integer, primary_key=True, autoincrement=True),
    Column("run_id", String(36), nullable=False, default=""),
    Column("task_id", String(64), nullable=False, default=""),
    Column("attempt", Integer, nullable=False, default=1),
    Column("step", Integer, nullable=False, default=0),
    Column("at", String(40), nullable=False, default=""),
    Column("text", Text, nullable=True, default=None),
    Column("calls", Text, nullable=False, default="[]"),
    Index("uq_pwnagent_task_steps_task_attempt_step", "task_id", "attempt", "step", unique=True),
    Index("ix_pwnagent_task_steps_task_id_seq", "task_id", "seq"),
)


# ── Run supervisor ───────────────────────────────────────────────────────────
#: One row per run: the supervisor's counters (idle turns, retries), the next
#: action it scheduled and where it stopped reading the run's progress. A
#: plain Core table on the pwnagent metadata so
#: ``PwnAgentStorage.create_table`` creates it; old databases get it from
#: :func:`pwnproxy.services.pwnagent.supervisor.ensure_supervisor_table`
#: (called before every read/write).
pwnagent_supervisor = Table(
    "pwnagent_supervisor",
    PwnAgentBase.metadata,
    Column("run_id", String(36), primary_key=True),
    Column("evaluated_turn_id", Integer, nullable=False, default=0),
    Column("idle_turns", Integer, nullable=False, default=0),
    Column("retries", Integer, nullable=False, default=0),
    Column("next_kind", String(16), nullable=True),
    Column("next_at", String(40), nullable=True),
    Column("next_reason", Text, nullable=True),
    Column("waiting", Boolean, nullable=False, default=False),
    Column("progress_mark", Text, nullable=True),
)


#: Every pwnagent table, in creation order. ``__table__`` types as the
#: generic ``FromClause`` on a declarative base (not every ``FromClause`` is
#: named), but each of these classes is a plain, single, non-polymorphic
#: mapped table, so it is always a concrete ``Table`` at runtime --
#: basedpyright just can't narrow that on its own. The project's
#: basedpyright baseline only shrinks (never grows, see pyproject.toml), so
#: this is cast explicitly rather than silently accepted as new debt, the
#: same choice :mod:`pwnproxy.services.hunt.storage` already made for the
#: identical pattern.
_ALL_TABLES: tuple[Table, ...] = (
    cast(Table, HuntTaskORM.__table__),
    cast(Table, HuntMessageORM.__table__),
    cast(Table, HuntTurnORM.__table__),
    cast(Table, HuntParticipantORM.__table__),
    cast(Table, HuntScheduleORM.__table__),
    cast(Table, HuntLineReopenORM.__table__),
)


def _column_ddl(column: Any) -> str:
    """DDL fragment for the additive migration (``ALTER TABLE ADD COLUMN``).

    A deliberate, near-verbatim mirror of
    :func:`pwnproxy.services.hunt.storage._column_ddl` (not imported -- a
    leading underscore is this codebase's own "do not import this
    elsewhere" signal). SQLite cannot add a PRIMARY KEY column after the
    fact, so PK columns are never emitted here (an old database always kept
    its keys).

    Adds one branch hunt's own version does not need: a ``Float`` column
    (``hunt_turns.cost``) would otherwise fall through to the generic
    "String/Text family" branch below and migrate in as ``TEXT`` -- a type
    mismatch hunt never had to handle because it has no ``REAL`` columns.
    """
    if isinstance(column.type, Boolean):
        base = "BOOLEAN"
        null_clause = "" if column.nullable else " NOT NULL"
        default = " DEFAULT 0" if not column.nullable else ""
        return f"{base}{null_clause}{default}".strip()
    if isinstance(column.type, Integer):
        base = "INTEGER"
        if column.nullable:
            return base
        value = column.default.arg if column.default is not None else 0
        return f"{base} NOT NULL DEFAULT {value}"
    if isinstance(column.type, Float):
        base = "REAL"
        if column.nullable:
            return base
        value = column.default.arg if column.default is not None else 0.0
        return f"{base} NOT NULL DEFAULT {value}"
    # String / Text family.
    base = "TEXT"
    if column.nullable:
        return base
    value = column.default.arg if column.default is not None else ""
    if isinstance(value, str):
        return f"{base} NOT NULL DEFAULT '{value}'"
    return f"{base} NOT NULL DEFAULT ''"


class PwnAgentStorage:
    """Async repository over a session's ``hunt.db``: schema management only.

    One instance per engine -- the SAME engine
    :class:`~pwnproxy.services.hunt.storage.HuntStorage` already manages for
    hunt's own four tables (D1: one ``hunt.db``, two additive schemas).
    Reads and writes to the four tables live in
    :mod:`pwnproxy.services.pwnagent.service`.
    """

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    @property
    def engine(self) -> AsyncEngine:
        """The async engine this repository manages."""
        return self._engine

    async def create_table(self) -> None:
        """Create every pwnagent table (idempotent), enable WAL and run the
        additive migration for pre-existing tables missing columns.

        The saved-reports table (``hunt_reports``) lives on this same metadata
        (D13): its model module is imported here, lazily, so the table is
        always registered before ``create_all`` runs even when the caller never
        touched :mod:`pwnproxy.services.pwnagent.reports` (that module imports
        this one at module level, hence the deferred import).
        """
        import pwnproxy.services.pwnagent.host_requests  # noqa: F401  (registers hunt_host_requests)
        import pwnproxy.services.pwnagent.reports  # noqa: F401  (registers hunt_reports)
        import pwnproxy.services.pwnagent.self_cleanup  # noqa: F401  (registers hunt_created_resources)
        # ``pwnagent_task_steps`` is a plain Core Table of this module's own
        # metadata, so it needs no deferred import here: it is already
        # registered on ``PwnAgentBase.metadata`` by the time create_table runs.

        async with self._engine.begin() as conn:
            await conn.run_sync(
                lambda sync_conn: PwnAgentBase.metadata.create_all(sync_conn, checkfirst=True)
            )
        # WAL: the API process writes and reads concurrently. Best effort,
        # and a no-op when hunt's own HuntStorage.create_table() already
        # enabled it on this same file (idempotent PRAGMA).
        try:
            async with self._engine.begin() as conn:
                await conn.execute(text("PRAGMA journal_mode=WAL"))
        except Exception:  # pragma: no cover - platform dependent
            logger.debug("could not enable WAL on hunt db (pwnagent tables)", exc_info=True)
        await self._additive_migration()

    async def _additive_migration(self) -> int:
        """Add columns missing from pre-existing tables (never recreates them).

        Returns:
            How many columns were added (0 when the schema was already current).
        """
        added = 0
        from pwnproxy.services.pwnagent.host_requests import (
            HuntHostRequestORM,  # registers hunt_host_requests
        )
        from pwnproxy.services.pwnagent.reports import HuntReportORM  # registers hunt_reports
        from pwnproxy.services.pwnagent.self_cleanup import (
            HuntCreatedResourceORM,  # registers hunt_created_resources
        )

        tables: tuple[Table, ...] = (
            *_ALL_TABLES,
            cast(Table, HuntReportORM.__table__),
            cast(Table, HuntCreatedResourceORM.__table__),
            cast(Table, HuntHostRequestORM.__table__),
        )
        async with self._engine.begin() as conn:
            for table in tables:
                result = await conn.execute(
                    text(f"SELECT name FROM pragma_table_info('{table.name}')")
                )
                existing = {row[0] for row in result.fetchall()}
                if not existing:
                    continue  # table was just created complete
                wanted = {column.name: column for column in table.columns}
                for name, column in wanted.items():
                    if name in existing or column.primary_key:
                        continue
                    ddl = _column_ddl(column)
                    await conn.execute(
                        text(f"ALTER TABLE {table.name} ADD COLUMN {name} {ddl}")
                    )
                    added += 1
                    logger.info("Migrated %s table: added %s column", table.name, name)
        return added
