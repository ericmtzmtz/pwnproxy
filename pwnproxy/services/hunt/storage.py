"""SQLite persistence for hunt session run tracking (D1, D2, D9).

One ``hunt.db`` per session, next to ``traffic.db`` and ``cartographer.db``,
with four tables:

- ``hunt_runs``             — one row per agent run (lifecycle + budget).
- ``hunt_events``           — append-only log; ``id`` is a single
  AUTOINCREMENT cursor shared by every run of the session (D5).
- ``hunt_chain_candidates`` — chain-building candidates proposed by a run.
- ``hunt_approvals``        — approval requests; at most one ``pending`` per
  run, enforced by a partial unique index (D2, D4, R3).

Patterns follow :mod:`pwnproxy.services.cartographer.storage`: dedicated
metadata (never shares ``Base.metadata``), ``PRAGMA journal_mode=WAL`` on
creation and an **additive** ``PRAGMA table_info`` pass that adds missing
columns to pre-existing databases instead of recreating them.

This module only manages the schema (table creation, WAL, migration). Every
read and write to these tables lives in :mod:`pwnproxy.services.hunt.service`
— the single mutation point D3 requires.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any, cast

from sqlalchemy import Boolean, Index, Integer, Table
from sqlalchemy.ext.asyncio import AsyncEngine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.sql import text
from sqlalchemy.types import String, Text

from pwnproxy.services.hunt.contracts import HuntRunOrigin, HuntStatus

logger = logging.getLogger(__name__)


class HuntBase(DeclarativeBase):
    """Dedicated metadata so hunt tables never leak into traffic.db."""


# ── ORM ──────────────────────────────────────────────────────────────────────


class HuntRunORM(HuntBase):
    """One agent run (D2).

    ``status``/``ended_at``/``summary``/``end_reason`` are written ONLY by the
    service's single mutation point (:mod:`pwnproxy.services.hunt.service`); no
    other code may update this table.
    """

    __tablename__ = "hunt_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    #: Who opened the run (``"pwnagent"`` | ``"external"``); server-decided,
    #: never client-supplied. Additive on pre-existing tables.
    origin: Mapped[str] = mapped_column(String(20), default=HuntRunOrigin.EXTERNAL.value)
    status: Mapped[str] = mapped_column(String(20), default=HuntStatus.RUNNING.value)
    started_at: Mapped[str] = mapped_column(String(40), default="")
    ended_at: Mapped[str | None] = mapped_column(String(40), nullable=True, default=None)
    #: JSON object the client declared when opening the run (``{}`` default).
    model_policy: Mapped[str] = mapped_column(Text, default="{}")
    host_request_budget: Mapped[int | None] = mapped_column(
        Integer, nullable=True, default=None
    )
    #: Written ONLY at close (``POST /runs/{id}/close``); ``None`` until then.
    summary: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    #: Pause bookkeeping (pwnagent-autonomy D1), written only by the hunt
    #: service's pause/resume transitions: who paused the run (``person`` today;
    #: Part B adds ``limit``/``error``), why as a code (``requested`` today;
    #: Part B adds a limit name/``provider_error``/``configuration_error``),
    #: and since when (ISO 8601, ``None`` while the run is not paused).
    pause_by: Mapped[str | None] = mapped_column(String(20), nullable=True, default=None)
    pause_reason: Mapped[str | None] = mapped_column(String(40), nullable=True, default=None)
    pause_since: Mapped[str | None] = mapped_column(String(40), nullable=True, default=None)
    #: Why the run ended, as a code (``inactive`` for the stale sweep,
    #: ``closed_by_person`` for a close); written only in the same transaction
    #: that sets a terminal ``status``. ``None`` until then, and for receiver
    #: rows that ended before this column existed. Additive on old tables.
    end_reason: Mapped[str | None] = mapped_column(String(40), nullable=True, default=None)
    #: Mode and limits the run keeps as its own copy, taken when it was
    #: launched (``pwnproxy.services.pwnagent.run_settings``). ``run_limits``
    #: is the JSON object of the five limits; both ``NULL`` for a run created
    #: before these columns existed. Additive on old tables.
    run_mode: Mapped[str | None] = mapped_column(String(20), nullable=True, default=None)
    run_limits: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    #: Session history of a kick (``pwnproxy.services.pwnagent.session_history``):
    #: ``same_app`` treats every host of the same app (``host_shape``) as the
    #: same host when reading what earlier runs left behind, and
    #: ``ignore_history`` starts the run without reading them at all. Both are
    #: decided when the run is launched and never change; ``0`` on old runs
    #: added additively.
    same_app: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("0")
    )
    ignore_history: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("0")
    )

    __table_args__ = (
        # One active pwnagent run at a time, enforced by the database itself
        # (pwnagent-autonomy D1: "una activa se comprueba y se escribe en la
        # misma transacción, también frente a un kick simultáneo"). A partial
        # unique index over the constant key: a second concurrent INSERT/UPDATE
        # collides on IntegrityError instead of racing a prior SELECT. External
        # (hunt-origin) runs are not constrained; they are not kicked by
        # pwnagent. Created additively on old databases by
        # ``HuntStorage._additive_migration``.
        Index(
            "uq_hunt_runs_one_active_pwnagent",
            "origin",
            unique=True,
            sqlite_where=text(
                "origin = 'pwnagent' AND status IN ('running', 'awaiting_approval')"
            ),
        ),
    )


class HuntEventORM(HuntBase):
    """One log entry — a client record or a reserved ``system`` event (D2, D5).

    Events never transition a run (D3): this table is pure history. ``id`` is
    the session-wide cursor every ``GET /events?after_id=`` read and the live
    recovery protocol rely on (D5).
    """

    __tablename__ = "hunt_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(String(36), index=True)
    ts: Mapped[str] = mapped_column(String(40), default="")
    role: Mapped[str] = mapped_column(String(20), default="")
    event_type: Mapped[str] = mapped_column(String(30), default="")
    #: Normalized with ``normalize_host`` (nullable: not every event targets
    #: a host).
    target_host: Mapped[str | None] = mapped_column(String(253), nullable=True, default=None)
    #: JSON object, already sanitized (D8); ``None`` when the client sent none.
    payload: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    model_used: Mapped[str | None] = mapped_column(String(128), nullable=True, default=None)
    request_count: Mapped[int] = mapped_column(Integer, default=0)


class HuntChainCandidateORM(HuntBase):
    """One chain-building candidate: a shared key between a write and a read."""

    __tablename__ = "hunt_chain_candidates"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(String(36), index=True)
    created_at: Mapped[str] = mapped_column(String(40), default="")
    updated_at: Mapped[str] = mapped_column(String(40), default="")
    status: Mapped[str] = mapped_column(String(20), default="proposed")
    shared_key: Mapped[str] = mapped_column(String(256), default="")
    #: JSON ``{method, host, route_template}`` (no query string, D7 notes).
    write_endpoint: Mapped[str] = mapped_column(Text, default="{}")
    #: JSON ``{method, host, route_template}`` (no query string, D7 notes).
    read_endpoint: Mapped[str] = mapped_column(Text, default="{}")
    hypothesis: Mapped[str] = mapped_column(Text, default="")
    #: JSON array of flow ids ONLY — never flow content (D2, D8).
    evidence_flow_ids: Mapped[str] = mapped_column(Text, default="[]")
    #: Reference to a finding id; nullable while a candidate is proposed/
    #: testing, but D20 requires it (pointing at a local finding with CVSS
    #: already assigned) to reach ``confirmed``.
    outcome_finding_id: Mapped[str | None] = mapped_column(
        String(64), nullable=True, default=None
    )
    #: Triage annotation (D18): one of ``will_pay`` / ``gray_area`` /
    #: ``likely_na`` once the triage role has judged the candidate; ``None``
    #: until then. Confirmation requires a confirmable verdict.
    triage_verdict: Mapped[str | None] = mapped_column(
        String(20), nullable=True, default=None
    )
    #: Free-text triage reasoning (D18), capped at the REST/tool layer.
    triage_note: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)


class HuntApprovalORM(HuntBase):
    """One approval request; at most one ``pending`` per run (D2, D4, R3).

    The partial unique index is the same race-free trick as
    ``cartographer_discards``
    (:class:`pwnproxy.services.cartographer.storage.DiscardORM`): a second
    concurrent ``POST /runs/{id}/approvals`` collides on ``IntegrityError``
    instead of racing a prior ``SELECT``.
    """

    __tablename__ = "hunt_approvals"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(String(36), index=True)
    #: JSON ``{method, host, route_template, reason}``.
    action: Mapped[str] = mapped_column(Text, default="{}")
    status: Mapped[str] = mapped_column(String(20), default="pending")
    requested_at: Mapped[str] = mapped_column(String(40), default="")
    decided_at: Mapped[str | None] = mapped_column(String(40), nullable=True, default=None)
    #: Who is expected to decide: ``"person"``, ``"orchestrator"`` or
    #: ``"self_cleanup"``. A request always starts as a person's to decide.
    decider: Mapped[str] = mapped_column(String(20), nullable=False, default="person")
    #: Why the request was handed over (sanitized free text); ``None`` unless
    #: a hand-over set it.
    decider_reason: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    #: Who actually decided: ``"person"`` or ``"orchestrator"`` (the published
    #: form of the caller's token scope). pwnproxy is local, single-operator,
    #: so this is not a user id.
    decided_by: Mapped[str | None] = mapped_column(String(20), nullable=True, default=None)
    decision_reason: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)

    __table_args__ = (
        Index(
            "uq_hunt_approvals_pending_per_run",
            "run_id",
            unique=True,
            sqlite_where=text("status = 'pending'"),
        ),
    )


#: Every hunt table, in creation order. ``__table__`` types as the generic
#: ``FromClause`` on a declarative base (not every FromClause is named), but
#: each of these classes is a plain, single, non-polymorphic mapped table, so
#: it is always a concrete ``Table`` at runtime — basedpyright just can't
#: narrow that on its own. The project's basedpyright baseline only shrinks
#: (never grows, see pyproject.toml), so this is cast explicitly rather than
#: silently accepted as new debt the way ``cartographer/storage.py``'s
#: identical pattern already was (grandfathered pre-existing baseline entry).
_ALL_TABLES: tuple[Table, ...] = (
    cast(Table, HuntRunORM.__table__),
    cast(Table, HuntEventORM.__table__),
    cast(Table, HuntChainCandidateORM.__table__),
    cast(Table, HuntApprovalORM.__table__),
)


def _column_ddl(column: Any) -> str:
    """DDL fragment for the additive migration (``ALTER TABLE ADD COLUMN``).

    SQLite cannot add a PRIMARY KEY column after the fact, so PK columns are
    never emitted here (an old database always kept its keys).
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
    # String / Text family.
    base = "TEXT"
    if column.nullable:
        return base
    value = column.default.arg if column.default is not None else ""
    if isinstance(value, str):
        return f"{base} NOT NULL DEFAULT '{value}'"
    return f"{base} NOT NULL DEFAULT ''"


def utc_now_iso() -> str:
    """UTC timestamp used for every hunt row (ISO 8601, same as cartographer)."""
    return datetime.now(UTC).isoformat()


class HuntStorage:
    """Async repository over a session's ``hunt.db``: schema management only.

    One instance per engine. Reads and writes to the four tables live in
    :mod:`pwnproxy.services.hunt.service`.
    """

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    @property
    def engine(self) -> AsyncEngine:
        """The async engine this repository manages."""
        return self._engine

    async def create_table(self) -> None:
        """Create every hunt table (idempotent), enable WAL and run the
        additive migration for pre-existing tables missing columns."""
        async with self._engine.begin() as conn:
            await conn.run_sync(
                lambda sync_conn: HuntBase.metadata.create_all(sync_conn, checkfirst=True)
            )
        # WAL: the API process writes and reads concurrently. Best effort.
        try:
            async with self._engine.begin() as conn:
                await conn.execute(text("PRAGMA journal_mode=WAL"))
        except Exception:  # pragma: no cover - platform dependent
            logger.debug("could not enable WAL on hunt db", exc_info=True)
        await self._additive_migration()

    async def _additive_migration(self) -> int:
        """Add columns missing from pre-existing tables (never recreates them).

        Returns:
            How many columns were added (0 when the schema was already current).
        """
        added = 0
        origin_added = False
        async with self._engine.begin() as conn:
            for table in _ALL_TABLES:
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
                    if table.name == "hunt_runs" and name == "origin":
                        origin_added = True
                    logger.info("Migrated %s table: added %s column", table.name, name)
            if origin_added:
                await self._backfill_run_origins(conn)
            await self._ensure_one_active_pwnagent_index(conn)
        return added

    @staticmethod
    async def _ensure_one_active_pwnagent_index(conn: Any) -> None:
        """Create the partial unique index on old databases (pwnagent-autonomy).

        ``create_all(checkfirst=True)`` never alters an existing table's
        indexes, so a pre-existing ``hunt_runs`` needs the index created here.
        A legacy database that already holds two concurrent active pwnagent
        runs (possible before this change) must NOT lose rows: the index is
        skipped with a warning and the service's transaction still checks.
        """
        existing = await conn.execute(
            text(
                "SELECT name FROM sqlite_master WHERE type = 'index' "
                "AND name = 'uq_hunt_runs_one_active_pwnagent'"
            )
        )
        if existing.first() is not None:
            return
        try:
            await conn.execute(
                text(
                    "CREATE UNIQUE INDEX uq_hunt_runs_one_active_pwnagent "
                    "ON hunt_runs (origin) WHERE origin = 'pwnagent' "
                    "AND status IN ('running', 'awaiting_approval')"
                )
            )
        except Exception:
            logger.warning(
                "could not create uq_hunt_runs_one_active_pwnagent (legacy "
                "duplicate active pwnagent runs?); the service check still applies",
                exc_info=True,
            )

    @staticmethod
    async def _backfill_run_origins(conn: Any) -> None:
        """Mark legacy runs with a ``kickoff`` turn as ``pwnagent``.

        Runs only at the moment the ``origin`` column is added (once per
        database), so a later ``create_table()`` never rewrites an origin.
        ``hunt_turns`` may not exist yet (pwnagent tables are created
        separately): then every run keeps the ``external`` default.
        """
        result = await conn.execute(text("SELECT name FROM pragma_table_info('hunt_turns')"))
        if not {"run_id", "trigger"} <= {row[0] for row in result.fetchall()}:
            return
        await conn.execute(
            text(
                "UPDATE hunt_runs SET origin = 'pwnagent' "
                "WHERE origin = 'external' AND id IN "
                "(SELECT DISTINCT run_id FROM hunt_turns WHERE trigger = 'kickoff')"
            )
        )
