import json
import logging
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Column, DateTime, Index, Integer, String, Text, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import DeclarativeBase, sessionmaker

logger = logging.getLogger(__name__)

# Sentinel: distinguish "leave the error column untouched" from "set to NULL".
_UNSET = object()

#: Name of the partial unique index that backs the single-active-job rule.
ONE_ACTIVE_INDEX = "uq_jobs_one_active"


class ActiveJobConflict(Exception):
    """Another job already holds the single active (queued/running) slot.

    Raised by :meth:`JobStorage.create` and :meth:`JobStorage.update_status`
    when the ``uq_jobs_one_active`` partial unique index rejects the write.
    This is the atomic backstop behind ``POST /crawler/start``'s 409: the
    API's ``list_active()`` check alone is a check-then-act race, the index
    is what makes exactly one of two concurrent starts win.
    """


def _is_active_conflict(exc: IntegrityError) -> bool:
    """True when *exc* is the single-active index rejecting the write."""
    return ONE_ACTIVE_INDEX in str(exc)


class CrawlerBase(DeclarativeBase):
    """Dedicated metadata so discovered_urls is never created inside
    traffic.db / scanner_results.db by shared Base.metadata.create_all()."""


class DiscoveredURLORM(CrawlerBase):
    __tablename__ = "discovered_urls"

    id = Column(Integer, primary_key=True, autoincrement=True)
    url = Column(Text, nullable=False, unique=True, index=True)
    base_url = Column(Text, default="")
    method = Column(String(10), default="GET")
    source = Column(String(20), default="")
    timestamp = Column(DateTime, default=lambda: datetime.now(UTC))


class JobORM(CrawlerBase):
    __tablename__ = "jobs"
    # Single active job, enforced by the database: at most one row may match
    # the active predicate (the same queued/running pair ``list_active``
    # returns). Indexing the constant ``1`` over that partial predicate makes
    # every active row collide on the same key, so the second concurrent
    # INSERT/UPDATE fails atomically instead of slipping past a prior SELECT.
    __table_args__ = (
        Index(
            ONE_ACTIVE_INDEX,
            text("1"),
            unique=True,
            sqlite_where=text("status IN ('queued', 'running')"),
        ),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    type = Column(String(20), nullable=False, default="active")
    status = Column(String(20), nullable=False, default="queued")
    config = Column(Text, nullable=False, default="{}")
    stats = Column(Text, nullable=False, default="{}")
    error = Column(Text, nullable=True)
    tenant_id = Column(String(50), nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(UTC))
    started_at = Column(DateTime, nullable=True)
    finished_at = Column(DateTime, nullable=True)


class DiscoveredURLStorage:
    def __init__(self, engine):
        self._engine = engine
        self._factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async def create_table(self) -> None:
        async with self._engine.begin() as conn:
            await conn.run_sync(
                lambda sync_conn: DiscoveredURLORM.__table__.create(sync_conn, checkfirst=True)
            )
            await conn.run_sync(
                lambda sync_conn: JobORM.__table__.create(sync_conn, checkfirst=True)
            )
        # Enable WAL: the crawler worker writes while the API process reads.
        try:
            async with self._engine.begin() as conn:
                await conn.execute(text("PRAGMA journal_mode=WAL"))
        except Exception:
            logger.debug("could not enable WAL on crawler db", exc_info=True)
        # Single-active-job index on pre-existing tables (fresh tables get it
        # from JobORM.__table_args__). A database written by the old racy code
        # may already hold several active rows, in which case SQLite refuses
        # the index: log loudly and leave the API's list_active check as the
        # only guard until those rows settle — never delete jobs silently.
        try:
            async with self._engine.begin() as conn:
                await conn.execute(text(
                    f"CREATE UNIQUE INDEX IF NOT EXISTS {ONE_ACTIVE_INDEX} "
                    "ON jobs ((1)) WHERE status IN ('queued', 'running')"
                ))
        except Exception:
            logger.warning(
                "could not create %s index: the jobs table may already hold "
                "more than one active job; settle those rows manually to "
                "enable the single-active guarantee",
                ONE_ACTIVE_INDEX,
                exc_info=True,
            )
        # Additive migration for pre-existing tables (FindingStorage pattern).
        async with self._engine.begin() as conn:
            cols = await conn.execute(text("SELECT name FROM pragma_table_info('discovered_urls')"))
            names = {row[0] for row in cols}
            if not names:
                return
            for column, ddl in (
                ("base_url", "TEXT DEFAULT ''"),
                ("method", "VARCHAR(10) DEFAULT 'GET'"),
                ("source", "VARCHAR(20) DEFAULT ''"),
            ):
                if column not in names:
                    await conn.execute(text(f"ALTER TABLE discovered_urls ADD COLUMN {column} {ddl}"))
                    logger.info("Migrated discovered_urls table: added %s column", column)

    async def save(self, url: str, source: str = "", method: str = "GET", base_url: str = "") -> int | None:
        """Insert a discovered URL. Returns the new row id, or None if duplicate."""
        record = DiscoveredURLORM(url=url, source=source or "", method=method or "GET", base_url=base_url or "")
        async with self._factory() as session:
            existing = await session.execute(
                DiscoveredURLORM.__table__.select().where(DiscoveredURLORM.url == url)
            )
            if existing.first() is not None:
                return None
            session.add(record)
            try:
                await session.commit()
            except Exception:
                # Lost a race (unique index) — treat as duplicate.
                await session.rollback()
                return None
            return record.id

    @staticmethod
    def _row_dict(record: DiscoveredURLORM) -> dict:
        return {c.name: getattr(record, c.name) for c in DiscoveredURLORM.__table__.columns}

    async def list(self, source: str | None = None, limit: int = 100, offset: int = 0) -> list[dict]:
        from sqlalchemy import select
        async with self._factory() as session:
            query = select(DiscoveredURLORM)
            if source:
                query = query.where(DiscoveredURLORM.source == source)
            query = query.order_by(DiscoveredURLORM.id.desc()).limit(limit).offset(offset)
            result = await session.execute(query)
            rows = result.scalars().all()
            return [self._row_dict(r) for r in rows]

    async def count(self, source: str | None = None) -> int:
        from sqlalchemy import func, select
        async with self._factory() as session:
            query = select(func.count(DiscoveredURLORM.id))
            if source:
                query = query.where(DiscoveredURLORM.source == source)
            result = await session.execute(query)
            return result.scalar() or 0


class JobStorage:
    def __init__(self, engine):
        self._engine = engine
        self._factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async def create(self, job_type: str = "active", config: dict | None = None) -> int:
        """Create a new job and return its id.

        The row is born ``queued`` — already inside the active predicate —
        so the single-active partial index arbitrates the INSERT itself:
        when another job is active this raises :class:`ActiveJobConflict`
        (and leaves no orphan row) instead of returning a second active id.
        """
        now = datetime.now(UTC)
        record = JobORM(
            type=job_type,
            status="queued",
            config=json.dumps(config or {}),
            stats="{}",
            created_at=now,
        )
        async with self._factory() as session:
            session.add(record)
            try:
                await session.commit()
            except IntegrityError as exc:
                await session.rollback()
                if _is_active_conflict(exc):
                    raise ActiveJobConflict(
                        "another crawl/bruteforce job is already active"
                    ) from exc
                raise
            return record.id  # type: ignore[return-value]

    async def get(self, job_id: int) -> dict | None:
        """Fetch a job by id, or None."""
        from sqlalchemy import select
        async with self._factory() as session:
            result = await session.execute(
                select(JobORM).where(JobORM.id == job_id)
            )
            row = result.scalar_one_or_none()
            if row is None:
                return None
            return self._row_dict(row)

    async def list_active(self) -> list[dict]:
        """Return all queued or running jobs."""
        from sqlalchemy import select
        async with self._factory() as session:
            result = await session.execute(
                select(JobORM)
                .where(JobORM.status.in_(["queued", "running"]))
                .order_by(JobORM.id)
            )
            return [self._row_dict(r) for r in result.scalars().all()]

    async def list_all(self, limit: int = 50) -> list[dict]:
        """Return jobs ordered by most recent."""
        from sqlalchemy import select
        async with self._factory() as session:
            result = await session.execute(
                select(JobORM).order_by(JobORM.id.desc()).limit(limit)
            )
            return [self._row_dict(r) for r in result.scalars().all()]

    async def update_status(
        self,
        job_id: int,
        status: str,
        error: Any = _UNSET,
        expected_status: str | None = None,
    ) -> int:
        """Low-level status write. PREFER ``transition_status`` — it enforces
        the JobState machine; this method only validates enum membership.

        ``expected_status`` turns the write into a compare-and-set: the row
        is updated only if its current status matches, and the number of
        affected rows is returned (0 = lost race).

        ``error`` default is a sentinel: when omitted the error column is
        left untouched; pass ``None`` explicitly to clear it.

        Raises :class:`ActiveJobConflict` when the write would move this row
        into the active predicate while another job already holds the slot
        (the row is left untouched).
        """
        from pwnproxy.shared.contracts.job import _LEGACY_MAP, JobState
        canonical = _LEGACY_MAP.get(status, status)
        try:
            JobState(canonical)
        except ValueError:
            raise ValueError(f"Invalid job status: {status!r}") from None
        from sqlalchemy import update
        now = datetime.now(UTC)
        values: dict[str, Any] = {"status": status}
        if error is not _UNSET:
            values["error"] = error
        if status == "running":
            values["started_at"] = now
        elif status in ("completed", "failed", "stopped", "cancelled"):
            values["finished_at"] = now
        async with self._factory() as session:
            stmt = update(JobORM).where(JobORM.id == job_id)
            if expected_status is not None:
                stmt = stmt.where(JobORM.status == expected_status)
            try:
                result = await session.execute(stmt.values(**values))
                rowcount = result.rowcount
                await session.commit()
            except IntegrityError as exc:
                await session.rollback()
                if _is_active_conflict(exc):
                    raise ActiveJobConflict(
                        "another crawl/bruteforce job is already active"
                    ) from exc
                raise
            return rowcount

    async def update_stats(self, job_id: int, stats: dict) -> None:
        """Replace the JSON stats blob."""
        from sqlalchemy import update
        async with self._factory() as session:
            await session.execute(
                update(JobORM).where(JobORM.id == job_id).values(stats=json.dumps(stats))
            )
            await session.commit()

    async def mark_stale_running_failed(self) -> int:
        """Mark any jobs stuck in 'running' as 'failed' (crash recovery).
        Uses the state machine (RUNNING→FAILED is a legal transition).
        Returns the number of affected rows."""
        from sqlalchemy import select
        async with self._factory() as session:
            result = await session.execute(
                select(JobORM.id).where(JobORM.status == "running")
            )
            running_ids = [row[0] for row in result.fetchall()]
        count = 0
        for jid in running_ids:
            try:
                # expected_state=RUNNING: if another actor moved the job since
                # the SELECT, transition_status skips it (no write).
                new_status = await self.transition_status(
                    jid, "failed", error="worker restarted", expected_state="running"
                )
                if new_status == "failed":
                    count += 1
            except Exception:
                logger.exception("Crash recovery: failed to mark stale job %s as failed", jid)
        return count

    async def clone_job(self, original_id: int) -> int:
        """Create a new job from an existing one (for retry after terminal state).

        Returns the new job id. The original job is NOT modified.
        """
        original = await self.get(original_id)
        if original is None:
            raise ValueError(f"Job {original_id} not found")
        now = datetime.now(UTC)
        record = JobORM(
            type=original["type"],
            status="created",
            config=original["config"],
            stats="{}",
            created_at=now,
        )
        async with self._factory() as session:
            session.add(record)
            await session.commit()
            return record.id  # type: ignore[return-value]

    async def transition_status(
        self,
        job_id: int,
        target_status: str,
        error: str | None = None,
        expected_state: str | None = None,
    ) -> str:
        """Load a job, validate the transition via the canonical JobState
        machine, and persist every step with an atomic compare-and-set.

        Returns the final status string (the winner's state if the race
        was lost).

        Idempotent: ``current == target`` is a no-op returning the current
        status. Transitions OUT of a terminal state (COMPLETED/FAILED/
        CANCELLED) raise ``InvalidJobTransition`` — a terminal job trying to
        move is a bug, not a no-op (e.g. FAILED → COMPLETED must fail loudly).

        ``expected_state`` guards against TOCTOU: if the job is not in the
        expected state when read, nothing is written and the current status
        is returned (the other writer won).

        Operation commands walk their implicit legal path and PERSIST every
        intermediate state (each step is a CAS UPDATE WHERE status = prev):
          start:  CREATED → STARTING → RUNNING
          stop:   RUNNING → STOPPING → CANCELLED

        If any CAS step affects 0 rows, another writer won the race: the
        transition stops and the winner's current status is returned.
        """
        from pwnproxy.shared.contracts.job import (
            TERMINAL_STATES,
            InvalidJobTransition,
            Job,
            JobState,
        )
        from pwnproxy.shared.contracts.job import (
            transition as job_transition,
        )
        raw = await self.get(job_id)
        if raw is None:
            raise ValueError(f"Job {job_id} not found")
        # The actual status string in the DB — may be a legacy value
        # (e.g. "queued") that the CAS must match against on the first step.
        raw_status = raw.get("status", "created")
        # Remap ORM column names → contract field names and deserialize JSON blobs
        import json as _json
        job_data = {
            **raw,
            "state": raw.pop("status", "created"),
            "config": _json.loads(raw.get("config") or "{}"),
            "stats": _json.loads(raw.get("stats") or "{}"),
        }
        job = Job.model_validate(job_data)
        current = JobState(job.state) if isinstance(job.state, str) else job.state
        target = JobState(target_status) if isinstance(target_status, str) else target_status
        # Idempotent: already in target → no-op.
        if current == target:
            return current.value
        # TOCTOU guard: another writer changed the state since the caller
        # decided to act — skip without touching anything.
        if expected_state is not None and current != JobState(expected_state):
            return current.value
        # Terminal states have no exit: raise instead of silently ignoring.
        if current in TERMINAL_STATES:
            raise InvalidJobTransition(
                f"Cannot transition terminal job {current.value!r} -> {target.value!r}"
            )

        # Build the full path of states to persist (implicit legal steps first).
        path: list[JobState] = []
        if target == JobState.RUNNING and current == JobState.CREATED:
            path.append(JobState.STARTING)
        if target == JobState.CANCELLED and current in (JobState.RUNNING, JobState.STARTING):
            path.append(JobState.STOPPING)
        path.append(target)

        prev_value = raw_status
        for index, step in enumerate(path):
            job_transition(job, step)  # raises InvalidJobTransition if illegal
            step_value = job.state if isinstance(job.state, str) else job.state.value
            step_error = error if index == len(path) - 1 else _UNSET
            affected = await self.update_status(
                job_id, step_value, error=step_error, expected_status=prev_value
            )
            if affected == 0:
                # Lost the race: another writer changed the state. Report the
                # winner's status; do not touch the row.
                latest = await self.get(job_id)
                if latest is None:
                    raise ValueError(f"Job {job_id} disappeared during transition")
                logger.warning(
                    "Job %s transition to %s lost race (expected %s, now %s)",
                    job_id, target.value, prev_value, latest["status"],
                )
                return latest["status"]
            prev_value = step_value
        return prev_value

    @staticmethod
    def _row_dict(record: JobORM) -> dict:
        return {c.name: getattr(record, c.name) for c in JobORM.__table__.columns}
