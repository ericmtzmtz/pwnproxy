"""Persistence of scanner findings: one row per logical finding.

Rows are identified by ``fingerprint`` (see ``fingerprint.py`` — the single
definition of what makes two detections the *same* finding). A repeated save
of the same fingerprint merges into the existing row: ``occurrences`` bumps,
``last_seen`` advances and only a strictly stronger occurrence (higher
confidence, or higher severity at equal confidence) replaces the stored
payload/evidence/request_data/response_data/extra and re-runs triage. The whole decision
lives in one SQLite transaction per save (unique index + conditional
``UPDATE``), so two concurrent saves of the same finding converge to a single
row. Pre-existing databases are merged by the additive migration in
``create_table()``, which uses the very same fingerprint function.
"""

import asyncio
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, cast

from sqlalchemy import (
    JSON,
    Column,
    DateTime,
    Float,
    Index,
    Integer,
    String,
    Text,
    case,
    func,
    select,
    update,
)
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import sessionmaker

from pwnproxy.shared.config_dir import config_dir
from pwnproxy.shared.db import Base
from pwnproxy.shared.findings.fingerprint import (
    CONFIDENCE_RANK,
    SEVERITY_RANK,
    UNKNOWN_RANK,
    finding_fingerprint,
    strength,
)

logger = logging.getLogger(__name__)


def default_scanner_db_path() -> Path:
    """The scanner DB the no-session startup captures findings into.

    The ONE definition of ``<config_dir>/scanner_results.db``: the startup
    (``apps/api/server``) and the session manager — when a session is closed
    and the engines go back to the process defaults — both ask here instead
    of writing the path by hand. Derived from :func:`config_dir`, so
    ``PWNPROXY_CONFIG_DIR`` moves it too.
    """
    return config_dir() / "scanner_results.db"

#: Name of the unique index enforcing one row per fingerprint (also declared on
#: ``FindingORM`` so fresh tables get it from ``create_all``).
FINGERPRINT_INDEX_NAME = "uq_findings_fingerprint"

#: Outcome of ``FindingStorage.save_or_merge``.
SaveOutcome = Literal["created", "merged", "upgraded"]


#: Columns never exposed to API clients or events: the fingerprint is the
#: deduplication's internal identity (the public contract shows ``occurrences``
#: and ``last_seen``, never the hash).
HIDDEN_ROW_COLUMNS = frozenset({"fingerprint"})


def public_row_dict(record) -> dict:
    """Return a client-safe ``dict`` of a ``FindingORM`` row.

    Every column except :data:`HIDDEN_ROW_COLUMNS`, keyed by column name —
    the shape served by ``GET /api/v1/findings``, carried on ``finding.stored``
    and dumped by the JSONL export helpers.
    """
    return {
        c.name: getattr(record, c.name)
        for c in FindingORM.__table__.columns
        if c.name not in HIDDEN_ROW_COLUMNS
    }


@dataclass(frozen=True)
class SaveResult:
    """What happened when a finding was saved.

    Attributes:
        id: Primary key of the surviving row (the pre-existing one on merge).
        outcome: ``"created"`` for a new logical finding, ``"merged"`` when an
            equal-or-weaker occurrence bumped the counters only, ``"upgraded"``
            when a stronger occurrence replaced the stored evidence.
        occurrences: Total occurrences of the logical finding after the save.
    """

    id: int
    outcome: SaveOutcome
    occurrences: int


class FindingORM(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scanner = Column(String(50), nullable=False, index=True)
    url = Column(Text, nullable=False)
    method = Column(String(10), default="GET")
    param_name = Column(String(255), default="")
    param_location = Column(String(50), default="query")
    technique = Column(String(100), default="")
    severity = Column(String(20), default="medium")
    confidence = Column(String(20), default="tentative")
    payload = Column(Text, default="")
    evidence = Column(Text, default="")
    timestamp = Column(DateTime, default=lambda: datetime.now(UTC))
    extra = Column(JSON, default=dict)
    request_data = Column(JSON, default=None)
    response_data = Column(JSON, default=None)
    triage_score = Column(Float, default=None)
    triage_verdict = Column(String(20), default=None)
    triage_method = Column(String(10), default=None)
    triage_reason = Column(String(255), default=None)
    #: CVSS assessment recorded after validation (D18): vector and score as
    #: assessed by the validator, severity derived from the score. All three
    #: stay ``None`` until ``set_cvss`` runs.
    cvss_vector = Column(String(512), default=None)
    cvss_score = Column(Float, default=None)
    cvss_severity = Column(String(20), default=None)
    #: sha256 identity of the logical finding (see ``fingerprint.py``).
    fingerprint = Column(String(64))
    #: How many times this logical finding has been seen.
    occurrences = Column(Integer, nullable=False, default=1, server_default="1")
    #: When the most recent occurrence arrived.
    last_seen = Column(DateTime, default=lambda: datetime.now(UTC))

    __table_args__ = (Index(FINGERPRINT_INDEX_NAME, "fingerprint", unique=True),)


class TriageHistoryORM(Base):
    __tablename__ = "triage_history"

    id = Column(Integer, primary_key=True, autoincrement=True)
    finding_id = Column(Integer, nullable=False, index=True)
    verdict = Column(String(20), nullable=False)
    method = Column(String(10), nullable=False)
    score = Column(Float, default=None)
    reason = Column(String(255), default=None)
    timestamp = Column(DateTime, default=lambda: datetime.now(UTC))


#: Columns the orchestrator digest reads (F8). Fixed: no ``payload``,
#: ``evidence``, ``request_data`` or ``response_data`` is ever selected.
DIGEST_COLUMNS: tuple[str, ...] = (
    "id",
    "scanner",
    "method",
    "url",
    "severity",
    "confidence",
    "triage_verdict",
)

#: The "confirmed" vocabulary (F8). One definition, shared by the SQL
#: ordering (:data:`CONFIRMED_SQL`) and the Python predicate
#: (:func:`is_confirmed_finding`): a finding is confirmed when its
#: ``confidence`` is ``confirmed`` or triage verdict is ``true_positive``
#: (case-insensitive), EXCEPT when triage said ``false_positive`` -- triage
#: wins, so a scanner-confirmed finding later triaged false positive is not.
CONFIRMED_CONFIDENCE = "confirmed"
TRUE_POSITIVE_VERDICT = "true_positive"
FALSE_POSITIVE_VERDICT = "false_positive"

CONFIRMED_SQL = case(
    (
        func.lower(func.coalesce(FindingORM.triage_verdict, "")) == FALSE_POSITIVE_VERDICT,
        0,
    ),
    (
        (func.lower(func.coalesce(FindingORM.confidence, "")) == CONFIRMED_CONFIDENCE)
        | (func.lower(func.coalesce(FindingORM.triage_verdict, "")) == TRUE_POSITIVE_VERDICT),
        1,
    ),
    else_=0,
)


def is_confirmed_finding(finding: dict) -> bool:
    """True when a finding row is confirmed, per the digest's one rule.

    Mirrors :data:`CONFIRMED_SQL` exactly: triage ``false_positive`` vetoes
    everything; otherwise ``confidence`` ``confirmed`` or ``triage_verdict``
    ``true_positive`` counts (case-insensitive). Never raise on missing or
    non-string values.
    """
    verdict = str(finding.get("triage_verdict") or "").strip().lower()
    if verdict == FALSE_POSITIVE_VERDICT:
        return False
    confidence = str(finding.get("confidence") or "").strip().lower()
    return confidence == CONFIRMED_CONFIDENCE or verdict == TRUE_POSITIVE_VERDICT


def _rank_case(column, ranks) -> "object":
    """Build a SQL ``CASE`` mapping stored values to their canonical rank."""
    return case(*[(column == value, rank) for value, rank in ranks.items()], else_=UNKNOWN_RANK)


def _stored_strength():
    """SQL expression ranking the strength currently stored in a row.

    Confidence dominates severity; both ranks are folded into one integer
    (``confidence * 10 + severity``), which is strictly monotonic because every
    rank stays within ``[-1, 3]``. Comparing this against the incoming
    occurrence inside the ``UPDATE ... WHERE`` makes upgrades atomic: a saver
    can never write weaker data over a row another saver already strengthened.
    """
    table = FindingORM.__table__
    return (
        _rank_case(table.c.confidence, CONFIDENCE_RANK) * 10
        + _rank_case(table.c.severity, SEVERITY_RANK)
    )


def _strength_value(pair: tuple[int, int]) -> int:
    """Fold a ``(confidence, severity)`` rank pair into the same scale."""
    confidence_rank, severity_rank = pair
    return confidence_rank * 10 + severity_rank


def _migrate_findings_dedup(conn) -> None:
    """Add the dedup columns, backfill fingerprints, merge duplicates.

    Runs synchronously inside ``create_table``'s transaction. Steps: add any
    missing column (``fingerprint``, ``occurrences``, ``last_seen``); compute
    the fingerprint of every row that lacks one with the single
    :func:`finding_fingerprint`; for each fingerprint shared by several rows,
    keep the oldest (smallest id) updated with the strongest occurrence's
    confidence/severity/payload/evidence/request_data/response_data/extra/triage-*, set
    ``occurrences`` to the group size and ``last_seen`` to the newest
    timestamp, move ``triage_history`` onto the survivor and delete the rest;
    create the unique index. Safe to run twice.
    """
    from sqlalchemy import text

    cols = {row[0] for row in conn.execute(text("SELECT name FROM pragma_table_info('findings')"))}
    for column, ddl in (
        ("fingerprint", "VARCHAR(64)"),
        ("occurrences", "INTEGER NOT NULL DEFAULT 1"),
        ("last_seen", "DATETIME"),
        # Historical additive columns, kept here so one place owns the schema.
        ("request_data", "JSON"),
        ("response_data", "JSON"),
        ("triage_score", "FLOAT"),
        ("triage_verdict", "VARCHAR(20)"),
        ("triage_method", "VARCHAR(10)"),
        ("triage_reason", "VARCHAR(255)"),
        ("cvss_vector", "VARCHAR(512)"),
        ("cvss_score", "FLOAT"),
        ("cvss_severity", "VARCHAR(20)"),
    ):
        if column not in cols:
            conn.execute(text(f"ALTER TABLE findings ADD COLUMN {column} {ddl}"))
            logger.info("Migrated findings table: added %s column", column)

    table = FindingORM.__table__
    unfingerprinted = conn.execute(
        select(
            table.c.id, table.c.scanner, table.c.url, table.c.method, table.c.param_name,
            table.c.param_location, table.c.technique, table.c.extra,
        ).where(table.c.fingerprint.is_(None))
    ).all()
    for row in unfingerprinted:
        conn.execute(
            update(table).where(table.c.id == row.id).values(fingerprint=finding_fingerprint(row))
        )

    rows_by_fingerprint: dict[str, list] = {}
    for row in conn.execute(select(table).order_by(table.c.id)).mappings():
        rows_by_fingerprint.setdefault(row["fingerprint"], []).append(dict(row))

    merged_rows = 0
    merged_groups = 0
    for group in rows_by_fingerprint.values():
        if len(group) < 2:
            continue
        survivor = group[0]  # oldest id wins the seat
        best = max(strength(r["confidence"], r["severity"]) for r in group)
        strongest = min(
            (r for r in group if strength(r["confidence"], r["severity"]) == best),
            key=lambda r: r["id"],
        )
        deleted_ids = [r["id"] for r in group[1:]]
        timestamps = [r["timestamp"] for r in group if r["timestamp"] is not None]
        conn.execute(
            update(table).where(table.c.id == survivor["id"]).values(
                confidence=strongest["confidence"],
                severity=strongest["severity"],
                payload=strongest["payload"],
                evidence=strongest["evidence"],
                request_data=strongest["request_data"],
                response_data=strongest["response_data"],
                extra=strongest["extra"],
                triage_score=strongest["triage_score"],
                triage_verdict=strongest["triage_verdict"],
                triage_method=strongest["triage_method"],
                triage_reason=strongest["triage_reason"],
                occurrences=len(group),
                last_seen=max(timestamps) if timestamps else survivor["timestamp"],
            )
        )
        conn.execute(
            TriageHistoryORM.__table__.update()
            .where(TriageHistoryORM.__table__.c.finding_id.in_(deleted_ids))
            .values(finding_id=survivor["id"])
        )
        conn.execute(table.delete().where(table.c.id.in_(deleted_ids)))
        merged_rows += len(deleted_ids)
        merged_groups += 1
    if merged_groups:
        logger.info(
            "findings-dedup migration: merged %d duplicate row(s) into %d surviving finding(s)",
            merged_rows, merged_groups,
        )

    conn.execute(text(f"CREATE UNIQUE INDEX IF NOT EXISTS {FINGERPRINT_INDEX_NAME} ON findings (fingerprint)"))


class FindingStorage:
    #: Optional async callback fired after each successful save with the persisted row dict.
    #: Wired at startup to the FP-triage pipeline; storage stays usable when unset.
    on_saved = None

    def __init__(self, engine):
        self._engine = engine
        self._factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async def create_table(self) -> None:
        """Create the schema if missing and migrate pre-existing tables.

        Idempotent: on an up-to-date database this is a no-op. On a database
        from before ``findings-dedup`` it adds ``fingerprint``, ``occurrences``
        and ``last_seen``, backfills every fingerprint with
        :func:`finding_fingerprint`, merges duplicate groups (oldest row
        survives carrying the strongest occurrence's evidence, confidence,
        severity and triage verdict; ``triage_history`` follows the survivor;
        ``occurrences``/``last_seen`` summarise the group), logs how many rows
        it merged and finally creates the unique index — all in one
        transaction.
        """
        async with self._engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        # Additive migration + dedup merge: ensure columns exist on
        # pre-existing tables, fill fingerprints and collapse duplicates.
        async with self._engine.begin() as conn:
            await conn.run_sync(_migrate_findings_dedup)

    async def save(self, finding) -> int:
        """Persist a finding (deduplicated) and return its row id.

        Compatibility wrapper over :meth:`save_or_merge`: repeated saves of the
        same logical finding return the existing row's id instead of creating a
        new one. Triage notification fires exactly as before, but only for
        ``created``/``upgraded`` outcomes.
        """
        result = await self.save_or_merge(finding)
        return result.id

    async def save_or_merge(self, finding) -> SaveResult:
        """Store a finding, merging repeats into the row that already owns them.

        One transaction per call on top of the unique fingerprint index:

        - **created** — first sighting of the fingerprint: a fresh row
          (``occurrences=1``, ``last_seen=now``).
        - **merged** — an equal-or-weaker occurrence: nothing about the stored
          evidence changes, ``occurrences += 1`` and ``last_seen = now``. No
          triage re-run, no event: repeats must not flood the UI.
        - **upgraded** — a stronger occurrence (higher confidence; severity at
          equal confidence): payload/evidence/request_data/response_data/extra
          are replaced, counters bump and triage re-runs. The comparison happens *again* in
          SQL (a rank guard on the stored values) so two concurrent savers can
          never write a weaker occurrence over a stronger one.

        Args:
            finding: A ``Finding`` (or anything exposing the same attributes).

        Returns:
            :class:`SaveResult` with the surviving row's id, the outcome and
            the post-save ``occurrences``.
        """
        from sqlalchemy.dialects.sqlite import insert as sqlite_insert

        fingerprint = finding_fingerprint(finding)
        now = datetime.now(UTC)
        table = FindingORM.__table__
        extra = finding.extra if hasattr(finding, "extra") else {}
        request_data = finding.request_data if hasattr(finding, "request_data") else None
        response_data = finding.response_data if hasattr(finding, "response_data") else None
        statement = sqlite_insert(table).values(
            fingerprint=fingerprint,
            scanner=finding.scanner,
            url=finding.url,
            method=finding.method,
            param_name=finding.param_name,
            param_location=finding.param_location,
            technique=finding.technique,
            severity=finding.severity,
            confidence=finding.confidence,
            payload=finding.payload,
            evidence=finding.evidence,
            timestamp=getattr(finding, "timestamp", None) or now,
            extra=extra,
            request_data=request_data,
            response_data=response_data,
            occurrences=1,
            last_seen=now,
        ).on_conflict_do_nothing(index_elements=["fingerprint"])

        async with self._engine.begin() as conn:
            inserted = await conn.execute(statement)
            if inserted.rowcount == 1:
                outcome: SaveOutcome = "created"
                existing = (
                    await conn.execute(select(table.c.id).where(table.c.fingerprint == fingerprint))
                ).one()
                finding_id = existing.id
            else:
                existing = (
                    await conn.execute(
                        select(table.c.id, table.c.confidence, table.c.severity)
                        .where(table.c.fingerprint == fingerprint)
                    )
                ).one()
                finding_id = existing.id
                new_strength = strength(finding.confidence, finding.severity)
                old_strength = strength(existing.confidence, existing.severity)
                outcome = "merged"
                if new_strength > old_strength:
                    # Re-check the strength in SQL: another saver may have
                    # upgraded the row between our read and this write.
                    upgraded = await conn.execute(
                        update(table)
                        .where(
                            table.c.fingerprint == fingerprint,
                            _stored_strength() <= _strength_value(new_strength),
                        )
                        .values(
                            confidence=finding.confidence,
                            severity=finding.severity,
                            payload=finding.payload,
                            evidence=finding.evidence,
                            request_data=request_data,
                            response_data=response_data,
                            extra=extra,
                            occurrences=table.c.occurrences + 1,
                            last_seen=now,
                        )
                    )
                    outcome = "upgraded" if upgraded.rowcount == 1 else "merged"
                if outcome == "merged":
                    await conn.execute(
                        update(table)
                        .where(table.c.fingerprint == fingerprint)
                        .values(occurrences=table.c.occurrences + 1, last_seen=now)
                    )

        row = await self.get(finding_id)
        if outcome != "merged" and self.on_saved is not None:
            asyncio.get_running_loop().create_task(self._notify(row or {"id": finding_id}))
        return SaveResult(
            id=finding_id,
            outcome=outcome,
            occurrences=(row or {}).get("occurrences") or 1,
        )

    @staticmethod
    def _row_dict(record: FindingORM) -> dict:
        return public_row_dict(record)

    async def _notify(self, row: dict) -> None:
        try:
            await self.on_saved(row)
        except Exception:
            logger.exception("post-save triage callback failed for finding %s", row.get("id"))

    async def digest_rows(self, limit: int) -> tuple[list[dict], int]:
        """Rows the orchestrator digest shows, and the total number stored.

        F8: selects ONLY the seven digest columns (``DIGEST_COLUMNS``) --
        never ``request_data``/``response_data``, ``evidence`` or ``payload``
        -- orders confirmed findings first and then ``id DESC``, and applies
        *limit*. Returns ``(rows, total)`` so the caller can report the
        real number of omitted findings: ``total - rows shown``, including
        rows never read because of *limit*.

        "Confirmed" (:data:`CONFIRMED_SQL`) is ``confidence = 'confirmed'``
        or ``triage_verdict = 'true_positive'`` (case-insensitive), unless
        triage said ``false_positive``: triage wins, so a finding confirmed
        by a scanner but later triaged false positive is NOT confirmed.
        The ranking is done in SQL, so the newest tentative rows cannot
        hide an older confirmed one from *limit*.
        """
        from sqlalchemy import func, select

        columns = [getattr(FindingORM, name) for name in DIGEST_COLUMNS]
        ordered = (
            select(*columns)
            .order_by(CONFIRMED_SQL.desc(), FindingORM.id.desc())
            .limit(limit)
        )
        # Same cast as ``save``/``list`` above: ``sessionmaker(class_=AsyncSession)``
        # is a sync-typed factory to the checker, so the async context manager
        # only type-checks after the cast (the runtime object is the same).
        session = cast(AsyncSession, self._factory())
        async with session:
            rows = [
                dict(zip(DIGEST_COLUMNS, row, strict=True))
                for row in (await session.execute(ordered)).all()
            ]
            total = (await session.execute(select(func.count(FindingORM.id)))).scalar() or 0
        return rows, int(total)

    async def evidence_rows(self, limit: int = 1000) -> list[dict]:
        """Rows the repeat cutoff (D11) needs to date evidence, additive.

        Same seven digest columns plus ``timestamp``, ``last_seen`` and
        ``technique`` (the columns that let a finding be placed inside a task's
        window and give its failure class; a pwnagent finding's ``scanner`` is
        just ``"pwnagent"``, so the class has to come from ``technique``),
        capped at *limit*. The NEWEST *limit* rows are read (``id DESC`` in
        SQL) and then returned in ascending id order -- with more rows than the
        cap, the earliest ones are the ones dropped, never the newest, so
        recent evidence still confirms a line. Still never a body, header,
        payload, evidence or request/response data.
        """
        from sqlalchemy import select

        names = (*DIGEST_COLUMNS, "timestamp", "last_seen", "technique")
        columns = [getattr(FindingORM, name) for name in names]
        ordered = select(*columns).order_by(FindingORM.id.desc()).limit(limit)
        session = cast(AsyncSession, self._factory())
        async with session:
            rows = list((await session.execute(ordered)).all())
        rows.reverse()
        return [dict(zip(names, row, strict=True)) for row in rows]

    async def list(self, scanner: str | None = None, limit: int = 100, offset: int = 0) -> list[dict]:
        from sqlalchemy import select
        async with self._factory() as session:
            query = select(FindingORM)
            if scanner:
                query = query.where(FindingORM.scanner == scanner)
            query = query.order_by(FindingORM.id.desc()).limit(limit).offset(offset)
            result = await session.execute(query)
            rows = result.scalars().all()
            return [public_row_dict(r) for r in rows]

    async def count(self, scanner: str | None = None) -> int:
        from sqlalchemy import func, select
        async with self._factory() as session:
            query = select(func.count(FindingORM.id))
            if scanner:
                query = query.where(FindingORM.scanner == scanner)
            result = await session.execute(query)
            return result.scalar() or 0

    async def get(self, finding_id: int) -> dict | None:
        from sqlalchemy import select
        async with self._factory() as session:
            result = await session.execute(select(FindingORM).where(FindingORM.id == finding_id))
            record = result.scalar_one_or_none()
            return self._row_dict(record) if record else None

    async def set_triage(
        self,
        finding_id: int,
        verdict: str,
        method: str,
        score: float | None = None,
        reason: str | None = None,
        features: dict | None = None,
    ) -> dict | None:
        """Update triage columns and append an immutable history row. Returns updated row."""
        from sqlalchemy import select
        if reason and len(reason) > 255:
            reason = reason[:252] + "..."
        async with self._factory() as session:
            result = await session.execute(select(FindingORM).where(FindingORM.id == finding_id))
            record = result.scalar_one_or_none()
            if record is None:
                return None
            record.triage_verdict = verdict
            record.triage_method = method
            record.triage_score = score
            record.triage_reason = reason
            if features:
                extra = dict(record.extra or {})
                extra["triage_features"] = features
                record.extra = extra
            session.add(TriageHistoryORM(
                finding_id=finding_id, verdict=verdict, method=method, score=score, reason=reason,
            ))
            await session.commit()
            return self._row_dict(record)

    async def set_cvss(
        self,
        finding_id: int,
        *,
        cvss_vector: str,
        cvss_score: float,
        cvss_severity: str,
    ) -> dict | None:
        """Record the CVSS assessment of one finding (D18). Returns the row.

        The vector and score are stored exactly as assessed (the REST layer
        owns format/range validation); ``cvss_severity`` is derived there.
        ``None`` when no finding has that id.
        """
        from sqlalchemy import select

        # The factory is built from an untyped engine, so it types as the
        # sync Session; cast to the AsyncSession it actually constructs
        # (class_=AsyncSession in __init__). The UPDATE goes through values()
        # rather than imperative attribute assignment: FindingORM's Column
        # attributes type as Column[...] (reportAttributeAccessIssue on write).
        session = cast(AsyncSession, self._factory())
        async with session:
            result = await session.execute(select(FindingORM).where(FindingORM.id == finding_id))
            record = result.scalar_one_or_none()
            if record is None:
                return None
            await session.execute(
                update(FindingORM)
                .where(FindingORM.id == finding_id)
                .values(
                    cvss_vector=cvss_vector,
                    cvss_score=cvss_score,
                    cvss_severity=cvss_severity,
                )
            )
            await session.commit()
            await session.refresh(record)
            return self._row_dict(record)

    async def iter_all(self):
        """Yield every finding row dict ordered by id (for JSONL export)."""
        from sqlalchemy import select
        async with self._factory() as session:
            result = await session.execute(select(FindingORM).order_by(FindingORM.id.asc()))
            for record in result.scalars():
                yield self._row_dict(record)

    async def delete(self, finding_id: int) -> bool:
        from sqlalchemy import select
        async with self._factory() as session:
            result = await session.execute(select(FindingORM).where(FindingORM.id == finding_id))
            record = result.scalar_one_or_none()
            if record:
                await session.delete(record)
                await session.commit()
                return True
            return False
