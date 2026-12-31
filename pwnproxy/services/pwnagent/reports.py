"""Saved reports of PwnAgent (D13 "Informes guardados", contract v1).

A report is a Markdown document a specialist (normally ``pentest-report``)
writes about its work; it lives in the session's own ``hunt.db`` (the same
database/engine :mod:`pwnproxy.services.pwnagent.storage` manages for the work
board) so it survives the run that produced it. Regenerating a report never
overwrites the previous text: every save of the same series is a new
*task-level* version, enforced by the unique index
``uq_hunt_reports_series_version``.

Three ways a report reaches storage, all of them redacting the secrets first
(``pwnproxy.ai.reports.redact``):

* ``save_report`` -- the local tool a specialist calls while working (source
  ``tool``).
* Automatic close -- a ``pentest-report`` task that ends ``done`` without
  having called the tool has its ``summary`` saved as a report when the task
  closes (source ``task_summary``), so no report is lost even if the role has
  no grant for the tool.
* Recovery -- preparing the table backfills one report per ``done`` task of
  that role that carries a summary and no report yet; it never modifies nor
  deletes a task and is idempotent.

The rest of the contract lives here too:

* ``MAX_MARKDOWN_BYTES`` (65536 UTF-8 bytes) is a hard refusal, never a silent
  cut -- a report that exceeds it is rejected with a clear message.
* ``validation`` is computed when reading, from the real triage state of the
  cited findings (``pwnproxy.shared.findings``): ``confirmed`` when the report
  cites findings and every one of them is confirmed (``triage_verdict``
  ``true_positive``, or ``confidence == "confirmed"`` without a verdict),
  ``rejected`` when any was judged ``false_positive``, ``unvalidated``
  otherwise (no finding cited, ``uncertain``, or a finding that no longer
  exists included).
* ``task_summary`` reports get a DETERMINISTIC ``series_id`` derived from the
  ``task_id`` (uuid5), so two concurrent inserts of the same task collide on
  ``uq_hunt_reports_series_version`` and only one row lands.
"""

from __future__ import annotations

import json
import logging
import uuid
from dataclasses import dataclass
from typing import Any, Literal

from sqlalchemy import Boolean, Index, Integer, Text, UniqueConstraint, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import text as sql_text

from pwnproxy.ai.reports.redact import redact_secrets
from pwnproxy.services.hunt.storage import utc_now_iso
from pwnproxy.services.pwnagent.storage import PwnAgentBase

logger = logging.getLogger(__name__)

#: Hard byte cap of one report body (UTF-8), refused when exceeded.
MAX_MARKDOWN_BYTES = 65536

#: Hard byte cap of a report title (UTF-8).
MAX_TITLE_BYTES = 512

#: Maximum number of finding ids one report may cite.
MAX_FINDINGS = 500

#: Role whose closing task summary becomes a report (``pentest-report``).
REPORT_ROLE = "pentest-report"

#: Task summary cap (``pwnproxy.services.pwnagent.service._FIELD_LIMITS``):
#: a summary that fills it may have been cut by the close path.
SUMMARY_CAP_BYTES = 8 * 1024

#: How far below :data:`SUMMARY_CAP_BYTES` a ``task_summary`` can land and
#: still be a cut one: the close cuts on a character boundary (walking back up
#: to three bytes) or reserves room for a truncation marker suffix (the loop's
#: ``"\n…[truncated]"`` is 15 bytes). A summary within this margin of the cap
#: is flagged ``may_be_truncated`` too.
SUMMARY_CUT_MARGIN_BYTES = 32

#: How a report reached storage.
SOURCE_TOOL = "tool"
SOURCE_TASK_SUMMARY = "task_summary"
Source = Literal["tool", "task_summary"]

#: Validation vocabulary of the contract v1.
VALIDATION_CONFIRMED = "confirmed"
VALIDATION_REJECTED = "rejected"
VALIDATION_UNVALIDATED = "unvalidated"
Validation = Literal["confirmed", "rejected", "unvalidated"]

#: The visible text of each validation value (``validation_label``). Not tied to
#: "triage": a specialist can set ``confidence`` to ``confirmed`` as well.
VALIDATION_LABELS: dict[str, str] = {
    VALIDATION_CONFIRMED: "Confirmed",
    VALIDATION_REJECTED: "Rejected",
    VALIDATION_UNVALIDATED: "Not validated",
}

#: ``triage_verdict`` of a finding thrown out. The real vocabulary is
#: ``true_positive`` / ``false_positive`` / ``uncertain`` (``pwnproxy.ai.triage``
#: and the findings REST triage route).
_REJECTED_VERDICTS = frozenset({"false_positive"})

#: ``triage_verdict`` of a finding triage judged real.
_CONFIRMED_VERDICTS = frozenset({"true_positive"})

#: ``confidence`` of a validated finding (``CONFIDENCE_RANK``'s top rung).
_CONFIRMED_CONFIDENCE = "confirmed"


class ReportError(Exception):
    """Base of the report refusals (the route maps them to 4xx)."""


class ReportNotFound(ReportError):
    """Unknown report id (``404``)."""


class ReportVersionExists(ReportError):
    """A concurrent save already created that series version (``409``)."""


class ReportRefusal(ReportError):
    """The payload was refused (``422``) with a readable reason."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


# ── ORM ──────────────────────────────────────────────────────────────────────


class HuntReportORM(PwnAgentBase):
    """One saved report version (D13).

    Every row is immutable: regenerating a report inserts a new ``version`` of
    the same ``series_id`` and never touches the previous row.
    """

    __tablename__ = "hunt_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    #: Stable identity of the report across versions: a uuid4 for ``tool``
    #: reports, and a deterministic uuid5 of the task id for ``task_summary``
    #: (both save paths -- close and recovery -- compute the same one).
    series_id: Mapped[str] = mapped_column(Text, default="")
    version: Mapped[int] = mapped_column(Integer, default=1)
    title: Mapped[str] = mapped_column(Text, default="")
    markdown: Mapped[str] = mapped_column(Text, default="")
    run_id: Mapped[str] = mapped_column(Text, default="")
    task_id: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    agent: Mapped[str] = mapped_column(Text, default="")
    #: JSON list of the cited finding ids (ints), in citation order.
    finding_ids: Mapped[str] = mapped_column(Text, default="[]")
    source: Mapped[str] = mapped_column(Text, default=SOURCE_TOOL)
    may_be_truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[str] = mapped_column(Text, default="")

    __table_args__ = (
        UniqueConstraint("series_id", "version", name="uq_hunt_reports_series_version"),
        Index("ix_hunt_reports_run_id_id", "run_id", "id"),
        Index("ix_hunt_reports_task_id", "task_id"),
    )


# ── Validation (computed on read) ────────────────────────────────────────────


def classify_validation(states: list[dict[str, Any] | None]) -> tuple[Validation, str]:
    """Validation of a report from the triage state of the findings it cites.

    Args:
        states: One entry per cited finding, in citation order: the finding
            row as :meth:`FindingStorage.get` returns it, or ``None`` when the
            finding no longer exists.

    Returns:
        ``(validation, validation_label)``. ``rejected`` wins when any cited
        finding is discarded; ``confirmed`` only when at least one finding is
        cited and every one of them is confirmed; ``unvalidated`` otherwise
        (no findings cited, a missing finding, or a finding still unknown to
        triage).
    """
    if not states:
        return VALIDATION_UNVALIDATED, VALIDATION_LABELS[VALIDATION_UNVALIDATED]
    verdicts = [
        VALIDATION_UNVALIDATED if state is None else _finding_validation(state)
        for state in states
    ]
    if any(verdict == VALIDATION_REJECTED for verdict in verdicts):
        return VALIDATION_REJECTED, VALIDATION_LABELS[VALIDATION_REJECTED]
    if all(verdict == VALIDATION_CONFIRMED for verdict in verdicts):
        return VALIDATION_CONFIRMED, VALIDATION_LABELS[VALIDATION_CONFIRMED]
    return VALIDATION_UNVALIDATED, VALIDATION_LABELS[VALIDATION_UNVALIDATED]


def _finding_validation(state: dict[str, Any]) -> Validation:
    """Validation of one finding from its own ``triage_verdict``/``confidence``.

    ``false_positive`` is rejected; ``true_positive`` or (without a verdict)
    ``confidence == "confirmed"`` is confirmed; ``uncertain`` and anything else
    is unvalidated.
    """
    verdict = state.get("triage_verdict")
    if isinstance(verdict, str):
        normalized = verdict.strip().lower()
        if normalized in _REJECTED_VERDICTS:
            return VALIDATION_REJECTED
        if normalized in _CONFIRMED_VERDICTS:
            return VALIDATION_CONFIRMED
        if normalized:
            return VALIDATION_UNVALIDATED
    confidence = state.get("confidence")
    if isinstance(confidence, str) and confidence.strip().lower() == _CONFIRMED_CONFIDENCE:
        return VALIDATION_CONFIRMED
    return VALIDATION_UNVALIDATED


# ── Record ───────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class ReportRecord:
    """One stored report version, decoded."""

    id: int
    series_id: str
    version: int
    title: str
    markdown: str
    run_id: str
    task_id: str | None
    agent: str
    finding_ids: tuple[int, ...]
    source: str
    may_be_truncated: bool
    created_at: str


def _decode_finding_ids(raw: str | None) -> tuple[int, ...]:
    """The stored JSON list of finding ids, tolerant of a bad row."""
    if not raw:
        return ()
    try:
        decoded = json.loads(raw)
    except (ValueError, TypeError):
        return ()
    if not isinstance(decoded, list):
        return ()
    return tuple(int(value) for value in decoded if isinstance(value, int))


def _record_of(row: HuntReportORM) -> ReportRecord:
    """Published record of one ORM row."""
    return ReportRecord(
        id=int(row.id),
        series_id=str(row.series_id or ""),
        version=int(row.version or 1),
        title=str(row.title or ""),
        markdown=str(row.markdown or ""),
        run_id=str(row.run_id or ""),
        task_id=row.task_id if isinstance(row.task_id, str) and row.task_id else None,
        agent=str(row.agent or ""),
        finding_ids=_decode_finding_ids(row.finding_ids),
        source=str(row.source or SOURCE_TOOL),
        may_be_truncated=bool(row.may_be_truncated),
        created_at=str(row.created_at or ""),
    )


def _summary_item(record: ReportRecord, validation: Validation) -> dict[str, Any]:
    """The contract's ``Resumen`` shape (list item and detail prefix)."""
    return {
        "id": record.id,
        "version": record.version,
        "title": record.title,
        "run_id": record.run_id,
        "task_id": record.task_id,
        "agent": record.agent,
        "created_at": record.created_at,
        "finding_ids": list(record.finding_ids),
        "source": record.source,
        "validation": validation,
        "validation_label": VALIDATION_LABELS[validation],
        "may_be_truncated": record.may_be_truncated,
    }


def _check_markdown(markdown: str) -> None:
    """Refuse an empty or over-cap Markdown body (never a silent cut)."""
    if not markdown.strip():
        raise ReportRefusal("markdown must not be empty")
    size = len(markdown.encode("utf-8"))
    if size > MAX_MARKDOWN_BYTES:
        raise ReportRefusal(
            f"markdown is {size} bytes (UTF-8); the limit is {MAX_MARKDOWN_BYTES} bytes"
        )


def _check_title(title: str) -> str:
    """Refuse an empty or over-cap title; return it trimmed."""
    trimmed = title.strip()
    if not trimmed:
        raise ReportRefusal("title must not be empty")
    if len(trimmed.encode("utf-8")) > MAX_TITLE_BYTES:
        raise ReportRefusal(
            f"title is {len(trimmed.encode('utf-8'))} bytes (UTF-8); the limit is {MAX_TITLE_BYTES} bytes"
        )
    return trimmed


def _normalize_finding_ids(finding_ids: list[int] | tuple[int, ...] | None) -> tuple[int, ...]:
    """Deduplicate the cited node ids, keeping citation order."""
    if not finding_ids:
        return ()
    seen: list[int] = []
    for value in finding_ids:
        number = int(value)
        if number < 1:
            raise ReportRefusal("finding_ids must be positive integers")
        if number not in seen:
            seen.append(number)
    if len(seen) > MAX_FINDINGS:
        raise ReportRefusal(f"at most {MAX_FINDINGS} finding_ids may be cited")
    return tuple(seen)


# ── Storage ──────────────────────────────────────────────────────────────────


class ReportStorage:
    """Async repository over one session's ``hunt.db`` (``hunt_reports``).

    Schema management is delegated to :class:`PwnAgentStorage` (the same
    metadata owns the work-board tables); this class only creates its own table
    if it is not there yet and does every read and write of ``hunt_reports``.
    """

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine
        self._factory = async_sessionmaker(engine, expire_on_commit=False)

    @property
    def engine(self) -> AsyncEngine:
        """The async engine this storage reads and writes."""
        return self._engine

    async def create_table(self) -> None:
        """Create ``hunt_reports`` when missing (idempotent, additive)."""
        table = HuntReportORM.metadata.tables[HuntReportORM.__tablename__]
        async with self._engine.begin() as conn:
            await conn.run_sync(
                lambda sync_conn: HuntReportORM.metadata.create_all(
                    sync_conn, tables=[table], checkfirst=True
                )
            )
        try:
            async with self._engine.begin() as conn:
                await conn.execute(sql_text("PRAGMA journal_mode=WAL"))
        except Exception:  # pragma: no cover - platform dependent
            logger.debug("could not enable WAL on hunt db (hunt_reports)", exc_info=True)

    async def insert(
        self,
        session: AsyncSession,
        *,
        series_id: str,
        version: int,
        title: str,
        markdown: str,
        run_id: str,
        task_id: str | None,
        agent: str,
        finding_ids: tuple[int, ...],
        source: str,
        may_be_truncated: bool,
        created_at: str | None = None,
    ) -> int:
        """Add one report version into an open *session* and return its id.

        The caller commits; the unique index ``uq_hunt_reports_series_version``
        is what makes two concurrent saves of the same version impossible.
        """
        row = HuntReportORM(
            series_id=series_id,
            version=version,
            title=title,
            markdown=markdown,
            run_id=run_id,
            task_id=task_id,
            agent=agent,
            finding_ids=json.dumps(list(finding_ids), separators=(",", ":")),
            source=source,
            may_be_truncated=may_be_truncated,
            created_at=created_at or utc_now_iso(),
        )
        session.add(row)
        await session.flush()
        return int(row.id)

    async def get(self, report_id: int) -> ReportRecord | None:
        """One report version by id, or ``None``."""
        async with self._factory() as session:
            row = await session.get(HuntReportORM, report_id)
            return _record_of(row) if row is not None else None

    async def latest_version(self, series_id: str) -> int:
        """Highest version of *series_id* stored so far (``0`` when none)."""
        async with self._factory() as session:
            result = await session.execute(
                select(HuntReportORM.version)
                .where(HuntReportORM.series_id == series_id)
                .order_by(HuntReportORM.version.desc())
                .limit(1)
            )
            value = result.scalar_one_or_none()
            return int(value or 0)

    async def versions_of(self, series_id: str) -> list[tuple[int, int, str]]:
        """``(id, version, created_at)`` of every version of *series_id*, ascending."""
        async with self._factory() as session:
            result = await session.execute(
                select(HuntReportORM.id, HuntReportORM.version, HuntReportORM.created_at)
                .where(HuntReportORM.series_id == series_id)
                .order_by(HuntReportORM.version.asc())
            )
            return [(int(row[0]), int(row[1]), str(row[2] or "")) for row in result.fetchall()]

    async def list_latest(
        self, *, run_id: str | None, limit: int, offset: int
    ) -> tuple[list[ReportRecord], int]:
        """Latest version of every report series, newest first, plus the total.

        Args:
            run_id: When given, only the reports of that run.
            limit: Page size.
            offset: Page start.
        """
        highest = (
            select(
                HuntReportORM.series_id.label("series_id"),
                func.max(HuntReportORM.version).label("version"),
            )
            .group_by(HuntReportORM.series_id)
            .subquery()
        )
        latest_condition = (HuntReportORM.series_id == highest.c.series_id) & (
            HuntReportORM.version == highest.c.version
        )
        scope = []
        if run_id is not None:
            scope.append(HuntReportORM.run_id == run_id)
        async with self._factory() as session:
            count_result = await session.execute(
                select(func.count())
                .select_from(HuntReportORM)
                .join(highest, latest_condition)
                .where(*scope)
            )
            total = int(count_result.scalar_one() or 0)
            query = (
                select(HuntReportORM)
                .join(highest, latest_condition)
                .where(*scope)
                .order_by(HuntReportORM.created_at.desc(), HuntReportORM.id.desc())
                .limit(limit)
                .offset(offset)
            )
            result = await session.execute(query)
            rows = list(result.scalars().all())
        return [_record_of(row) for row in rows], total

    async def report_id_for_task(self, task_id: str) -> int | None:
        """Highest report id of one task, or ``None`` when the task has none.

        Same rule as the board's batch query
        (:func:`pwnproxy.services.pwnagent.service._report_id_by_task`): the
        highest ``id``, not the highest ``version`` -- a task can own two
        different series, and both places must publish the same id.
        """
        async with self._factory() as session:
            result = await session.execute(
                select(func.max(HuntReportORM.id)).where(HuntReportORM.task_id == task_id)
            )
            value = result.scalar_one_or_none()
            return int(value) if value is not None else None

    async def task_ids_with_reports(self) -> set[str]:
        """Every task id that already owns at least one report."""
        async with self._factory() as session:
            result = await session.execute(
                select(HuntReportORM.task_id).where(HuntReportORM.task_id.is_not(None))
            )
            return {str(row[0]) for row in result.fetchall() if row[0]}


# ── Service ──────────────────────────────────────────────────────────────────


class ReportService:
    """Business logic of the saved reports (one instance per request/engine)."""

    def __init__(
        self,
        engine: AsyncEngine,
        *,
        findings_store: Any | None = None,
    ) -> None:
        """``findings_store`` is a :class:`FindingStorage`-like object (``get``
        is all this service calls); it is fetched lazily from the app when the
        REST layer builds the service."""
        self._storage = ReportStorage(engine)
        self._findings = findings_store

    @property
    def storage(self) -> ReportStorage:
        """The repository this service works through."""
        return self._storage

    async def prepare(self) -> int:
        """Create the table and recover the reports of old closing tasks.

        Returns:
            How many reports the recovery inserted (``0`` on a current base).
        """
        await self._storage.create_table()
        return await self.recover_from_task_summaries()

    async def save(
        self,
        *,
        title: str,
        markdown: str,
        finding_ids: list[int] | None,
        replaces_report_id: int | None,
        run_id: str,
        task_id: str,
        agent: str,
        source: str = SOURCE_TOOL,
        may_be_truncated: bool = False,
    ) -> dict[str, Any]:
        """Store one report version.

        Authorship (``run_id``, ``task_id``, ``agent``) is always the loop's
        own context when the tool saves; the route requires all three (the
        request body enforces it, on top of :meth:`_require_task`). Every save
        names a real task of the active session and must match its run and
        role: there is no taskless save.

        Raises:
            ReportRefusal: Empty/over-cap title or body, unknown or
                cross-run ``replaces_report_id``, a task that is not of the
                active session/run, or a cited finding that does not exist.
            ReportNotFound: ``replaces_report_id`` names no report.
            ReportVersionExists: A concurrent save already took that version.
        """
        clean_title = _check_title(redact_secrets(title))
        clean_markdown = redact_secrets(markdown)
        _check_markdown(clean_markdown)
        cited = _normalize_finding_ids(finding_ids)
        run_id, checked_task_id, agent = await self._require_task(
            run_id=run_id, task_id=task_id, agent=agent
        )
        task_id = checked_task_id  # always a str now (a task is required)
        await self._require_findings(cited)
        series_id, version = await self._next_version(replaces_report_id, run_id)
        try:
            async with self._storage.engine.begin() as conn:
                session = AsyncSession(bind=conn)
                report_id = await self._storage.insert(
                    session,
                    series_id=series_id,
                    version=version,
                    title=clean_title,
                    markdown=clean_markdown,
                    run_id=run_id,
                    task_id=task_id,
                    agent=agent,
                    finding_ids=cited,
                    source=source,
                    may_be_truncated=may_be_truncated,
                )
        except IntegrityError as exc:
            raise ReportVersionExists(
                f"report version {version} of series {series_id} already exists"
            ) from exc
        return {"id": report_id, "version": version, "series_id": series_id}

    async def _require_findings(self, cited: tuple[int, ...]) -> None:
        """Refuse any cited finding id that does not exist (when a store is wired)."""
        if not cited or self._findings is None:
            return
        missing: list[int] = []
        for value in cited:
            found = await self._findings.get(value)
            if found is None:
                missing.append(value)
        if missing:
            raise ReportRefusal(
                f"unknown finding_id(s): {', '.join(str(value) for value in missing)}"
            )

    async def _require_task(
        self, *, run_id: str, task_id: str | None, agent: str
    ) -> tuple[str, str, str]:
        """Validate the authorship of a save against the real task of the session.

        The route never trusts the body: ``run_id``/``task_id``/``agent`` are
        accepted only when they describe a task that actually exists in the
        ACTIVE session's ``hunt_tasks``, and the task must belong to ``run_id``
        and have ``agent`` as its role. A request can neither invent a task nor
        borrow another run's task or role, and there is no taskless save.

        Returns:
            The validated ``(run_id, task_id, agent)`` triple (the task's own
            values).

        Raises:
            ReportRefusal: ``task_id`` is missing or names no task of the active
                session, or the task belongs to a different run, or ``agent``
                does not match the task's role.
        """
        if not task_id:
            raise ReportRefusal("task_id must not be empty")
        async with self._storage.engine.begin() as conn:
            result = await conn.exec_driver_sql(
                "SELECT run_id, role FROM hunt_tasks WHERE id = ?", (task_id,)
            )
            row = result.fetchone()
        if row is None:
            raise ReportRefusal(f"unknown task_id: {task_id}")
        task_run_id, task_role = str(row[0] or ""), str(tuple(row)[1] or "")
        if run_id and task_run_id != run_id:
            raise ReportRefusal(
                f"task_id {task_id} belongs to another run and cannot be used here"
            )
        if not agent:
            raise ReportRefusal("agent must not be empty")
        if agent != task_role:
            raise ReportRefusal(
                f"agent {agent} does not match the role of task {task_id}"
            )
        return task_run_id or run_id, task_id, task_role or agent

    async def _next_version(self, replaces_report_id: int | None, run_id: str) -> tuple[str, int]:
        """``(series_id, next version)`` for a save in *run_id*."""
        if replaces_report_id is None:
            return _new_series_id(), 1
        previous = await self._storage.get(replaces_report_id)
        if previous is None:
            raise ReportNotFound(f"Report {replaces_report_id} not found")
        if previous.run_id != run_id:
            raise ReportRefusal(
                f"Report {replaces_report_id} belongs to another run and cannot be replaced"
            )
        latest = await self._storage.latest_version(previous.series_id)
        return previous.series_id, latest + 1

    async def list_latest(
        self, *, run_id: str | None, limit: int, offset: int
    ) -> dict[str, Any]:
        """The contract's list answer: ``{"items": [...], "total": n}``."""
        records, total = await self._storage.list_latest(run_id=run_id, limit=limit, offset=offset)
        items = []
        for record in records:
            validation, _label = await self._validation_of(record.finding_ids)
            items.append(_summary_item(record, validation))
        return {"items": items, "total": total}

    async def get(self, report_id: int) -> dict[str, Any]:
        """The contract's detail answer: summary + ``markdown`` + ``versions``."""
        record = await self._storage.get(report_id)
        if record is None:
            raise ReportNotFound(f"Report {report_id} not found")
        validation, _label = await self._validation_of(record.finding_ids)
        item = _summary_item(record, validation)
        item["markdown"] = record.markdown
        item["versions"] = [
            {"id": report_id_of, "version": version, "created_at": created_at}
            for report_id_of, version, created_at in await self._storage.versions_of(
                record.series_id
            )
        ]
        return item

    async def download(self, report_id: int) -> ReportRecord:
        """The record of one report version, for the ``.md`` download."""
        record = await self._storage.get(report_id)
        if record is None:
            raise ReportNotFound(f"Report {report_id} not found")
        return record

    async def report_id_for_task(self, task_id: str) -> int | None:
        """Latest report id of one board task (``None`` when it has none)."""
        return await self._storage.report_id_for_task(task_id)

    async def on_task_done(self, task_id: str, role: str) -> dict[str, Any] | None:
        """Save the automatic report of a closing ``pentest-report`` task.

        A task that already owns a report (it called ``save_report``) gets no
        second one; anything else is a no-op.

        Returns:
            The saved summary item, or ``None`` when nothing was saved.
        """
        if role != REPORT_ROLE:
            return None
        saved = await self._auto_save_task(task_id)
        if saved is None:
            return None
        record, validation = saved
        return _summary_item(record, validation)

    async def recover_from_task_summaries(self) -> int:
        """Backfill one report per ``done`` report-role task with a summary.

        Idempotent: a task that already owns a report is skipped, and the
        ``uq_hunt_reports_series_version`` index makes a concurrent backfill
        converge to a single row. Tasks are never modified nor deleted.

        Returns:
            How many reports were inserted.
        """
        async with self._storage.engine.begin() as conn:
            result = await conn.exec_driver_sql(
                "SELECT id, run_id, role, summary, closed_at, updated_at, created_at, title "
                "FROM hunt_tasks WHERE role = ? AND status = 'done' "
                "AND summary IS NOT NULL AND summary != '' "
                "ORDER BY COALESCE(closed_at, updated_at, created_at) ASC, id ASC",
                (REPORT_ROLE,),
            )
            rows: list[tuple[Any, ...]] = [tuple(row) for row in result.fetchall()]
        if not rows:
            return 0
        existing = await self._storage.task_ids_with_reports()
        inserted = 0
        for raw_row in rows:
            task_id, run_id = raw_row[0], raw_row[1]
            summary, closed_at = raw_row[3], raw_row[4]
            updated_at, created_at = raw_row[5], raw_row[6]
            task_title = raw_row[7]
            key = str(task_id)
            if key in existing:
                continue
            text_value = str(summary)
            report = await self._insert_task_summary(
                series_id=_task_summary_series_id(key),
                task_id=key,
                run_id=str(run_id or ""),
                title=_task_summary_title(key, task_title),
                markdown=text_value,
                created_at=str(closed_at or updated_at or created_at or utc_now_iso()),
                agent=REPORT_ROLE,
            )
            if report is not None:
                inserted += 1
                existing.add(key)
        return inserted

    async def _auto_save_task(self, task_id: str) -> tuple[ReportRecord, Validation] | None:
        """Automatic report of one closing task, or ``None`` when none applies."""
        existing = await self._storage.report_id_for_task(task_id)
        if existing is not None:
            return None
        async with self._storage.engine.begin() as conn:
            result = await conn.exec_driver_sql(
                "SELECT run_id, summary, closed_at, title FROM hunt_tasks WHERE id = ?",
                (task_id,),
            )
            row = result.fetchone()
        if row is None:
            return None
        run_id, summary, closed_at, task_title = tuple(row)
        if not summary or not str(summary).strip():
            return None
        record = await self._insert_task_summary(
            series_id=_task_summary_series_id(task_id),
            task_id=task_id,
            run_id=str(run_id or ""),
            title=_task_summary_title(task_id, task_title),
            markdown=str(summary),
            created_at=str(closed_at or utc_now_iso()),
            agent=REPORT_ROLE,
        )
        if record is None:
            return None
        return record, await self._current_validation(record)

    async def _insert_task_summary(
        self,
        *,
        series_id: str,
        task_id: str,
        run_id: str,
        title: str,
        markdown: str,
        created_at: str,
        agent: str,
    ) -> ReportRecord | None:
        """Insert a ``task_summary`` report, redacted and capped by the contract.

        ``may_be_truncated`` is measured on the ORIGINAL summary (before
        redaction): a summary that filled the close cap and was shortened by
        redaction still says "may have been cut". It is also true when the
        stored text lands within :data:`SUMMARY_CUT_MARGIN_BYTES` of the cap
        (the close cuts on a character boundary or with a truncation suffix)
        and when the body had to be cut to :data:`MAX_MARKDOWN_BYTES`.

        Returns:
            The stored record, or ``None`` when a concurrent save already took
            the series version (or the task belongs to a report by now).
        """
        original_bytes = len(markdown.encode("utf-8"))
        clean_markdown = redact_secrets(markdown)
        if not clean_markdown.strip():
            return None
        clean_bytes = len(clean_markdown.encode("utf-8"))
        may_be_truncated = (
            original_bytes >= SUMMARY_CAP_BYTES - SUMMARY_CUT_MARGIN_BYTES
            or clean_bytes >= SUMMARY_CAP_BYTES - SUMMARY_CUT_MARGIN_BYTES
        )
        if clean_bytes > MAX_MARKDOWN_BYTES:
            clean_markdown = _truncate_utf8(clean_markdown, MAX_MARKDOWN_BYTES)
            may_be_truncated = True
        try:
            async with self._storage.engine.begin() as conn:
                session = AsyncSession(bind=conn)
                report_id = await self._storage.insert(
                    session,
                    series_id=series_id,
                    version=1,
                    title=_check_title(redact_secrets(title)),
                    markdown=clean_markdown,
                    run_id=run_id,
                    task_id=task_id,
                    agent=agent,
                    finding_ids=(),
                    source=SOURCE_TASK_SUMMARY,
                    may_be_truncated=may_be_truncated,
                    created_at=created_at,
                )
        except IntegrityError:
            logger.info("report series %s already exists; task %s skipped", series_id, task_id)
            return None
        record = await self._storage.get(report_id)
        return record

    async def _validation_of(self, finding_ids: tuple[int, ...]) -> tuple[Validation, str]:
        """The contract's validation for those cited finding ids."""
        if not finding_ids:
            return VALIDATION_UNVALIDATED, VALIDATION_LABELS[VALIDATION_UNVALIDATED]
        states: list[dict[str, Any] | None] = []
        for value in finding_ids:
            found = None
            if self._findings is not None:
                found = await self._findings.get(value)
            states.append(found if isinstance(found, dict) else None)
        return classify_validation(states)

    async def _current_validation(self, record: ReportRecord) -> Validation:
        """Validation of a just-stored record."""
        validation, _label = await self._validation_of(record.finding_ids)
        return validation


#: Namespace of the deterministic ``task_summary`` series ids (uuid5).
_TASK_SUMMARY_NAMESPACE = uuid.UUID("2f0d6a5e-3c59-4f89-9d2a-9d1b1f0c6a51")


def _new_series_id() -> str:
    """A fresh series id (uuid4 string)."""
    return str(uuid.uuid4())


def _task_summary_series_id(task_id: str) -> str:
    """Deterministic series id of the ``task_summary`` report of *task_id*.

    A uuid5 derived from the task id: both the automatic close and the
    recovery path compute the same ``series_id`` for the same task, so two
    concurrent inserts (or a recovery racing a close) collide on
    ``uq_hunt_reports_series_version`` and only one row lands.
    """
    return str(uuid.uuid5(_TASK_SUMMARY_NAMESPACE, task_id))


def _truncate_utf8(text: str, max_bytes: int) -> str:
    """The longest prefix of *text* that fits in *max_bytes* UTF-8 bytes.

    Never splits a character: the cut walks back to a character boundary.
    """
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def _task_summary_title(task_id: str, task_title: Any) -> str:
    """Title of an automatic/recovered report: the task's own title, or a fallback.

    The task title is redacted and cut to :data:`MAX_TITLE_BYTES` on a character
    boundary; an empty title keeps the stable ``Task report <id prefix>`` text.
    """
    raw = str(task_title) if isinstance(task_title, str) else ""
    clean = _truncate_utf8(redact_secrets(raw).strip(), MAX_TITLE_BYTES).strip()
    if clean:
        return clean
    return f"Task report {task_id[:8]}"


__all__ = [
    "MAX_FINDINGS",
    "MAX_MARKDOWN_BYTES",
    "MAX_TITLE_BYTES",
    "REPORT_ROLE",
    "SOURCE_TASK_SUMMARY",
    "SOURCE_TOOL",
    "SUMMARY_CAP_BYTES",
    "VALIDATION_LABELS",
    "ReportError",
    "ReportNotFound",
    "ReportRecord",
    "ReportRefusal",
    "ReportService",
    "ReportStorage",
    "ReportVersionExists",
    "HuntReportORM",
    "classify_validation",
]
