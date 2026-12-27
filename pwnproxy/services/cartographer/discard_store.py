"""Persistence and state transitions of the branch discards (D19, J2b).

The pure rules (key from a tree node, published reasons, ``detail`` cleaning,
who may do what, per-item counting) live in
:mod:`pwnproxy.services.cartographer.discards`; this module is the only place
that reads and writes the ``cartographer_discards`` table.

Contract highlights (``openspec/changes/cartographer-signal-map/design.md``,
D19 + «Aclaraciones para J2b»):

- **Write first, check after**: creating is an ``INSERT`` and, inside the same
  transaction, the checks that depend on other rows (active ancestor, a
  person's earlier decision, the 100/500 caps). A failure rolls back and leaves
  no row. The key collision comes from the partial unique index
  (``IntegrityError`` -> ``already_live``), never from a prior ``SELECT``;
  the INSERT also takes SQLite's write lock, so two concurrent requests can
  neither pass the caps nor the ancestor rule together.
- **Transitions without races**: deciding and revoking are conditional
  ``UPDATE ... WHERE id = ? AND status IN (...)`` statements whose rowcount
  says whether it happened (0 -> ``not_proposed``/``not_live``/404).
- **What each decision stores**: full-scope create, confirm and reject write
  ``decided_by``, ``decided_at``, ``decided_run_id`` (the newest run of the
  session, ``_select_runs`` order) and ``rows_at_decision`` (the item's
  ``endpoint_count`` at decision time). Revoking writes only ``decided_by``
  and ``decided_at``: the ``decided_run_id``/``rows_at_decision`` of the
  confirmation stay.
- **Counts in ONE pass**: every item's ``endpoint_count``/``shared_count``/
  ``risk_counts``/``new_since_count``/``node`` come from one call to
  :func:`~pwnproxy.services.cartographer.discards.count_discard_targets` over
  the cached endpoint view, inside ``asyncio.to_thread`` — never one traversal
  per item.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal, cast

from sqlalchemy import func, select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from pwnproxy.services.cartographer.discards import (
    CLOSED_STATUSES,
    CONFLICT_ALREADY_LIVE,
    CONFLICT_COVERED_BY_ACTIVE,
    CONFLICT_DECIDED_BY_USER,
    CONFLICT_MESSAGES,
    CONFLICT_NOT_LIVE,
    CONFLICT_NOT_PROPOSED,
    CONFLICT_TOO_MANY_LIVE,
    CONFLICT_TOO_MANY_PROPOSED,
    DISCARD_REASONS,
    DISCARD_STATUSES,
    FULL_SCOPE,
    LIVE_STATUSES,
    MAX_LIVE_DISCARDS,
    MAX_PENDING_PROPOSALS,
    RISK_KEYS,
    CountTarget,
    DiscardCounts,
    DiscardSet,
    LiveDiscard,
    allowed_actions,
    author_for_scope,
    count_discard_targets,
    initial_status,
    normalize_scope,
    prefix_segments,
    reason_label,
)
from pwnproxy.services.cartographer.merge import MergeRecord
from pwnproxy.services.cartographer.storage import (
    CartographerStorage,
    DiscardORM,
    DiscardView,
)

logger = logging.getLogger(__name__)

#: Fixed 404 texts (English, like the rest of the API; never echo the input).
DISCARD_NOT_FOUND_DETAIL = "Discard not found"
BRANCH_NOT_FOUND_DETAIL = "No endpoint row belongs to this branch"


class DiscardNotFound(LookupError):
    """404 with a fixed message: unknown discard id or a branch without rows."""

    def __init__(self, message: str) -> None:
        super().__init__(message)


class DiscardConflict(Exception):
    """A D19 conflict: 409 with ``detail = {reason, message, discard_id}``.

    ``message`` is the fixed sentence the client shows verbatim; clients never
    translate ``reason``. ``discard_id`` is the live row / most specific active
    ancestor / previous person decision, or ``None`` for the caps.
    """

    def __init__(self, reason: str, discard_id: int | None = None) -> None:
        self.reason = reason
        self.discard_id = discard_id
        self.message = CONFLICT_MESSAGES[reason]
        super().__init__(self.message)

    def detail(self) -> dict[str, Any]:
        """JSON-safe ``detail`` published by the API."""
        return {
            "reason": self.reason,
            "message": self.message,
            "discard_id": self.discard_id,
        }


class DiscardForbidden(PermissionError):
    """The caller may not do that to this row (403, fixed text in the router)."""


class _LiveKeyTaken(Exception):
    """Internal: the partial unique index saw a live discard with this key."""


@dataclass(frozen=True)
class DiscardChange:
    """Outcome of a mutation: the published item plus the session status counts."""

    item: dict[str, Any]
    counts: dict[str, int]


def _utc_now_iso() -> str:
    """UTC timestamp of a create/decision/revoke (ISO 8601, same as runs)."""
    return datetime.now(UTC).isoformat()


def _status_counts(rows: list[DiscardORM]) -> dict[str, int]:
    """Four-status tally of the session, zeros included."""
    counts = {status: 0 for status in DISCARD_STATUSES}
    for row in rows:
        if row.status in counts:
            counts[row.status] += 1
    return counts


def _count_target(row: DiscardORM) -> CountTarget:
    """Reduce a row to the fields the counter rules read."""
    return CountTarget(
        id=int(row.id),
        host=row.host or "",
        path_prefix=row.path_prefix or "",
        status=row.status,
        decided_run_id=row.decided_run_id,
    )


def _live_set(
    rows: list[DiscardORM], *, exclude_id: int | None = None
) -> DiscardSet:
    """Live-discard coverage index over ``rows`` (active rows are the cover)."""
    return DiscardSet(
        LiveDiscard(
            id=int(row.id),
            host=row.host or "",
            path_prefix=row.path_prefix or "",
            status=row.status,
            reason=row.reason or "",
            decided_run_id=row.decided_run_id,
        )
        for row in rows
        if row.status in LIVE_STATUSES and int(row.id) != exclude_id
    )


def _list_sort_key(row: DiscardORM) -> tuple[int, int]:
    """proposed, then active, then closed; newest (highest ``id``) first."""
    group = {"proposed": 0, "active": 1}.get(row.status, 2)
    return (group, -int(row.id))


def _rowcount(result: Any) -> int:
    """Rows changed by a DML statement (the session types it as ``Result``)."""
    return int(cast(CursorResult[Any], result).rowcount or 0)


def discard_item(
    row: DiscardORM,
    *,
    counts: DiscardCounts,
    scope: str | None,
) -> dict[str, Any]:
    """Published item of one discard row (same shape in every route, D19).

    ``can_confirm``/``can_reject``/``can_revoke`` come from
    :func:`~pwnproxy.services.cartographer.discards.allowed_actions` — the same
    function the API routes use to refuse, so the UI and the routes can never
    disagree.
    """
    actions = allowed_actions(
        status=row.status,
        created_by=row.created_by or "",
        scope=scope,
    )
    return {
        "id": int(row.id),
        "host": row.host or "",
        "path_prefix": row.path_prefix or "",
        "node": counts.node,
        "reason": row.reason or "",
        "reason_label": reason_label(row.reason or ""),
        "detail": row.detail or "",
        "status": row.status,
        "created_by": row.created_by or "",
        "created_at": row.created_at or "",
        "decided_by": row.decided_by,
        "decided_at": row.decided_at,
        "rows_at_decision": row.rows_at_decision,
        "endpoint_count": counts.endpoint_count,
        "shared_count": counts.shared_count,
        "risk_counts": {key: int(counts.risk_counts.get(key, 0)) for key in RISK_KEYS},
        "new_since_count": counts.new_since_count,
        "can_confirm": actions.confirm,
        "can_reject": actions.reject,
        "can_revoke": actions.revoke,
    }


class DiscardStore:
    """Discards of one session: list, create, decide and revoke (D19, J2b).

    One instance per request over the session's cartographer storage; the
    cached endpoint view (``storage.load_discard_view``) is shared with
    ``/map`` and ``/tree`` and never rebuilt here.
    """

    def __init__(self, storage: CartographerStorage, *, session_id: str) -> None:
        """Bind to the session's storage and session name.

        Args:
            storage: Cartographer repository of the session (view + engine).
            session_id: Session name, the same value ``/map`` and ``/tree``
                pass to the run selection.
        """
        self._storage = storage
        self._session_id = session_id
        self._factory = async_sessionmaker(storage.engine, expire_on_commit=False)

    # -- reads ------------------------------------------------------------------

    async def _all_rows(self) -> list[DiscardORM]:
        """Every discard row of the session (the audit log, oldest first)."""
        async with self._factory() as session:
            result = await session.execute(select(DiscardORM).order_by(DiscardORM.id))
            return list(result.scalars().all())

    async def _row_by_id(self, discard_id: int) -> DiscardORM | None:
        """One row in its own short session (never shares the write transaction)."""
        async with self._factory() as session:
            return await session.get(DiscardORM, discard_id)

    async def _view_context(self) -> DiscardView | None:
        """Cached view of every run (or ``None`` when the session has none)."""
        return await self._storage.load_discard_view(session_id=self._session_id)

    async def _count(
        self,
        targets: list[CountTarget],
        rows: list[DiscardORM],
        context: DiscardView | None,
    ) -> dict[int, DiscardCounts]:
        """Today's counts of every target in ONE pass over the cached rows.

        Runs in a worker thread (``asyncio.to_thread``): the traversal is over
        the cached view rows with a dictionary keyed by ``(host, prefix)``,
        never per item. Without runs every target gets zero counts.
        """
        if not targets:
            return {}
        view_rows: tuple[MergeRecord, ...] = ()
        segments: dict[int, tuple[str, ...]] = {}
        ordinals: dict[str, int] | None = None
        if context is not None:
            view_rows = context.view.rows
            segments = dict(context.view.segments)
            ordinals = dict(context.ordinals)
        return await asyncio.to_thread(
            count_discard_targets,
            targets,
            rows=view_rows,
            segments=segments,
            discards=_live_set(rows),
            ordinals=ordinals,
        )

    async def _change(self, discard_id: int, *, scope: str | None) -> DiscardChange:
        """Published item of ``discard_id`` plus the session status counts."""
        rows = await self._all_rows()
        row = next((r for r in rows if int(r.id) == discard_id), None)
        if row is None:
            raise DiscardNotFound(DISCARD_NOT_FOUND_DETAIL)
        context = await self._view_context()
        computed = await self._count([_count_target(row)], rows, context)
        return DiscardChange(
            item=discard_item(row, counts=computed[discard_id], scope=scope),
            counts=_status_counts(rows),
        )

    async def list(
        self,
        *,
        status: str | None,
        limit: int,
        offset: int,
        scope: str | None,
    ) -> dict[str, Any]:
        """Envelope of ``GET /api/v1/cartographer/discards``.

        ``counts`` is the four-status tally of the whole session (``status``
        not applied). ``total`` is how many rows pass ``status`` before
        pagination. Items are ordered proposed -> active -> closed, newest
        (``id`` descending) first inside each group.

        Args:
            status: One of :data:`DISCARD_STATUSES`, or ``None`` for all.
            limit: Page size (the route validates 1..1000).
            offset: First row to return.
            scope: Token scope of the caller (``full``/``agent``/missing).

        Returns:
            ``{reasons, counts, total, items}``.
        """
        rows = await self._all_rows()
        context = await self._view_context()
        targets = [_count_target(row) for row in rows]
        computed = await self._count(targets, rows, context)
        ordered = sorted(rows, key=_list_sort_key)
        if status is not None:
            ordered = [row for row in ordered if row.status == status]
        total = len(ordered)
        page = ordered[offset : offset + limit]
        return {
            "reasons": [reason.to_dict() for reason in DISCARD_REASONS],
            "counts": _status_counts(rows),
            "total": total,
            "items": [
                discard_item(
                    row,
                    counts=computed.get(int(row.id), DiscardCounts()),
                    scope=scope,
                )
                for row in page
            ],
        }

    # -- writes -----------------------------------------------------------------

    async def create(
        self,
        *,
        host: str,
        path_prefix: str,
        reason: str,
        detail: str,
        scope: str | None,
    ) -> DiscardChange:
        """Create a discard for a branch that has rows (D19).

        An ``agent`` token creates a ``proposed`` row (all decision fields
        ``null``); a ``full`` token creates an ``active`` row with
        ``decided_by="user"``, ``decided_at``, ``decided_run_id`` (newest run)
        and ``rows_at_decision``.

        Checks, in D19 order (each refusal leaves no row behind):

        1. the branch has no row at all in the cached view -> 404;
        2. ``INSERT``: the partial unique index turns a live key into
           ``already_live`` (409) even under concurrent requests;
        3. inside the same transaction, AFTER the insert: an active ancestor
           (``covered_by_active``), a person's previous rejection or revocation
           of the key (``decided_by_user``, agent only) and the 100 pending /
           500 live caps (the counts include the row just inserted).

        Args:
            host: Host component of the discard key.
            path_prefix: Canonical path prefix (``""`` = the whole host).
            reason: Reason key from the published vocabulary.
            detail: Already validated and cleaned detail text.
            scope: Token scope of the caller (``full``/``agent``/missing).

        Returns:
            The published item and the session status counts, after commit.

        Raises:
            DiscardNotFound: No row belongs to the branch.
            DiscardConflict: ``already_live``, ``covered_by_active``,
                ``decided_by_user``, ``too_many_proposed`` or ``too_many_live``.
        """
        author = author_for_scope(scope)
        status = initial_status(scope)
        context = await self._view_context()
        rows = await self._all_rows()
        preview_target = CountTarget(
            id=0, host=host, path_prefix=path_prefix, status=status
        )
        preview = (await self._count([preview_target], rows, context))[0]
        if preview.endpoint_count + preview.shared_count == 0:
            raise DiscardNotFound(BRANCH_NOT_FOUND_DETAIL)
        now = _utc_now_iso()
        decided = status == "active"
        latest_run_id = context.latest_run_id if context is not None else None
        row = DiscardORM(
            host=host,
            path_prefix=path_prefix,
            reason=reason,
            detail=detail,
            status=status,
            created_by=author,
            created_at=now,
            decided_by=author if decided else None,
            decided_at=now if decided else None,
            decided_run_id=latest_run_id if decided else None,
            rows_at_decision=preview.endpoint_count if decided else None,
        )
        try:
            async with self._factory() as session:
                session.add(row)
                try:
                    await session.flush()
                except IntegrityError:
                    await session.rollback()
                    raise _LiveKeyTaken from None
                new_id = int(row.id)
                try:
                    await self._check_create_conflicts(
                        session,
                        new_id=new_id,
                        host=host,
                        path_prefix=path_prefix,
                        status=status,
                    )
                    await session.commit()
                except BaseException:
                    await session.rollback()
                    raise
        except _LiveKeyTaken:
            raise DiscardConflict(
                CONFLICT_ALREADY_LIVE,
                await self._live_id_for_key(host, path_prefix),
            ) from None
        return await self._change(new_id, scope=scope)

    async def decide(
        self,
        *,
        discard_id: int,
        decision: Literal["confirm", "reject"],
        scope: str | None,
    ) -> DiscardChange:
        """Confirm or reject a proposed discard (route restricted to ``full``).

        Confirming turns it ``active`` (it hides from then on); rejecting
        leaves it ``rejected``. Both write ``decided_by="user"``,
        ``decided_at``, ``decided_run_id`` (newest run of the session) and
        ``rows_at_decision`` (the item's ``endpoint_count`` at decision time).

        Race-free: conditional ``UPDATE ... WHERE id = ? AND status =
        'proposed'`` and a rowcount check — two concurrent decisions leave
        exactly one and the loser gets ``not_proposed`` (409).

        Args:
            discard_id: Row to decide.
            decision: ``"confirm"`` or ``"reject"``.
            scope: Token scope of the caller, required keyword-only like in
                :meth:`create` and :meth:`revoke` (the full route passes
                ``_scope_of(request)``): a missing scope must never mean "a
                person"; ``None`` or anything but ``full`` fails closed.

        Returns:
            The published item and the session status counts, after commit.

        Raises:
            DiscardNotFound: No row with that id.
            DiscardConflict: ``not_proposed`` when the row is no longer waiting.
            DiscardForbidden: The caller's scope may not decide (the route
                already restricts this action to ``full``).
        """
        rows = await self._all_rows()
        row = next((r for r in rows if int(r.id) == discard_id), None)
        if row is None:
            raise DiscardNotFound(DISCARD_NOT_FOUND_DETAIL)
        if row.status != "proposed":
            raise DiscardConflict(CONFLICT_NOT_PROPOSED, discard_id)
        actions = allowed_actions(
            status=row.status,
            created_by=row.created_by or "",
            scope=scope,
        )
        permitted = actions.confirm if decision == "confirm" else actions.reject
        if not permitted:
            raise DiscardForbidden()
        host = row.host or ""
        path_prefix = row.path_prefix or ""
        context = await self._view_context()
        targets = [
            CountTarget(
                id=discard_id,
                host=host,
                path_prefix=path_prefix,
                status="proposed",
            )
        ]
        preview = (await self._count(targets, rows, context))[discard_id]
        status = "active" if decision == "confirm" else "rejected"
        now = _utc_now_iso()
        latest_run_id = context.latest_run_id if context is not None else None
        async with self._factory() as session:
            result = await session.execute(
                update(DiscardORM)
                .where(DiscardORM.id == discard_id, DiscardORM.status == "proposed")
                .values(
                    status=status,
                    decided_by="user",
                    decided_at=now,
                    decided_run_id=latest_run_id,
                    rows_at_decision=preview.endpoint_count,
                )
            )
            if _rowcount(result) == 0:
                await session.rollback()
                current = await self._row_by_id(discard_id)
                if current is None:
                    raise DiscardNotFound(DISCARD_NOT_FOUND_DETAIL)
                raise DiscardConflict(CONFLICT_NOT_PROPOSED, discard_id)
            await session.commit()
        return await self._change(discard_id, scope=scope)

    async def revoke(
        self,
        *,
        discard_id: int,
        scope: str | None,
    ) -> DiscardChange:
        """Revoke a live discard (``full``: any live row; ``agent``: its own proposed).

        Writes only ``decided_by`` (who revoked) and ``decided_at``: the
        ``decided_run_id`` and ``rows_at_decision`` of the confirmation are
        preserved (``null`` when it was never confirmed). Closed rows answer
        ``not_live`` (409) even for an agent; a live row the caller may not
        touch answers :class:`DiscardForbidden` (403) — the decision comes
        from :func:`allowed_actions`.

        Race-free: conditional ``UPDATE ... WHERE id = ? AND status IN (...)``
        and a rowcount check.

        Args:
            discard_id: Row to revoke.
            scope: Token scope of the caller (``full``/``agent``/missing).

        Returns:
            The published item and the session status counts, after commit.

        Raises:
            DiscardNotFound: No row with that id.
            DiscardConflict: ``not_live`` when the row is already closed.
            DiscardForbidden: The caller may not revoke this live row.
        """
        author = author_for_scope(scope)
        full = normalize_scope(scope) == FULL_SCOPE
        row = await self._row_by_id(discard_id)
        if row is None:
            raise DiscardNotFound(DISCARD_NOT_FOUND_DETAIL)
        if row.status not in LIVE_STATUSES:
            raise DiscardConflict(CONFLICT_NOT_LIVE, discard_id)
        actions = allowed_actions(
            status=row.status,
            created_by=row.created_by or "",
            scope=scope,
        )
        if not actions.revoke:
            raise DiscardForbidden()
        conditions = [DiscardORM.id == discard_id]
        if full:
            conditions.append(DiscardORM.status.in_(LIVE_STATUSES))
        else:
            conditions.append(DiscardORM.status == "proposed")
            conditions.append(DiscardORM.created_by == "agent")
        # The UPDATE is the first statement of its own transaction: SQLite's
        # write lock is waited for (busy timeout) instead of failing on a
        # read-to-write snapshot upgrade, so a racing revoke gets its 409/403.
        async with self._factory() as session:
            result = await session.execute(
                update(DiscardORM)
                .where(*conditions)
                .values(
                    status="revoked",
                    decided_by=author,
                    decided_at=_utc_now_iso(),
                )
            )
            if _rowcount(result) == 0:
                await session.rollback()
                current = await self._row_by_id(discard_id)
                if current is None:
                    raise DiscardNotFound(DISCARD_NOT_FOUND_DETAIL)
                if current.status not in LIVE_STATUSES:
                    raise DiscardConflict(CONFLICT_NOT_LIVE, discard_id)
                raise DiscardForbidden()
            await session.commit()
        return await self._change(discard_id, scope=scope)

    # -- helpers ----------------------------------------------------------------

    async def _rows_where(
        self, session: AsyncSession, *conditions: Any
    ) -> list[DiscardORM]:
        """Rows of the session filtered by ``conditions`` (oldest first)."""
        query = select(DiscardORM).order_by(DiscardORM.id)
        if conditions:
            query = query.where(*conditions)
        result = await session.execute(query)
        return list(result.scalars().all())

    async def _status_counts_in(self, session: AsyncSession) -> dict[str, int]:
        """Four-status tally read inside an open transaction."""
        result = await session.execute(
            select(DiscardORM.status, func.count()).group_by(DiscardORM.status)
        )
        counts = {status: 0 for status in DISCARD_STATUSES}
        for status, total in result.all():
            if status in counts:
                counts[status] = int(total)
        return counts

    async def _check_create_conflicts(
        self,
        session: AsyncSession,
        *,
        new_id: int,
        host: str,
        path_prefix: str,
        status: str,
    ) -> None:
        """D19 conflict table, AFTER the INSERT and inside its transaction.

        Order (first match wins): ``covered_by_active`` (most specific active
        ancestor), ``decided_by_user`` (agent only: the last row of this key
        was rejected or revoked by a person), ``too_many_proposed`` (100) and
        ``too_many_live`` (500). ``already_live`` already came from the unique
        index. The counts include the row just inserted.
        """
        live = await self._rows_where(session, DiscardORM.status.in_(LIVE_STATUSES))
        covering = _live_set(live, exclude_id=new_id).active_covering(
            host, prefix_segments(path_prefix)
        )
        if covering:
            raise DiscardConflict(CONFLICT_COVERED_BY_ACTIVE, covering[0].id)
        if status == "proposed":
            previous = await self._last_row_for_key(
                session, host=host, path_prefix=path_prefix, exclude_id=new_id
            )
            if (
                previous is not None
                and previous.status in CLOSED_STATUSES
                and previous.decided_by == "user"
            ):
                raise DiscardConflict(CONFLICT_DECIDED_BY_USER, int(previous.id))
        counts = await self._status_counts_in(session)
        if status == "proposed" and counts["proposed"] > MAX_PENDING_PROPOSALS:
            raise DiscardConflict(CONFLICT_TOO_MANY_PROPOSED, None)
        if counts["proposed"] + counts["active"] > MAX_LIVE_DISCARDS:
            raise DiscardConflict(CONFLICT_TOO_MANY_LIVE, None)

    async def _last_row_for_key(
        self,
        session: AsyncSession,
        *,
        host: str,
        path_prefix: str,
        exclude_id: int,
    ) -> DiscardORM | None:
        """Newest row of this key other than ``exclude_id`` (whose decision it was)."""
        result = await session.execute(
            select(DiscardORM)
            .where(
                DiscardORM.host == host,
                DiscardORM.path_prefix == path_prefix,
                DiscardORM.id != exclude_id,
            )
            .order_by(DiscardORM.id.desc())
            .limit(1)
        )
        return result.scalars().first()

    async def _live_id_for_key(self, host: str, path_prefix: str) -> int | None:
        """Id of the live discard holding this key (for ``already_live``)."""
        async with self._factory() as session:
            result = await session.execute(
                select(DiscardORM.id)
                .where(
                    DiscardORM.host == host,
                    DiscardORM.path_prefix == path_prefix,
                    DiscardORM.status.in_(LIVE_STATUSES),
                )
                .order_by(DiscardORM.id)
                .limit(1)
            )
            found = result.scalar_one_or_none()
            return int(found) if found is not None else None
