"""The single mutation point of ``hunt_schedules`` (D9, ``tasks.md`` 6.1-6.4).

Mirrors :mod:`pwnproxy.services.pwnagent.service`'s rule for pwnagent's own
tables: every read and write of ``hunt_schedules`` lives here, over the
session's shared ``hunt.db`` engine.

Two things make this module different from a plain CRUD repository:

**The claim is atomic.** :meth:`PwnAgentScheduleService.claim_due` is one
conditional ``UPDATE ... WHERE id = ? AND next_run_at = ? AND enabled`` and
checks its rowcount: two clocks (or two workers) racing for the same due
schedule leave exactly one winner, and the loser sees an empty rowcount and
moves on. A schedule's ``next_run_at`` is advanced in the same write, so the
same due instant can never be claimed twice ("un mismo vencimiento no se
ejecuta dos veces", D9).

**A due instant is collapsed.** One expired ``next_run_at`` -- however many
interval ticks were missed while the app was off -- produces at most ONE run;
the new ``next_run_at`` is computed from the moment it actually ran
(:func:`~pwnproxy.services.pwnagent.schedule_calc.collapse_due`), always in
the future.
"""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from sqlalchemy import select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker

from pwnproxy.services.pwnagent.schedule_calc import (
    SCHEDULE_ACTIONS,
    ScheduleSpecError,
    collapse_due,
    compute_next_run_at,
    parse_iso,
    parse_spec,
    resolve_timezone,
)
from pwnproxy.services.pwnagent.storage import HuntScheduleORM

logger = logging.getLogger(__name__)

#: Fixed 404 detail (house style).
SCHEDULE_NOT_FOUND_DETAIL = "Schedule not found"

#: How far a row that no longer parses is pushed forward (so a broken row
#: never wedges the clock in a retry loop).
_BROKEN_ROW_PARK = timedelta(days=365)

#: Clock source: returns a datetime (naive read as UTC).
Clock = Callable[[], datetime]


def utc_now(clock: Clock | None = None) -> datetime:
    """The current instant as an aware UTC datetime (injectable clock)."""
    if clock is None:
        return datetime.now(UTC)
    moment = clock()
    if moment.tzinfo is None:
        return moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC)


def _dumps(value: Any) -> str:
    """Compact JSON encode for a column write."""
    return json.dumps(value, separators=(",", ":"))


def _load_spec(value: str) -> Any:
    """Best-effort JSON decode of a stored ``spec`` (``{}`` when unusable)."""
    try:
        return json.loads(value) if value else {}
    except (ValueError, TypeError):
        return {}


def _rowcount(result: Any) -> int:
    """Rows changed by a DML statement."""
    return int(cast(CursorResult[Any], result).rowcount or 0)


def _schedule_item(row: HuntScheduleORM) -> dict[str, Any]:
    """Published shape of one schedule."""
    return {
        "id": row.id,
        "kind": row.kind,
        "spec": _load_spec(row.spec),
        "tz": row.tz,
        "action": row.action,
        "enabled": bool(row.enabled),
        "next_run_at": row.next_run_at,
        "last_result": row.last_result,
        "last_run_at": row.last_run_at,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


class PwnAgentScheduleNotFound(LookupError):
    """No schedule with this id exists in the active session (404)."""


@dataclass(frozen=True)
class ScheduleChange:
    """One schedule read or mutation: the published item (plus nothing else)."""

    item: dict[str, Any]


class PwnAgentScheduleService:
    """Reads and writes of ``hunt_schedules`` -- the only writer of that table.

    Args:
        engine: The session's shared hunt/pwnagent engine (the same one the
            other pwnagent tables live in, D1).
        clock: Optional injectable clock (aware UTC); defaults to
            :func:`datetime.now` in UTC. A test passes a frozen one.
    """

    def __init__(self, engine: AsyncEngine, *, clock: Clock | None = None) -> None:
        self._engine = engine
        self._clock = clock
        self._factory = async_sessionmaker(engine, expire_on_commit=False)

    @property
    def engine(self) -> AsyncEngine:
        """The async engine this service writes through."""
        return self._engine

    def now(self) -> datetime:
        """The current instant by this service's clock (aware UTC)."""
        return utc_now(self._clock)

    # -- reads ---------------------------------------------------------------

    async def get(self, schedule_id: str) -> ScheduleChange:
        """One schedule by id.

        Raises:
            PwnAgentScheduleNotFound: Unknown id (404).
        """
        async with self._factory() as session:
            row = await session.get(HuntScheduleORM, schedule_id)
            if row is None:
                raise PwnAgentScheduleNotFound(SCHEDULE_NOT_FOUND_DETAIL)
            return ScheduleChange(item=_schedule_item(row))

    async def list(self) -> ScheduleChange:
        """Every schedule of the session, oldest first."""
        async with self._factory() as session:
            result = await session.execute(
                select(HuntScheduleORM).order_by(
                    HuntScheduleORM.created_at.asc(), HuntScheduleORM.id.asc()
                )
            )
            rows = list(result.scalars().all())
        return ScheduleChange(item={"schedules": [_schedule_item(row) for row in rows]})

    # -- writes --------------------------------------------------------------

    async def create(self, *, kind: str, spec: Any, tz: str, action: str) -> ScheduleChange:
        """Create an enabled schedule; its first ``next_run_at`` is computed now.

        Raises:
            ScheduleSpecError: invalid kind/spec/tz/action (422).
        """
        if action not in SCHEDULE_ACTIONS:
            raise ScheduleSpecError(f"action must be one of: {', '.join(SCHEDULE_ACTIONS)}")
        parsed = parse_spec(kind, spec)
        zone = resolve_timezone(tz)
        now = self.now()
        next_run = compute_next_run_at(parsed, zone, now)
        stamp = now.isoformat()
        row = HuntScheduleORM(
            id=str(uuid.uuid4()),
            kind=kind,
            spec=_dumps(parsed.as_spec()),
            tz=tz.strip(),
            action=action,
            enabled=True,
            next_run_at=next_run.isoformat(),
            last_result=None,
            last_run_at=None,
            created_at=stamp,
            updated_at=stamp,
        )
        async with self._factory() as session:
            session.add(row)
            await session.commit()
        return ScheduleChange(item=_schedule_item(row))

    async def patch(
        self,
        schedule_id: str,
        *,
        kind: str | None = None,
        spec: Any | None = None,
        tz: str | None = None,
        action: str | None = None,
        enabled: bool | None = None,
    ) -> ScheduleChange:
        """Edit a schedule. Every field optional; only the ones sent change.

        When anything that affects timing changes (kind, spec, tz, or
        re-enabling) the next run is recomputed from now; disabling clears
        ``next_run_at`` (there is nothing to claim while disabled).

        Raises:
            PwnAgentScheduleNotFound: Unknown id (404).
            ScheduleSpecError: the resulting definition is invalid (422).
        """
        async with self._factory() as session:
            row = await session.get(HuntScheduleORM, schedule_id)
            if row is None:
                raise PwnAgentScheduleNotFound(SCHEDULE_NOT_FOUND_DETAIL)
            new_kind = kind if kind is not None else row.kind
            raw_spec = spec if spec is not None else _load_spec(row.spec)
            new_tz = tz.strip() if tz is not None else row.tz
            new_action = action if action is not None else row.action
            parsed = parse_spec(new_kind, raw_spec)
            zone = resolve_timezone(new_tz)
            if new_action not in SCHEDULE_ACTIONS:
                raise ScheduleSpecError(f"action must be one of: {', '.join(SCHEDULE_ACTIONS)}")
            now = self.now()
            new_enabled = bool(row.enabled) if enabled is None else bool(enabled)
            row.kind = new_kind
            row.spec = _dumps(parsed.as_spec())
            row.tz = new_tz
            row.action = new_action
            row.enabled = new_enabled
            if not new_enabled:
                row.next_run_at = None
            elif kind is not None or spec is not None or tz is not None or enabled is True:
                row.next_run_at = compute_next_run_at(parsed, zone, now).isoformat()
            row.updated_at = now.isoformat()
            await session.commit()
            item = _schedule_item(row)
        return ScheduleChange(item=item)

    async def delete(self, schedule_id: str) -> None:
        """Delete a schedule.

        Raises:
            PwnAgentScheduleNotFound: Unknown id (404).
        """
        async with self._factory() as session:
            row = await session.get(HuntScheduleORM, schedule_id)
            if row is None:
                raise PwnAgentScheduleNotFound(SCHEDULE_NOT_FOUND_DETAIL)
            await session.delete(row)
            await session.commit()

    # -- the clock's primitives ---------------------------------------------

    async def due_now(self, now: datetime | None = None) -> list[dict[str, Any]]:
        """Every enabled schedule whose ``next_run_at`` is at or before *now*."""
        moment = (self.now() if now is None else utc_now(lambda: now)).isoformat()
        async with self._factory() as session:
            result = await session.execute(
                select(HuntScheduleORM)
                .where(
                    HuntScheduleORM.enabled.is_(True),
                    HuntScheduleORM.next_run_at.is_not(None),
                    HuntScheduleORM.next_run_at <= moment,
                )
                .order_by(HuntScheduleORM.next_run_at.asc(), HuntScheduleORM.id.asc())
            )
            rows = list(result.scalars().all())
        return [_schedule_item(row) for row in rows]

    async def claim_due(self, schedule_id: str, expected_next_run_at: str) -> dict[str, Any] | None:
        """Atomically claim one due run, advancing ``next_run_at`` in the same write.

        The conditional ``UPDATE`` matches only while the row is still
        enabled and its ``next_run_at`` still equals *expected_next_run_at*:
        of two concurrent claimers exactly one sees rowcount 1 and the other
        gets ``None``. The following run is computed from the moment of the
        claim (:func:`collapse_due`), so every missed instant collapses into
        this single run and the next ``next_run_at`` is in the future.

        Args:
            schedule_id: The schedule to claim.
            expected_next_run_at: The exact stored ``next_run_at`` seen as
                due (the claim fails if anybody already moved it).

        Returns:
            The schedule item as it was BEFORE the claim (its ``action``,
            ``kind``, ``spec``, ``tz`` and the due ``next_run_at``), or
            ``None`` when the claim was lost (already claimed, disabled,
            moved or deleted) -- and also ``None`` when the stored definition
            cannot be parsed: that row is parked 365 days ahead with
            ``last_result="invalid schedule definition"`` and its action is
            NOT executed (there is nothing interpretable to run).
        """
        now = self.now()
        async with self._factory() as session:
            row = await session.get(HuntScheduleORM, schedule_id)
            if row is None or not row.enabled or row.next_run_at != expected_next_run_at:
                return None
            before = _schedule_item(row)
            try:
                due_at = parse_iso(expected_next_run_at)
                parsed = parse_spec(row.kind, _load_spec(row.spec))
                zone = resolve_timezone(row.tz)
                next_run = collapse_due(parsed, zone, due_at, now)
            except ScheduleSpecError:
                # A stored row that cannot be parsed must not wedge the
                # clock: park it far ahead (no retry loop) and keep the
                # reason in last_result. Returning ``None`` (not ``before``)
                # makes the caller skip the action: a definition nobody can
                # interpret is never executed, and the reason is NOT
                # overwritten by the executor's "not executed" bookkeeping.
                result = await session.execute(
                    update(HuntScheduleORM)
                    .where(
                        HuntScheduleORM.id == schedule_id,
                        HuntScheduleORM.enabled.is_(True),
                        HuntScheduleORM.next_run_at == expected_next_run_at,
                    )
                    .values(
                        next_run_at=(now + _BROKEN_ROW_PARK).isoformat(),
                        last_result="invalid schedule definition",
                        last_run_at=now.isoformat(),
                        updated_at=now.isoformat(),
                    )
                )
                if _rowcount(result) == 0:
                    await session.rollback()
                    return None
                await session.commit()
                return None
            result = await session.execute(
                update(HuntScheduleORM)
                .where(
                    HuntScheduleORM.id == schedule_id,
                    HuntScheduleORM.enabled.is_(True),
                    HuntScheduleORM.next_run_at == expected_next_run_at,
                )
                .values(
                    next_run_at=next_run.isoformat(),
                    last_run_at=now.isoformat(),
                    updated_at=now.isoformat(),
                )
            )
            if _rowcount(result) == 0:
                await session.rollback()
                return None
            await session.commit()
        return before

    async def record_result(self, schedule_id: str, result_text: str) -> dict[str, Any] | None:
        """Store the explanation of the last run or refusal in ``last_result``.

        Returns the refreshed item, or ``None`` when the schedule was deleted
        meanwhile (nothing to record on).
        """
        now = self.now()
        async with self._factory() as session:
            row = await session.get(HuntScheduleORM, schedule_id)
            if row is None:
                return None
            row.last_result = result_text
            row.updated_at = now.isoformat()
            await session.commit()
            return _schedule_item(row)


__all__ = [
    "Clock",
    "PwnAgentScheduleNotFound",
    "PwnAgentScheduleService",
    "SCHEDULE_NOT_FOUND_DETAIL",
    "ScheduleChange",
    "utc_now",
]
