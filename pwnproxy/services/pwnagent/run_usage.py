"""How much a run really consumed: cost, unpriced calls, calls and working time.

Read-only measurement over a run's turns. Nothing here stops, brakes or
mutates a run -- it only answers "what did this run spend, how many model
calls did it make, and how long did its turns actually work".

Two sources:

- The finished turns of ``hunt_turns``, summed in SQL: known cost, calls
  that reported no price, and the model calls the turn sent.
- The ``running`` turn of the run, read one of two ways. When the caller
  holds the LIVE :class:`~pwnproxy.services.pwnagent.metering.MeteredLLM`
  for it, those numbers are added on top and the row's own figures are
  ignored. When no meter is given (the REST routes, a supervisor, a cold
  read), the figures already checkpointed on the ``running`` row by
  ``checkpoint_turn`` are added instead -- a turn killed mid-flight keeps
  what it spent.

Double counting is impossible by construction: a ``running`` turn is read
either from the live meter or from its checkpointed row, never both, and a
finished turn is only ever read from SQL.

Time is working time, not wall-clock since the run started: the sum of
``ended_at - started_at`` of the run's turns, with a turn still running
counted up to *now*. Time between turns (paused, or waiting for a person)
is deliberately not counted. Dates that are missing, unreadable or go
backwards count 0, never a negative span.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker

from pwnproxy.services.pwnagent.contracts import TurnState
from pwnproxy.services.pwnagent.storage import HuntTurnORM

#: States a turn reaches once its end has landed. A ``running`` turn is NOT
#: one of these: its figures are either on disk (after it ends) or live in
#: the meter, never both.
_FINISHED_STATES: tuple[str, ...] = (
    TurnState.DONE.value,
    TurnState.FAILED.value,
    TurnState.CANCELLED.value,
)


class LiveMeter(Protocol):
    """The two figures read from a running turn's meter.

    :class:`~pwnproxy.services.pwnagent.metering.MeteredLLM` satisfies this.
    """

    @property
    def known_cost_usd(self) -> float | None: ...

    @property
    def unknown_calls(self) -> int: ...

    @property
    def calls(self) -> int: ...


@dataclass(frozen=True)
class RunUsage:
    """What a run has consumed so far."""

    #: Known USD spend of the run's finished turns plus the live meter.
    #: ``0.0`` when nothing reported a cost (never a free run, see
    #: ``cost_unknown_calls``).
    cost_usd: float
    #: Calls that reported no cost (or never answered): a count > 0 means
    #: ``cost_usd`` is a partial sum at best.
    cost_unknown_calls: int
    #: Model calls sent by the run's turns (failed/cancelled ones included).
    llm_calls: int
    #: Working seconds: sum of each turn's ``ended_at - started_at``, a
    #: running turn counted up to *now*. Never negative.
    duration_s: int

    def as_dict(self) -> dict[str, Any]:
        """Published shape (plain JSON-ready values)."""
        return {
            "cost_usd": self.cost_usd,
            "cost_unknown_calls": self.cost_unknown_calls,
            "llm_calls": self.llm_calls,
            "duration_s": self.duration_s,
        }


def _parse_instant(raw: str | None) -> datetime | None:
    """Parse one stored timestamp into an aware UTC datetime, or ``None``.

    A missing or unreadable value returns ``None`` (which the caller counts
    as 0 seconds, never as an error and never as a negative span). Naive
    values are read as UTC -- every timestamp this codebase writes is
    ``datetime.now(UTC).isoformat()``.
    """
    if not raw:
        return None
    text = str(raw).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _span_seconds(started_at: str | None, ended_at: str | None, now: datetime) -> int:
    """Whole seconds between two stored timestamps; 0 when unusable.

    *ended_at* ``None`` means the turn is still running: it counts up to
    *now*. Missing/unreadable dates, and a span that goes backwards, count
    0 -- a clock skew or a corrupt row must never subtract time from the
    run's total.
    """
    start = _parse_instant(started_at)
    if start is None:
        return 0
    end = _parse_instant(ended_at) if ended_at is not None else now
    if end is None:
        return 0
    span = int((end - start).total_seconds())
    return span if span > 0 else 0


async def read_run_usage(
    engine: AsyncEngine,
    run_id: str,
    *,
    metered: LiveMeter | None = None,
    now: datetime | None = None,
) -> RunUsage:
    """Measure what *run_id* has consumed so far (read-only).

    Args:
        engine: The session's shared hunt/pwnagent engine.
        run_id: The run to measure. A run with no turns reads as zeros.
        metered: The live meter of the run's ``running`` turn, when the
            caller has it (the worker owns it while the turn executes).
            Its cost, unpriced-call count and call count are added to the
            finished turns' sums -- the running row itself is excluded from
            the SQL side exactly so it can never be counted twice. When
            ``None``, the figures checkpointed on the ``running`` row
            (``cost``, ``cost_unknown_calls``, ``llm_calls``) are added
            instead.
        now: The instant a still-running turn is counted up to (defaults to
            the current UTC time); tests pass a fixed one.

    Returns:
        The :class:`RunUsage` of the run.
    """
    reference = now if now is not None else datetime.now(UTC)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        # Finished turns only: a running turn's figures live in ``metered``
        # until its own ``finish_turn`` lands them (then it is no longer
        # ``running`` and the next read picks them up here). A queued turn
        # has none by definition.
        totals = (
            await session.execute(
                select(
                    func.coalesce(func.sum(HuntTurnORM.cost), 0.0),
                    func.coalesce(func.sum(HuntTurnORM.cost_unknown_calls), 0),
                    func.coalesce(func.sum(HuntTurnORM.llm_calls), 0),
                ).where(
                    HuntTurnORM.run_id == run_id,
                    HuntTurnORM.state.in_(_FINISHED_STATES),
                )
            )
        ).one()
        cost_usd = float(totals[0] or 0.0)
        cost_unknown_calls = int(totals[1] or 0)
        llm_calls = int(totals[2] or 0)

        # A running turn's checkpointed figures count only when the caller
        # has no live meter for it; with a meter they would be counted twice.
        if metered is None:
            running_totals = (
                await session.execute(
                    select(
                        func.coalesce(func.sum(HuntTurnORM.cost), 0.0),
                        func.coalesce(func.sum(HuntTurnORM.cost_unknown_calls), 0),
                        func.coalesce(func.sum(HuntTurnORM.llm_calls), 0),
                    ).where(
                        HuntTurnORM.run_id == run_id,
                        HuntTurnORM.state == TurnState.RUNNING.value,
                    )
                )
            ).one()
            cost_usd += float(running_totals[0] or 0.0)
            cost_unknown_calls += int(running_totals[1] or 0)
            llm_calls += int(running_totals[2] or 0)

        # Spans of every turn of the run that is not queued: a queued turn
        # never ran. A turn that never ended (running) counts up to *now*.
        span_rows = (
            await session.execute(
                select(HuntTurnORM.started_at, HuntTurnORM.ended_at).where(
                    HuntTurnORM.run_id == run_id,
                    HuntTurnORM.state != TurnState.QUEUED.value,
                )
            )
        ).all()

    duration_s = sum(_span_seconds(started, ended, reference) for started, ended in span_rows)

    if metered is not None:
        live_cost = metered.known_cost_usd
        if live_cost is not None:
            cost_usd += float(live_cost)
        cost_unknown_calls += int(metered.unknown_calls)
        llm_calls += int(metered.calls)

    return RunUsage(
        cost_usd=cost_usd,
        cost_unknown_calls=cost_unknown_calls,
        llm_calls=llm_calls,
        duration_s=duration_s,
    )


__all__ = ["LiveMeter", "RunUsage", "read_run_usage"]
