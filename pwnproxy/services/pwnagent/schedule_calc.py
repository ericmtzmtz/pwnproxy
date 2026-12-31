"""Schedule arithmetic for ``hunt_schedules`` (D9): next-run and due-collapse.

Pure functions, no IO, no database: everything here takes the *now* it should
work from as an argument so the clock is testable (``tasks.md`` 6.1).

A schedule is one of three kinds (D9: **no cron syntax, no new dependency**):

- ``interval`` -- runs every ``interval_minutes`` minutes (minimum 15); the
  schedule's ``spec`` is ``{"minutes": <int>}``.
- ``daily``    -- runs at ``HH:MM`` local time of the schedule's time zone;
  ``spec`` is ``{"time": "HH:MM"}``.
- ``weekly``   -- runs at ``HH:MM`` local time on the given weekdays; ``spec``
  is ``{"time": "HH:MM", "weekdays": [<1..7>, ...]}`` (1 = Monday, 7 = Sunday,
  the ISO numbering).

Time zones are resolved with :mod:`zoneinfo`. Windows has no system zone
database: without the ``tzdata`` package every lookup raises
:class:`~zoneinfo.ZoneInfoNotFoundError`, which :func:`resolve_timezone`
reports as :class:`ScheduleSpecError` -- the API answers ``422`` for an
unknown OR unresolvable zone instead of crashing with a ``500``.

## Daylight saving changes

Every next run is computed in local wall-clock time and converted to an aware
instant, so both directions of the shift are covered:

- **Non-existent local time** (the spring-forward gap: ``02:30`` on the night
  ``02:00 -> 03:00``): the wall time does not exist. The candidate is dropped
  and the search moves to the next day, so the schedule simply skips that day
  instead of firing twice or at a surprising time.
- **Repeated local time** (the autumn-back fold: ``02:30`` twice): the
  candidate is kept exactly once, at the *first* (``fold=0``) occurrence; the
  second occurrence is never scheduled, so one day fires one time.

## Missed runs

:func:`collapse_due` reduces any number of missed due instants to the single
one that will actually be executed ("at most one run per schedule no matter
how many were missed", D9): the spec's "app apagada toda la noche" scenario.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta, tzinfo
from typing import Any, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

#: D9: the shortest allowed interval, in minutes.
MIN_INTERVAL_MINUTES = 15

#: Names that mean "no offset, never DST": they resolve to a fixed ``UTC`` and
#: need no zone database, so a Windows host without ``tzdata`` can still run
#: an interval (or a ``daily`` schedule at a UTC wall time).
_UTC_ALIASES: frozenset[str] = frozenset({"UTC", "Etc/UTC", "GMT", "Etc/GMT", "Z"})

#: Hard ceiling on an interval, in minutes (one year). Bigger is a typo, not a
#: schedule; rejecting it keeps ``next_run_at`` a sane, representable date.
MAX_INTERVAL_MINUTES = 365 * 24 * 60

ScheduleKind = Literal["interval", "daily", "weekly"]

#: The closed vocabulary of ``hunt_schedules.kind`` (D9).
SCHEDULE_KINDS: tuple[str, ...] = ("interval", "daily", "weekly")

#: The closed vocabulary of ``hunt_schedules.action``: what a due schedule does.
SCHEDULE_ACTIONS: tuple[str, ...] = ("turn", "cartographer", "kick")

#: Weekday numbers accepted in a ``weekly`` spec (ISO: 1 = Monday, 7 = Sunday).
VALID_WEEKDAYS: tuple[int, ...] = (1, 2, 3, 4, 5, 6, 7)

_TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")

#: How far ahead a wall-clock search may look before giving up. A ``daily``
#: schedule skips at most one day for a DST gap and a ``weekly`` at most one
#: week; a year of iterations is far past both and still cheap.
_MAX_SEARCH_DAYS = 400


class ScheduleSpecError(ValueError):
    """The schedule's kind/spec/tz is not valid (the API answers ``422``)."""


@dataclass(frozen=True)
class ScheduleSpec:
    """One validated schedule definition (kind + parsed spec)."""

    kind: str
    interval_minutes: int | None = None
    at_time: time | None = None
    weekdays: tuple[int, ...] = ()

    def as_spec(self) -> dict[str, Any]:
        """The canonical ``spec`` JSON object for this definition."""
        if self.kind == "interval":
            return {"minutes": self.interval_minutes}
        if self.kind == "daily":
            assert self.at_time is not None
            return {"time": self.at_time.strftime("%H:%M")}
        assert self.at_time is not None
        return {"time": self.at_time.strftime("%H:%M"), "weekdays": list(self.weekdays)}


def resolve_timezone(name: str) -> tzinfo:
    """Resolve a time-zone name with :mod:`zoneinfo`.

    ``UTC`` (and the ``Etc/UTC``/``GMT`` aliases) resolve to the standard
    library's fixed-offset ``timezone.utc`` even when there is no zone
    database at all: they have no DST, so reading a database would be silly
    and Windows without ``tzdata`` would otherwise be unable to schedule even
    the simplest interval.

    Any other name needs the IANA database (``zoneinfo`` reads the system's,
    or the ``tzdata`` package's when the OS has none -- Windows). When the
    database is missing or does not know the name, this is a
    :class:`ScheduleSpecError` -- the API answers ``422`` with the reason
    instead of crashing.

    Raises:
        ScheduleSpecError: the name is empty, not a string, unknown to the
            zone database, or the database cannot be read at all (Windows
            without ``tzdata``) -- all of them a ``422``, never a ``500``.
    """
    if not isinstance(name, str) or not name.strip():
        raise ScheduleSpecError("tz must be a non-empty IANA time zone name")
    candidate = name.strip()
    if candidate in _UTC_ALIASES:
        return UTC
    try:
        return ZoneInfo(candidate)
    except (ZoneInfoNotFoundError, ValueError, OSError) as exc:
        raise ScheduleSpecError(
            f"Unknown or unavailable time zone: {candidate!r} "
            "(install the 'tzdata' package on Windows to use named zones)"
        ) from exc
    except Exception as exc:  # pragma: no cover - defensive: a broken tz database
        raise ScheduleSpecError(f"Unknown or unavailable time zone: {candidate!r}") from exc


def parse_spec(kind: str, spec: Any) -> ScheduleSpec:
    """Validate and parse ``(kind, spec)`` (the JSON stored in the row).

    Raises:
        ScheduleSpecError: unknown kind, wrong shape, an interval below
            :data:`MIN_INTERVAL_MINUTES`, a malformed ``HH:MM`` or a weekday
            outside ``1..7``.
    """
    if kind not in SCHEDULE_KINDS:
        raise ScheduleSpecError(f"kind must be one of: {', '.join(SCHEDULE_KINDS)}")
    if not isinstance(spec, dict):
        raise ScheduleSpecError("spec must be a JSON object")
    if kind == "interval":
        minutes = spec.get("minutes")
        if isinstance(minutes, bool) or not isinstance(minutes, int):
            raise ScheduleSpecError("spec.minutes must be an integer")
        if minutes < MIN_INTERVAL_MINUTES:
            raise ScheduleSpecError(
                f"interval must be at least {MIN_INTERVAL_MINUTES} minutes"
            )
        if minutes > MAX_INTERVAL_MINUTES:
            raise ScheduleSpecError(
                f"interval must not exceed {MAX_INTERVAL_MINUTES} minutes"
            )
        return ScheduleSpec(kind="interval", interval_minutes=minutes)
    raw_time = spec.get("time")
    if not isinstance(raw_time, str) or not _TIME_RE.match(raw_time):
        raise ScheduleSpecError("spec.time must be HH:MM (24-hour)")
    hour, minute = (int(part) for part in raw_time.split(":"))
    at_time = time(hour, minute)
    if kind == "daily":
        return ScheduleSpec(kind="daily", at_time=at_time)
    weekdays = spec.get("weekdays")
    if not isinstance(weekdays, list) or not weekdays:
        raise ScheduleSpecError("spec.weekdays must be a non-empty list of 1..7")
    parsed: list[int] = []
    for entry in weekdays:
        if isinstance(entry, bool) or not isinstance(entry, int) or entry not in VALID_WEEKDAYS:
            raise ScheduleSpecError("spec.weekdays entries must be integers in 1..7")
        if entry not in parsed:
            parsed.append(entry)
    return ScheduleSpec(kind="weekly", at_time=at_time, weekdays=tuple(sorted(parsed)))


def _as_utc(moment: datetime) -> datetime:
    """*moment* as an aware UTC datetime (a naive value is read as UTC)."""
    if moment.tzinfo is None:
        return moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC)


def _local_candidate(day: date, at_time: time, tz: tzinfo) -> datetime | None:
    """The aware local instant for *day* at *at_time*, or ``None`` if it does
    not exist (a DST spring-forward gap).

    A wall time inside the gap does not exist: Python's :mod:`zoneinfo`
    still answers a ``datetime`` for it, but round-tripping through UTC
    lands on a DIFFERENT wall time for BOTH fold readings. A repeated time
    (autumn back) is the opposite: both folds round-trip back to the same
    wall time -- that one is kept, at ``fold=0`` (the first occurrence), so
    a repeated hour fires once.
    """
    naive = datetime.combine(day, at_time)
    aware = naive.replace(tzinfo=tz, fold=0)
    round_trip = aware.astimezone(UTC).astimezone(tz).replace(tzinfo=None)
    if round_trip != naive:
        return None
    return aware


def compute_next_run_at(spec: ScheduleSpec, tz: tzinfo, now: datetime) -> datetime:
    """The next instant strictly after *now* when the schedule should run.

    Args:
        spec: The validated schedule definition.
        tz: The schedule's time zone (``daily``/``weekly`` wall clock).
        now: The reference instant (naive values are read as UTC).

    Returns:
        An aware UTC datetime. For a wall-clock schedule this is the first
        occurrence of the configured ``HH:MM`` strictly after *now*: a
        non-existent one (spring-forward) is skipped to the next valid day and
        a repeated one (autumn-back) is kept once, at ``fold=0``.
    """
    reference = _as_utc(now)
    if spec.kind == "interval":
        assert spec.interval_minutes is not None
        return reference + timedelta(minutes=spec.interval_minutes)
    assert spec.at_time is not None
    local_now = reference.astimezone(tz)
    start_day = local_now.date()
    for offset in range(_MAX_SEARCH_DAYS + 1):
        day = start_day + timedelta(days=offset)
        if spec.kind == "weekly" and day.isoweekday() not in spec.weekdays:
            continue
        candidate = _local_candidate(day, spec.at_time, tz)
        if candidate is None:
            continue
        moment = candidate.astimezone(UTC)
        if moment > reference:
            return moment
    raise ScheduleSpecError("no valid run time found for this schedule")  # pragma: no cover


def collapse_due(spec: ScheduleSpec, tz: tzinfo, due_at: datetime, now: datetime) -> datetime:
    """The one next run after executing a missed or just-due schedule (D9).

    *due_at* is the scheduled instant that is being executed (it may be far in
    the past when the app was off) and *now* is the instant it is being
    executed. Whether eight hourly instants were missed overnight or the
    schedule was simply reached on time, the answer is the first schedule
    instant strictly after *now* -- at most one run per schedule, never a
    backlog, and the next ``next_run_at`` is always in the future.

    *due_at* is only used by callers to explain the run (``last_result``); the
    arithmetic depends on the kind (an interval restarts from the moment it
    ran, a wall-clock schedule from the next wall-clock occurrence).
    """
    del due_at  # the collapse is "the first instant after now", see docstring
    return compute_next_run_at(spec, tz, now)


def parse_iso(value: str) -> datetime:
    """Parse a stored ISO timestamp into an aware UTC datetime.

    A naive value is read as UTC (every row this feature writes uses
    :func:`~pwnproxy.services.hunt.storage.utc_now_iso`, which is aware UTC).

    Raises:
        ScheduleSpecError: *value* is not an ISO 8601 timestamp.
    """
    try:
        return _as_utc(datetime.fromisoformat(value))
    except (TypeError, ValueError) as exc:
        raise ScheduleSpecError(f"Invalid timestamp: {value!r}") from exc
