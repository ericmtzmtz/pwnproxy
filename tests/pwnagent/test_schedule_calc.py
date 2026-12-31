"""Pure schedule arithmetic (D9, task 6.1): kinds, DST both ways, invalid tz.

Every case fixes the expected instant BEFORE running the code, straight from
the rule in the spec:

- an ``interval`` is a plain ``now + N minutes`` step;
- a ``daily``/``weekly`` fires at its wall-clock ``HH:MM`` in its zone;
- a non-existent local time (spring forward) is skipped to the next day;
- a repeated local time (autumn back) fires ONCE, at the first occurrence;
- an unknown or unresolvable zone is a :class:`ScheduleSpecError` (``422``).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from pwnproxy.services.pwnagent.schedule_calc import (
    MIN_INTERVAL_MINUTES,
    ScheduleSpecError,
    collapse_due,
    compute_next_run_at,
    parse_iso,
    parse_spec,
    resolve_timezone,
)

from .madrid_tzif import madrid_zone

UTC_ZONE = resolve_timezone("UTC")


# ── Parsing / validation ─────────────────────────────────────────────────────


class TestParseSpec:
    def test_interval_below_15_minutes_is_rejected(self):
        """Spec scenario: a 5-minute interval is a 422."""
        with pytest.raises(ScheduleSpecError, match="at least 15 minutes"):
            parse_spec("interval", {"minutes": 5})

    def test_interval_at_15_minutes_is_accepted(self):
        assert parse_spec("interval", {"minutes": MIN_INTERVAL_MINUTES}).as_spec() == {
            "minutes": 15
        }

    @pytest.mark.parametrize(
        ("kind", "spec"),
        [
            ("cron", {"minutes": 30}),
            ("interval", {"minutes": "30"}),
            ("interval", {"minutes": True}),
            ("interval", {}),
            ("daily", {"time": "25:00"}),
            ("daily", {"time": "3:30"}),
            ("weekly", {"time": "03:30", "weekdays": []}),
            ("weekly", {"time": "03:30", "weekdays": [0]}),
            ("weekly", {"time": "03:30", "weekdays": [8]}),
            ("weekly", {"time": "03:30", "weekdays": ["mon"]}),
        ],
    )
    def test_bad_spec_is_rejected(self, kind, spec):
        with pytest.raises(ScheduleSpecError):
            parse_spec(kind, spec)

    def test_weekly_weekdays_are_deduplicated_and_sorted(self):
        parsed = parse_spec("weekly", {"time": "03:30", "weekdays": [5, 1, 5]})
        assert parsed.as_spec() == {"time": "03:30", "weekdays": [1, 5]}


class TestResolveTimezone:
    @pytest.mark.parametrize("name", ["", "   ", "Mars/Olympus"])
    def test_empty_or_unknown_zone_is_rejected(self, name):
        """An unknown zone is a ScheduleSpecError (422), never a 500."""
        with pytest.raises(ScheduleSpecError):
            resolve_timezone(name)

    def test_named_zone_without_tzdata_reports_clearly(self):
        """Windows without ``tzdata``: named zones fail as a 422, not a crash.

        The message names the zone and never leaks a traceback; UTC still
        resolves (it is a fixed offset, no database needed).
        """
        try:
            resolve_timezone("Europe/Madrid")
        except ScheduleSpecError as exc:
            assert "Europe/Madrid" in str(exc)
        else:  # tzdata installed: the named zone resolved, which is also fine
            assert resolve_timezone("UTC")

    def test_utc_resolves_without_tzdata(self):
        zone = resolve_timezone("UTC")
        assert zone is UTC
        assert zone.utcoffset(datetime(2026, 1, 1)) == timedelta(0)


# ── Interval arithmetic ──────────────────────────────────────────────────────


class TestInterval:
    def test_next_run_is_exactly_the_interval(self):
        spec = parse_spec("interval", {"minutes": 30})
        now = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)
        assert compute_next_run_at(spec, UTC_ZONE, now) == datetime(
            2026, 1, 15, 12, 30, tzinfo=UTC
        )

    def test_naive_now_is_read_as_utc(self):
        spec = parse_spec("interval", {"minutes": 15})
        now = datetime(2026, 1, 15, 12, 0)
        assert compute_next_run_at(spec, UTC_ZONE, now) == datetime(
            2026, 1, 15, 12, 15, tzinfo=UTC
        )


# ── Daily / weekly wall clock ────────────────────────────────────────────────


class TestDailyWallClock:
    def test_same_day_when_time_is_still_ahead(self):
        spec = parse_spec("daily", {"time": "03:30"})
        now = datetime(2026, 1, 15, 1, 0, tzinfo=UTC)
        assert compute_next_run_at(spec, UTC_ZONE, now) == datetime(
            2026, 1, 15, 3, 30, tzinfo=UTC
        )

    def test_next_day_when_time_has_passed(self):
        spec = parse_spec("daily", {"time": "03:30"})
        now = datetime(2026, 1, 15, 4, 0, tzinfo=UTC)
        assert compute_next_run_at(spec, UTC_ZONE, now) == datetime(
            2026, 1, 16, 3, 30, tzinfo=UTC
        )

    def test_exact_moment_is_not_the_next_run(self):
        """Strictly after *now*: the instant itself is already due."""
        spec = parse_spec("daily", {"time": "03:30"})
        now = datetime(2026, 1, 15, 3, 30, tzinfo=UTC)
        assert compute_next_run_at(spec, UTC_ZONE, now) == datetime(
            2026, 1, 16, 3, 30, tzinfo=UTC
        )


class TestWeekly:
    def test_next_matching_weekday(self):
        spec = parse_spec("weekly", {"time": "09:00", "weekdays": [1, 3]})  # Mon, Wed
        now = datetime(2026, 1, 12, 10, 0, tzinfo=UTC)  # Monday, after 09:00
        assert compute_next_run_at(spec, UTC_ZONE, now) == datetime(
            2026, 1, 14, 9, 0, tzinfo=UTC
        )


# ── Daylight saving, both directions (a real Europe/Madrid TZif from memory) ─


class TestDaylightSaving:
    """The DST rules proven against a real Europe/Madrid TZif.

    The zone is read via ``ZoneInfo.from_file`` from embedded bytes (see
    ``madrid_tzif``), so these tests do not depend on the machine having the
    ``tzdata`` package -- the same parser ``resolve_timezone`` uses, fed from
    memory.
    """

    def test_spring_forward_gap_is_skipped_to_the_next_day(self):
        """02:30 does not exist on 2026-03-29 (02:00 -> 03:00): skipped."""
        spec = parse_spec("daily", {"time": "02:30"})
        now = datetime(2026, 3, 28, 23, 0, tzinfo=UTC)
        nxt = compute_next_run_at(spec, madrid_zone(), now)
        # Must NOT be the non-existent 2026-03-29 02:30 local.
        local = nxt.astimezone(madrid_zone())
        assert local.date() != datetime(2026, 3, 29).date()
        assert (local.hour, local.minute) == (2, 30)
        # The first existing occurrence is 2026-03-30 02:30 local (= 00:30 UTC).
        assert nxt == datetime(2026, 3, 30, 0, 30, tzinfo=UTC)

    def test_autumn_back_repeated_hour_fires_once_at_the_first(self):
        """02:30 happens twice on 2026-10-25 in Madrid: only the first fires."""
        spec = parse_spec("daily", {"time": "02:30"})
        # Just before the repeated hour begins (the fold happens at 03:00
        # local = 01:00 UTC, and 02:30 happens at 00:30 UTC and 01:30 UTC).
        now = datetime(2026, 10, 25, 0, 0, tzinfo=UTC)
        first = compute_next_run_at(spec, madrid_zone(), now)
        assert first == datetime(2026, 10, 25, 0, 30, tzinfo=UTC)
        # The instant of the SECOND occurrence is NOT a next run from the first.
        second_occurrence = datetime(2026, 10, 25, 1, 30, tzinfo=UTC)
        after_second = compute_next_run_at(spec, madrid_zone(), second_occurrence)
        # It skips to the next day, never firing again inside the same hour.
        assert after_second.date() == datetime(2026, 10, 26).date()
        assert (after_second - first) > timedelta(hours=20)


# ── Collapse ─────────────────────────────────────────────────────────────────


class TestCollapseDue:
    def test_eight_missed_hourly_firings_collapse_to_one_future_run(self):
        """Spec: app off all night, 8 missed hourly firings -> one run, future."""
        spec = parse_spec("interval", {"minutes": 60})
        due_at = datetime(2026, 1, 14, 22, 0, tzinfo=UTC)
        now = datetime(2026, 1, 15, 6, 0, tzinfo=UTC)
        nxt = collapse_due(spec, UTC_ZONE, due_at, now)
        assert nxt == datetime(2026, 1, 15, 7, 0, tzinfo=UTC)
        assert nxt > now

    def test_on_time_run_moves_exactly_one_interval(self):
        spec = parse_spec("interval", {"minutes": 15})
        due_at = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)
        now = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)
        assert collapse_due(spec, UTC_ZONE, due_at, now) == datetime(
            2026, 1, 15, 12, 15, tzinfo=UTC
        )


class TestParseIso:
    def test_aware_utc_round_trips(self):
        stamp = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)
        assert parse_iso(stamp.isoformat()) == stamp

    def test_offset_is_normalized_to_utc(self):
        parsed = parse_iso("2026-01-15T14:00:00+02:00")
        assert parsed == datetime(2026, 1, 15, 12, 0, tzinfo=UTC)
        assert parsed.tzinfo is UTC

    def test_garbage_raises(self):
        with pytest.raises(ScheduleSpecError):
            parse_iso("not a timestamp")
