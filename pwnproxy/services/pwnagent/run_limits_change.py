"""Change some limits of one EXISTING PwnAgent run, merging into its saved copy.

The run keeps its own copy of the five limits (``hunt_runs.run_limits``) and its
mode (``hunt_runs.run_mode``). This module updates *limits only*: the mode is
never touched.

Validation and atomicity
------------------------
* Unknown run, an ``external`` run, a closed run or a run without a readable
  ``run_limits`` column are refused (:class:`RunLimitsRefused`); an unknown id
  raises :class:`~pwnproxy.services.hunt.service.HuntRunNotFound`.
* Each sent limit is validated against the catalogue
  (:mod:`pwnproxy.services.pwnagent.run_limits`): an unknown key, ``null``, a
  boolean, a non-finite, out-of-range or wrong-kind value raises
  :class:`~pwnproxy.services.pwnagent.run_limits.LimitViolation`. The whole
  change is refused, nothing is written, on the first bad value (or an empty
  ``limits`` object).
* Each sent limit among ``cost_usd``, ``duration_s`` and ``llm_calls`` must be
  strictly greater than what the run already used (measured with
  :func:`~pwnproxy.services.pwnagent.run_usage.read_run_usage`); equal to the
  usage is refused too. ``idle_turns`` and ``requests_per_host`` have no
  measured usage here and are not judged.
* Keys not sent keep their stored value.

The read of the run's status and limits and the write back happen inside one
``BEGIN IMMEDIATE`` transaction (SQLite's write lock is taken before the first
read), retried when another engine holds the file -- the same pattern as
:func:`~pwnproxy.services.pwnagent.host_requests.reserve`. The status is
re-read inside that transaction, so a run that has closed meanwhile is refused
instead of being changed.

:func:`restore_run_limits` undoes one change: it puts a sent key back to its
previous value only while the stored value still holds exactly what the change
wrote, so an undo never erases a concurrent change by another writer.

Callers: ``PATCH /api/v1/pwnagent/runs/{run_id}/limits`` (the route that serves
the change and, with ``resume: true``, undoes it when the resume is refused).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncEngine

from pwnproxy.services.hunt.contracts import TERMINAL_STATES
from pwnproxy.services.hunt.service import HuntRunNotFound
from pwnproxy.services.hunt.storage import HuntRunORM
from pwnproxy.services.pwnagent.run_limits import LIMITS_BY_KEY, LimitViolation, validate_value
from pwnproxy.services.pwnagent.run_usage import read_run_usage

#: How many times a statement that lost the file to another writer is retried
#: (SQLite answers ``database is locked`` instead of waiting indefinitely).
_WRITE_ATTEMPTS = 40

#: Pause between retries, in seconds.
_RETRY_PAUSE = 0.02

#: The three limits with measured usage, judged against the run's spend. The
#: other two (``idle_turns``, ``requests_per_host``) have no measured usage here.
#: A tuple, not a set: when several sent limits are violated at once, the one
#: reported is always the first in this order (a set iterates in a different
#: order in every process).
_JUDGED_KEYS: tuple[str, ...] = ("cost_usd", "duration_s", "llm_calls")


class RunLimitsRefused(Exception):
    """A run the caller asked to change cannot change limits (409 with a code).

    Attributes:
        code: ``external_run``, ``run_closed`` or ``no_limits``.
        text: Human-readable sentence (``detail.text``).
    """

    def __init__(self, code: str, text: str) -> None:
        super().__init__(text)
        self.code = code
        self.text = text

    def detail(self) -> dict[str, Any]:
        return {"code": self.code, "text": self.text}


def _decode_limits(raw: str | None) -> dict[str, Any] | None:
    """The run's ``run_limits`` column as an object, or ``None`` when it is
    ``NULL``, blank or holds something that is not a JSON object (a run created
    before limits existed)."""
    if not raw:
        return None
    try:
        decoded = json.loads(raw)
    except (ValueError, TypeError):
        return None
    return decoded if isinstance(decoded, dict) else None


def _validate_limits(limits: Any) -> dict[str, float | int]:
    """Validate the sent ``limits`` object (rule: non-empty, catalogue values).

    Raises:
        LimitViolation: An empty/non-object ``limits``, or one key that is
            unknown, ``null``, boolean, non-finite, out of range or of the
            wrong kind. Nothing is validated in halves: the first bad value
            raises and the whole change is refused.
    """
    if not isinstance(limits, dict):
        raise LimitViolation("limits", "limits must be an object of limit key to number")
    if not limits:
        raise LimitViolation("limits", "limits must not be empty")
    validated: dict[str, float | int] = {}
    for key, raw in limits.items():
        spec = LIMITS_BY_KEY.get(key)
        if spec is None:
            raise LimitViolation(f"limits.{key}", f"Unknown limit {key!r}")
        validated[key] = validate_value(spec, raw)
    return validated


def _judge_sent(validated: Mapping[str, float | int], usage: Any) -> None:
    """Refuse a sent, judged limit that is not strictly greater than the usage."""
    for key in _JUDGED_KEYS:
        if key not in validated:
            continue
        used = getattr(usage, key)
        if not (validated[key] > used):
            raise LimitViolation(
                f"limits.{key}",
                f"{key} must be greater than what the run already used ({used})",
            )


async def _apply_run_limits(
    engine: AsyncEngine,
    run_id: str,
    limits: Any,
    *,
    now: datetime | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Change some limits of a run and return ``(previous, merged)``.

    ``previous`` is the complete stored ``run_limits`` object BEFORE the change
    (the keys that were sent plus the ones that were not) and ``merged`` the
    complete object AFTER it. Both come from the SAME ``BEGIN IMMEDIATE``
    transaction that wrote the change, so a caller that has to undo the change
    later (the ``resume: true`` route) knows exactly what to restore without a
    read that could race another writer.

    Validation, refusals, usage judgement and the transaction/retry pattern are
    the ones :func:`change_run_limits` documents; that function is the public
    face of this one.
    """
    validated = _validate_limits(limits)
    reference = now if now is not None else datetime.now(UTC)
    table: Any = HuntRunORM.__table__
    select_state = select(table.c.origin, table.c.status, table.c.run_limits).where(
        table.c.id == run_id
    )

    for attempt in range(_WRITE_ATTEMPTS):
        conn = await engine.connect()
        try:
            # ``BEGIN IMMEDIATE`` takes SQLite's write lock BEFORE the run row
            # is read, so the re-read of status/limits, the usage judgement and
            # the write back share one lock: a second engine that arrives
            # meanwhile gets ``database is locked`` (retried) instead of
            # reading a row that is about to change, and a run closed meanwhile
            # is refused rather than changed.
            await conn.execute(text("BEGIN IMMEDIATE"))
            row = (await conn.execute(select_state)).first()
            if row is None:
                raise HuntRunNotFound(
                    f"No run with id {run_id!r} exists in the active session"
                )
            if row[0] != "pwnagent":
                raise RunLimitsRefused("external_run", "Only PwnAgent runs can change limits")
            if row[1] in TERMINAL_STATES:
                raise RunLimitsRefused("run_closed", "The run is closed")
            current = _decode_limits(row[2])
            if current is None:
                raise RunLimitsRefused(
                    "no_limits", "The run has no saved limits to change"
                )

            usage = await read_run_usage(engine, run_id, now=reference)
            _judge_sent(validated, usage)

            merged = dict(current)
            merged.update(validated)
            await conn.execute(
                table.update()
                .where(table.c.id == run_id)
                .values(run_limits=json.dumps(merged, separators=(",", ":")))
            )
            await conn.execute(text("COMMIT"))
        except OperationalError:
            # SQLite raised ``database is locked``: another engine holds the
            # file (its ``BEGIN IMMEDIATE`` is in flight). The transaction is
            # rolled back whole, nothing was applied. BEGIN itself may be the
            # statement that failed, in which case there is nothing to roll
            # back.
            with contextlib.suppress(OperationalError):
                await conn.execute(text("ROLLBACK"))
            if attempt == _WRITE_ATTEMPTS - 1:
                raise
            await asyncio.sleep(_RETRY_PAUSE)
            continue
        finally:
            await conn.close()
        return dict(current), merged
    raise RuntimeError(f"limits could not be changed for run {run_id!r}")


async def change_run_limits(
    engine: AsyncEngine,
    run_id: str,
    limits: Any,
    *,
    now: datetime | None = None,
) -> dict[str, float | int]:
    """Change some limits of an EXISTING PwnAgent run and return the complete
    stored limits after the change.

    Args:
        engine: The session's shared hunt/pwnagent engine.
        run_id: The run to change.
        limits: The sent ``limits`` object (a non-empty mapping of limit key to
            number). Keys not present are left untouched.
        now: The instant usage is measured up to (defaults to the current UTC
            time); tests pass a fixed one. It only affects ``duration_s`` of a
            still-running turn.

    Returns:
        The run's complete stored ``run_limits`` dict after the change (the
        untouched keys plus the sent overrides).

    Raises:
        HuntRunNotFound: Unknown run id.
        RunLimitsRefused: ``external_run``, ``run_closed`` or ``no_limits``.
        LimitViolation: A bad sent key/value, or an empty sent ``limits``
            object.
    """
    _previous, merged = await _apply_run_limits(engine, run_id, limits, now=now)
    return merged


async def restore_run_limits(
    engine: AsyncEngine,
    run_id: str,
    previous: Mapping[str, Any],
    written: Mapping[str, Any],
) -> dict[str, Any]:
    """Undo one change made with :func:`change_run_limits` / ``_apply_run_limits``.

    For every key that was sent and changed (the keys of *written*), puts back
    ``previous[key]`` (or removes the key when *previous* did not have it)
    **only if the stored value still holds exactly what this call wrote**
    (``written[key]``). A key another writer changed in the meantime is left
    alone: the undo never erases a concurrent change.

    Args:
        engine: The session's shared hunt/pwnagent engine.
        run_id: The run to restore.
        previous: The complete stored limits BEFORE the change (the first
            element of the pair ``_apply_run_limits`` returned).
        written: The complete stored limits AFTER the change (the second
            element), or the sent subset -- only the keys present here are
            candidates to restore.

    Returns:
        The run's complete stored ``run_limits`` dict after the restore.

    Raises:
        HuntRunNotFound: Unknown run id.
    """
    table: Any = HuntRunORM.__table__
    select_row = select(table.c.run_limits).where(table.c.id == run_id)

    for attempt in range(_WRITE_ATTEMPTS):
        conn = await engine.connect()
        try:
            await conn.execute(text("BEGIN IMMEDIATE"))
            row = (await conn.execute(select_row)).first()
            if row is None:
                raise HuntRunNotFound(
                    f"No run with id {run_id!r} exists in the active session"
                )
            current = _decode_limits(row[0])
            if current is None:
                # Nothing readable to restore (the column disappeared): leave it.
                await conn.execute(text("ROLLBACK"))
                return {}
            restored = dict(current)
            for key, written_value in written.items():
                if key not in restored or restored[key] != written_value:
                    continue  # a concurrent change owns this key now
                if key in previous:
                    restored[key] = previous[key]
                else:
                    del restored[key]
            await conn.execute(
                table.update()
                .where(table.c.id == run_id)
                .values(run_limits=json.dumps(restored, separators=(",", ":")))
            )
            await conn.execute(text("COMMIT"))
        except OperationalError:
            with contextlib.suppress(OperationalError):
                await conn.execute(text("ROLLBACK"))
            if attempt == _WRITE_ATTEMPTS - 1:
                raise
            await asyncio.sleep(_RETRY_PAUSE)
            continue
        finally:
            await conn.close()
        return restored
    raise RuntimeError(f"limits could not be restored for run {run_id!r}")
