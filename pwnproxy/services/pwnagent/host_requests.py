"""Measured counter of outgoing requests per run and host, with a cap.

One row per ``(run_id, host)`` in the session's ``hunt.db``
(``hunt_host_requests``, additive on :class:`PwnAgentBase`). ``sent`` is what
has actually gone out; ``reserved`` is what a caller was granted and has not
settled yet. Both count against the run's per-host cap, so two callers racing
for the last requests of the budget can never both take them.

How the race is closed: :func:`reserve` opens its transaction with
``BEGIN IMMEDIATE``, which takes SQLite's write lock before the first read.
The read of the row, the arithmetic on it and the write therefore all happen
under that lock, and a second engine that arrives meanwhile gets
``database is locked`` (retried) instead of reading a row that is about to
change. The cap arithmetic never crosses two transactions.

The module is the measurement layer; :mod:`pwnproxy.services.pwnagent.host_budget`
is the caller that turns it into a gate for the request tools
(``replay_flow``/``repeater_send``). Every function takes the async engine of
the session's ``hunt.db`` and returns plain values.

What is counted is the number of requests that go out, never the number a
caller hoped for: :func:`settle` takes the real count, which may be 0 (nothing
went out) or greater than the grant (a redirect chain, a retry).
"""

from __future__ import annotations

import asyncio
import contextlib
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Integer, String, select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncEngine
from sqlalchemy.orm import Mapped, mapped_column

from pwnproxy.services.pwnagent.storage import PwnAgentBase
from pwnproxy.services.session.host_judgment import host_part, url_host

#: SQLite's own integer ceiling; values are clamped to it so a huge ``wanted``
#: or ``cap`` can never wrap around into a negative sum.
_INT_MAX = 2**63 - 1

#: How many times a statement that lost the file to another writer is retried
#: (SQLite answers ``database is locked`` instead of waiting indefinitely).
_WRITE_ATTEMPTS = 40

#: Pause between retries, in seconds.
_RETRY_PAUSE = 0.02


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def normalize_counter_host(value: str) -> str:
    """The counter key for a host or URL: lowercase, no trailing dot, no port.

    Accepts a bare ``Host`` value with or without a port (``Shop.Test.`` and
    ``Shop.Test.:<port>`` alike), a hostname (``shop.test``) or a full URL;
    :func:`host_part` and :func:`url_host` decide which, so every spelling of
    one host lands on the same row. An empty result is refused: a counter with
    no host cannot be persisted.
    """
    raw = value.strip()
    if not raw:
        raise ValueError("host must not be empty")
    host = url_host(raw) if "://" in raw else host_part(raw)
    host = host.strip().rstrip(".").lower()
    if not host:
        raise ValueError(f"host must not be empty: {value!r}")
    return host


def _require_positive(name: str, value: int) -> int:
    if value < 1:
        raise ValueError(f"{name} must be >= 1, got {value!r}")
    return min(value, _INT_MAX)


def _require_non_negative(name: str, value: int) -> int:
    if value < 0:
        raise ValueError(f"{name} must be >= 0, got {value!r}")
    return min(value, _INT_MAX)


class HuntHostRequestORM(PwnAgentBase):
    """The request counter of one run for one host.

    The two counters are only ever moved by the functions of this module, each
    inside one ``BEGIN IMMEDIATE`` transaction, so a reader never sees a
    half-applied change.
    """

    __tablename__ = "hunt_host_requests"

    run_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    #: Normalized with :func:`normalize_counter_host`.
    host: Mapped[str] = mapped_column(String(253), primary_key=True)
    #: Requests that actually went out.
    sent: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    #: Requests granted to a caller and not yet settled.
    reserved: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    updated_at: Mapped[str] = mapped_column(String(40), default=_utc_now_iso)


def _table() -> Any:
    """The mapped table (one accessor so the casts live in a single place)."""
    return HuntHostRequestORM.__table__


async def reserve(
    engine: AsyncEngine,
    run_id: str,
    host: str,
    *,
    wanted: int,
    cap: int,
) -> int:
    """Try to grant up to *wanted* requests of *host*'s cap to this caller.

    Args:
        engine: The session's ``hunt.db`` async engine.
        run_id: The run the counter belongs to.
        host: Host or URL; normalized to the counter key.
        wanted: How many requests the caller would like (>= 1).
        cap: The run's per-host cap (>= 1).

    Returns:
        The number granted: ``min(wanted, cap - sent - reserved)``, never
        below 0, added to ``reserved``. ``0`` means the host is exhausted for
        this run.

    The read, the arithmetic and the write share one ``BEGIN IMMEDIATE``
    transaction, so concurrent callers on separate engines can never take more
    than *cap* in total.
    """
    host = normalize_counter_host(host)
    wanted = _require_positive("wanted", wanted)
    cap = _require_positive("cap", cap)
    table = _table()
    select_state = select(table.c.sent, table.c.reserved).where(
        table.c.run_id == run_id, table.c.host == host
    )

    for attempt in range(_WRITE_ATTEMPTS):
        # ``BEGIN IMMEDIATE`` takes SQLite's write lock BEFORE the row is read,
        # so the read, the arithmetic on it and the write back share one lock:
        # a second engine that arrives meanwhile gets ``database is locked``
        # instead of reading a row that is about to change.
        conn = await engine.connect()
        try:
            await conn.execute(text("BEGIN IMMEDIATE"))
            row = (await conn.execute(select_state)).first()
            if row is None:
                grant = min(wanted, cap)
                await conn.execute(
                    table.insert().values(
                        run_id=run_id,
                        host=host,
                        sent=0,
                        reserved=grant,
                        updated_at=_utc_now_iso(),
                    )
                )
            else:
                grant = min(wanted, max(0, cap - int(row[0]) - int(row[1])))
                if grant > 0:
                    await conn.execute(
                        table.update()
                        .where(table.c.run_id == run_id, table.c.host == host)
                        .values(
                            reserved=table.c.reserved + grant,
                            updated_at=_utc_now_iso(),
                        )
                    )
            await conn.execute(text("COMMIT"))
        except OperationalError:
            # SQLite raised ``database is locked``: another engine holds the
            # file. The transaction is rolled back whole, nothing was applied.
            # BEGIN itself may be the statement that failed, in which case
            # there is nothing to roll back.
            with contextlib.suppress(OperationalError):
                await conn.execute(text("ROLLBACK"))
            if attempt == _WRITE_ATTEMPTS - 1:
                raise
            await asyncio.sleep(_RETRY_PAUSE)
            continue
        finally:
            await conn.close()
        return grant
    raise RuntimeError(f"host counter could not be reserved for run {run_id!r}")


async def settle(
    engine: AsyncEngine,
    run_id: str,
    host: str,
    *,
    granted: int,
    sent: int,
) -> None:
    """Release *granted* from ``reserved`` and add the real *sent*.

    Args:
        engine: The session's ``hunt.db`` async engine.
        run_id: The run the counter belongs to.
        host: Host or URL; normalized to the counter key.
        granted: What :func:`reserve` returned (>= 0).
        sent: How many requests actually went out (>= 0). May be 0, or greater
            than *granted* when a redirect chain or a retry sent more -- the
            truth is counted, so the cap can only be exceeded by what really
            left the machine.

    ``reserved`` never goes negative: a caller that settles more than it holds
    (a double settle) releases only what is still reserved for the host. A
    settle for a host that was never reserved raises ``ValueError`` instead of
    inventing a counter.
    """
    host = normalize_counter_host(host)
    granted = _require_non_negative("granted", granted)
    sent = _require_non_negative("sent", sent)
    now = _utc_now_iso()
    async with engine.begin() as conn:
        result = await conn.execute(
            text(
                "UPDATE hunt_host_requests "
                "SET reserved = max(0, reserved - :granted), "
                "sent = sent + :sent, updated_at = :now "
                "WHERE run_id = :run_id AND host = :host"
            ),
            {"granted": granted, "sent": sent, "now": now, "run_id": run_id, "host": host},
        )
        if result.rowcount == 0:
            raise ValueError(f"no counter to settle for run {run_id!r} host {host!r}")


async def usage(engine: AsyncEngine, run_id: str, *, cap: int | None) -> list[dict[str, Any]]:
    """The per-host counters of *run_id*, ordered by host.

    Args:
        engine: The session's ``hunt.db`` async engine.
        run_id: The run whose counters to read.
        cap: The run's per-host cap, or ``None`` when the run has none.

    Returns:
        One ``{"host", "sent", "exhausted"}`` per host that has a counter,
        ordered by host. ``exhausted`` is ``sent + reserved >= cap``, and
        ``False`` when *cap* is ``None``.
    """
    if cap is not None:
        cap = _require_positive("cap", cap)
    table = _table()
    stmt = (
        select(table.c.host, table.c.sent, table.c.reserved)
        .where(table.c.run_id == run_id)
        .order_by(table.c.host)
    )
    async with engine.connect() as conn:
        rows = (await conn.execute(stmt)).all()
    return [
        {
            "host": row[0],
            "sent": row[1],
            "exhausted": False if cap is None else row[1] + row[2] >= cap,
        }
        for row in rows
    ]


async def release_stale(engine: AsyncEngine, run_id: str) -> None:
    """Turn every still-reserved request of *run_id* into a sent one.

    After a server restart nobody is left to settle the grants of the run, and
    whether they went out cannot be known: they count as sent, so the cap is
    never silently reopened by a crash. Another run's counters are untouched.
    """
    now = _utc_now_iso()
    async with engine.begin() as conn:
        await conn.execute(
            text(
                "UPDATE hunt_host_requests "
                "SET sent = sent + reserved, reserved = 0, updated_at = :now "
                "WHERE run_id = :run_id AND reserved > 0"
            ),
            {"now": now, "run_id": run_id},
        )


__all__ = [
    "HuntHostRequestORM",
    "normalize_counter_host",
    "release_stale",
    "reserve",
    "settle",
    "usage",
]
