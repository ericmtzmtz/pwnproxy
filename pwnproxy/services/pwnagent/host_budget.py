"""Enforcement of a run's per-host request limit (``requests_per_host``).

The counter lives in :mod:`pwnproxy.services.pwnagent.host_requests`; this
module is the caller that turns it into a gate for the request tools. A
request tool asks :meth:`HostBudget.reserve` for one request against the host
it is about to reach, and settles the grant with the number that actually
went out once the call is over.

The background tools (a scan, a cartographer run, a plugin action) do not
know their hosts ahead of time: the API sends on their behalf from inside
the process. :meth:`HostBudget.gate` returns a :data:`SendGate` for that: the
tool installs it on its context with ``use_send_gate`` and every send the
background job makes -- redirect hops included -- reserves one request and
is refused with ``HostRequestLimitReached`` once its host is exhausted.

The cap is the run's own ``requests_per_host`` from ``hunt_runs.run_limits``,
decoded with the same :func:`_decoded_run_limits` the brake reads
(``brake._own_cost_limit_usd`` is the same read for another key). A run with
no stored limits (a ``supervised`` or pre-column run, or a stored value outside
the catalogue range) still has its requests counted, against a cap so large
that nothing ever trips: counting the run's requests and refusing them are two
different things.

Nothing is reserved when the caller cannot reach the session's ``hunt.db``
(no active session, or a run that has no row there): the call then goes out
uncounted instead of being refused for a missing gate.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker

from pwnproxy.services.hunt.service import _decoded_run_limits
from pwnproxy.services.hunt.storage import HuntRunORM
from pwnproxy.services.pwnagent.host_requests import (
    normalize_counter_host,
    reserve,
    settle,
)
from pwnproxy.services.pwnagent.run_limits import LIMITS_BY_KEY
from pwnproxy.shared.send_gate import HostRequestLimitReached, SendGate

logger = logging.getLogger(__name__)

#: The cap a run with no stored limits is counted against: nothing ever
#: reaches it, so its requests are counted and no call is refused.
UNLIMITED_CAP = 1_000_000

#: The ``requests_per_host`` catalogue entry: its bounds are the range a
#: stored value must fall in to be used as the cap.
_SPEC = LIMITS_BY_KEY["requests_per_host"]

#: Sentence of the refusal returned to the model once a host is exhausted.
_EXHAUSTED_TEXT = (
    "error: request limit reached for host {host} ({cap} per run). "
    "Other hosts are still available: do not retry this host; finish with "
    "the evidence you have."
)


class HostBudgetExhausted(Exception):
    """The run has no request left for *host*: the call must not be sent."""

    def __init__(self, host: str, cap: int) -> None:
        self.host = host
        self.cap = cap
        super().__init__(_EXHAUSTED_TEXT.format(host=host, cap=cap))

    @property
    def text(self) -> str:
        """The message a tool answers the model with."""
        return str(self)


@dataclass(frozen=True)
class HostGrant:
    """One reserved request of one host, settled against the engine it took.

    The engine is kept on the grant (never looked up again at settle time): a
    session switch while the request is in flight must still release the
    reservation from the counter it was taken from.
    """

    engine: AsyncEngine
    run_id: str
    host: str
    granted: int

    async def settle(self, sent: int) -> None:
        """Release the grant and add the real *sent* (0 or 1) to the counter."""
        await settle(
            self.engine,
            self.run_id,
            self.host,
            granted=self.granted,
            sent=sent,
        )


@dataclass(frozen=True)
class _RunCounters:
    """What this engine knows about the run: whether it exists and its cap."""

    exists: bool
    #: The run's own ``requests_per_host``, or ``None`` when it has none usable.
    cap: int | None


async def _read_run(engine: AsyncEngine, run_id: str) -> _RunCounters:
    """Read *run_id*'s row in this engine with the brake's own decoding."""
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        row = (
            await session.execute(
                select(HuntRunORM.id, HuntRunORM.run_limits).where(
                    HuntRunORM.id == run_id
                )
            )
        ).first()
    if row is None:
        return _RunCounters(exists=False, cap=None)
    decoded = _decoded_run_limits(row.run_limits)
    if decoded is None:
        return _RunCounters(exists=True, cap=None)
    value: Any = decoded.get("requests_per_host")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return _RunCounters(exists=True, cap=None)
    if float(value) != int(value):
        return _RunCounters(exists=True, cap=None)
    cap = int(value)
    if _SPEC.out_of_range(cap):
        return _RunCounters(exists=True, cap=None)
    return _RunCounters(exists=True, cap=cap)


async def run_requests_cap(engine: AsyncEngine, run_id: str) -> int | None:
    """The run's own per-host cap from ``hunt_runs.run_limits``, or ``None``.

    ``None`` when the run has no row in this engine or its stored limits carry
    no usable ``requests_per_host`` (a ``supervised``/old run, or a value
    outside the catalogue range).
    """
    counters = await _read_run(engine, run_id)
    return counters.cap


class HostBudget:
    """Per-run, per-host request budget for the request tools.

    Args:
        engine_provider: Resolves the active session's ``hunt.db`` engine,
            or ``None`` when there is no active session.
    """

    def __init__(self, engine_provider: Callable[[], AsyncEngine | None]) -> None:
        self._engine_provider = engine_provider

    async def reserve(self, run_id: str, url: str) -> HostGrant | None:
        """Reserve one request of *url*'s host for *run_id*.

        Returns:
            The grant to settle later, or ``None`` when there is nothing to
            count against (no active session, or no such run in its engine):
            the call then goes out uncounted.

        Raises:
            HostBudgetExhausted: The host's cap is already taken by what this
                run sent or has reserved.
        """
        host = normalize_counter_host(url)
        engine = self._engine_provider()
        if engine is None:
            return None
        counters = await _read_run(engine, run_id)
        if not counters.exists:
            return None
        cap = counters.cap if counters.cap is not None else UNLIMITED_CAP
        granted = await reserve(engine, run_id, host, wanted=1, cap=cap)
        if granted < 1:
            raise HostBudgetExhausted(host, cap)
        return HostGrant(engine=engine, run_id=run_id, host=host, granted=granted)

    def gate(self, run_id: str) -> SendGate:
        """A :data:`SendGate` that counts and caps every send of *run_id*.

        The gate is installed on the tool's context with ``use_send_gate``;
        each request the sender is about to make reserves one request of its
        URL's host and, with a grant, settles it as sent right there (the
        request is on its way out). A host whose cap is spent raises
        :class:`~pwnproxy.shared.send_gate.HostRequestLimitReached` carrying
        the refusal text the tool answers the model with.
        """

        async def _gate(url: str) -> None:
            try:
                grant = await self.reserve(run_id, url)
            except HostBudgetExhausted as exc:
                raise HostRequestLimitReached(exc.text) from exc
            if grant is not None:
                await grant.settle(1)

        return _gate


__all__ = [
    "UNLIMITED_CAP",
    "HostBudget",
    "HostBudgetExhausted",
    "HostGrant",
    "run_requests_cap",
]
