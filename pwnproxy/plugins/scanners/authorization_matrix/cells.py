"""One cell of the matrix: replay as B, recover B if needed, confirm the access.

The cell is the unit: the captured request of identity A, sent once with the
credentials of identity B, compared against A's baseline and against A's seeded
markers.

What this module does *not* do: decide whether a flow is worth a cell (the runner
does: methods, static resources, duplicates, scope of the flow, origin), or turn the
verdict into a finding (:mod:`pwnproxy.plugins.scanners.authorization_matrix.findings`).
It answers one question - "what did B get?" - and reports the identity and request it
actually used, because a refresh may have changed both.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass

from pwnproxy.plugins.scanners.authorization_matrix.errors import HostNotPermittedError
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity
from pwnproxy.plugins.scanners.authorization_matrix.liveness import (
    FAILED,
    REFRESHED,
    SCOPE_BLOCKED,
    IdentityLiveness,
)
from pwnproxy.plugins.scanners.authorization_matrix.replay.identity_replayer import point_for_flow
from pwnproxy.plugins.scanners.authorization_matrix.snapshots import response_snapshot
from pwnproxy.plugins.scanners.authorization_matrix.verdicts import (
    DENIED_STATUSES,
    INCONCLUSIVE,
    PROTECTED,
    CellVerdict,
    ResponseSnapshot,
    evaluate,
)
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.replayer import RequestReplayer

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class CellOutcome:
    """What one cell concluded and what it used to conclude it.

    Attributes:
        verdict: The cell verdict (``leak``, ``protected``, ``inconclusive``,
            ``not_applicable``) with its confidence, reason and marker counts.
        identity: Identity whose credential was used last (a refreshed one when the
            first attempt was refused).
        point: Request that produced the verdict (``None`` when nothing was sent).
        snapshot: Response the verdict is based on (``None`` when nothing came back).
        refresh: ``refreshed``, ``failed`` or ``none``.
    """

    verdict: CellVerdict
    identity: TestIdentity
    point: InjectionPoint | None
    snapshot: ResponseSnapshot | None
    refresh: str = "none"


async def evaluate_cell(
    *,
    flow: Flow,
    baseline: ResponseSnapshot,
    origin: TestIdentity,
    attacker: TestIdentity,
    replayer: RequestReplayer,
    liveness: IdentityLiveness,
    timeout: float,
    refresh_timeout: float,
    refusal: Callable[[str], str | None] | None = None,
) -> CellOutcome:
    """Evaluate one ``(flow, A->B)`` cell.

    Args:
        flow: Captured flow of the origin identity.
        baseline: Response the origin identity received (the capture).
        origin: Identity the flow belongs to (its markers confirm a leak).
        attacker: Identity to replay with.
        replayer: Session replayer (credential swap only).
        liveness: Per-session health of the identities (refresh and expiry).
        timeout: Timeout of one replay.
        refresh_timeout: Timeout of the refresh request.
        refusal: Live scope verdict for a URL (``url -> reason | None``), asked
            before a refresh is sent; ``None`` when no judge is wired.

    Returns:
        The outcome, including the identity and request that were used.
    """
    identity = liveness.current(attacker)
    if liveness.is_expired(identity.label):
        return CellOutcome(
            verdict=CellVerdict(verdict=INCONCLUSIVE, kind="expired-identity"),
            identity=identity,
            point=None,
            snapshot=None,
        )
    try:
        point = point_for_flow(flow, identity)
    except HostNotPermittedError:
        # Defence in depth: the runner already filtered by host, so reaching this
        # means a caller built a cell for a host the identity never declared. No
        # request is built and the cell is inconclusive, never "clean".
        logger.warning(
            "identity %s does not declare the host of flow %s; cell inconclusive, nothing sent",
            identity.label,
            getattr(flow, "id", "?"),
        )
        return CellOutcome(
            verdict=CellVerdict(verdict=INCONCLUSIVE, kind="host-refused"),
            identity=identity,
            point=None,
            snapshot=None,
        )
    snapshot = await _replay(replayer, point, timeout)
    if snapshot is None:
        return CellOutcome(
            verdict=CellVerdict(verdict=INCONCLUSIVE, kind="no-response"),
            identity=identity,
            point=point,
            snapshot=None,
        )
    if snapshot.is_block_page():
        # A WAF / bot-management block page never reached the application: the
        # cell proves nothing, no refresh is attempted and the identity is not
        # expired over an intermediary's refusal.
        return CellOutcome(
            verdict=CellVerdict(verdict=INCONCLUSIVE, kind="blocked"),
            identity=identity,
            point=point,
            snapshot=snapshot,
        )
    refresh = "none"
    if snapshot.status in DENIED_STATUSES and not identity.is_anonymous and identity.has_refresh_recipe:
        recovery = await liveness.recover(
            identity, replayer, timeout=refresh_timeout, refusal=refusal
        )
        if recovery.reason == SCOPE_BLOCKED:
            # The refresh URL was refused by the live scope: nothing was sent and
            # the identity is NOT expired (a scope change is not a dead credential).
            return CellOutcome(
                verdict=CellVerdict(verdict=INCONCLUSIVE, kind="refresh-scope-blocked"),
                identity=identity,
                point=point,
                snapshot=snapshot,
            )
        if recovery.identity is not None:
            identity = recovery.identity
            point = point_for_flow(flow, identity)
            retried = await _replay(replayer, point, timeout)
            if retried is None:
                return CellOutcome(
                    verdict=CellVerdict(verdict=INCONCLUSIVE, kind="no-response"),
                    identity=identity,
                    point=point,
                    snapshot=None,
                    refresh=REFRESHED,
                )
            snapshot = retried
            if snapshot.status in DENIED_STATUSES and not snapshot.is_block_page():
                liveness.expire(identity)
                return CellOutcome(
                    verdict=CellVerdict(verdict=INCONCLUSIVE, kind="refresh-failed"),
                    identity=identity,
                    point=point,
                    snapshot=snapshot,
                    refresh=FAILED,
                )
            refresh = REFRESHED
        elif recovery.reason == FAILED:
            liveness.expire(identity)
            return CellOutcome(
                verdict=CellVerdict(verdict=INCONCLUSIVE, kind="refresh-failed"),
                identity=identity,
                point=point,
                snapshot=snapshot,
                refresh=FAILED,
            )
    verdict = evaluate(baseline, snapshot, origin.seeded_markers)
    if verdict.verdict == PROTECTED and not identity.is_anonymous and not identity.has_refresh_recipe:
        liveness.expire(identity)
    return CellOutcome(
        verdict=verdict,
        identity=identity,
        point=point,
        snapshot=snapshot,
        refresh=refresh,
    )


async def _replay(
    replayer: RequestReplayer,
    point: InjectionPoint,
    timeout: float,
) -> ResponseSnapshot | None:
    """Send one replay through the core's replayer and snapshot the response."""
    response = await replayer.replay(point, payload="", timeout=timeout)
    if response is None:
        return None
    return response_snapshot(response)
