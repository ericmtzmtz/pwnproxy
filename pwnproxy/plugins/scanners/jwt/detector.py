"""The JWT detector: three controls before any proof, and a verdict.

For every token slot: **baseline** (not ``2xx``/``3xx`` -> the slot is skipped),
**without the token** (accepted -> another defect class, never reported here) and the
**signature control** (accepted -> ``jwt-signature-not-verified``, the slot stops);
then the techniques run: ``jwt-weak-hmac-secret`` (spends no request),
``jwt-unsigned`` and ``jwt-algorithm-confusion`` (JWKS cached per origin). Limits:
only GET/HEAD/OPTIONS, a flow never exceeds ``max_requests_per_flow``, one probe per
slot while the plugin stays loaded; a replay with no answer is inconclusive, never
guessed.

A slot is remembered as probed only when its round was **conclusive**: it reached
the tests, produced a finding, or the endpoint answered without the token. A
rejected baseline (an expired token - the common case) or a replay with no answer
leave the slot for the next flow of the same endpoint. A budget cut keeps what the
round already proved and remembers the slot only when repeating it would cut the
same way again: it started with the flow's whole budget (the same ceiling would cut
it on every flow) or it had already proved something; a cut that started with part
of the budget spent by another slot is left for the next flow, which gets the whole
budget. Every slot that ended without being tested records its reason
(:attr:`JwtDetector.untested_reasons`) so the plugin reports it in the glass-box
coverage instead of a false ``ran``.

The detector never logs a token, a signature, a secret or a public key: its log
lines carry status codes, slot names and the fixed texts of
:mod:`pwnproxy.plugins.scanners.jwt.messages_jwt`.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

from pwnproxy.plugins.scanners.jwt import jwks, messages_jwt, weak_secrets
from pwnproxy.plugins.scanners.jwt.config import JwtConfig
from pwnproxy.plugins.scanners.jwt.finding import (
    build_differential_finding,
    build_weak_secret_finding,
)
from pwnproxy.plugins.scanners.jwt.forge import (
    RS_ALGORITHMS,
    baseline_plan,
    confusion_token,
    replace_plan,
    signature_control_plan,
    unsigned_plan,
    without_token_plan,
)
from pwnproxy.plugins.scanners.jwt.jwks import JwksCache, KeyDiscovery
from pwnproxy.plugins.scanners.jwt.messages_jwt import (
    change_broken_signature,
    change_confusion,
    change_unsigned,
    change_weak_secret,
    no_tokens,
    slots_already_probed,
    statuses_line,
)
from pwnproxy.plugins.scanners.jwt.replayer import discovery_point, jwks_payload, probe_payload
from pwnproxy.plugins.scanners.jwt.tokens import DecodedToken, TokenSlot, decode_token, find_slots
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.finding import Finding
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.probe_memory import ProbeMemory, probe_key
from pwnproxy.shared.scan.replayers.pollution import point_for_flow

logger = logging.getLogger(__name__)

#: HTTP methods a JWT flow may be replayed with.
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

#: The depth that omits the confusion technique (and its JWKS discovery).
FAST_DEPTH = "fast"


class ReplayClient(Protocol):
    """The slice of the replayer this detector uses (the real one and the fake)."""

    async def replay(self, point: InjectionPoint, payload: str) -> httpx.Response | None: ...

    def forge(self, plan: Any) -> None: ...


class _BudgetReached(Exception):
    """Raised inside a slot when the flow's replay ceiling was hit."""


@dataclass
class _SlotRound:
    """What one slot's round concluded, in the words the coverage report needs.

    Attributes:
        findings: What the round proved (weak-secret reproduction, altered
            signature, forged probe).
        tested: Whether the slot reached its tests - a finding or the technique
            replays - so the flow is ``ran`` instead of a silent skip.
        conclusive: Whether the round gave a definite observation (tested, a
            finding, or the endpoint answering without the token): only then may
            the slot be remembered as probed. A rejected baseline or a replay with
            no answer are **not** conclusive; a budget cut is conclusive only when
            repeating it would cut the same way again (it started with the flow's
            whole budget, or it had already proved something).
        reason: Why the slot was not tested, in words (``None`` when it was).
    """

    findings: list[Finding] = field(default_factory=list)
    tested: bool = False
    conclusive: bool = False
    reason: str | None = None


@dataclass
class RoundStatuses:
    """The four statuses of one slot's round, as evidence lists them."""

    baseline: int | None = None
    without_token: int | None = None
    signature_control: int | None = None
    probe: int | None = None


def is_accepted(status_code: int) -> bool:
    """Whether a response counts as **accepted** (``2xx`` or ``3xx``)."""
    return 200 <= status_code < 400


class JwtDetector:
    """One plugin instance's detector; ``probes`` and the JWKS cache are its memories,
    owned by the plugin so a settings write never forgets what was already probed."""

    def __init__(
        self,
        replayer: ReplayClient,
        *,
        config: JwtConfig | None = None,
        probes: ProbeMemory | None = None,
        keys: JwksCache | None = None,
    ) -> None:
        """Create the detector; ``probes`` and ``keys`` are the plugin's memories."""
        self._replayer = replayer
        self._config = config or JwtConfig()
        self._probes = probes if probes is not None else ProbeMemory()
        self._discovery = KeyDiscovery(self._fetch_route, cache=keys)
        self._sent, self._capped = 0, False
        self._tested_any = False
        self._untested_reasons: list[str] = []

    @property
    def requests_sent(self) -> int:
        """Replays sent for the flow being scanned."""
        return self._sent

    @property
    def capped(self) -> bool:
        """Whether the flow's request budget cut this scan short (glass-box coverage)."""
        return self._capped

    @property
    def probes(self) -> ProbeMemory:
        """The probes this detector already tried (the plugin's memory)."""
        return self._probes

    @property
    def max_requests_per_flow(self) -> int:
        """Replays this detector may send for one flow."""
        return self._config.max_requests_per_flow

    @property
    def tested_any(self) -> bool:
        """Whether any slot of the last flow reached its tests: the flow is ``ran``,
        not a coverage skip (glass-box coverage).
        """
        return self._tested_any

    @property
    def untested_reasons(self) -> list[str]:
        """Why each slot of the last flow ended without being tested, in words, in
        slot order: the plugin reports the first as the coverage skip reason (when
        no slot was tested) or as a partial error (when one was).
        """
        return list(self._untested_reasons)

    def skip_reason(self, flow: Flow) -> str | None:
        """Why this flow sends nothing, in words, or ``None`` when it will run: the
        method, a request without a JWT slot, or slots already probed.
        """
        method = flow.method.upper()
        if method not in SAFE_METHODS:
            return messages_jwt.unsafe_method(method)
        slots = find_slots(flow)
        if not slots:
            return no_tokens()
        if all(probe_key(flow.url, "jwt", slot.name, slot.location) in self._probes for slot in slots):
            return slots_already_probed()
        return None

    async def scan(self, flow: Flow) -> AsyncIterator[Finding]:
        """Test the tokens of ``flow`` and yield one ``Finding`` per proven acceptance.

        A slot is remembered as probed only when its round was conclusive; a
        rejected baseline or an unanswered replay leave it for the next flow of
        the same endpoint, and a budget cut remembers it only when repeating it
        would cut the same way again (the rule lives in :meth:`_scan_slot`). Every
        slot that ended without being tested records its reason in
        :attr:`untested_reasons` for the coverage report.
        """
        self._sent, self._capped = 0, False
        self._tested_any = False
        self._untested_reasons = []
        if flow.method.upper() not in SAFE_METHODS:
            logger.info("%s", messages_jwt.unsafe_method(flow.method.upper()))
            return
        slots = find_slots(flow)
        if not slots:
            return
        try:
            for slot in slots:
                key = probe_key(flow.url, "jwt", slot.name, slot.location)
                if key in self._probes:
                    continue
                self._require_budget()
                round_ = await self._scan_slot(flow, slot)
                if round_.conclusive:
                    # Only a conclusive round remembers the slot: an inconclusive
                    # one must be re-tested by the next flow of the endpoint.
                    self._probes.add(key)
                if round_.tested:
                    self._tested_any = True
                if round_.reason is not None:
                    self._untested_reasons.append(round_.reason)
                for finding in round_.findings:
                    yield finding
                if self._capped:
                    # The budget cut this round: the remaining slots cannot run.
                    break
        except _BudgetReached:
            # A round spent the whole budget and ended without a cut of its own:
            # no slot was lost mid-round, so the remaining slots stay
            # unremembered for the next flow.
            self._capped = True
            logger.info("%s", messages_jwt.budget_exhausted(self.max_requests_per_flow))

    async def _scan_slot(self, flow: Flow, slot: TokenSlot) -> _SlotRound:
        """The round of one slot: baseline, without-token, signature control, then proofs.

        A budget cut anywhere in the round returns what the round already proved
        instead of losing it (only the techniques phase can have proved something):
        a finding confirmed before the ceiling is a finding the flow publishes.
        The cut round is remembered only when repeating it would cut the same way
        again - it started with the flow's whole budget (the same ceiling would cut
        it on every flow) or it had already proved something; a cut that started
        with part of the budget spent by another slot is left for the next flow,
        which gets the whole budget.
        """
        decoded = decode_token(slot.token)
        if decoded is None:  # find_slots validated it; a None here is a bug worth seeing
            logger.warning("slot '%s' lost its JWT shape between discovery and round", slot.name)
            return _SlotRound(reason=messages_jwt.token_shape_lost())
        # The weak-secret check runs before any send and spends no request.
        if self._config.weak_secret_check:
            position = weak_secrets.match_signature(decoded)
            if position is not None:
                return _SlotRound(
                    findings=[
                        build_weak_secret_finding(
                            flow, slot, change_weak_secret(position, len(weak_secrets.WEAK_SECRETS))
                        )
                    ],
                    tested=True,
                    conclusive=True,
                )
        point = point_for_flow(flow, slot.name, slot.value, slot.location)
        statuses = RoundStatuses()
        findings: list[Finding] = []
        sent_before = self._sent
        reached_tests = False
        try:
            # Control 1: the captured request must still be accepted.
            statuses.baseline = await self._send(point, baseline_plan(slot))
            if statuses.baseline is None:
                logger.info("%s", messages_jwt.replay_inconclusive())
                return _SlotRound(reason=messages_jwt.replay_inconclusive())
            if not is_accepted(statuses.baseline):
                logger.info("%s", messages_jwt.baseline_rejected(statuses.baseline))
                return _SlotRound(reason=messages_jwt.baseline_rejected(statuses.baseline))
            # Control 2: the endpoint must reject the request without the token.
            statuses.without_token = await self._send(point, without_token_plan(slot))
            if statuses.without_token is None:
                logger.info("%s", messages_jwt.replay_inconclusive())
                return _SlotRound(reason=messages_jwt.replay_inconclusive())
            if is_accepted(statuses.without_token):
                logger.info("%s", messages_jwt.token_does_not_sustain(slot.name))
                return _SlotRound(
                    conclusive=True,
                    reason=messages_jwt.token_does_not_sustain(slot.name),
                )
            # Control 3: an altered signature must be rejected - or it is the finding.
            sig_plan = signature_control_plan(slot, decoded)
            if sig_plan is None:
                logger.info("%s", messages_jwt.signature_unalterable())
            else:
                statuses.signature_control = await self._send(point, sig_plan)
                if statuses.signature_control is None:
                    logger.info("%s", messages_jwt.replay_inconclusive())
                    return _SlotRound(reason=messages_jwt.replay_inconclusive())
                if is_accepted(statuses.signature_control):
                    return _SlotRound(
                        findings=[
                            build_differential_finding(
                                flow,
                                slot,
                                "jwt-signature-not-verified",
                                change_broken_signature(),
                                statuses_line(
                                    statuses.baseline,
                                    statuses.without_token,
                                    statuses.signature_control,
                                    statuses.probe,
                                ),
                            )
                        ],
                        tested=True,
                        conclusive=True,
                    )
            # The slot reached its tests: the flow is ``ran`` even when nothing is proven.
            reached_tests = True
            await self._techniques(flow, slot, decoded, point, statuses, findings)
        except _BudgetReached:
            self._capped = True  # the flow's budget cut this round and the rest of it
            logger.info("%s", messages_jwt.budget_exhausted(self.max_requests_per_flow))
            return _SlotRound(
                findings=findings,
                tested=reached_tests,
                conclusive=sent_before == 0 or bool(findings),
            )
        return _SlotRound(findings=findings, tested=True, conclusive=True)

    async def _techniques(
        self,
        flow: Flow,
        slot: TokenSlot,
        decoded: DecodedToken,
        point: InjectionPoint,
        statuses: RoundStatuses,
        findings: list[Finding],
    ) -> None:
        """The proofs that run after the controls passed: ``alg=none``, then confusion.

        Each proof is appended to ``findings`` as it is confirmed, so a budget cut
        mid-search leaves the caller with everything the round already proved.
        """
        # Technique A: alg=none with an empty signature.
        statuses.probe = await self._send(point, unsigned_plan(slot, decoded))
        if statuses.probe is not None and is_accepted(statuses.probe):
            findings.append(
                build_differential_finding(
                    flow,
                    slot,
                    "jwt-unsigned",
                    change_unsigned(),
                    statuses_line(
                        statuses.baseline,
                        statuses.without_token,
                        statuses.signature_control,
                        statuses.probe,
                    ),
                )
            )
        # Technique D: RS* only, switch on, depth not 'fast'; JWKS rides the same
        # budget and is cached per origin.
        confusion_allowed = self._config.discover_public_key and self._config.depth != FAST_DEPTH
        if confusion_allowed and decoded.alg in RS_ALGORITHMS:
            base = jwks.origin_base(flow.url)
            if base is not None:
                for material in await self._discovery.materials(base):
                    for _label, secret in material.forms:
                        forged = confusion_token(decoded, secret)
                        if forged is None:
                            continue
                        statuses.probe = await self._send(
                            point, replace_plan(slot, "jwt-algorithm-confusion", forged)
                        )
                        if statuses.probe is not None and is_accepted(statuses.probe):
                            findings.append(
                                build_differential_finding(
                                    flow,
                                    slot,
                                    "jwt-algorithm-confusion",
                                    change_confusion(decoded.alg, material.source_url),
                                    statuses_line(
                                        statuses.baseline,
                                        statuses.without_token,
                                        statuses.signature_control,
                                        statuses.probe,
                                    ),
                                )
                            )
                            return

    async def _send(self, point: InjectionPoint, plan: Any) -> int | None:
        """One planned replay within the budget (``_BudgetReached`` at the ceiling)."""
        self._replayer.forge(plan)
        status, _body = await self._dispatch(point, probe_payload(plan.technique))
        return status

    async def _fetch_route(self, url: str) -> tuple[int | None, str | None]:
        """One rate-limited GET of a JWKS discovery URL, counted in the flow budget."""
        return await self._dispatch(discovery_point(url), jwks_payload(url))

    async def _dispatch(self, point: InjectionPoint, payload: str) -> tuple[int | None, str | None]:
        """The single sender of this module: budget check, counter, core ``replay``."""
        self._require_budget()
        self._sent += 1
        response = await self._replayer.replay(point, payload)
        if response is None:
            return None, None
        return response.status_code, response.text

    def _require_budget(self) -> None:
        """Refuse to start another round once the flow's ceiling is reached."""
        if self._sent >= self.max_requests_per_flow:
            raise _BudgetReached
