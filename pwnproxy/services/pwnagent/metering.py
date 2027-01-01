"""Per-turn LLM cost accounting (D4): the cap counts every call, wrapping the client.

The turn cost cap must count calls a loop made before it was cancelled
mid-flight, so the counter cannot live in the loop (a cancelled loop never
gets to report). :class:`MeteredLLM` instead wraps the ``AgentLLM`` client:
the moment a response comes back its ``cost_usd`` is added to the turn's
running total, whatever happens to the caller afterwards.

``TurnCostCapReached`` is deliberately NOT an ``LLMError``: loops and the
orchestrator convert ``LLMError`` into a result the model can react to,
whereas a spent cap must abort the whole turn and surface to the worker as
a failed turn (``error = "turn cost cap"``, D4). Inheriting from plain
``Exception`` is what keeps it out of every ``except LLMError`` handler.
:class:`RunLimitReached` (raised by the optional ``before_call`` hook) is
also NOT an ``LLMError`` for the same reason: a run over its own limit must
abort the turn and reach the worker, which pauses the run.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable

from pwnproxy.ai.llm.errors import LLMTimeout
from pwnproxy.ai.llm.models import LLMRequest, LLMResponse
from pwnproxy.services.pwnagent.tool_contract import AgentLLM


class TurnCostCapReached(Exception):
    """The turn already spent its cap; raised before the next call is sent."""


class RunLimitReached(Exception):
    """The run reached one of its own limits; raised before the next call is sent.

    Not an ``LLMError``, for the same reason as :class:`TurnCostCapReached`:
    loops and the orchestrator turn an ``LLMError`` into a result the model can
    react to, whereas a reached limit must abort the whole turn and surface to
    the worker (which pauses the run). Inheriting from plain ``Exception`` is
    what keeps it out of every ``except LLMError`` handler.

    Attributes:
        key: The limit's name (the ``run_limits`` key, e.g. ``"cost_usd"``,
            ``"llm_calls"``). Who raises it decides which key.
    """

    def __init__(self, key: str, message: str | None = None) -> None:
        self.key = key
        super().__init__(message if message is not None else f"run limit reached: {key}")


class MeteredLLM:
    """An ``AgentLLM`` that adds up what one turn spends.

    One instance per turn, wrapping the turn's real client; several
    specialist loops of the same turn share it and call :meth:`generate`
    concurrently. Only the pre-call gate -- the optional ``before_call``
    hook, the cap check and the call count -- is serialised with an
    ``asyncio.Lock``, so two concurrent calls can never both pass at
    ``cap - epsilon``. The model call itself runs OUTSIDE the lock: calls
    still overlap in the provider, a slow call never blocks another, and
    the count is incremented the moment a call is admitted (before it is
    sent and while still holding the gate), so the hook of the next call
    reads a count that includes every call already admitted.

    A response with ``cost_usd is None`` ("no data", never free -- see
    :class:`~pwnproxy.ai.llm.models.LLMResponse`) increments
    :attr:`unknown_calls` and adds nothing to the known total; the cap
    only ever trips on known spend, and the step/turn brakes remain the
    backstop for unknown-cost providers (D4). So do calls that never
    answered because they were cancelled or timed out: the provider may
    have charged them, so they count as unknown spend too (and the
    exception still propagates).

    Args:
        llm: The wrapped client (its ``generate`` signature is forwarded
            untouched, keyword arguments included).
        cap_usd: Known-spend ceiling for the turn. Before each call, if
            the known spend so far is already ``>= cap_usd``, the call is
            refused with :class:`TurnCostCapReached` and the wrapped
            client is never invoked.
        before_call: Optional async hook awaited first on every call, inside
            the gate: the run's own limit check. Raising it (typically
            :class:`RunLimitReached`) refuses the call -- the wrapped client
            is never invoked, the call is not counted and the exception
            propagates untouched.
    """

    def __init__(
        self,
        llm: AgentLLM,
        *,
        cap_usd: float,
        before_call: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        self._llm = llm
        self._cap_usd = cap_usd
        self._before_call = before_call
        self._known_cost_usd: float | None = None
        self._unknown_calls = 0
        self._calls = 0
        self._model: str | None = None
        # Serialises the pre-call gate only (hook + cap check + count); the
        # model call runs outside it so calls still overlap in the provider.
        self._gate = asyncio.Lock()

    @property
    def known_cost_usd(self) -> float | None:
        """Sum of reported costs, or ``None`` until some call reports one."""
        return self._known_cost_usd

    @property
    def calls(self) -> int:
        """How many model calls were handed to the wrapped client.

        Counted right BEFORE sending, so a call that failed, was cancelled
        or timed out still counts (the provider may have charged it); a
        call refused by the cap never reached the client and does not count.
        """
        return self._calls

    @property
    def unknown_calls(self) -> int:
        """How many calls' cost is unknown: answered with ``cost_usd is
        None``, or cancelled/timed out before answering (the provider may
        have charged them anyway)."""
        return self._unknown_calls

    @property
    def model(self) -> str | None:
        """Model of the first answer, or ``None`` before any call completes."""
        return self._model

    async def generate(
        self,
        request: LLMRequest,
        *,
        workflow: str = "",
        operation: str = "",
        agent: str = "",
    ) -> LLMResponse:
        """Forward one call, counting its cost the moment it answers.

        Raises:
            RunLimitReached: Whatever the ``before_call`` hook raised -- the
                call is refused BEFORE the cap check, not counted, and the
                wrapped client is never invoked.
            TurnCostCapReached: The known spend already reached the cap --
                raised BEFORE the wrapped client is called.
            asyncio.CancelledError, LLMTimeout: Re-raised after counting
                the call as unknown spend -- the provider may have charged
                it anyway, and an unanswered call must never read as free.
            Exception: Whatever else the wrapped client raises propagates
                untouched (and counts nothing: no answer, no cost). It DOES
                count in :attr:`calls`: the call was sent.
        """
        async with self._gate:
            if self._before_call is not None:
                await self._before_call()
            spent = self._known_cost_usd if self._known_cost_usd is not None else 0.0
            if spent >= self._cap_usd:
                raise TurnCostCapReached(
                    f"turn cost cap reached: ${spent:.4f} known spend >= ${self._cap_usd:.4f} cap"
                )
            self._calls += 1
        try:
            response = await self._llm.generate(
                request, workflow=workflow, operation=operation, agent=agent
            )
        except (asyncio.CancelledError, LLMTimeout):
            self._unknown_calls += 1
            raise
        if self._model is None:
            self._model = response.model
        if response.cost_usd is None:
            self._unknown_calls += 1
        elif self._known_cost_usd is None:
            self._known_cost_usd = response.cost_usd
        else:
            self._known_cost_usd += response.cost_usd
        return response
