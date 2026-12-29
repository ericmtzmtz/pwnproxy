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
"""

from __future__ import annotations

from pwnproxy.ai.llm.models import LLMRequest, LLMResponse
from pwnproxy.services.pwnagent.tool_contract import AgentLLM


class TurnCostCapReached(Exception):
    """The turn already spent its cap; raised before the next call is sent."""


class MeteredLLM:
    """An ``AgentLLM`` that adds up what one turn spends.

    One instance per turn, wrapping the turn's real client. Calls are
    expected to be sequential (one specialist loop at a time reads the
    properties); the pre-call check and the wrapped call are not atomic
    against concurrent loops sharing one instance, so under heavy
    concurrency the cap can overshoot by the calls already in flight --
    it can never undershoot, because every completed call is counted the
    moment its response arrives, before the caller sees it.

    A response with ``cost_usd is None`` ("no data", never free -- see
    :class:`~pwnproxy.ai.llm.models.LLMResponse`) increments
    :attr:`unknown_calls` and adds nothing to the known total; the cap
    only ever trips on known spend, and the step/turn brakes remain the
    backstop for unknown-cost providers (D4).

    Args:
        llm: The wrapped client (its ``generate`` signature is forwarded
            untouched, keyword arguments included).
        cap_usd: Known-spend ceiling for the turn. Before each call, if
            the known spend so far is already ``>= cap_usd``, the call is
            refused with :class:`TurnCostCapReached` and the wrapped
            client is never invoked.
    """

    def __init__(self, llm: AgentLLM, *, cap_usd: float) -> None:
        self._llm = llm
        self._cap_usd = cap_usd
        self._known_cost_usd: float | None = None
        self._unknown_calls = 0
        self._model: str | None = None

    @property
    def known_cost_usd(self) -> float | None:
        """Sum of reported costs, or ``None`` until some call reports one."""
        return self._known_cost_usd

    @property
    def unknown_calls(self) -> int:
        """How many answered calls reported no cost (``cost_usd is None``)."""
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
            TurnCostCapReached: The known spend already reached the cap --
                raised BEFORE the wrapped client is called.
            Exception: Whatever the wrapped client raises propagates
                untouched (and counts nothing: no answer, no cost).
        """
        spent = self._known_cost_usd if self._known_cost_usd is not None else 0.0
        if spent >= self._cap_usd:
            raise TurnCostCapReached(
                f"turn cost cap reached: ${spent:.4f} known spend >= ${self._cap_usd:.4f} cap"
            )
        response = await self._llm.generate(request, workflow=workflow, operation=operation, agent=agent)
        if self._model is None:
            self._model = response.model
        if response.cost_usd is None:
            self._unknown_calls += 1
        elif self._known_cost_usd is None:
            self._known_cost_usd = response.cost_usd
        else:
            self._known_cost_usd += response.cost_usd
        return response
