"""Contract tests for :mod:`pwnproxy.services.pwnagent.metering` (D4).

The counter wraps the client so a turn's spend is counted the moment each
response arrives -- a loop cancelled afterwards cannot lose it. Costs use
dyadic values (0.25, 0.125) so float sums assert exactly.
"""

from __future__ import annotations

import asyncio

import pytest

from pwnproxy.ai.llm.errors import LLMError, LLMTimeout
from pwnproxy.ai.llm.models import LLMMessage, LLMRequest, LLMResponse
from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.pwnagent.metering import MeteredLLM, RunLimitReached, TurnCostCapReached


def _request() -> LLMRequest:
    return LLMRequest(messages=[LLMMessage(role="user", content="hi")])


def _response(*, model: str = "fake-1", cost: float | None = None) -> LLMResponse:
    return LLMResponse(text="ok", provider="fake", model=model, cost_usd=cost)


class _SwitchableStub:
    """Wrapped-client double: answers queued responses, or hangs when told to."""

    def __init__(self, responses: list[LLMResponse]) -> None:
        self._responses = list(responses)
        self.calls = 0
        self.hang = False

    async def generate(self, request, *, workflow="", operation="", agent=""):
        self.calls += 1
        if self.hang:
            await asyncio.Event().wait()
        return self._responses.pop(0)


class TestForwarding:
    @pytest.mark.asyncio
    async def test_returns_the_wrapped_response_and_forwards_kwargs(self):
        inner = FakeLLMClient([_response(cost=0.25)])
        metered = MeteredLLM(inner, cap_usd=1.0)
        result = await metered.generate(_request(), workflow="pwnagent", operation="turn", agent="api-audit")
        assert result.cost_usd == 0.25
        assert inner.call_kwargs == [
            {"workflow": "pwnagent", "operation": "turn", "agent": "api-audit"}
        ]


class TestAccounting:
    @pytest.mark.asyncio
    async def test_known_cost_is_none_until_some_call_reports_one(self):
        metered = MeteredLLM(FakeLLMClient([_response(cost=None)]), cap_usd=1.0)
        assert (metered.known_cost_usd, metered.unknown_calls, metered.model) == (None, 0, None)
        await metered.generate(_request())
        assert (metered.known_cost_usd, metered.unknown_calls) == (None, 1)

    @pytest.mark.asyncio
    async def test_costs_add_up_and_unknowns_do_not_pollute_the_sum(self):
        metered = MeteredLLM(
            FakeLLMClient(
                [_response(cost=0.25), _response(cost=None), _response(cost=0.125)]
            ),
            cap_usd=10.0,
        )
        for _ in range(3):
            await metered.generate(_request())
        assert (metered.known_cost_usd, metered.unknown_calls) == (0.375, 1)

    @pytest.mark.asyncio
    async def test_model_is_the_first_answers_model(self):
        metered = MeteredLLM(
            FakeLLMClient([_response(model="first-1", cost=0.25), _response(model="second-9", cost=0.25)]),
            cap_usd=10.0,
        )
        await metered.generate(_request())
        await metered.generate(_request())
        assert metered.model == "first-1"

    @pytest.mark.asyncio
    async def test_a_call_completed_before_cancellation_stays_counted(self):
        """The wrapping's whole point: the loop may die right after this
        answer; the spend is already in the counter. The call that WAS in
        flight when cancellation hit may still have been charged by the
        provider, so it counts as unknown spend (review fix)."""
        stub = _SwitchableStub([_response(cost=0.25)])
        metered = MeteredLLM(stub, cap_usd=10.0)
        await metered.generate(_request())
        stub.hang = True
        in_flight = asyncio.create_task(metered.generate(_request()))
        await asyncio.sleep(0)  # let it reach the hanging await
        in_flight.cancel()
        with pytest.raises(asyncio.CancelledError):
            await in_flight
        assert (metered.known_cost_usd, metered.unknown_calls, stub.calls) == (0.25, 1, 2)

    @pytest.mark.asyncio
    async def test_a_timed_out_call_counts_as_unknown_and_reraises(self):
        """A timeout may mean the provider charged the call anyway: count
        it unknown (never as 0) and re-raise the same exception."""
        metered = MeteredLLM(
            FakeLLMClient([_response(cost=0.25), LLMTimeout("slow")]), cap_usd=10.0
        )
        await metered.generate(_request())
        with pytest.raises(LLMTimeout, match="slow"):
            await metered.generate(_request())
        assert (metered.known_cost_usd, metered.unknown_calls) == (0.25, 1)

    @pytest.mark.asyncio
    async def test_wrapped_errors_propagate_and_count_nothing(self):
        metered = MeteredLLM(FakeLLMClient([LLMError("boom")]), cap_usd=1.0)
        with pytest.raises(LLMError, match="boom"):
            await metered.generate(_request())
        assert (metered.known_cost_usd, metered.unknown_calls, metered.model) == (None, 0, None)

    @pytest.mark.asyncio
    async def test_calls_counts_a_failed_a_cancelled_and_a_timed_out_call(self):
        """Every call handed to the client counts, whatever happened to it:
        a failure (no answer), a cancellation and a timeout all still were
        sent. A cost-unknown answer counts once, like any other."""
        assert MeteredLLM(FakeLLMClient([]), cap_usd=10.0).calls == 0
        errors = MeteredLLM(FakeLLMClient([LLMError("boom")]), cap_usd=10.0)
        with pytest.raises(LLMError):
            await errors.generate(_request())
        assert (errors.calls, errors.unknown_calls) == (1, 0)

        timed_out = MeteredLLM(FakeLLMClient([LLMTimeout("slow")]), cap_usd=10.0)
        with pytest.raises(LLMTimeout):
            await timed_out.generate(_request())
        assert (timed_out.calls, timed_out.unknown_calls) == (1, 1)

        stub = _SwitchableStub([_response(cost=0.25)])
        cancelled = MeteredLLM(stub, cap_usd=10.0)
        await cancelled.generate(_request())
        stub.hang = True
        in_flight = asyncio.create_task(cancelled.generate(_request()))
        await asyncio.sleep(0)
        in_flight.cancel()
        with pytest.raises(asyncio.CancelledError):
            await in_flight
        assert (cancelled.calls, cancelled.unknown_calls, stub.calls) == (2, 1, 2)

    @pytest.mark.asyncio
    async def test_a_call_refused_by_the_cap_does_not_count_as_sent(self):
        inner = FakeLLMClient([_response(cost=0.25), _response(cost=0.25)])
        metered = MeteredLLM(inner, cap_usd=0.25)
        await metered.generate(_request())
        with pytest.raises(TurnCostCapReached):
            await metered.generate(_request())
        assert (metered.calls, len(inner.calls)) == (1, 1)


class TestCap:
    @pytest.mark.asyncio
    async def test_spend_exactly_at_the_cap_refuses_the_next_call_without_calling(self):
        inner = FakeLLMClient([_response(cost=0.25), _response(cost=0.25), _response(cost=0.25)])
        metered = MeteredLLM(inner, cap_usd=0.5)
        await metered.generate(_request())
        await metered.generate(_request())
        with pytest.raises(TurnCostCapReached):
            await metered.generate(_request())
        # The refusal happened BEFORE sending: the wrapped client saw 2 calls.
        assert (len(inner.calls), metered.known_cost_usd) == (2, 0.5)

    @pytest.mark.asyncio
    async def test_spend_just_below_the_cap_still_calls(self):
        inner = FakeLLMClient([_response(cost=0.25), _response(cost=0.125)])
        metered = MeteredLLM(inner, cap_usd=0.5)
        await metered.generate(_request())
        await metered.generate(_request())
        assert (len(inner.calls), metered.known_cost_usd) == (2, 0.375)

    @pytest.mark.asyncio
    async def test_unknown_costs_never_trip_the_cap(self):
        """D4: with unknown costs the step/turn brakes brake, not this cap."""
        inner = FakeLLMClient([_response(cost=None)] * 3)
        metered = MeteredLLM(inner, cap_usd=0.01)
        for _ in range(3):
            await metered.generate(_request())
        assert (metered.known_cost_usd, metered.unknown_calls, len(inner.calls)) == (None, 3, 3)

    @pytest.mark.asyncio
    async def test_a_zero_cap_refuses_even_the_first_call(self):
        inner = FakeLLMClient([_response(cost=0.25)])
        metered = MeteredLLM(inner, cap_usd=0.0)
        with pytest.raises(TurnCostCapReached):
            await metered.generate(_request())
        assert inner.calls == []

    def test_the_cap_error_is_not_an_llm_error(self):
        """Loops/orchestrator turn LLMError into a model-visible result; the
        cap must sail past every ``except LLMError`` up to the turn."""
        assert not issubclass(TurnCostCapReached, LLMError)

    def test_the_run_limit_error_is_not_an_llm_error(self):
        """Same reasoning as ``TurnCostCapReached``: a run limit must abort
        the turn and reach the worker, not become a model-visible result."""
        assert not issubclass(RunLimitReached, LLMError)
        try:
            raise RunLimitReached("llm_calls", "run limit reached: llm_calls")
        except RunLimitReached as error:
            assert error.key == "llm_calls"


class TestBeforeCallHook:
    @pytest.mark.asyncio
    async def test_a_refusing_hook_sends_nothing_and_counts_nothing(self):
        """A hook that raises refuses the call: the wrapped client is never
        invoked, the call is not counted, and the error propagates."""
        inner = FakeLLMClient([_response(cost=0.25), _response(cost=0.25)])
        seen: list[int] = []

        async def before_call() -> None:
            seen.append(metered.calls)
            raise RunLimitReached("llm_calls", "run limit reached: llm_calls")

        metered = MeteredLLM(inner, cap_usd=10.0, before_call=before_call)
        with pytest.raises(RunLimitReached) as exc_info:
            await metered.generate(_request())
        assert exc_info.value.key == "llm_calls"
        assert (seen, metered.calls, len(inner.calls), metered.known_cost_usd) == (
            [0],
            0,
            0,
            None,
        )

    @pytest.mark.asyncio
    async def test_two_concurrent_calls_with_a_one_more_call_hook_send_exactly_one(self):
        """The hook reads ``metered.calls`` and allows one more call. Two
        calls racing would both pass if hook + check + count were not
        serialised; with the gate exactly one is sent and the other is
        refused by the hook (RunLimitReached, not the turn cap)."""
        inner = FakeLLMClient([_response(cost=0.25)])  # enough for exactly one call
        metered: MeteredLLM

        async def before_call() -> None:
            if metered.calls >= 1:
                raise RunLimitReached("llm_calls", "run limit reached: llm_calls")

        metered = MeteredLLM(inner, cap_usd=10.0, before_call=before_call)
        results = await asyncio.gather(
            metered.generate(_request()),
            metered.generate(_request()),
            return_exceptions=True,
        )
        refused = [result for result in results if isinstance(result, RunLimitReached)]
        ok = [result for result in results if isinstance(result, LLMResponse)]
        assert (len(refused), len(ok), metered.calls, len(inner.calls)) == (1, 1, 1, 1)

    @pytest.mark.asyncio
    async def test_the_model_call_is_not_serialised_by_the_gate(self):
        """The hook + check + count are serialised, the model call is NOT:
        a second call enters the client while the first is still hanging
        there, so concurrent specialists still overlap in the provider."""

        class _BarrierStub:
            def __init__(self) -> None:
                self.calls = 0
                self.both_inside = asyncio.Event()
                self._first_inside = asyncio.Event()

            async def generate(self, request, *, workflow="", operation="", agent=""):
                self.calls += 1
                if self.calls == 1:
                    self._first_inside.set()
                    await self.both_inside.wait()
                else:
                    await self._first_inside.wait()
                    self.both_inside.set()
                return _response(cost=0.25)

        stub = _BarrierStub()
        hook_calls = 0

        async def before_call() -> None:
            nonlocal hook_calls
            hook_calls += 1

        metered = MeteredLLM(stub, cap_usd=10.0, before_call=before_call)
        # Deadlock would be a failure: wait_for keeps the test bounded.
        results = await asyncio.wait_for(
            asyncio.gather(metered.generate(_request()), metered.generate(_request())),
            timeout=1.0,
        )
        assert (hook_calls, stub.calls, metered.calls) == (2, 2, 2)
        assert [result.cost_usd for result in results] == [0.25, 0.25]
