"""Glass-box ``requests_sent`` counter on :class:`RequestReplayer`.

Every HTTP request the replayer sends (payload replays + clean baselines) is
counted; ``take_requests_sent()`` reads and resets so the scanner plugin can
report it exactly once per flow. ``ScannerPlugin._take_replayer_requests``
reads it defensively: stubs and mocks contribute 0, never crash.
"""

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock

import httpx

from pwnproxy.plugins.core.base import (
    _take_replayer_answered,
    _take_replayer_failures,
    _take_replayer_requests,
)
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.replayer import RequestReplayer


def _point() -> InjectionPoint:
    return InjectionPoint(
        name="q", value="1", location="query", flow_id="f1", method="GET",
        url="http://target.local/page?q=1", host="target.local", path="/page",
        original_headers={}, original_body=None,
    )


class _CountingTransport(httpx.AsyncBaseTransport):
    """Answers every request with 200 and counts them."""

    def __init__(self):
        self.hits = 0

    async def handle_async_request(self, request):
        self.hits += 1
        return httpx.Response(200, text="ok", request=request)


def _replayer_with(transport) -> RequestReplayer:
    replayer = RequestReplayer()
    replayer._client = httpx.AsyncClient(transport=transport, verify=False)
    return replayer


class TestCounter:
    def test_starts_at_zero(self):
        assert RequestReplayer().requests_sent == 0

    def test_replay_increments_the_counter(self):
        transport = _CountingTransport()
        replayer = _replayer_with(transport)

        async def _main():
            await replayer.replay(_point(), "<script>", timeout=5.0)
            await replayer.replay(_point(), "'; DROP", timeout=5.0)
            return replayer.requests_sent

        sent = asyncio.run(_main())
        assert sent == 2
        assert transport.hits == 2

    def test_send_clean_increments_the_counter(self):
        transport = _CountingTransport()
        replayer = _replayer_with(transport)

        async def _main():
            await replayer.send_clean(_point(), timeout=5.0)
            return replayer.requests_sent

        assert asyncio.run(_main()) == 1
        assert transport.hits == 1

    def test_take_requests_sent_reads_and_resets(self):
        transport = _CountingTransport()
        replayer = _replayer_with(transport)

        async def _main():
            await replayer.replay(_point(), "x", timeout=5.0)
            first = replayer.take_requests_sent()
            second = replayer.take_requests_sent()
            return first, second, replayer.requests_sent

        first, second, after = asyncio.run(_main())
        assert (first, second, after) == (1, 0, 0)

    def test_failed_request_still_counts_as_sent(self):
        # The counter increments before the wire attempt: a connection error
        # still means the scanner sent work for that payload (contract: the
        # report shows how much work each scanner did, not only successes).
        class _DeadTransport(httpx.AsyncBaseTransport):
            async def handle_async_request(self, request):
                raise httpx.ConnectError("refused", request=request)

        replayer = _replayer_with(_DeadTransport())

        async def _main():
            await replayer.replay(_point(), "x", timeout=5.0)
            return replayer.requests_sent

        assert asyncio.run(_main()) == 1


class TestTakeReplayerRequestsDefensive:
    def test_real_replayer_counter(self):
        replayer = RequestReplayer()
        replayer._requests_sent = 7
        assert _take_replayer_requests(replayer) == 7
        assert replayer._requests_sent == 0  # reset

    def test_none_contributes_zero(self):
        assert _take_replayer_requests(None) == 0

    def test_mock_contributes_zero_not_a_crash(self):
        # MagicMock().take_requests_sent() returns a MagicMock, never an int.
        assert _take_replayer_requests(MagicMock()) == 0

    def test_object_without_the_method_contributes_zero(self):
        assert _take_replayer_requests(SimpleNamespace()) == 0

    def test_negative_or_non_int_values_are_ignored(self):
        replayer = SimpleNamespace(take_requests_sent=lambda: -3)
        assert _take_replayer_requests(replayer) == 0
        replayer = SimpleNamespace(take_requests_sent=lambda: "5")
        assert _take_replayer_requests(replayer) == 0
        replayer = SimpleNamespace(take_requests_sent=lambda: True)  # bool is not int
        assert _take_replayer_requests(replayer) == 0


class TestTakeReplayerFailuresDefensive:
    def test_real_replayer_failures_and_type_are_read_and_reset(self):
        replayer = RequestReplayer()
        replayer._requests_failed = 3
        replayer._last_failure_type = "ReadTimeout"
        assert _take_replayer_failures(replayer) == (3, "ReadTimeout")
        assert (replayer._requests_failed, replayer._last_failure_type) == (0, None)

    def test_real_replayer_answered_is_read_and_reset(self):
        replayer = RequestReplayer()
        replayer._requests_answered = 4
        assert _take_replayer_answered(replayer) == 4
        assert replayer._requests_answered == 0

    def test_none_and_old_replayer_contribute_zero_and_no_type(self):
        assert _take_replayer_failures(None) == (0, None)
        assert _take_replayer_failures(SimpleNamespace()) == (0, None)
        assert _take_replayer_answered(None) is None
        assert _take_replayer_answered(SimpleNamespace()) is None

    def test_mock_contributes_zero_and_no_type(self):
        assert _take_replayer_failures(MagicMock()) == (0, None)
        assert _take_replayer_answered(MagicMock()) is None

    def test_negative_or_non_int_values_are_ignored(self):
        replayer = SimpleNamespace(take_requests_failed=lambda: -3,
                                   take_last_failure_type=lambda: "ReadTimeout")
        assert _take_replayer_failures(replayer) == (0, "ReadTimeout")
        replayer = SimpleNamespace(take_requests_failed=lambda: "5",
                                   take_last_failure_type=lambda: 123)
        assert _take_replayer_failures(replayer) == (0, None)
        replayer = SimpleNamespace(take_requests_failed=lambda: True)
        assert _take_replayer_failures(replayer) == (0, None)
        assert _take_replayer_answered(SimpleNamespace(take_requests_answered=lambda: "5")) is None