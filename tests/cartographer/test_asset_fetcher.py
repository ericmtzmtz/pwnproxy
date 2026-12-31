"""Static-asset harvester policy tests (Lote 1A).

Zero real network: every test runs against ``httpx.MockTransport``. Covers
extension/scheme/prefix policy, the scope gate (off, no rules, out_of_scope,
referenced CDN), the zero-credential header contract, the SHA-256 disk cache,
the rate limiter, the request budget, the byte cap and source-map closure on
3xx/4xx answers.
"""

from __future__ import annotations

import os

import httpx
import pytest

from pwnproxy.services.cartographer.asset_fetcher import (
    USER_AGENT,
    AssetTooLarge,
    StaticAssetFetcher,
    StaticAssetPolicyError,
    StaticAssetScopeRefused,
    StaticRequestBudgetExceeded,
)
from pwnproxy.services.session.manager import ScopeConfig

HTTPS_APP = "https://app.example.com"
JS_BODY = b"var x=1;console.log(x);"


def make_scope(in_scope=(f"{HTTPS_APP}/*",), out_of_scope=(), enabled=True) -> ScopeConfig:
    return ScopeConfig(
        {"enabled": enabled, "in_scope": list(in_scope), "out_of_scope": list(out_of_scope)}
    )


class FakeClock:
    """Deterministic clock: ``sleep`` advances time and records the delay."""

    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, delay: float) -> None:
        self.sleeps.append(delay)
        self.now += delay


def make_fetcher(tmp_path, *, scope=None, responder=None, allowed_http_origins=(), referenced_urls=(), **kwargs):
    """Build a fetcher backed by a MockTransport that records every request."""
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if responder is not None:
            return responder(request, len(calls))
        return httpx.Response(200, content=JS_BODY, headers={"content-type": "application/javascript"})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=False)
    fetcher = StaticAssetFetcher(
        str(tmp_path / "asset_cache"),
        scope=scope if scope is not None else make_scope(),
        client=client,
        allowed_http_origins=allowed_http_origins,
        referenced_urls=referenced_urls,
        **kwargs,
    )
    return fetcher, calls


class TestUrlPolicy:
    @pytest.mark.asyncio
    async def test_non_asset_extensions_are_rejected(self, tmp_path):
        fetcher, calls = make_fetcher(tmp_path)
        for url in (
            f"{HTTPS_APP}/data.json",
            f"{HTTPS_APP}/index.html",
            f"{HTTPS_APP}/app.css",
            f"{HTTPS_APP}/docs",
        ):
            with pytest.raises(StaticAssetPolicyError, match="does not end with"):
                await fetcher.get(url)
        assert calls == []

    @pytest.mark.asyncio
    async def test_api_prefixes_rejected_even_with_js_extension(self, tmp_path):
        fetcher, calls = make_fetcher(tmp_path)
        for path in (
            "/api/data.js",
            "/auth/login.js",
            "/internalAppApi/config.js",
            "/v1/users.js",
            "/v3/items.js",
            "/graphql/schema.js",
        ):
            with pytest.raises(StaticAssetPolicyError, match="forbidden API prefix"):
                await fetcher.get(f"{HTTPS_APP}{path}")
        assert calls == []

    @pytest.mark.asyncio
    async def test_static_roots_pass_the_prefix_rule(self, tmp_path):
        fetcher, calls = make_fetcher(tmp_path)
        for path in (
            "/_next/static/chunks/app-1a2b3c.js",
            "/static/js/vendor.mjs",
            "/assets/lib.js",
            "/~backend/build/main.js.map",
        ):
            result = await fetcher.get(f"{HTTPS_APP}{path}")
            assert result.status_code == 200
        assert len(calls) == 4

    @pytest.mark.asyncio
    async def test_http_scheme_needs_an_allowed_origin(self, tmp_path):
        scope = make_scope(in_scope=(f"{HTTPS_APP}/*", "http://app.example.com/*"))
        fetcher, calls = make_fetcher(tmp_path, scope=scope)
        with pytest.raises(StaticAssetPolicyError, match="scheme not allowed"):
            await fetcher.get("http://app.example.com/app.js")
        assert calls == []

        allowed, calls2 = make_fetcher(
            tmp_path, scope=scope, allowed_http_origins=("http://app.example.com",)
        )
        result = await allowed.get("http://app.example.com/app.js")
        assert result.status_code == 200
        assert len(calls2) == 1

    @pytest.mark.asyncio
    async def test_query_and_fragment_are_stripped_from_the_clean_url(self, tmp_path):
        fetcher, _calls = make_fetcher(tmp_path)
        result = await fetcher.get(f"{HTTPS_APP}/app.js?v=2#frag")
        assert result.url == f"{HTTPS_APP}/app.js"


class TestScopeGate:
    @pytest.mark.asyncio
    async def test_missing_scope_refuses_everything(self, tmp_path):
        calls: list[httpx.Request] = []
        recording_client = httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda request: (calls.append(request), httpx.Response(200, content=JS_BODY))[1]
            ),
            follow_redirects=False,
        )
        bare = StaticAssetFetcher(str(tmp_path / "cache2"), scope=None, client=recording_client)
        with pytest.raises(StaticAssetPolicyError, match="no scope configured"):
            await bare.get(f"{HTTPS_APP}/app.js")
        assert calls == []

    @pytest.mark.asyncio
    async def test_scope_off_is_a_named_policy_error(self, tmp_path):
        fetcher, calls = make_fetcher(tmp_path, scope=make_scope(enabled=False))
        with pytest.raises(StaticAssetPolicyError) as excinfo:
            await fetcher.get(f"{HTTPS_APP}/app.js")
        message = str(excinfo.value)
        assert "Cartographer not started" in message
        assert "scope is off" in message
        assert calls == []

    @pytest.mark.asyncio
    async def test_scope_without_include_rules_is_blocked(self, tmp_path):
        fetcher, _calls = make_fetcher(tmp_path, scope=make_scope(in_scope=()))
        with pytest.raises(StaticAssetPolicyError, match="no include rules"):
            await fetcher.get(f"{HTTPS_APP}/app.js")

    @pytest.mark.asyncio
    async def test_out_of_scope_wins_even_when_referenced(self, tmp_path):
        scope = make_scope(
            out_of_scope=("https://cdn.evil.example.net/*",)
        )
        fetcher, calls = make_fetcher(
            tmp_path,
            scope=scope,
            referenced_urls=("https://cdn.evil.example.net/lib.js",),
        )
        with pytest.raises(StaticAssetPolicyError, match="out_of_scope"):
            await fetcher.get("https://cdn.evil.example.net/lib.js")
        assert calls == []

    @pytest.mark.asyncio
    async def test_referenced_cdn_passes_but_unknown_host_does_not(self, tmp_path):
        scope = make_scope()  # only https://app.example.com/*
        fetcher, calls = make_fetcher(
            tmp_path, scope=scope, referenced_urls=("https://cdn.example.net/vendor/lib.js",)
        )
        result = await fetcher.get("https://cdn.example.net/vendor/lib.js")
        assert result.status_code == 200
        assert len(calls) == 1

        with pytest.raises(StaticAssetPolicyError, match="not in scope and not referenced"):
            await fetcher.get("https://unknown-cdn.example.org/x.js")


class TestCredentialHygiene:
    @pytest.mark.asyncio
    async def test_requests_carry_no_cookie_or_authorization(self, tmp_path):
        fetcher, calls = make_fetcher(tmp_path)
        await fetcher.get(f"{HTTPS_APP}/app.js")
        assert len(calls) == 1
        headers = calls[0].headers
        assert "cookie" not in headers
        assert "authorization" not in headers
        assert headers["user-agent"] == USER_AGENT
        # Contract: browser-like UA (Cloudflare 403s the old custom one).
        # httpx appends transport defaults (accept-encoding/connection/host);
        # the invariant we own is the mapping sent: User-Agent + Accept only.
        assert USER_AGENT.startswith("Mozilla/5.0")
        assert headers["accept"] == "*/*"
        assert calls[0].method == "GET"

    @pytest.mark.asyncio
    async def test_head_only_sends_head(self, tmp_path):
        fetcher, calls = make_fetcher(tmp_path)
        result = await fetcher.head(f"{HTTPS_APP}/app.js")
        assert result.status_code == 200
        assert calls[0].method == "HEAD"
        assert "cookie" not in calls[0].headers
        assert "authorization" not in calls[0].headers


class TestCacheAndRateLimit:
    @pytest.mark.asyncio
    async def test_second_call_is_served_from_disk_cache(self, tmp_path):
        fetcher, calls = make_fetcher(tmp_path)
        first = await fetcher.get(f"{HTTPS_APP}/app.js")
        assert first.from_cache is False
        assert first.body == JS_BODY
        cached_files = os.listdir(fetcher.cache_dir)
        assert len(cached_files) == 2  # <sha>.body + <sha>.meta.json

        # Even with a different query string the cleaned URL hits the cache.
        second = await fetcher.get(f"{HTTPS_APP}/app.js?v=99")
        assert second.from_cache is True
        assert second.body == JS_BODY
        assert len(calls) == 1
        assert fetcher.stats.cache_hits == 1

    @pytest.mark.asyncio
    async def test_head_results_cache_separately_from_get_bodies(self, tmp_path):
        fetcher, calls = make_fetcher(tmp_path)
        await fetcher.head(f"{HTTPS_APP}/app.js")
        repeated = await fetcher.head(f"{HTTPS_APP}/app.js")
        assert repeated.from_cache is True
        assert len(calls) == 1

    @pytest.mark.asyncio
    async def test_min_interval_spaces_outbound_requests(self, tmp_path):
        clock = FakeClock()
        fetcher, calls = make_fetcher(
            tmp_path, min_interval_s=0.25, clock=clock, sleep=clock.sleep
        )
        await fetcher.get(f"{HTTPS_APP}/a.js")
        await fetcher.get(f"{HTTPS_APP}/b.js")
        await fetcher.get(f"{HTTPS_APP}/c.js")
        assert len(calls) == 3
        assert clock.sleeps == [0.25, 0.25]

    @pytest.mark.asyncio
    async def test_request_budget_is_hard(self, tmp_path):
        fetcher, calls = make_fetcher(tmp_path, max_requests=2)
        await fetcher.get(f"{HTTPS_APP}/a.js")
        await fetcher.get(f"{HTTPS_APP}/b.js")
        with pytest.raises(StaticRequestBudgetExceeded, match="hard cap of 2"):
            await fetcher.get(f"{HTTPS_APP}/c.js")
        assert len(calls) == 2

    def test_constructor_validates_budget_range(self, tmp_path):
        with pytest.raises(ValueError, match="1..100"):
            StaticAssetFetcher(str(tmp_path / "c1"), max_requests=0)
        with pytest.raises(ValueError, match="1..100"):
            StaticAssetFetcher(str(tmp_path / "c2"), max_requests=101)


class TestByteCapAndSourceMaps:
    @pytest.mark.asyncio
    async def test_declared_content_length_over_cap_raises(self, tmp_path):
        def responder(_request, _count):
            return httpx.Response(200, headers={"content-length": "500"}, content=b"short")

        fetcher, _calls = make_fetcher(tmp_path, max_bytes=100, responder=responder)
        with pytest.raises(AssetTooLarge, match="declared Content-Length"):
            await fetcher.get(f"{HTTPS_APP}/liar.js")

    @pytest.mark.asyncio
    async def test_streamed_body_over_cap_raises(self, tmp_path):
        class ChunkedStream(httpx.AsyncByteStream):
            def __init__(self, chunks):
                self._chunks = chunks

            async def __aiter__(self):
                for chunk in self._chunks:
                    yield chunk

        def responder(_request, _count):
            # Unknown-length stream: no declared Content-Length, so only the
            # streaming enforcement can catch this.
            return httpx.Response(200, stream=ChunkedStream([b"A" * 100] * 3))

        fetcher, _calls = make_fetcher(tmp_path, max_bytes=100, responder=responder)
        with pytest.raises(AssetTooLarge, match="streamed body"):
            await fetcher.get(f"{HTTPS_APP}/big.js")

    @pytest.mark.asyncio
    async def test_body_within_cap_is_accepted(self, tmp_path):
        fetcher, _calls = make_fetcher(tmp_path, max_bytes=1000)
        result = await fetcher.get(f"{HTTPS_APP}/ok.js")
        assert result.status_code == 200
        assert result.body == JS_BODY

    @pytest.mark.asyncio
    async def test_source_map_403_closes_without_raising(self, tmp_path):
        def responder(request, _count):
            if request.url.path.endswith(".js.map"):
                return httpx.Response(403, text="forbidden")
            return httpx.Response(200, content=JS_BODY)

        fetcher, calls = make_fetcher(tmp_path, responder=responder)
        result = await fetcher.get(f"{HTTPS_APP}/maps/main.js.map")
        assert result.status_code == 403
        assert result.sourcemap_closed is True
        assert result.body is None
        assert len(calls) == 1

    @pytest.mark.asyncio
    async def test_source_map_redirect_is_recorded_not_followed(self, tmp_path):
        def responder(request, _count):
            return httpx.Response(
                302, headers={"location": "https://login.example.com/sso"}
            )

        fetcher, calls = make_fetcher(tmp_path, responder=responder)
        result = await fetcher.get(f"{HTTPS_APP}/maps/main.js.map")
        assert result.status_code == 302
        assert result.sourcemap_closed is True
        assert len(calls) == 1  # the redirect was never chased

    @pytest.mark.asyncio
    async def test_plain_js_403_is_not_marked_sourcemap_closed(self, tmp_path):
        def responder(_request, _count):
            return httpx.Response(403, text="forbidden")

        fetcher, _calls = make_fetcher(tmp_path, responder=responder)
        result = await fetcher.get(f"{HTTPS_APP}/app.js")
        assert result.status_code == 403
        assert result.sourcemap_closed is False


class TestStrictScopeMode:
    """Strict harvest (task 0.6): the live scope is the only rule.

    Everything the non-strict gate tolerates — the CDN reference exception,
    ``is_in_scope`` with the scope off — is gone; the verdict comes from
    ``ScopeConfig.target_blocked_reason`` read on a provider per request,
    after the rate-limit wait and right before sending, and a refusal costs
    neither a request nor a cache hit.
    """

    @pytest.mark.asyncio
    async def test_strict_referenced_cdn_is_refused_and_counted(self, tmp_path):
        # Same CDN the non-strict fetcher downloads (see
        # test_referenced_cdn_passes_but_unknown_host_does_not): in strict
        # mode no reference can rescue a host the scope does not include.
        scope = make_scope()  # only https://app.example.com/*
        fetcher, calls = make_fetcher(
            tmp_path,
            scope=scope,
            strict_scope=True,
            referenced_urls=("https://cdn.example.net/vendor/lib.js",),
        )
        with pytest.raises(StaticAssetScopeRefused) as excinfo:
            await fetcher.get("https://cdn.example.net/vendor/lib.js")
        assert excinfo.value.reason == "out_of_scope"
        assert excinfo.value.url == "https://cdn.example.net/vendor/lib.js"
        assert calls == []
        assert fetcher.stats.requests_made == 0
        assert fetcher.stats.skipped_by_reason == {"out_of_scope": 1}

    @pytest.mark.asyncio
    async def test_non_strict_referenced_cdn_is_still_downloaded(self, tmp_path):
        # The contrast the strict case relies on: without the mark the
        # CDN exception is untouched.
        scope = make_scope()
        fetcher, calls = make_fetcher(
            tmp_path,
            scope=scope,
            referenced_urls=("https://cdn.example.net/vendor/lib.js",),
        )
        result = await fetcher.get("https://cdn.example.net/vendor/lib.js")
        assert (result.status_code, len(calls)) == (200, 1)
        assert fetcher.stats.skipped_by_reason == {}

    @pytest.mark.asyncio
    async def test_strict_in_scope_asset_is_downloaded(self, tmp_path):
        fetcher, calls = make_fetcher(tmp_path, strict_scope=True)
        result = await fetcher.get(f"{HTTPS_APP}/assets/app.js")
        assert (result.status_code, result.body, len(calls)) == (200, JS_BODY, 1)
        assert fetcher.stats.skipped_by_reason == {}

    @pytest.mark.asyncio
    async def test_strict_head_of_foreign_url_is_refused(self, tmp_path):
        fetcher, calls = make_fetcher(
            tmp_path,
            strict_scope=True,
            referenced_urls=("https://cdn.example.net/vendor/lib.js",),
        )
        with pytest.raises(StaticAssetScopeRefused) as excinfo:
            await fetcher.head("https://cdn.example.net/vendor/lib.js")
        assert (excinfo.value.reason, calls) == ("out_of_scope", [])
        assert fetcher.stats.skipped_by_reason == {"out_of_scope": 1}

    @pytest.mark.asyncio
    async def test_strict_host_excluded_during_the_rate_limit_wait_is_not_sent(self, tmp_path):
        # The live scope says "in scope" at construction; the second call's
        # sleep is the moment the scope changes (the host gets excluded), and
        # the verdict runs AFTER the wait, right before sending.
        live = {"scope": make_scope()}
        clock = FakeClock()

        def provider():
            return live["scope"]

        original_sleep = clock.sleep

        async def sleep_and_exclude(delay: float) -> None:
            await original_sleep(delay)
            if clock.sleeps == [0.25]:  # the SECOND request's wait
                live["scope"] = make_scope(
                    out_of_scope=("https://app.example.com/*",)
                )

        fetcher, calls = make_fetcher(
            tmp_path,
            strict_scope=True,
            scope_provider=provider,
            min_interval_s=0.25,
            clock=clock,
            sleep=sleep_and_exclude,
        )
        first = await fetcher.get(f"{HTTPS_APP}/a.js")
        assert first.status_code == 200
        with pytest.raises(StaticAssetScopeRefused) as excinfo:
            await fetcher.get(f"{HTTPS_APP}/b.js")
        assert excinfo.value.reason == "out_of_scope"
        assert [c.url.path for c in calls] == ["/a.js"]
        # The refused request took no slot: the budget still has room.
        assert fetcher.stats.requests_made == 1
        assert fetcher.stats.skipped_by_reason == {"out_of_scope": 1}

    @pytest.mark.asyncio
    async def test_strict_refusal_consumes_no_request_budget(self, tmp_path):
        fetcher, calls = make_fetcher(tmp_path, strict_scope=True, max_requests=1)
        with pytest.raises(StaticAssetScopeRefused):
            await fetcher.get("https://other.example.org/app.js")
        assert calls == []
        assert fetcher.stats.requests_made == 0
        # The single slot is still there for an in-scope asset.
        result = await fetcher.get(f"{HTTPS_APP}/a.js")
        assert (result.status_code, len(calls)) == (200, 1)

    @pytest.mark.asyncio
    async def test_strict_missing_scope_fails_closed_as_scope_off(self, tmp_path):
        calls: list[httpx.Request] = []
        recording = httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda request: (calls.append(request), httpx.Response(200, content=JS_BODY))[1]
            ),
            follow_redirects=False,
        )
        fetcher = StaticAssetFetcher(
            str(tmp_path / "cache_strict_none"),
            scope=None,
            strict_scope=True,
            scope_provider=lambda: None,
            client=recording,
        )
        with pytest.raises(StaticAssetScopeRefused) as excinfo:
            await fetcher.get(f"{HTTPS_APP}/app.js")
        assert (excinfo.value.reason, calls) == ("scope_off", [])
        assert fetcher.stats.skipped_by_reason == {"scope_off": 1}

    @pytest.mark.asyncio
    async def test_strict_cached_url_later_excluded_is_refused(self, tmp_path):
        live = {"scope": make_scope()}

        def provider():
            return live["scope"]

        fetcher, calls = make_fetcher(
            tmp_path, strict_scope=True, scope_provider=provider
        )
        first = await fetcher.get(f"{HTTPS_APP}/assets/app.js")
        assert (first.from_cache, first.status_code) == (False, 200)
        # The scope changes; the URL is now excluded but its body is cached.
        live["scope"] = make_scope(out_of_scope=("https://app.example.com/*",))
        with pytest.raises(StaticAssetScopeRefused) as excinfo:
            await fetcher.get(f"{HTTPS_APP}/assets/app.js")
        assert excinfo.value.reason == "out_of_scope"
        assert len(calls) == 1  # nothing new went out
        assert fetcher.stats.cache_hits == 0  # the cache never answered
        assert fetcher.stats.skipped_by_reason == {"out_of_scope": 1}

    @pytest.mark.asyncio
    async def test_strict_scope_turned_off_mid_run_is_counted_scope_off(self, tmp_path):
        live = {"scope": make_scope()}

        def provider():
            return live["scope"]

        fetcher, calls = make_fetcher(
            tmp_path, strict_scope=True, scope_provider=provider
        )
        await fetcher.get(f"{HTTPS_APP}/a.js")
        live["scope"] = make_scope(enabled=False, in_scope=())
        with pytest.raises(StaticAssetScopeRefused) as excinfo:
            await fetcher.get(f"{HTTPS_APP}/b.js")
        assert (excinfo.value.reason, len(calls)) == ("scope_off", 1)
        assert fetcher.stats.skipped_by_reason == {"scope_off": 1}

    @pytest.mark.asyncio
    async def test_strict_head_from_cache_still_judged(self, tmp_path):
        live = {"scope": make_scope()}

        def provider():
            return live["scope"]

        fetcher, calls = make_fetcher(
            tmp_path, strict_scope=True, scope_provider=provider
        )
        first = await fetcher.head(f"{HTTPS_APP}/assets/app.js")
        assert first.status_code == 200
        live["scope"] = make_scope(out_of_scope=("https://app.example.com/*",))
        with pytest.raises(StaticAssetScopeRefused):
            await fetcher.head(f"{HTTPS_APP}/assets/app.js")
        assert len(calls) == 1
        assert fetcher.stats.skipped_by_reason == {"out_of_scope": 1}

    @pytest.mark.asyncio
    async def test_strict_refused_urls_never_sleep_and_never_delay_the_next_download(
        self, tmp_path
    ):
        # Each refusal is judged BEFORE the rate-limit wait: a run of refused
        # CDN chunks costs no sleep, and the following admitted asset is
        # downloaded without the refused ones having pushed the clock forward.
        clock = FakeClock()
        fetcher, calls = make_fetcher(
            tmp_path,
            strict_scope=True,
            min_interval_s=0.25,
            clock=clock,
            sleep=clock.sleep,
        )
        for index in range(5):
            with pytest.raises(StaticAssetScopeRefused) as excinfo:
                await fetcher.get(f"https://cdn.example.net/vendor/chunk{index}.js")
            assert (excinfo.value.reason, excinfo.value.url) == (
                "out_of_scope",
                f"https://cdn.example.net/vendor/chunk{index}.js",
            )
        # Five refusals, zero sleeps, zero requests, zero budget used.
        assert (clock.sleeps, calls, fetcher.stats.requests_made) == ([], [], 0)
        assert fetcher.stats.skipped_by_reason == {"out_of_scope": 5}
        # The admitted asset goes out at the clock's starting point: had any
        # refusal slept 0.25s, the first slot would have waited out the rest.
        result = await fetcher.get(f"{HTTPS_APP}/assets/app.js")
        assert (result.status_code, len(calls), clock.sleeps, clock.now) == (
            200,
            1,
            [],
            0.0,
        )

    @pytest.mark.asyncio
    async def test_strict_refused_url_with_exhausted_budget_is_still_refused(
        self, tmp_path
    ):
        # The budget check lives in ``_reserve_slot``: the verdict has to come
        # first, or a refused URL would answer ``StaticRequestBudgetExceeded``
        # instead of the refusal (and would be counted as neither).
        fetcher, calls = make_fetcher(tmp_path, strict_scope=True, max_requests=1)
        result = await fetcher.get(f"{HTTPS_APP}/assets/app.js")
        assert (result.status_code, len(calls)) == (200, 1)
        # Budget gone: an admitted URL now hits the cap...
        with pytest.raises(StaticRequestBudgetExceeded):
            await fetcher.get(f"{HTTPS_APP}/assets/second.js")
        # ...but a refused one is still the scope's answer, and counted.
        with pytest.raises(StaticAssetScopeRefused) as excinfo:
            await fetcher.get("https://cdn.example.net/vendor/chunk.js")
        assert excinfo.value.reason == "out_of_scope"
        assert (len(calls), fetcher.stats.requests_made) == (1, 1)
        assert fetcher.stats.skipped_by_reason == {"out_of_scope": 1}

    @pytest.mark.asyncio
    async def test_strict_head_refused_urls_never_sleep_either(self, tmp_path):
        clock = FakeClock()
        fetcher, calls = make_fetcher(
            tmp_path,
            strict_scope=True,
            min_interval_s=0.25,
            clock=clock,
            sleep=clock.sleep,
        )
        for index in range(3):
            with pytest.raises(StaticAssetScopeRefused):
                await fetcher.head(f"https://cdn.example.net/vendor/chunk{index}.js")
        assert (clock.sleeps, calls) == ([], [])
        assert fetcher.stats.skipped_by_reason == {"out_of_scope": 3}