"""Contract tests for :mod:`pwnproxy.services.pwnagent.notifications` (D10, tasks 5.2-5.4).

Every test runs with zero real network: the HTTP transport is an
``httpx.MockTransport``, the sleep is injected, and the configuration directory is
a temporary folder (``PWNPROXY_CONFIG_DIR``) so ``notifications.db`` is a throwaway.

Coverage by task:

* 5.2 -- :class:`TestOutbox` (one row per event and channel, atomic claim,
  3 retries with a wait honouring ``Retry-After``, restart recovery, expiry of
  old rows, the log never carries a secret).
* 5.3 -- :class:`TestChannels` (the four senders over a simulated transport,
  no redirects, short timeout, the log/``last_error`` redaction, ASCII only).
* 5.4 -- :class:`TestEventEntryPoints` (one function per event, recorded in the
  caller's transaction and delivered by the sweep; the default body carries no
  host and no title, the sanitized title only with ``include_details``).

The settings themselves (5.1) are covered by ``test_notification_settings.py``.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
from dataclasses import replace

import httpx
import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.services.pwnagent import notification_settings as ns
from pwnproxy.services.pwnagent import notifications as n
from pwnproxy.services.pwnagent.notification_settings import (
    ChannelSettings,
    NotificationSettings,
)
from pwnproxy.services.pwnagent.notifications import (
    DEFAULT_BACKOFF_S,
    MAX_ATTEMPTS,
    REDACTED,
    HuntNotificationORM,
    NotificationService,
    NotificationStorage,
    Notifier,
    build_body,
    sanitize_title,
)

#: Canaries: any occurrence in a response, log line, ``last_error`` or row is a leak.
TELEGRAM_TOKEN = "123456:AAHTELEGRAM-CANARY-TOKEN-8f2b6c1d"
DISCORD_URL = "https://discord.com/api/webhooks/111/AADISCORDR-SECRET-CANARY-4e7a"
SLACK_URL = "https://hooks.slack.com/services/T0/B0/SECRET-SLACK-CANARY-9c3e"
WEBHOOK_URL = "https://alert.example.test/notify?key=SECRET-WEBHOOK-CANARY-1a2b"
CANARIES = (TELEGRAM_TOKEN, DISCORD_URL, SLACK_URL, WEBHOOK_URL)


# ── Helpers ──────────────────────────────────────────────────────────────────


def full_settings() -> NotificationSettings:
    """All four channels on and ready, global switch on, every event active."""
    return NotificationSettings(
        enabled=True,
        include_details=False,
        events={name: True for name in ns.EVENT_NAMES},
        channels={
            "telegram": ChannelSettings(
                name="telegram", enabled=True, bot_token=TELEGRAM_TOKEN, chat_id="4242"
            ),
            "discord": ChannelSettings(name="discord", enabled=True, webhook_url=DISCORD_URL),
            "slack": ChannelSettings(name="slack", enabled=True, webhook_url=SLACK_URL),
            "webhook": ChannelSettings(name="webhook", enabled=True, webhook_url=WEBHOOK_URL),
        },
    )


class Recording:
    """A simulated transport that records every request and answers a script."""

    def __init__(self, responses: list[httpx.Response] | None = None) -> None:
        self.requests: list[httpx.Request] = []
        self.payloads: list[dict] = []
        self._responses = list(responses or [])

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        try:
            self.payloads.append(json.loads(request.content or b"{}"))
        except Exception:
            self.payloads.append({})
        if self._responses:
            return self._responses.pop(0)
        return httpx.Response(200, json={"ok": True})


def _notifier(
    recording: Recording, *, sleeps: list[float] | None = None
) -> tuple[Notifier, list[float]]:
    """A Notifier over the recording transport, with the waits captured."""
    captured = sleeps if sleeps is not None else []

    async def _sleep(seconds: float) -> None:
        captured.append(seconds)

    client = httpx.AsyncClient(transport=httpx.MockTransport(recording.handler))
    return Notifier(client=client, sleep=_sleep), captured


async def _mount(tmp_path):
    """A fresh notification outbox on its own SQLite file."""
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    await NotificationStorage(engine).create_table()
    return engine


async def _insert_row(engine, **fields) -> int:
    """Insert one outbox row directly (test setup)."""
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        row = HuntNotificationORM(**fields)
        session.add(row)
        await session.commit()
        return int(row.id)


async def _enqueue(engine, settings: NotificationSettings, function: str, **kwargs) -> int:
    """Record one event the way production does: inside the caller's session.

    The public ``notify_*`` entry points read the global settings themselves
    (what production code has no access to); the outbox rows are the same, so
    the tests pass *settings* straight to :func:`enqueue_in_session` to keep
    the suite independent of the global ``notifications.db``.
    """
    event_type = _EVENT_OF[function]
    event_id = _event_id_of(function, kwargs)
    title = _title_of(function, kwargs)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        count = await n.enqueue_in_session(
            session,
            settings,
            event_type=event_type,
            event_id=event_id,
            title=title,
        )
        await session.commit()
        return int(count)


#: Which D10 event each public entry point records.
_EVENT_OF = {
    "notify_approval_pending": "approval_pending",
    "notify_question": "question",
    "notify_brake": "brake",
    "notify_candidate_upheld": "candidate_upheld",
    "notify_turn_failed": "turn_failed",
    "notify_run_closed": "run_closed",
    "notify_finding_created": "finding_created",
}


def _title_of(function: str, kwargs: dict) -> str | None:
    """The title each entry point builds (``finding_created`` derives its own)."""
    if function == "notify_finding_created":
        host = kwargs["host"]
        bare = host[4:] if host[:4].lower() == "www." else host
        return f"{kwargs['severity'].capitalize()} · {bare} · {kwargs['technique']}"
    return kwargs.get("title")


def _event_id_of(function: str, kwargs: dict) -> str:
    """The event id each entry point builds from its ids."""
    if function == "notify_finding_created":
        return str(kwargs["finding_id"])
    run_id = kwargs["run_id"]
    if function == "notify_approval_pending":
        return f"{run_id}:{kwargs['approval_id']}"
    if function == "notify_question":
        return f"{run_id}:{kwargs['message_id']}"
    if function == "notify_brake":
        return f"{run_id}:{kwargs['question_id']}"
    if function == "notify_candidate_upheld":
        return f"{run_id}:{kwargs['candidate_id']}"
    if function == "notify_turn_failed":
        return f"{run_id}:{kwargs['turn_id']}"
    status = kwargs.get("status", "")
    return f"{run_id}:{status}" if status else run_id


# ── Body / sanitization (5.4) ────────────────────────────────────────────────


class TestBody:
    def test_default_body_has_no_host_and_no_title(self):
        settings = full_settings()
        body = build_body(
            settings,
            event_type="candidate_upheld",
            event_id="run-1234567890abc",
            title="SQL injection on shop.example.test /admin",
        )
        assert body.text(settings) == (
            "🔗 Candidate upheld by review\n"
            "\n"
            "The reviewer upheld a candidate.\n"
            "\n"
            "PwnAgent · #run-1234\n"
            "http://127.0.0.1:17172/pwnagent"
        )
        assert "shop.example.test" not in body.text(settings)
        assert "SQL injection" not in body.text(settings)
        assert "candidate_upheld" not in body.text(settings)
        assert "[pwnagent]" not in body.text(settings)

    def test_include_details_replaces_the_hint_with_the_sanitized_title(self):
        settings = NotificationSettings(
            enabled=True,
            include_details=True,
            events={name: True for name in ns.EVENT_NAMES},
            channels=full_settings().channels,
        )
        body = build_body(
            settings,
            event_type="candidate_upheld",
            event_id="candidate-42",
            title="Chain: @everyone see [click](https://evil.test) <@12345> **bad**",
        )
        text = body.text(settings)
        assert "@everyone" not in text
        assert "evil.test" not in text
        assert "<@12345>" not in text
        assert "**" not in text
        # The title replaces the hint: never both.
        assert "The reviewer upheld a candidate." not in text
        assert text == (
            "🔗 Candidate upheld by review\n"
            "\n"
            "Chain: everyone see click 12345 bad\n"
            "\n"
            "PwnAgent · #candidat\n"
            "http://127.0.0.1:17172/pwnagent"
        )

    def test_only_the_four_events_keep_a_title_with_include_details(self):
        """Contract 4: brake, turn_failed and run_closed add nothing."""
        settings = NotificationSettings(
            enabled=True,
            include_details=True,
            events={name: True for name in ns.EVENT_NAMES},
            channels=full_settings().channels,
        )
        with_title = {
            "approval_pending",
            "question",
            "candidate_upheld",
            "finding_created",
        }
        for event_type in n.EVENT_TYPES:
            body = build_body(
                settings,
                event_type=event_type,
                event_id="id-1",
                title="Candidate on shop.example.test",
            )
            text = body.text(settings)
            if event_type in with_title:
                assert body.title == "Candidate on shop.example.test"
                assert "\nCandidate on shop.example.test\n" in text
            else:
                assert body.title is None
                assert "Candidate on shop.example.test" not in text
                assert "shop.example.test" not in text
            # The heading and hint replace the raw event name in every event.
            assert f"({event_type})" not in text
            assert "[pwnagent]" not in text
            emoji, heading, hint = n._EVENT_LABELS[event_type]
            assert text.splitlines()[0] == f"{emoji} {heading}"
            if event_type in with_title:
                assert body.detail(settings) == "Candidate on shop.example.test"
            else:
                assert body.detail(settings) == hint
        assert frozenset(with_title) == n.TITLE_EVENTS

    def test_the_three_events_have_no_title_parameter(self):
        """``brake``, ``turn_failed`` and ``run_closed`` cannot even take one."""
        for name in ("notify_brake", "notify_turn_failed", "notify_run_closed"):
            assert "title" not in inspect.signature(getattr(n, name)).parameters
        for name in ("notify_approval_pending", "notify_question", "notify_candidate_upheld"):
            assert "title" in inspect.signature(getattr(n, name)).parameters

    def test_no_evidence_or_headers_can_enter_the_body(self):
        """``build_body`` only ever takes a title; the signature proves it."""
        params = list(inspect.signature(build_body).parameters)
        assert params == ["settings", "event_type", "event_id", "title", "link_base"]

    def test_unknown_event_is_rejected(self):
        with pytest.raises(ValueError, match="candidate_upheld_all"):
            build_body(
                full_settings(), event_type="candidate_upheld_all", event_id="x"
            )
        assert (
            build_body(full_settings(), event_type="candidate_upheld", event_id="x").event_type
            == "candidate_upheld"
        )

    def test_the_seven_contract_events_are_the_only_ones(self):
        assert n.EVENT_TYPES == (
            "approval_pending",
            "question",
            "brake",
            "candidate_upheld",
            "turn_failed",
            "run_closed",
            "finding_created",
        )

    def test_test_probe_has_no_id_and_its_own_heading(self):
        """The probe says it is a test and carries no ``· #id`` footer."""
        settings = full_settings()
        body = replace(build_body(settings, event_type="run_closed", event_id="test"), is_test=True)
        assert body.text(settings) == (
            "✅ Test notification\n"
            "\n"
            "This is a test, not a real alert.\n"
            "\n"
            "PwnAgent\n"
            "http://127.0.0.1:17172/pwnagent"
        )

    def test_finding_created_plain_text_is_exact(self):
        settings = NotificationSettings(
            enabled=True,
            include_details=True,
            events={name: True for name in ns.EVENT_NAMES},
            channels=full_settings().channels,
        )
        body = build_body(
            settings,
            event_type="finding_created",
            event_id="6",
            title="High · shop.example.test · BOLA on order detail",
        )
        assert body.text(settings) == (
            "🐞 New finding\n"
            "\n"
            "High · shop.example.test · BOLA on order detail\n"
            "\n"
            "PwnAgent · #6\n"
            "http://127.0.0.1:17172/"
        )

    def test_finding_created_telegram_payload_is_exact_html(self):
        settings = NotificationSettings(
            enabled=True,
            include_details=True,
            events={name: True for name in ns.EVENT_NAMES},
            channels=full_settings().channels,
        )
        body = build_body(
            settings,
            event_type="finding_created",
            event_id="6",
            title="High · shop.example.test · BOLA on order detail",
        )
        _method, url, payload = n._request_for(
            settings.channels["telegram"], body, settings
        )
        assert url == f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
        assert payload == {
            "chat_id": "4242",
            "text": (
                "🐞 <b>New finding</b>\n"
                "\n"
                "<blockquote>High · shop.example.test · BOLA on order detail</blockquote>\n"
                "\n"
                "<i>PwnAgent · #6</i>\n"
                "http://127.0.0.1:17172/"
            ),
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }

    def test_telegram_escapes_a_hostile_title(self):
        """``<b>&`` in a title never becomes markup in the Telegram payload."""
        settings = NotificationSettings(
            enabled=True,
            include_details=True,
            events={name: True for name in ns.EVENT_NAMES},
            channels=full_settings().channels,
        )
        # sanitize_title strips the angle brackets; the ``&`` survives and is escaped.
        body = build_body(
            settings,
            event_type="candidate_upheld",
            event_id="c-1",
            title="A <b>bold</b> & co",
        )
        assert body.title == "A bbold/b & co"
        _method, _url, payload = n._request_for(settings.channels["telegram"], body, settings)
        assert payload["text"] == (
            "🔗 <b>Candidate upheld by review</b>\n"
            "\n"
            "<blockquote>A bbold/b &amp; co</blockquote>\n"
            "\n"
            "<i>PwnAgent · #c-1</i>\n"
            "http://127.0.0.1:17172/pwnagent"
        )
        assert "<b>bold</b>" not in payload["text"]

    def test_finding_created_without_details_sends_the_hint_and_no_host(self):
        settings = full_settings()  # include_details=False
        body = build_body(
            settings,
            event_type="finding_created",
            event_id="6",
            title="High · shop.example.test · BOLA on order detail",
        )
        assert body.text(settings) == (
            "🐞 New finding\n"
            "\n"
            "PwnAgent saved a new finding.\n"
            "\n"
            "PwnAgent · #6\n"
            "http://127.0.0.1:17172/"
        )
        assert "shop.example.test" not in body.text(settings)
        assert "BOLA" not in body.text(settings)

    def test_every_event_links_where_it_should(self):
        settings = full_settings()
        for event_type in n.EVENT_TYPES:
            body = build_body(settings, event_type=event_type, event_id="x")
            expected = (
                "http://127.0.0.1:17172/"
                if event_type == "finding_created"
                else "http://127.0.0.1:17172/pwnagent"
            )
            assert body.link == expected, event_type
            assert body.text(settings).splitlines()[-1] == expected

    def test_short_id_is_stable_and_bounded(self):
        assert n.short_id("abcdefgh12345678") == "abcdefgh"
        assert n.short_id("short") == "short"
        assert len(n.short_id("x" * 400)) == 8

    def test_sanitize_title_strips_mentions_urls_and_markup(self):
        assert sanitize_title("hi @here https://x.test/a [y](https://b.test) `z`") == (
            "hi here y z"
        )
        assert sanitize_title("@" * 200) == ""
        assert len(sanitize_title("a" * 500)) == n.MAX_TITLE_CHARS

    def test_sanitize_title_repeats_until_the_text_stops_changing(self):
        """Smuggled characters must not rebuild a URL or a mention (point 7)."""
        # a backtick inside the scheme, removed first, then reads as a URL
        assert sanitize_title("ht`tp://evil.test/x") == ""
        # an @ inside the host, same trick
        assert sanitize_title("w@ww.evil.test") == ""
        # markdown link rebuilt by a removed marker: no URL survives
        nested = sanitize_title("[[x](http://a.b)](http://c.d)")
        assert "http" not in nested and "a.b" not in nested and "c.d" not in nested
        # two passes: mention removal exposes the URL behind it
        assert sanitize_title("see <http://evil.test>") == "see"
        # nested: a backtick around a scheme inside a markdown link target
        assert "evil.test" not in sanitize_title("go ht`tp://evil.test now")

    def test_sanitize_title_strips_hidden_and_bidi_characters(self):
        """Hidden/bidi chars become visible markers, never a raw invisible char."""
        text = sanitize_title("a\u202eb\u200bc")
        assert "\u202e" not in text and "\u200b" not in text
        assert "[U+202E]" in text and "[U+200B]" in text


# ── 5.2 Outbox ───────────────────────────────────────────────────────────────


class TestOutbox:
    @pytest.mark.asyncio
    async def test_a_retry_after_on_one_channel_does_not_hold_the_others(self, tmp_path):
        """Point 6: channels go out in PARALLEL; one channel's 300 s wait holds only itself.

        The webhook answers 429 with ``Retry-After: 300``; its retry sleeps
        until the test releases the gate. Meanwhile discord and slack must
        already have been delivered, and the webhook's own rows stay serial.
        """
        settings = replace(
            full_settings(),
            channels={
                "telegram": full_settings().channels["telegram"],
                "discord": ChannelSettings(name="discord", enabled=True, webhook_url=DISCORD_URL),
                "slack": ChannelSettings(name="slack", enabled=True, webhook_url=SLACK_URL),
                "webhook": ChannelSettings(name="webhook", enabled=True, webhook_url=WEBHOOK_URL),
            },
        )
        engine = await _mount(tmp_path)
        # Two rows for the webhook channel (must be delivered one after the other)
        # and one for each of discord and slack.
        await _insert_row(
            engine,
            event_key="run_closed:r-1:completed",
            event_type="run_closed",
            channel="webhook",
            short_id="r-1",
            status="pending",
            attempts=0,
            created_at=n._utc_now_iso(),
            updated_at=n._utc_now_iso(),
        )
        await _insert_row(
            engine,
            event_key="turn_failed:r-1:t-1",
            event_type="turn_failed",
            channel="webhook",
            short_id="r-1",
            status="pending",
            attempts=0,
            created_at=n._utc_now_iso(),
            updated_at=n._utc_now_iso(),
        )
        await _insert_row(
            engine,
            event_key="run_closed:r-1:completed",
            event_type="run_closed",
            channel="discord",
            short_id="r-1",
            status="pending",
            attempts=0,
            created_at=n._utc_now_iso(),
            updated_at=n._utc_now_iso(),
        )
        await _insert_row(
            engine,
            event_key="run_closed:r-1:completed",
            event_type="run_closed",
            channel="slack",
            short_id="r-1",
            status="pending",
            attempts=0,
            created_at=n._utc_now_iso(),
            updated_at=n._utc_now_iso(),
        )

        ordered: list[str] = []
        webhook_released = asyncio.Event()
        webhook_first_seen = asyncio.Event()

        async def handler(request: httpx.Request) -> httpx.Response:
            host = request.url.host
            if host == "alert.example.test":
                ordered.append(f"webhook-{len([o for o in ordered if o.startswith('webhook')])}")
                if not webhook_first_seen.is_set():
                    webhook_first_seen.set()
                    return httpx.Response(429, headers={"Retry-After": "300"})
                await webhook_released.wait()
                return httpx.Response(200, json={"ok": True})
            ordered.append({"discord.com": "discord", "hooks.slack.com": "slack"}[host])
            return httpx.Response(200, json={"ok": True})

        async def _sleep(seconds: float) -> None:
            # The webhook's retry wait blocks until the test releases it.
            if seconds == 300.0:
                await webhook_released.wait()

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        notifier = Notifier(client=client, sleep=_sleep)
        try:
            service = NotificationService(engine, settings, notifier)
            task = asyncio.create_task(service.deliver_pending())
            # Both other channels must deliver while the webhook is stuck waiting.
            for _ in range(200):
                if "discord" in ordered and "slack" in ordered:
                    break
                await asyncio.sleep(0.01)
            assert "discord" in ordered and "slack" in ordered
            assert not task.done()
            # Release the webhook: both its rows go out, in order (serial per channel).
            webhook_released.set()
            summaries = await asyncio.wait_for(task, timeout=10)
            webhook_attempts = [o for o in ordered if o.startswith("webhook")]
            assert len(webhook_attempts) == 3  # 429 + retry + second row
            channels_done = {s["channel"] for s in summaries}
            assert channels_done == {"discord", "slack", "webhook"}
            assert all(s["status"] == "sent" for s in summaries)
        finally:
            webhook_released.set()
            await client.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_without_configuration_nothing_is_sent(self, tmp_path):
        recording = Recording()
        engine = await _mount(tmp_path)
        notifier, _ = _notifier(recording)
        try:
            service = NotificationService(engine, ns.empty_settings(), notifier)
            inserted = await _enqueue(
                engine, ns.empty_settings(), "notify_approval_pending",
                run_id="r1", approval_id="a1",
            )
            assert inserted == 0
            assert await service.deliver_pending() == []
            assert recording.requests == []
            assert await service.list_rows() == []
        finally:
            await notifier.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_one_row_per_event_and_channel(self, tmp_path):
        recording = Recording()
        engine = await _mount(tmp_path)
        notifier, _ = _notifier(recording)
        try:
            settings = full_settings()
            service = NotificationService(engine, settings, notifier)
            inserted = await _enqueue(
                engine, settings, "notify_run_closed", run_id="run-abcdef", status="completed"
            )
            assert inserted == 4
            summaries = await service.deliver_pending()
            assert [s["channel"] for s in summaries] == [
                "telegram",
                "discord",
                "slack",
                "webhook",
            ]
            assert all(s["status"] == "sent" for s in summaries)
            assert len(recording.requests) == 4
            # a second enqueue of the same event collides on the unique pair
            again = await _enqueue(
                engine, settings, "notify_run_closed", run_id="run-abcdef", status="completed"
            )
            assert again == 0
        finally:
            await notifier.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_an_inactive_event_sends_nothing(self, tmp_path):
        settings = full_settings()
        inactive = NotificationSettings(
            enabled=True,
            include_details=False,
            events={name: name != "question" for name in ns.EVENT_NAMES},
            channels=settings.channels,
        )
        recording = Recording()
        engine = await _mount(tmp_path)
        notifier, _ = _notifier(recording)
        try:
            service = NotificationService(engine, inactive, notifier)
            assert await _enqueue(engine, inactive, "notify_question", run_id="r", message_id="m") == 0
            assert await service.deliver_pending() == []
            assert recording.requests == []
            # a sibling event still sends
            assert await _enqueue(engine, inactive, "notify_run_closed", run_id="r2") == 4
            assert len(await service.deliver_pending()) == 4
        finally:
            await notifier.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_claim_is_atomic_only_one_sender_wins(self, tmp_path):
        recording = Recording()
        settings = full_settings()
        engine = await _mount(tmp_path)
        notifier, _ = _notifier(recording)
        try:
            service = NotificationService(engine, settings, notifier)
            body = build_body(settings, event_type="question", event_id="q-1")
            row_id = await _insert_row(
                engine,
                event_key="question:q-1",
                event_type="question",
                channel="slack",
                short_id=body.short_id,
                status="pending",
                attempts=0,
                created_at=n._utc_now_iso(),
                updated_at=n._utc_now_iso(),
            )
            channel = settings.channels["slack"]
            first = await service.deliver(row_id, channel, body)
            second = await service.deliver(row_id, channel, body)
            assert first is not None and first["status"] == "sent"
            assert second is None
            assert len(recording.requests) == 1
        finally:
            await notifier.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_retries_three_times_with_wait_honouring_retry_after(self, tmp_path):
        recording = Recording(
            [
                httpx.Response(500),
                httpx.Response(429, headers={"Retry-After": "7"}),
                httpx.Response(503),
            ]
        )
        engine = await _mount(tmp_path)
        sleeps: list[float] = []
        notifier, _ = _notifier(recording, sleeps=sleeps)
        try:
            settings = full_settings()
            body = build_body(settings, event_type="turn_failed", event_id="t-1")
            result, used, url = await notifier.send(
                settings.channels["webhook"], body, settings
            )
            assert result.ok is False
            assert used == MAX_ATTEMPTS == 3
            assert result.error == "HTTP 503 from webhook"
            assert sleeps == [DEFAULT_BACKOFF_S[0], 7.0]
            # the webhook URL is the secret: the returned URL is folded to the marker
            assert url == REDACTED
        finally:
            await notifier.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_retry_after_is_clamped_to_the_cap(self, tmp_path):
        recording = Recording(
            [httpx.Response(429, headers={"Retry-After": "99999"}), httpx.Response(200)]
        )
        engine = await _mount(tmp_path)
        sleeps: list[float] = []
        notifier, _ = _notifier(recording, sleeps=sleeps)
        try:
            settings = full_settings()
            body = build_body(settings, event_type="turn_failed", event_id="t-2")
            result, used, _ = await notifier.send(
                settings.channels["webhook"], body, settings
            )
            assert result.ok is True
            assert used == 2
            assert sleeps == [n.MAX_RETRY_AFTER_S]
        finally:
            await notifier.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_4xx_other_than_429_is_final_no_retry(self, tmp_path):
        """A definitive answer (400/401/403/404) must not be retried (point 2)."""
        for status_code in (400, 401, 403, 404):
            recording = Recording([httpx.Response(status_code)])
            sleeps: list[float] = []
            notifier, _ = _notifier(recording, sleeps=sleeps)
            try:
                settings = full_settings()
                body = build_body(settings, event_type="question", event_id="q-def")
                result, used, _ = await notifier.send(
                    settings.channels["webhook"], body, settings
                )
                assert result.ok is False
                assert used == 1
                assert sleeps == []
                assert len(recording.requests) == 1
            finally:
                await notifier.aclose()

    @pytest.mark.asyncio
    async def test_a_network_failure_is_retried(self, tmp_path):
        """No status code (a network error) is retriable."""
        attempts = {"count": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            attempts["count"] += 1
            raise httpx.ConnectError("boom")

        sleeps: list[float] = []

        async def _sleep(seconds: float) -> None:
            sleeps.append(seconds)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        notifier = Notifier(client=client, sleep=_sleep)
        try:
            settings = full_settings()
            body = build_body(settings, event_type="question", event_id="q-net")
            result, used, _ = await notifier.send(
                settings.channels["webhook"], body, settings
            )
            assert result.ok is False
            assert used == MAX_ATTEMPTS == 3
            assert sleeps == [DEFAULT_BACKOFF_S[0], DEFAULT_BACKOFF_S[1]]
            assert attempts["count"] == 3
        finally:
            await client.aclose()

    @pytest.mark.asyncio
    async def test_the_real_default_sleep_is_asyncio_sleep(self):
        """A Notifier() with no injected sleep still waits (point 2)."""
        notifier = Notifier()
        assert notifier._sleep is asyncio.sleep  # noqa: SLF001 - contract of the default

    @pytest.mark.asyncio
    async def test_a_failed_channel_marks_failed_but_others_still_send(self, tmp_path):
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "api.telegram.org":
                return httpx.Response(500)
            return httpx.Response(200, json={"ok": True})

        engine = await _mount(tmp_path)
        sleeps: list[float] = []

        async def _sleep(seconds: float) -> None:
            sleeps.append(seconds)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        notifier = Notifier(client=client, sleep=_sleep)
        try:
            settings = full_settings()
            service = NotificationService(engine, settings, notifier)
            await _enqueue(engine, settings, "notify_brake", run_id="run-42", question_id="q-9")
            summaries = await service.deliver_pending()
            by_channel = {s["channel"]: s for s in summaries}
            assert by_channel["telegram"]["status"] == "failed"
            assert by_channel["telegram"]["attempts"] == 3
            assert by_channel["telegram"]["last_error"] == "HTTP 500 from telegram"
            for name in ("discord", "slack", "webhook"):
                assert by_channel[name]["status"] == "sent"
                assert by_channel[name]["attempts"] == 1
        finally:
            await client.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_restart_recovery_redelivers_a_pending_row_exactly_once(self, tmp_path):
        settings = full_settings()
        engine = await _mount(tmp_path)
        recording = Recording()
        notifier, _ = _notifier(recording)
        try:
            service = NotificationService(engine, settings, notifier)
            # A row left "sending" by a process that died mid-flight.
            await _insert_row(
                engine,
                event_key="run_closed:run-7",
                event_type="run_closed",
                channel="slack",
                short_id="run-7",
                status="sending",
                attempts=1,
                created_at=n._utc_now_iso(),
                updated_at=n._utc_now_iso(),
                last_error=None,
            )
            # only the startup sweep recovers a ``sending`` row
            delivered = await service.deliver_pending(recover_sending=True)
            assert [d["status"] for d in delivered] == ["sent"]
            assert len(recording.requests) == 1
            # a second sweep finds nothing left (it never sends twice)
            assert await service.deliver_pending(recover_sending=True) == []
            assert len(recording.requests) == 1
        finally:
            await notifier.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_periodic_sweep_does_not_touch_a_sending_row(self, tmp_path):
        """A periodic sweep leaves a row in flight alone (point 3)."""
        settings = full_settings()
        engine = await _mount(tmp_path)
        recording = Recording()
        notifier, _ = _notifier(recording)
        try:
            service = NotificationService(engine, settings, notifier)
            await _insert_row(
                engine,
                event_key="run_closed:run-8",
                event_type="run_closed",
                channel="slack",
                short_id="run-8",
                status="sending",
                attempts=1,
                created_at=n._utc_now_iso(),
                updated_at=n._utc_now_iso(),
                last_error=None,
            )
            delivered = await service.deliver_pending(recover_sending=False)
            assert delivered == []
            assert recording.requests == []
        finally:
            await notifier.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_pending_row_older_than_24h_is_expired_not_sent(self, tmp_path):
        """A notice that waited over 24 h is failed as ``expired`` (point 10)."""
        settings = full_settings()
        engine = await _mount(tmp_path)
        recording = Recording()
        notifier, _ = _notifier(recording)
        try:
            service = NotificationService(engine, settings, notifier)
            old = (n.datetime.now(n.UTC) - n.timedelta(seconds=n.EXPIRE_AFTER_S + 60)).isoformat()
            recent = n._utc_now_iso()
            await _insert_row(
                engine,
                event_key="run_closed:old",
                event_type="run_closed",
                channel="slack",
                short_id="old",
                status="pending",
                attempts=0,
                created_at=old,
                updated_at=old,
                last_error=None,
            )
            await _insert_row(
                engine,
                event_key="run_closed:new",
                event_type="run_closed",
                channel="slack",
                short_id="new",
                status="pending",
                attempts=0,
                created_at=recent,
                updated_at=recent,
                last_error=None,
            )
            delivered = await service.deliver_pending()
            assert [d["id"] for d in delivered] == [2]
            rows = await service.list_rows()
            by_key = {r["id"]: r for r in rows}
            assert by_key[1]["status"] == "failed"
            assert by_key[1]["last_error"] == "expired"
            assert by_key[2]["status"] == "sent"
            assert len(recording.requests) == 1
        finally:
            await notifier.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_an_outbox_row_never_holds_a_secret(self, tmp_path):
        recording = Recording([httpx.Response(500), httpx.Response(500), httpx.Response(500)])
        engine = await _mount(tmp_path)
        notifier, _ = _notifier(recording)
        try:
            settings = full_settings()
            service = NotificationService(engine, settings, notifier)
            await _enqueue(engine, settings, "notify_turn_failed", run_id="r", turn_id="t")
            await service.deliver_pending()
            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                rows = (await session.execute(select(HuntNotificationORM))).scalars().all()
            blob = " ".join(
                f"{row.event_key} {row.channel} {row.short_id} {row.last_error}"
                for row in rows
            )
            for canary in CANARIES:
                assert canary not in blob
        finally:
            await notifier.aclose()
            await engine.dispose()


# ── 5.3 Channels and secrets ─────────────────────────────────────────────────


class TestChannels:
    @pytest.mark.asyncio
    async def test_telegram_uses_the_fixed_host_and_chat_id(self, tmp_path):
        recording = Recording()
        settings = full_settings()
        engine = await _mount(tmp_path)
        notifier, _ = _notifier(recording)
        try:
            service = NotificationService(engine, settings, notifier)
            await _enqueue(engine, settings, "notify_question", run_id="run-1", message_id="m-1")
            await service.deliver_pending()
            telegram = [r for r in recording.requests if r.url.host == n.TELEGRAM_API_HOST]
            assert len(telegram) == 1
            request = telegram[0]
            assert request.method == "POST"
            assert str(request.url).startswith("https://api.telegram.org/bot")
            payload = next(
                p
                for p, r in zip(recording.payloads, recording.requests, strict=False)
                if r.url.host == n.TELEGRAM_API_HOST
            )
            assert payload["chat_id"] == "4242"
            assert payload["disable_web_page_preview"] is True
        finally:
            await notifier.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_discord_and_slack_are_posts_to_their_hooks(self, tmp_path):
        recording = Recording()
        settings = full_settings()
        engine = await _mount(tmp_path)
        notifier, _ = _notifier(recording)
        try:
            service = NotificationService(engine, settings, notifier)
            await _enqueue(engine, settings, "notify_question", run_id="run-1", message_id="m-1")
            await service.deliver_pending()
            urls = [str(r.url) for r in recording.requests]
            assert DISCORD_URL in urls
            assert SLACK_URL in urls
            assert WEBHOOK_URL in urls
            discord = next(
                p for p, r in zip(recording.payloads, recording.requests, strict=False) if str(r.url) == DISCORD_URL
            )
            # allowed_mentions with an empty parse list: no @everyone/role/user ping
            assert discord["allowed_mentions"] == {"parse": []}
            assert set(discord) == {"content", "allowed_mentions"}
        finally:
            await notifier.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_the_client_never_follows_redirects(self):
        notifier = Notifier(timeout_s=0.5)
        try:
            client = await notifier._get_client()  # noqa: SLF001 - test setup
            assert client.follow_redirects is False
            timeout = client.timeout
            assert timeout.connect == 0.5 and timeout.read == 0.5
        finally:
            await notifier.aclose()

    @pytest.mark.asyncio
    async def test_the_log_never_shows_the_token_or_webhook(self, caplog):
        """The real httpx logger at INFO/DEBUG never carries a secret (point 1)."""
        for level in (logging.INFO, logging.DEBUG):
            caplog.clear()
            recording = Recording()
            notifier, _ = _notifier(recording)
            settings = full_settings()
            try:
                body = build_body(settings, event_type="question", event_id="q-log")
                with caplog.at_level(level, logger="httpx"):
                    await notifier.send(settings.channels["telegram"], body, settings)
                    await notifier.send(settings.channels["discord"], body, settings)
            finally:
                await notifier.aclose()
            blob = "\n".join(r.getMessage() for r in caplog.records)
            for canary in CANARIES:
                assert canary not in blob
            # the httpx request line is still logged -- just redacted: the telegram
            # URL keeps its fixed host and the bot path folds to ``/bot[redacted]/``
            # (never ``/bot<token>:…/``), and the discord webhook is wholly replaced.
            httpx_lines = [
                r.getMessage() for r in caplog.records if r.name == "httpx"
            ]
            assert httpx_lines == [
                'HTTP Request: POST https://api.telegram.org/bot[redacted]/sendMessage "HTTP/1.1 200 OK"',
                f'HTTP Request: POST {REDACTED} "HTTP/1.1 200 OK"',
            ]

    @pytest.mark.asyncio
    async def test_the_log_never_shows_a_secret_on_error_or_exception(self, caplog):
        """An exception embedding the URL (and the token) is redacted at INFO/DEBUG."""
        for level in (logging.INFO, logging.DEBUG):
            caplog.clear()

            def handler(request: httpx.Request) -> httpx.Response:
                if request.url.host == "api.telegram.org":
                    raise httpx.ConnectError(f"failed to connect to {request.url}")
                return httpx.Response(500)

            client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
            notifier = Notifier(client=client, sleep=_sleep_noop)
            settings = full_settings()
            try:
                body = build_body(settings, event_type="question", event_id="q-log2")
                with caplog.at_level(level, logger="httpx"):
                    await notifier.send(settings.channels["telegram"], body, settings)
                    await notifier.send(settings.channels["webhook"], body, settings)
            finally:
                await client.aclose()
            blob = "\n".join(r.getMessage() for r in caplog.records)
            for canary in CANARIES:
                assert canary not in blob

    @pytest.mark.asyncio
    async def test_the_log_redacts_the_httpx_normalized_webhook_url(self, caplog):
        """A host in uppercase / an encoded path is still redacted (point 1).

        ``httpx`` normalizes the URL before logging it (host lowercased, path
        percent-encoded): the literal stored secret no longer matches unless the
        normalized forms are registered too.
        """
        raw = "https://Discord.com/api/webhooks/1/SECRET-NORMALIZED-CANARY"
        encoded = "https://Alert.Example.TEST/hook/a b/SECRET-ENCODED-CANARY"
        settings = replace(
            full_settings(),
            channels={
                **full_settings().channels,
                "discord": ChannelSettings(name="discord", enabled=True, webhook_url=raw),
                "webhook": ChannelSettings(name="webhook", enabled=True, webhook_url=encoded),
            },
        )
        for level in (logging.INFO, logging.DEBUG):
            caplog.clear()

            def handler(request: httpx.Request) -> httpx.Response:
                if request.url.host == "alert.example.test":
                    raise httpx.ConnectError(f"failed to connect to {request.url}")
                return httpx.Response(200, json={"ok": True})

            client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
            notifier = Notifier(client=client, sleep=_sleep_noop)
            try:
                body = build_body(settings, event_type="question", event_id="q-norm")
                with caplog.at_level(level, logger="httpx"):
                    await notifier.send(settings.channels["discord"], body, settings)
                    await notifier.send(settings.channels["webhook"], body, settings)
            finally:
                await client.aclose()
            blob = "\n".join(r.getMessage() for r in caplog.records)
            assert "SECRET-NORMALIZED-CANARY" not in blob
            assert "SECRET-ENCODED-CANARY" not in blob
        # last_error from the exception is redacted with the same form set.
        err = settings.redact(
            "ConnectError: failed to connect to https://alert.example.test/hook/a%20b/SECRET-ENCODED-CANARY"
        )
        assert "SECRET-ENCODED-CANARY" not in err
        assert REDACTED in err

    @pytest.mark.asyncio
    async def test_the_bot_path_fallback_does_not_touch_other_paths(self, caplog):
        """``/bottle/`` (or any path not ``/bot<digits>:``) is not rewritten (point 1)."""
        caplog.clear()
        n.install_log_redaction()
        httpx_logger = logging.getLogger("httpx")
        with caplog.at_level(logging.INFO, logger="httpx"):
            httpx_logger.info("GET /bottle/things/abc")
            httpx_logger.info("GET /bot123456/SECRETS")
            httpx_logger.info("GET /bot123456%3ASECRETS/sendMessage")
            httpx_logger.info("GET /notes/bot123:AAAA/send")
        blob = "\n".join(r.getMessage() for r in caplog.records)
        assert "/bottle/things/abc" in blob
        assert "/bot123456/SECRETS" in blob  # no ':': not a Telegram bot path
        assert "bot123456%3ASECRETS" not in blob
        assert "/bot123:AAAA/send" not in blob
        assert "/bot[redacted]/sendMessage" in blob

    @pytest.mark.asyncio
    async def test_the_rest_of_the_app_logs_are_not_silenced(self, caplog):
        """The filter only touches httpx/httpcore, not the app's own logs."""
        install_targets = {"httpx", "httpcore"}
        for name in ("pwnproxy.services.pwnagent.notifications", "pwnproxy.transport.rest"):
            logger = logging.getLogger(name)
            assert all(f.__class__.__name__ != "_RedactingFilter" for f in logger.filters)
        n.install_log_redaction()
        for name in install_targets:
            assert any(f.__class__.__name__ == "_RedactingFilter" for f in logging.getLogger(name).filters)

    @pytest.mark.asyncio
    async def test_a_telegram_error_never_leaks_the_token_in_last_error_or_log(
        self, tmp_path, caplog
    ):
        """The token rides in the Telegram URL; an httpx error embeds the URL."""

        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError(f"failed to connect to {request.url}")

        engine = await _mount(tmp_path)
        sleeps: list[float] = []

        async def _sleep(seconds: float) -> None:
            sleeps.append(seconds)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        notifier = Notifier(client=client, sleep=_sleep)
        try:
            settings = full_settings()
            service = NotificationService(engine, settings, notifier)
            with caplog.at_level(logging.WARNING, logger="pwnproxy.services.pwnagent.notifications"):
                await _enqueue(engine, settings, "notify_turn_failed", run_id="r", turn_id="t")
                summaries = await service.deliver_pending()
            assert all(s["status"] == "failed" for s in summaries)
            stored = await service.list_rows()
            blob = repr(stored) + " ".join(r.getMessage() for r in caplog.records)
            for canary in CANARIES:
                assert canary not in blob
            assert REDACTED in stored[0]["last_error"]
        finally:
            await client.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_redirect_answer_is_not_followed(self, tmp_path):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(302, headers={"Location": "https://evil.test/"})

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        notifier = Notifier(client=client)
        try:
            settings = full_settings()
            body = build_body(settings, event_type="question", event_id="q")
            result, used, _ = await notifier.send(
                settings.channels["webhook"], body, settings
            )
            assert result.ok is False
            assert result.error == "HTTP 302 from webhook"
            # a 3xx is not retriable (only 429 and 5xx are)
            assert used == 1
        finally:
            await client.aclose()

    @pytest.mark.asyncio
    async def test_telegram_rejecting_the_token_is_reported_without_the_token(self):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(401, json={"ok": False, "description": "Unauthorized"})

        settings = full_settings()
        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        notifier = Notifier(client=client)
        try:
            body = build_body(settings, event_type="question", event_id="q")
            result, used, _ = await notifier.send(
                settings.channels["telegram"], body, settings
            )
            assert result.ok is False
            assert result.error == "Telegram rejected the bot token"
            assert TELEGRAM_TOKEN not in (result.error or "")
            # a 401 is definitive: no retry (point 2)
            assert used == 1
            # one try on the test route (no retries)
            single = await notifier.send_single(
                settings.channels["telegram"], body, settings
            )
            assert single.error == "Telegram rejected the bot token"
        finally:
            await client.aclose()


async def _sleep_noop(_seconds: float) -> None:
    return None


# ── 5.4 Event entry points, end to end ───────────────────────────────────────


class TestEventEntryPoints:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("function_name", "kwargs", "expected_type"),
        [
            (
                "notify_approval_pending",
                {"run_id": "r-1", "approval_id": "a-1"},
                "approval_pending",
            ),
            ("notify_question", {"run_id": "r-1", "message_id": "m-1"}, "question"),
            ("notify_brake", {"run_id": "r-1", "question_id": "q-1"}, "brake"),
            (
                "notify_candidate_upheld",
                {"run_id": "r-1", "candidate_id": "c-1"},
                "candidate_upheld",
            ),
            ("notify_turn_failed", {"run_id": "r-1", "turn_id": "t-1"}, "turn_failed"),
            ("notify_run_closed", {"run_id": "r-1", "status": "completed"}, "run_closed"),
            (
                "notify_finding_created",
                {
                    "finding_id": 6,
                    "severity": "high",
                    "host": "www.shop.example.test",
                    "technique": "BOLA on order detail",
                },
                "finding_created",
            ),
        ],
    )
    async def test_every_event_function_enqueues_and_delivers(
        self, tmp_path, function_name, kwargs, expected_type
    ):
        recording = Recording()
        engine = await _mount(tmp_path)
        notifier, _ = _notifier(recording)
        try:
            settings = full_settings()
            service = NotificationService(engine, settings, notifier)
            inserted = await _enqueue(engine, settings, function_name, **kwargs)
            assert inserted == 4
            summaries = await service.deliver_pending()
            assert [s["event_type"] for s in summaries] == [expected_type] * 4
            assert [s["channel"] for s in summaries] == [
                "telegram",
                "discord",
                "slack",
                "webhook",
            ]
            assert all(s["status"] == "sent" for s in summaries)
            # The raw event name no longer appears; the webhook keeps its
            # ``event`` field, the other channels carry the heading.
            texts = [
                payload.get("text", payload.get("content", "")) for payload in recording.payloads
            ]
            assert all(f"({expected_type})" not in text for text in texts)
            assert all("[pwnagent]" not in text for text in texts)
            emoji, heading, _hint = n._EVENT_LABELS[expected_type]
            assert all(f"{emoji} " in text and heading in text for text in texts)
            webhook = [p for p in recording.payloads if "event" in p]
            assert [p["event"] for p in webhook] == [expected_type]
        finally:
            await notifier.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_the_event_function_accepts_only_ids(self):
        for name in (
            "notify_approval_pending",
            "notify_question",
            "notify_brake",
            "notify_candidate_upheld",
            "notify_turn_failed",
            "notify_run_closed",
            "notify_finding_created",
        ):
            params = set(inspect.signature(getattr(n, name)).parameters)
            assert params <= {
                "session",
                "run_id",
                "approval_id",
                "message_id",
                "question_id",
                "candidate_id",
                "turn_id",
                "status",
                "title",
                "finding_id",
                "severity",
                "host",
                "technique",
            }
        # finding_created takes the three fields of its title, never evidence.
        assert (
            list(inspect.signature(n.notify_finding_created).parameters)
            == ["session", "finding_id", "severity", "host", "technique"]
        )

    @pytest.mark.asyncio
    async def test_the_title_is_stored_sanitized_and_survives_a_restart(self, tmp_path):
        """The row keeps the sanitized title; a later sweep still sends it."""
        recording = Recording()
        engine = await _mount(tmp_path)
        notifier, _ = _notifier(recording)
        try:
            settings = full_settings()
            service = NotificationService(engine, settings, notifier)
            # Enqueue with a hostile title; do NOT deliver yet.
            await _enqueue(
                engine, settings, "notify_question",
                run_id="run-1", message_id="m-1",
                title="See @everyone http://evil.test and \u202e",
            )
            stored = await service.list_rows()
            assert all(r["status"] == "pending" for r in stored)
            # Confirm the stored title is already sanitized (no mention, URL, hidden).
            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                rows = (await session.execute(select(HuntNotificationORM))).scalars().all()
            for row in rows:
                assert "@everyone" not in (row.title or "")
                assert "evil.test" not in (row.title or "")
                assert "\u202e" not in (row.title or "")
            # Now deliver with include_details ON -- the stored title goes out.
            details = NotificationSettings(
                enabled=True,
                include_details=True,
                events={name: True for name in ns.EVENT_NAMES},
                channels=settings.channels,
            )
            service = NotificationService(engine, details, notifier)
            summaries = await service.deliver_pending()
            assert all(s["status"] == "sent" for s in summaries)
            texts = " ".join(
                p.get("text", p.get("content", "")) for p in recording.payloads
            )
            assert "evil.test" not in texts
            assert "@everyone" not in texts
        finally:
            await notifier.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_the_title_is_not_sent_when_include_details_is_off_at_delivery(self, tmp_path):
        """A stored title is only sent when include_details is ON at delivery (point 5)."""
        recording = Recording()
        engine = await _mount(tmp_path)
        notifier, _ = _notifier(recording)
        try:
            settings = NotificationSettings(
                enabled=True,
                include_details=True,
                events={name: True for name in ns.EVENT_NAMES},
                channels=full_settings().channels,
            )
            await _enqueue(
                engine, settings, "notify_question",
                run_id="run-1", message_id="m-1",
                title="A Task Title",
            )
            # Delivery with include_details OFF: the title is dropped.
            off = NotificationSettings(
                enabled=True,
                include_details=False,
                events={name: True for name in ns.EVENT_NAMES},
                channels=settings.channels,
            )
            service = NotificationService(engine, off, notifier)
            await service.deliver_pending()
            texts = " ".join(
                p.get("text", p.get("content", "")) for p in recording.payloads
            )
            assert "A Task Title" not in texts
            # The hint goes out instead of the title.
            assert "Reply in the chat." in texts
            assert "title:" not in texts
        finally:
            await notifier.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_finding_created_drops_www_and_never_sends_the_full_url(self, tmp_path):
        """``notify_finding_created`` builds the title from severity, host and technique.

        ``sanitize_title`` strips a bare ``www.`` as a URL prefix, so the helper
        drops it from the host first; only the host goes out (never a path, a
        payload or evidence).
        """
        recording = Recording()
        engine = await _mount(tmp_path)
        notifier, _ = _notifier(recording)
        try:
            settings = NotificationSettings(
                enabled=True,
                include_details=True,
                events={name: True for name in ns.EVENT_NAMES},
                channels=full_settings().channels,
            )
            service = NotificationService(engine, settings, notifier)
            await _enqueue(
                engine, settings, "notify_finding_created",
                finding_id=6, severity="high",
                host="www.shop.example.test", technique="BOLA on order detail",
            )
            await service.deliver_pending()
            plains = [
                p.get("text", p.get("content", "")) for p in recording.payloads
            ]
            assert len(plains) == 4
            for plain in plains:
                assert "High · shop.example.test · BOLA on order detail" in plain
                assert "www.shop.example.test" not in plain
                assert "/orders/" not in plain
                assert "http://127.0.0.1:17172/" in plain
            stored = await service.list_rows()
            assert sorted(r["status"] for r in stored) == ["sent"] * 4
        finally:
            await notifier.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_default_notification_carries_no_host(self, tmp_path):
        """End to end: the function, the outbox, the simulated transport."""
        recording = Recording()
        engine = await _mount(tmp_path)
        notifier, _ = _notifier(recording)
        try:
            settings = full_settings()
            service = NotificationService(engine, settings, notifier)
            await _enqueue(
                engine, settings, "notify_candidate_upheld",
                run_id="run-9999",
                candidate_id="cand-7777",
                title="Shared key on shop.example.test",
            )
            await service.deliver_pending()
            all_text = " ".join(
                p.get("text", p.get("content", "")) for p in recording.payloads
            )
            assert "shop.example.test" not in all_text
            assert "Shared key" not in all_text
            assert "Candidate upheld by review" in all_text
            assert "The reviewer upheld a candidate." in all_text
            assert "candidate_upheld" not in all_text
        finally:
            await notifier.aclose()
            await engine.dispose()


# ── finding_created through the REAL settings store ─────────────────────────


class TestFindingCreatedEntryPoint:
    """The public ``notify_finding_created`` reading the global settings itself."""

    @pytest.fixture
    def configured(self, monkeypatch, tmp_path):
        """Point the global settings at a fresh ``notifications.db`` with all on."""
        folder = tmp_path / "config"
        folder.mkdir()
        monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(folder))
        ns._ENGINE = None  # noqa: SLF001 - test reset
        ns._ENGINE_PATH = ""  # noqa: SLF001 - test reset
        yield folder
        ns._ENGINE = None  # noqa: SLF001 - test reset
        ns._ENGINE_PATH = ""  # noqa: SLF001 - test reset

    @pytest.mark.asyncio
    async def test_notify_finding_created_builds_the_title_and_drops_www(
        self, configured, tmp_path
    ):
        saved = await ns.save_patch(
            {
                "enabled": True,
                "include_details": True,
                "channels": {
                    "telegram": {"enabled": True, "bot_token": TELEGRAM_TOKEN, "chat_id": "4242"},
                    "discord": {"enabled": True, "webhook_url": DISCORD_URL},
                    "slack": {"enabled": True, "webhook_url": SLACK_URL},
                    "webhook": {"enabled": True, "url": WEBHOOK_URL},
                },
            }
        )
        assert (saved.enabled, saved.include_details) == (True, True)
        assert set(saved.events) == set(ns.EVENT_NAMES)
        engine = await _mount(tmp_path)
        try:
            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                added = await n.notify_finding_created(
                    session,
                    finding_id=6,
                    severity="high",
                    host="www.shop.example.test",
                    technique="BOLA on order detail",
                )
                await session.commit()
            assert added == 4
            async with factory() as session:
                rows = (
                    await session.execute(
                        select(HuntNotificationORM).order_by(HuntNotificationORM.id)
                    )
                ).scalars().all()
            assert [
                (r.event_key, r.event_type, r.short_id, r.title, r.channel) for r in rows
            ] == [
                (
                    "finding_created:6",
                    "finding_created",
                    "6",
                    "High · shop.example.test · BOLA on order detail",
                    channel,
                )
                for channel in ("telegram", "discord", "slack", "webhook")
            ]
            recording = Recording()
            notifier, _ = _notifier(recording)
            try:
                service = NotificationService(engine, saved, notifier)
                summaries = await service.deliver_pending()
                assert all(s["status"] == "sent" for s in summaries)
                telegram = next(
                    p for p, r in zip(recording.payloads, recording.requests, strict=False)
                    if r.url.host == "api.telegram.org"
                )
                assert telegram == {
                    "chat_id": "4242",
                    "text": (
                        "🐞 <b>New finding</b>\n"
                        "\n"
                        "<blockquote>High · shop.example.test · BOLA on order detail</blockquote>\n"
                        "\n"
                        "<i>PwnAgent · #6</i>\n"
                        "http://127.0.0.1:17172/"
                    ),
                    "parse_mode": "HTML",
                    "disable_web_page_preview": True,
                }
                webhook = next(p for p in recording.payloads if "event" in p)
                assert webhook == {
                    "event": "finding_created",
                    "text": (
                        "🐞 New finding\n"
                        "\n"
                        "High · shop.example.test · BOLA on order detail\n"
                        "\n"
                        "PwnAgent · #6\n"
                        "http://127.0.0.1:17172/"
                    ),
                }
                discord = next(
                    p for p, r in zip(recording.payloads, recording.requests, strict=False)
                    if r.url.host == "discord.com"
                )
                assert discord["content"] == webhook["text"]
            finally:
                await notifier.aclose()
        finally:
            await engine.dispose()


# ── Outbox schema: additive migration over an old database ──────────────────


class TestSchema:
    @pytest.mark.asyncio
    async def test_schema_creates_the_table_and_is_idempotent(self, tmp_path):
        engine = await _mount(tmp_path)
        try:
            await NotificationStorage(engine).create_table()  # second time, no error
            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                rows = (await session.execute(select(HuntNotificationORM))).scalars().all()
                assert rows == []
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_an_old_database_gets_the_table_and_keeps_its_rows(self, tmp_path):
        """Opening an older hunt.db (with data) adds hunt_notifications, loses nothing."""
        db = tmp_path / "hunt.db"
        engine = create_async_engine(f"sqlite+aiosqlite:///{db.as_posix()}")
        try:
            async with engine.begin() as conn:
                await conn.execute(
                    text("CREATE TABLE hunt_runs (id TEXT PRIMARY KEY, status TEXT)")
                )
                await conn.execute(
                    text("INSERT INTO hunt_runs (id, status) VALUES ('old-run', 'running')")
                )
            await NotificationStorage(engine).create_table()
            async with engine.connect() as conn:
                names = [
                    row[0]
                    for row in (
                        await conn.execute(
                            text("SELECT name FROM sqlite_master WHERE type='table'")
                        )
                    ).fetchall()
                ]
                kept = (await conn.execute(text("SELECT id FROM hunt_runs"))).fetchall()
            assert "hunt_notifications" in names
            assert [row[0] for row in kept] == ["old-run"]
        finally:
            await engine.dispose()
