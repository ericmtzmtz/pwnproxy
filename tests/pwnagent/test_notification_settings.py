"""Contract tests for :mod:`pwnproxy.services.pwnagent.notification_settings` (D10, task 5.1).

``contracts/notifications-api.md`` is the rulebook: the shape of the read payload,
the partial-atomic patch, the secret rules (``null`` clears, ``""`` is 422, absent
keeps the value), the webhook host rules and the ``notifications.db`` file
restriction. Zero network; the configuration directory is a temporary folder.

Every canary in here is a secret: if one appears in a payload, a log line or an
error message, the test is red.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.pwnagent import notification_settings as ns
from pwnproxy.services.pwnagent.notification_settings import (
    DISCORD_API_HOST,
    EVENT_NAMES,
    POSIX_TOKEN_MODE,
    SLACK_API_HOST,
    NotificationSettingsError,
    NotificationSettingsStore,
    apply_patch,
    empty_settings,
    settings_payload,
    validate_bot_token,
    validate_chat_id,
    validate_https_url,
)

#: Canaries: any occurrence anywhere is a leak.
BOT_TOKEN = "123456:AAF-SECRET-CANARY-TOKEN-8f2b6c1d"
DISCORD_URL = "https://discord.com/api/webhooks/111/DISCORD-SECRET-CANARY-4e7a"
SLACK_URL = "https://hooks.slack.com/services/T0/B0/SLACK-SECRET-CANARY-9c3e"
WEBHOOK_URL = "https://alert.example.test/notify?key=WEBHOOK-SECRET-CANARY-1a2b"
CANARIES = (BOT_TOKEN, DISCORD_URL, SLACK_URL, WEBHOOK_URL)


@pytest.fixture
def config_dir(tmp_path, monkeypatch):
    """A throwaway PWNPROXY_CONFIG_DIR so notifications.db lives in tmp_path."""
    folder = tmp_path / "config"
    folder.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(folder))
    return folder


@pytest.fixture(autouse=True)
def _reset_engine():
    """Drop the cached engine so each test builds its own over its own folder."""
    yield
    ns._ENGINE = None  # noqa: SLF001 - test reset
    ns._ENGINE_PATH = ""  # noqa: SLF001 - test reset


class TestStorage:
    @pytest.mark.asyncio
    async def test_a_fresh_database_reads_the_all_off_defaults(self, config_dir):
        settings = ns.get_notifications_engine(config_dir)
        store = NotificationSettingsStore(ns.default_notifications_engine(config_dir))
        await store.create_table()
        loaded = await store.load()
        assert loaded.enabled is False
        assert loaded.include_details is False
        assert dict(loaded.events) == {name: True for name in EVENT_NAMES}
        assert loaded.sending_channels() == ()
        await settings.dispose()
        await store.engine.dispose()

    @pytest.mark.asyncio
    async def test_the_settings_row_persists_across_reopen(self, config_dir):
        """Save in one connection, reopen the file, read the same values."""
        db = config_dir / "notifications.db"
        engine = ns.default_notifications_engine(config_dir)
        store = NotificationSettingsStore(engine)
        await store.create_table()
        await store.save(
            apply_patch(
                empty_settings(),
                {
                    "enabled": True,
                    "channels": {
                        "telegram": {"enabled": True, "bot_token": BOT_TOKEN, "chat_id": "77"},
                        "webhook": {"enabled": True, "url": WEBHOOK_URL},
                    },
                },
            )
        )
        await engine.dispose()

        reopened = create_async_engine(f"sqlite+aiosqlite:///{db.as_posix()}")
        try:
            loaded = await NotificationSettingsStore(reopened).load()
            assert loaded.enabled is True
            assert loaded.channels["telegram"].bot_token == BOT_TOKEN
            assert loaded.channels["telegram"].chat_id == "77"
            assert loaded.channels["telegram"].enabled is True
            assert loaded.channels["webhook"].webhook_url == WEBHOOK_URL
            assert loaded.channels["discord"].webhook_url == ""
        finally:
            await reopened.dispose()

    @pytest.mark.asyncio
    async def test_the_database_file_is_restricted_to_the_current_user(self, config_dir):
        if os.name == "nt":  # pragma: no cover - POSIX bits only
            pytest.skip("POSIX file mode")
        engine = ns.default_notifications_engine(config_dir)
        try:
            await NotificationSettingsStore(engine).create_table()
            ns.restrict_notifications_db(ns.notifications_db_path(config_dir))
            mode = ns.posix_file_mode(config_dir / "notifications.db")
            assert mode == POSIX_TOKEN_MODE == 0o600
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_an_old_database_keeps_its_rows_when_opened(self, config_dir):
        """An older notifications.db with a minimal row must not lose data."""
        from sqlalchemy import text

        db = config_dir / "notifications.db"
        engine = create_async_engine(f"sqlite+aiosqlite:///{db.as_posix()}")
        try:
            async with engine.begin() as conn:
                await conn.execute(
                    text(
                        "CREATE TABLE notification_settings "
                        "(id INTEGER PRIMARY KEY, enabled BOOLEAN NOT NULL DEFAULT 0)"
                    )
                )
                await conn.execute(
                    text("INSERT INTO notification_settings (id, enabled) VALUES (1, 1)")
                )
            store = NotificationSettingsStore(engine)
            await store.create_table()  # adds the missing columns
            loaded = await store.load()
            assert loaded.enabled is True
            assert loaded.channels["telegram"].bot_token == ""
            async with engine.connect() as conn:
                cols = [
                    row[0]
                    for row in (
                        await conn.execute(
                            text("SELECT name FROM pragma_table_info('notification_settings')")
                        )
                    ).fetchall()
                ]
            assert "telegram_bot_token" in cols
            assert "webhook_url" in cols
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_two_concurrent_openers_do_not_collide(self, config_dir):
        """Two stores opening one file at once both finish and one row remains.

        Two separate engines on one ``notifications.db``. The table already
        exists (one earlier opener created it), so both stores go straight to
        the "is the row already there?" question. A gate makes the second store
        answer that question while the first one is still holding an empty
        answer, so both pass the "no row" point before either inserts -- the
        window the old ``SELECT`` then ``INSERT`` pair lost.
        """
        db = config_dir / "notifications.db"
        engines = [
            create_async_engine(f"sqlite+aiosqlite:///{db.as_posix()}"),
            create_async_engine(f"sqlite+aiosqlite:///{db.as_posix()}"),
        ]
        async with engines[0].begin() as conn:
            await conn.run_sync(
                lambda sync_conn: ns.SettingsBase.metadata.create_all(
                    sync_conn, checkfirst=True
                )
            )
        stores = [NotificationSettingsStore(engine) for engine in engines]
        first_asked = asyncio.Event()
        second_asked = asyncio.Event()

        class _Gate:
            def __init__(self, mine: asyncio.Event, other: asyncio.Event) -> None:
                self._mine = mine
                self._other = other

            async def wait(self) -> None:
                self._mine.set()
                await asyncio.wait_for(self._other.wait(), timeout=5)

        class _GatedConnection:
            def __init__(self, inner: Any, gate: _Gate) -> None:
                self._inner = inner
                self._gate = gate

            async def run_sync(self, fn: Any) -> Any:
                return await self._inner.run_sync(fn)

            async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
                sql = str(statement).strip()
                if sql == "SELECT id FROM notification_settings WHERE id = 1":
                    row = await self._inner.execute(statement, *args, **kwargs)
                    await self._gate.wait()
                    return row
                return await self._inner.execute(statement, *args, **kwargs)

        class _GatedTransaction:
            def __init__(self, transaction: Any, gate: _Gate) -> None:
                self._transaction = transaction
                self._gate = gate

            async def __aenter__(self) -> Any:
                return _GatedConnection(await self._transaction.__aenter__(), self._gate)

            async def __aexit__(self, *exc: Any) -> Any:
                return await self._transaction.__aexit__(*exc)

        try:
            for index, (store, engine) in enumerate(zip(stores, engines, strict=True)):
                gate = _Gate(
                    first_asked if index == 0 else second_asked,
                    second_asked if index == 0 else first_asked,
                )
                store._engine = type(  # noqa: SLF001 - per-store test seam
                    "_GatedEngine",
                    (),
                    {
                        "begin": staticmethod(
                            lambda e=engine, g=gate: _GatedTransaction(e.begin(), g)
                        )
                    },
                )()
            await asyncio.gather(*(store.create_table() for store in stores))
            async with engines[0].connect() as conn:
                rows = (
                    await conn.execute(text("SELECT id FROM notification_settings"))
                ).all()
            assert rows == [(1,)]
        finally:
            for engine in engines:
                await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_stored_row_survives_create_table(self, config_dir):
        """Re-running ``create_table`` never overwrites what the user saved."""
        engine = ns.default_notifications_engine(config_dir)
        store = NotificationSettingsStore(engine)
        try:
            await store.create_table()
            saved = await store.save(
                apply_patch(
                    empty_settings(),
                    {
                        "enabled": True,
                        "include_details": True,
                        "channels": {
                            "telegram": {"enabled": True, "bot_token": BOT_TOKEN, "chat_id": "9"},
                            "discord": {"enabled": True, "webhook_url": DISCORD_URL},
                            "slack": {"enabled": True, "webhook_url": SLACK_URL},
                            "webhook": {"enabled": True, "url": WEBHOOK_URL},
                        },
                    },
                )
            )
            await store.create_table()
            assert await store.load() == saved
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_column_added_by_a_concurrent_opener_is_ignored(self, config_dir):
        """A losing ``ADD COLUMN`` race is harmless; other errors still raise.

        The other opener adds ``telegram_bot_token`` between our pragma read and
        our ``ALTER``, so our ``ALTER`` fails with SQLite's "duplicate column
        name". That exact refusal is swallowed and the stored row survives. A
        different ``OperationalError`` still propagates.
        """
        db = config_dir / "notifications.db"
        engine = create_async_engine(f"sqlite+aiosqlite:///{db.as_posix()}")
        try:
            async with engine.begin() as conn:
                await conn.execute(
                    text(
                        "CREATE TABLE notification_settings "
                        "(id INTEGER PRIMARY KEY, enabled BOOLEAN NOT NULL DEFAULT 0)"
                    )
                )
                await conn.execute(
                    text("INSERT INTO notification_settings (id, enabled) VALUES (1, 1)")
                )
            race_column = "telegram_bot_token"
            race_ddl = dict(ns._COLUMN_DEFAULTS)[race_column]  # noqa: SLF001
            raced = False

            class _RacingConnection:
                def __init__(self, inner: Any) -> None:
                    self._inner = inner

                async def run_sync(self, fn: Any) -> Any:
                    return await self._inner.run_sync(fn)

                async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
                    nonlocal raced
                    sql = str(statement)
                    prefix = "ALTER TABLE notification_settings ADD COLUMN "
                    if sql.startswith(f"{prefix}{race_column} ") and not raced:
                        raced = True
                        # The concurrent opener got this column in a moment ago.
                        await self._inner.execute(
                            text(f"{prefix}{race_column} {race_ddl}")
                        )
                    return await self._inner.execute(statement, *args, **kwargs)

            class _RacingTransaction:
                def __init__(self, transaction: Any) -> None:
                    self._transaction = transaction

                async def __aenter__(self) -> Any:
                    return _RacingConnection(await self._transaction.__aenter__())

                async def __aexit__(self, *exc: Any) -> Any:
                    return await self._transaction.__aexit__(*exc)

            real_begin = engine.begin
            store = NotificationSettingsStore(engine)
            store._engine = type(  # noqa: SLF001 - test seam
                "_Engine",
                (),
                {"begin": staticmethod(lambda: _RacingTransaction(real_begin()))},
            )()
            try:
                await store.create_table()
            except OperationalError as exc:  # pragma: no cover - the reported bug
                pytest.fail(f"duplicate ADD COLUMN was not ignored: {exc}")
            assert raced is True
            loaded = await store.load()
            assert loaded.enabled is True
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_real_operational_error_from_the_additive_pass_still_raises(self, config_dir):
        """Only the duplicate-column refusal is tolerated; anything else raises."""
        db = config_dir / "notifications.db"
        engine = create_async_engine(f"sqlite+aiosqlite:///{db.as_posix()}")
        try:
            async with engine.begin() as conn:
                await conn.execute(
                    text(
                        "CREATE TABLE notification_settings "
                        "(id INTEGER PRIMARY KEY, enabled BOOLEAN NOT NULL DEFAULT 0)"
                    )
                )

            class _BrokenConnection:
                def __init__(self, inner: Any) -> None:
                    self._inner = inner

                async def run_sync(self, fn: Any) -> Any:
                    return await self._inner.run_sync(fn)

                async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
                    sql = str(statement)
                    if sql.startswith("ALTER TABLE notification_settings ADD COLUMN"):
                        raise OperationalError(
                            "stmt", {}, RuntimeError("database or disk is full")
                        )
                    return await self._inner.execute(statement, *args, **kwargs)

            class _BrokenTransaction:
                def __init__(self, transaction: Any) -> None:
                    self._transaction = transaction

                async def __aenter__(self) -> Any:
                    return _BrokenConnection(await self._transaction.__aenter__())

                async def __aexit__(self, *exc: Any) -> Any:
                    return await self._transaction.__aexit__(*exc)

            real_begin = engine.begin
            store = NotificationSettingsStore(engine)
            store._engine = type(  # noqa: SLF001 - test seam
                "_Engine",
                (),
                {"begin": staticmethod(lambda: _BrokenTransaction(real_begin()))},
            )()
            with pytest.raises(OperationalError, match="database or disk is full"):
                await store.create_table()
        finally:
            await engine.dispose()


class TestPayload:
    def test_the_read_shape_is_exactly_the_contract(self):
        payload = settings_payload(empty_settings())
        assert payload == {
            "enabled": False,
            "include_details": False,
            "events": {
                "approval_pending": True,
                "question": True,
                "brake": True,
                "candidate_upheld": True,
                "turn_failed": True,
                "run_closed": True,
                "finding_created": True,
            },
            "channels": {
                "telegram": {
                    "enabled": False,
                    "ready": False,
                    "reason": "Bot token is not set",
                    "bot_token": {"set": False},
                    "chat_id": None,
                },
                "discord": {
                    "enabled": False,
                    "ready": False,
                    "reason": "Webhook URL is not set",
                    "webhook_url": {"set": False},
                },
                "slack": {
                    "enabled": False,
                    "ready": False,
                    "reason": "Webhook URL is not set",
                    "webhook_url": {"set": False},
                },
                "webhook": {
                    "enabled": False,
                    "ready": False,
                    "reason": "Webhook URL is not set",
                    "url": {"set": False},
                },
            },
        }

    def test_a_secret_is_only_reported_as_set(self):
        settings = apply_patch(
            empty_settings(),
            {
                "channels": {
                    "telegram": {"bot_token": BOT_TOKEN, "chat_id": "42"},
                    "discord": {"webhook_url": DISCORD_URL},
                    "slack": {"webhook_url": SLACK_URL},
                    "webhook": {"url": WEBHOOK_URL},
                }
            },
        )
        rendered = json.dumps(settings_payload(settings))
        for canary in CANARIES:
            assert canary not in rendered
            assert canary[:8] not in rendered  # not even a part of it
        assert settings_payload(settings)["channels"]["telegram"]["bot_token"] == {"set": True}
        assert settings_payload(settings)["channels"]["telegram"]["chat_id"] == "42"
        assert settings_payload(settings)["channels"]["webhook"]["url"] == {"set": True}

    def test_ready_does_not_depend_on_enabled(self):
        settings = apply_patch(
            empty_settings(),
            {"channels": {"telegram": {"enabled": True, "chat_id": "42"}}},
        )
        payload = settings_payload(settings)["channels"]["telegram"]
        assert payload["enabled"] is True
        assert payload["ready"] is False
        assert payload["reason"] == "Bot token is not set"

    def test_telegram_without_chat_id_has_its_own_reason(self):
        settings = apply_patch(empty_settings(), {"channels": {"telegram": {"bot_token": BOT_TOKEN}}})
        payload = settings_payload(settings)["channels"]["telegram"]
        assert payload["ready"] is False
        assert payload["reason"] == "Chat ID is not set"


class TestPatch:
    def test_absent_fields_keep_their_value(self):
        stored = apply_patch(
            empty_settings(),
            {"enabled": True, "channels": {"telegram": {"bot_token": BOT_TOKEN, "chat_id": "7"}}},
        )
        updated = apply_patch(stored, {"include_details": True})
        assert updated.enabled is True
        assert updated.include_details is True
        assert updated.channels["telegram"].bot_token == BOT_TOKEN
        assert updated.channels["telegram"].chat_id == "7"

    def test_a_new_secret_replaces_the_stored_one(self):
        stored = apply_patch(empty_settings(), {"channels": {"webhook": {"url": WEBHOOK_URL}}})
        newer = "https://other.example.test/x?key=NEW"
        updated = apply_patch(stored, {"channels": {"webhook": {"url": newer}}})
        assert updated.channels["webhook"].webhook_url == newer

    def test_null_clears_a_secret(self):
        stored = apply_patch(
            empty_settings(),
            {"channels": {"telegram": {"bot_token": BOT_TOKEN, "chat_id": "42"}}},
        )
        updated = apply_patch(stored, {"channels": {"telegram": {"bot_token": None}}})
        assert updated.channels["telegram"].bot_token == ""
        assert updated.channels["telegram"].chat_id == "42"

    def test_null_clears_the_chat_id(self):
        stored = apply_patch(
            empty_settings(), {"channels": {"telegram": {"bot_token": BOT_TOKEN, "chat_id": "42"}}}
        )
        updated = apply_patch(stored, {"channels": {"telegram": {"chat_id": None}}})
        assert updated.channels["telegram"].chat_id == ""
        assert updated.channels["telegram"].bot_token == BOT_TOKEN

    def test_an_empty_secret_is_422(self):
        """``""`` is ``empty_secret`` at its full field path, per channel."""
        for field_name in ("bot_token", "webhook_url", "url"):
            channel = {"bot_token": "telegram", "webhook_url": "discord", "url": "webhook"}[
                field_name
            ]
            with pytest.raises(NotificationSettingsError) as error:
                apply_patch(
                    empty_settings(), {"channels": {channel: {field_name: ""}}}
                )
            assert error.value.detail() == {
                "reason": "empty_secret",
                "field": f"channels.{channel}.{field_name}",
                "message": "Must not be empty",
            }

    def test_an_unknown_top_level_field_is_422(self):
        with pytest.raises(NotificationSettingsError) as error:
            apply_patch(empty_settings(), {"bogus": 1})
        assert error.value.detail() == {
            "reason": "unknown_field",
            "field": "bogus",
            "message": "Is not a known field",
        }

    def test_an_unknown_channel_field_is_422(self):
        with pytest.raises(NotificationSettingsError) as error:
            apply_patch(empty_settings(), {"channels": {"telegram": {"bogus": "x"}}})
        assert error.value.detail() == {
            "reason": "unknown_field",
            "field": "channels.telegram.bogus",
            "message": "Is not a known field",
        }

    def test_an_unknown_channel_is_422(self):
        with pytest.raises(NotificationSettingsError) as error:
            apply_patch(empty_settings(), {"channels": {"pigeon": {}}})
        assert error.value.detail() == {
            "reason": "invalid_value",
            "field": "channels",
            "message": "Unknown channel pigeon",
        }

    def test_a_bad_event_name_is_422(self):
        with pytest.raises(NotificationSettingsError) as error:
            apply_patch(empty_settings(), {"events": {"once": True}})
        assert error.value.detail() == {
            "reason": "invalid_value",
            "field": "events",
            "message": "Unknown event once",
        }

    def test_a_bad_boolean_is_422(self):
        with pytest.raises(NotificationSettingsError) as error:
            apply_patch(empty_settings(), {"enabled": "yes"})
        assert error.value.detail() == {
            "reason": "invalid_value",
            "field": "enabled",
            "message": "Must be true or false",
        }

    def test_one_bad_field_rejects_the_whole_patch(self):
        """Atomic: the valid half of the patch is not applied either."""
        stored = empty_settings()
        with pytest.raises(NotificationSettingsError):
            apply_patch(
                stored,
                {
                    "enabled": True,
                    "channels": {
                        "webhook": {"url": "http://alert.example.test/x"},
                    },
                },
            )
        assert stored.enabled is False
        assert stored.channels["webhook"].webhook_url == ""


class TestWebhookRules:
    def test_a_plain_http_webhook_is_refused(self):
        with pytest.raises(NotificationSettingsError) as error:
            validate_https_url("http://alert.example.test/x", host=None)
        assert error.value.detail() == {
            "reason": "insecure_url",
            "field": "channels.webhook.url",
            "message": "Webhook URL must start with https://",
        }
        assert "alert.example.test" not in str(error.value)

    def test_discord_requires_the_exact_discord_host(self):
        assert validate_https_url(DISCORD_URL, host=DISCORD_API_HOST) == DISCORD_URL
        for bad in (
            "https://evil.example.test/api/webhooks/1/a",
            "https://discord.com.evil.test/api/webhooks/1/a",
            "https://notdiscord.com/api/webhooks/1/a",
            "https://discord.co/api/webhooks/1/a",
        ):
            with pytest.raises(NotificationSettingsError) as error:
                validate_https_url(bad, host=DISCORD_API_HOST)
            assert error.value.detail() == {
                "reason": "wrong_host",
                "field": "channels.webhook.url",
                "message": "Webhook URL host must be discord.com",
            }

    def test_slack_requires_the_exact_slack_host(self):
        assert validate_https_url(SLACK_URL, host=SLACK_API_HOST) == SLACK_URL
        with pytest.raises(NotificationSettingsError) as error:
            validate_https_url("https://hooks.slack.com.evil.test/x", host=SLACK_API_HOST)
        assert error.value.detail() == {
            "reason": "wrong_host",
            "field": "channels.webhook.url",
            "message": "Webhook URL host must be hooks.slack.com",
        }

    def test_a_webhook_with_a_user_or_port_is_refused(self):
        for bad in (
            "https://user:pass@alert.example.test/x",
            "https://alert.example.test:8443/x",
            "https://user@alert.example.test/x",
        ):
            with pytest.raises(NotificationSettingsError) as error:
                validate_https_url(bad, host=None)
            assert error.value.detail() == {
                "reason": "invalid_format",
                "field": "channels.webhook.url",
                "message": "Webhook URL must not include a user, password or port",
            }

    def test_a_webhook_error_never_echoes_the_url(self):
        with pytest.raises(NotificationSettingsError) as error:
            validate_https_url(WEBHOOK_URL.replace("https", "http"), host=None)
        assert WEBHOOK_URL not in str(error.value)
        assert "--CANARY" not in str(error.value)


class TestTelegramRules:
    def test_a_valid_token_passes(self):
        assert validate_bot_token(BOT_TOKEN) == BOT_TOKEN
        assert validate_bot_token("  " + BOT_TOKEN + "  ") == BOT_TOKEN

    @pytest.mark.parametrize(
        "bad",
        [
            "not-a-token",
            "123456",
            ":secret-secret",
            "abc:secret-secret",
            "123456:short",
            "123456:has space in it",
        ],
    )
    def test_a_malformed_token_is_refused_without_echoing_it(self, bad):
        with pytest.raises(NotificationSettingsError) as error:
            validate_bot_token(bad)
        assert bad not in str(error.value)
        assert error.value.detail() == {
            "reason": "invalid_format",
            "field": "channels.telegram.bot_token",
            "message": "Bot token must look like <id>:<secret>",
        }

    def test_a_chat_id_must_be_a_number(self):
        assert validate_chat_id("123456") == "123456"
        assert validate_chat_id("-1001234") == "-1001234"
        with pytest.raises(NotificationSettingsError) as error:
            validate_chat_id("abc")
        assert error.value.detail() == {
            "reason": "invalid_format",
            "field": "channels.telegram.chat_id",
            "message": "Chat ID must be a number",
        }

    @pytest.mark.parametrize(
        "bad",
        [
            # ``str.isdigit`` accepts Unicode digits: they would be percent-encoded
            # into the URL and the redactor could no longer match them.
            "１２３４５６:AAabcdefghij",
            "123456:AAabcdefghij\u00e9",
            "١٢٣٤٥٦:AAabcdefghij",
        ],
    )
    def test_a_unicode_token_is_refused(self, bad):
        with pytest.raises(NotificationSettingsError) as error:
            validate_bot_token(bad)
        assert error.value.detail() == {
            "reason": "invalid_format",
            "field": "channels.telegram.bot_token",
            "message": "Bot token must look like <id>:<secret>",
        }

    @pytest.mark.parametrize("bad", ["١٢٣", "１２３", "123\u0664"])
    def test_a_unicode_chat_id_is_refused(self, bad):
        with pytest.raises(NotificationSettingsError) as error:
            validate_chat_id(bad)
        assert error.value.detail() == {
            "reason": "invalid_format",
            "field": "channels.telegram.chat_id",
            "message": "Chat ID must be a number",
        }


class TestLogging:
    def test_no_secret_reaches_the_log_while_validating(self, caplog):
        with caplog.at_level(logging.DEBUG, logger="pwnproxy.services.pwnagent"):
            for canary in CANARIES:
                with pytest.raises(NotificationSettingsError):
                    validate_https_url(canary.replace("https", "http"), host=DISCORD_API_HOST)
            with pytest.raises(NotificationSettingsError):
                validate_bot_token("bad")
        blob = " ".join(record.getMessage() for record in caplog.records)
        for canary in CANARIES:
            assert canary not in blob


class TestApplyAndSave:
    @pytest.mark.asyncio
    async def test_save_patch_is_atomic_and_returns_the_stored_shape(self, config_dir):
        saved = await ns.save_patch(
            {
                "enabled": True,
                "channels": {"telegram": {"enabled": True, "bot_token": BOT_TOKEN, "chat_id": "5"}},
            }
        )
        payload = settings_payload(saved)
        assert payload["enabled"] is True
        assert payload["channels"]["telegram"]["ready"] is True
        assert payload["channels"]["telegram"]["bot_token"] == {"set": True}
        rendered = json.dumps(payload)
        assert BOT_TOKEN not in rendered

    @pytest.mark.asyncio
    async def test_a_rejected_patch_changes_nothing(self, config_dir):
        await ns.save_patch({"enabled": True})
        with pytest.raises(NotificationSettingsError):
            await ns.save_patch({"enabled": False, "channels": {"webhook": {"url": "http://x.test"}}})
        loaded = await ns.read_settings()
        assert loaded.enabled is True
        assert loaded.channels["webhook"].webhook_url == ""

    @pytest.mark.asyncio
    async def test_a_patch_without_the_secret_keeps_it(self, config_dir):
        await ns.save_patch({"channels": {"telegram": {"bot_token": BOT_TOKEN}}})
        await ns.save_patch({"channels": {"telegram": {"enabled": True}}})
        loaded = await ns.read_settings()
        assert loaded.channels["telegram"].bot_token == BOT_TOKEN
        assert loaded.channels["telegram"].enabled is True


class TestEngineCache:
    @pytest.mark.asyncio
    async def test_the_engine_is_closed_on_shutdown(self, config_dir):
        engine = ns.get_notifications_engine(config_dir)
        assert ns._ENGINE is engine  # noqa: SLF001 - the cache is the contract
        await ns.close_notifications_engine()
        assert ns._ENGINE is None  # noqa: SLF001

    def test_a_new_config_dir_builds_a_new_engine(self, config_dir, tmp_path):
        other = tmp_path / "other"
        other.mkdir()
        first = ns.get_notifications_engine(config_dir)
        second = ns.get_notifications_engine(other)
        assert first is not second
        assert ns.notifications_db_path(other).parent == other
