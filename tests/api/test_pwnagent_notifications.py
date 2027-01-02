"""REST contract tests for ``/api/v1/pwnagent/notifications`` (D10, task 5.1/5.4).

Three routes, per ``contracts/notifications-api.md``:

- ``GET /settings`` -- any token, secrets only as ``{"set": bool}``.
- ``PATCH /settings`` -- ``full`` only (``agent`` -> ``403``), partial and atomic,
  ``422`` names the field and never repeats the value.
- ``POST /test`` -- ``full`` only, per-channel result, ``429`` with ``Retry-After``.

Every outbound request is a simulated transport: the route builds a real
:class:`Notifier`; the tests monkeypatch it to one whose ``httpx.AsyncClient``
goes through an ``httpx.MockTransport``.

The settings database is the real ``notifications.db`` in a temporary
``PWNPROXY_CONFIG_DIR`` (``tests/pwnagent/test_notification_settings.py`` covers
the store itself).
"""

from __future__ import annotations

import asyncio
import importlib
import logging
from types import SimpleNamespace
from unittest.mock import MagicMock

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.pwnagent import notification_settings as ns
from pwnproxy.services.pwnagent.notification_settings import (
    empty_settings,
    settings_payload,
)
from pwnproxy.services.pwnagent.notifications import NotificationStorage, Notifier
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.shared.hooks import HookBus
from pwnproxy.transport.rest.app import app
from pwnproxy.transport.rest.notifications import router as notifications_router

SETTINGS = "/api/v1/pwnagent/notifications/settings"
TEST = "/api/v1/pwnagent/notifications/test"
AGENT_TOKEN = "test-agent-token-notifications-2c4e7f1a9b3d"

BOT_TOKEN = "123456:AAF-SECRET-CANARY-TOKEN-8f2b6c1d"
DISCORD_URL = "https://discord.com/api/webhooks/111/DISCORD-SECRET-CANARY-4e7a"
SLACK_URL = "https://hooks.slack.com/services/T0/B0/SLACK-SECRET-CANARY-9c3e"
WEBHOOK_URL = "https://alert.example.test/notify?key=WEBHOOK-SECRET-CANARY-1a2b"
CANARIES = (BOT_TOKEN, DISCORD_URL, SLACK_URL, WEBHOOK_URL)


@pytest.fixture(autouse=True)
def _reset_state():
    """Each test gets a clean rate window and a fresh settings engine."""
    notifications_router._notifications_last_test = 0.0
    ns._ENGINE = None  # noqa: SLF001 - test reset
    ns._ENGINE_PATH = ""  # noqa: SLF001 - test reset
    yield
    notifications_router._notifications_last_test = 0.0
    ns._ENGINE = None  # noqa: SLF001
    ns._ENGINE_PATH = ""  # noqa: SLF001


@pytest.fixture
def config_dir(tmp_path, monkeypatch):
    folder = tmp_path / "config"
    folder.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(folder))
    return folder


@pytest.fixture
def notif_app(api_client, tmp_path, config_dir):
    """The real API app over a fresh hunt.db of session ``demo``."""
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    asyncio.run(NotificationStorage(engine).create_table())
    sm = MagicMock()
    sm.has_active_session = True
    sm.active_name = "demo"
    sm.get_hunt_engine.return_value = engine
    sm.scope = ScopeConfig({"enabled": True, "in_scope": ["*"]})
    app.state.session_manager = sm
    app.state.hook_bus = HookBus()
    with api_client(app) as client:
        yield SimpleNamespace(client=client, config_dir=config_dir, engine=engine)
    asyncio.run(engine.dispose())
    for attribute in ("session_manager", "hook_bus", "hunt_engine"):
        if hasattr(app.state, attribute):
            delattr(app.state, attribute)


class Recording:
    def __init__(self, status: int = 200) -> None:
        self.requests: list[httpx.Request] = []
        self._status = status

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(self._status, json={"ok": True})


@pytest.fixture
def simulated_transport(monkeypatch):
    """Route every Notifier to an httpx.MockTransport, zero real network."""
    recording = Recording()

    class FakeNotifier(Notifier):
        def __init__(self, *args, **kwargs):
            super().__init__(
                client=httpx.AsyncClient(transport=httpx.MockTransport(recording.handler)),
            )

    module = importlib.import_module("pwnproxy.transport.rest.notifications")
    monkeypatch.setattr(module, "Notifier", FakeNotifier)
    return recording


def _full_patch() -> dict:
    return {
        "enabled": True,
        "channels": {
            "telegram": {"enabled": True, "bot_token": BOT_TOKEN, "chat_id": "4242"},
            "discord": {"enabled": True, "webhook_url": DISCORD_URL},
            "slack": {"enabled": True, "webhook_url": SLACK_URL},
            "webhook": {"enabled": True, "url": WEBHOOK_URL},
        },
    }


# ── GET ──────────────────────────────────────────────────────────────────────


class TestGetSettings:
    def test_an_empty_database_reads_the_all_off_shape(self, notif_app):
        response = notif_app.client.get(SETTINGS)
        assert response.status_code == 200, response.text
        assert response.json() == settings_payload(empty_settings())

    def test_a_stored_secret_is_reported_as_set_and_never_returned(self, notif_app):
        notif_app.client.patch(SETTINGS, json=_full_patch())
        response = notif_app.client.get(SETTINGS)
        assert response.status_code == 200
        body = response.json()
        assert body["enabled"] is True
        for name in ("telegram", "discord", "slack", "webhook"):
            assert body["channels"][name]["enabled"] is True
            assert body["channels"][name]["ready"] is True
        assert body["channels"]["telegram"]["bot_token"] == {"set": True}
        assert body["channels"]["telegram"]["chat_id"] == "4242"
        assert body["channels"]["webhook"]["url"] == {"set": True}
        rendered = response.text
        for canary in CANARIES:
            assert canary not in rendered

    def test_an_agent_token_may_read(self, notif_app, tmp_path, monkeypatch):
        config_dir = tmp_path / "agent-read-config"
        config_dir.mkdir()
        monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
        write_token(SCOPE_AGENT, AGENT_TOKEN)
        response = notif_app.client.get(
            SETTINGS, headers={"Authorization": f"Bearer {AGENT_TOKEN}"}
        )
        assert response.status_code == 200, response.text
        assert response.json()["enabled"] is False


# ── PATCH ────────────────────────────────────────────────────────────────────


class TestPatchSettings:
    def test_an_agent_token_is_403_and_nothing_changes(self, notif_app, tmp_path, monkeypatch):
        config_dir = tmp_path / "agent-config"
        config_dir.mkdir()
        monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
        write_token(SCOPE_AGENT, AGENT_TOKEN)
        response = notif_app.client.patch(
            SETTINGS,
            headers={"Authorization": f"Bearer {AGENT_TOKEN}"},
            json={"enabled": True},
        )
        assert (response.status_code, response.json()) == (
            403,
            {"detail": "This token does not grant access to this resource"},
        )
        read = notif_app.client.get(SETTINGS)
        assert read.json()["enabled"] is False

    def test_a_partial_patch_keeps_the_other_fields(self, notif_app):
        first = notif_app.client.patch(
            SETTINGS,
            json={"channels": {"telegram": {"bot_token": BOT_TOKEN, "chat_id": "7"}}},
        )
        assert first.status_code == 200, first.text
        second = notif_app.client.patch(SETTINGS, json={"enabled": True})
        assert second.status_code == 200
        loaded = asyncio.run(ns.read_settings())
        assert loaded.enabled is True
        assert loaded.channels["telegram"].bot_token == BOT_TOKEN
        assert loaded.channels["telegram"].chat_id == "7"

    def test_an_http_webhook_is_422_naming_the_field_and_nothing_changes(self, notif_app):
        notif_app.client.patch(SETTINGS, json={"enabled": True})
        response = notif_app.client.patch(
            SETTINGS,
            json={"channels": {"webhook": {"url": "http://alert.example.test/x?key=CANARY-9a2c"}}},
        )
        assert response.status_code == 422, response.text
        assert response.json() == {
            "detail": {
                "reason": "insecure_url",
                "field": "channels.webhook.url",
                "message": "Webhook URL must start with https://",
            }
        }
        assert "alert.example.test" not in response.text
        assert "CANARY-9a2c" not in response.text
        loaded = asyncio.run(ns.read_settings())
        assert loaded.channels["webhook"].webhook_url == ""

    def test_a_malformed_bot_token_422_does_not_echo_it(self, notif_app):
        bad = "not-a-token-CANARY-7c1d"
        response = notif_app.client.patch(
            SETTINGS,
            json={"channels": {"telegram": {"bot_token": bad}}},
        )
        assert response.status_code == 422, response.text
        assert bad not in response.text
        assert response.json() == {
            "detail": {
                "reason": "invalid_format",
                "field": "channels.telegram.bot_token",
                "message": "Bot token must look like <id>:<secret>",
            }
        }

    def test_a_discord_url_wrong_host_is_wrong_host(self, notif_app):
        response = notif_app.client.patch(
            SETTINGS,
            json={"channels": {"discord": {"webhook_url": "https://discord.com.evil.test/x"}}},
        )
        assert response.status_code == 422, response.text
        assert response.json() == {
            "detail": {
                "reason": "wrong_host",
                "field": "channels.discord.webhook_url",
                "message": "Webhook URL host must be discord.com",
            }
        }
        assert "discord.com.evil.test" not in response.text

    def test_an_unknown_field_422_does_not_echo_the_body(self, notif_app):
        response = notif_app.client.patch(
            SETTINGS,
            json={"channels": {"telegram": {"bogus": BOT_TOKEN}}},
        )
        assert response.status_code == 422, response.text
        assert BOT_TOKEN not in response.text
        assert response.json() == {
            "detail": {
                "reason": "unknown_field",
                "field": "channels.telegram.bogus",
                "message": "Is not a known field",
            }
        }

    def test_a_wrong_type_422_does_not_echo_the_token(self, notif_app):
        response = notif_app.client.patch(
            SETTINGS,
            json={"channels": {"telegram": {"bot_token": 12345, "chat_id": 99}}},
        )
        assert response.status_code == 422, response.text
        assert "12345" not in response.text
        assert response.json() == {
            "detail": {
                "reason": "invalid_value",
                "field": "channels.telegram.bot_token",
                "message": "Must be a string",
            }
        }

    def test_null_clears_a_secret(self, notif_app):
        notif_app.client.patch(
            SETTINGS, json={"channels": {"telegram": {"bot_token": BOT_TOKEN}}}
        )
        response = notif_app.client.patch(
            SETTINGS, json={"channels": {"telegram": {"bot_token": None}}}
        )
        assert response.status_code == 200
        assert response.json()["channels"]["telegram"]["bot_token"] == {"set": False}

    def test_an_empty_secret_is_422(self, notif_app):
        response = notif_app.client.patch(
            SETTINGS, json={"channels": {"webhook": {"url": ""}}}
        )
        assert response.status_code == 422, response.text
        assert response.json() == {
            "detail": {
                "reason": "empty_secret",
                "field": "channels.webhook.url",
                "message": "Must not be empty",
            }
        }

    def test_an_unknown_channel_is_422(self, notif_app):
        response = notif_app.client.patch(SETTINGS, json={"channels": {"pigeon": {}}})
        assert response.status_code == 422, response.text
        assert response.json() == {
            "detail": {
                "reason": "invalid_value",
                "field": "channels",
                "message": "Unknown channel pigeon",
            }
        }

    def test_a_malformed_body_422_keeps_the_list_shape_without_input(
        self, notif_app, caplog
    ):
        """A malformed body keeps FastAPI's ``detail`` list, minus ``input``."""
        with caplog.at_level(logging.DEBUG):
            extra = notif_app.client.patch(
                SETTINGS, json={"bogus": BOT_TOKEN, "channels": {"webhook": {"url": WEBHOOK_URL}}}
            )
            bad_bool = notif_app.client.patch(SETTINGS, json={"enabled": BOT_TOKEN})
        assert extra.status_code == 422, extra.text
        assert extra.json() == {
            "detail": [
                {
                    "type": "extra_forbidden",
                    "loc": ["body", "bogus"],
                    "msg": "Extra inputs are not permitted",
                }
            ]
        }
        assert bad_bool.status_code == 422, bad_bool.text
        assert bad_bool.json() == {
            "detail": [
                {
                    "type": "bool_parsing",
                    "loc": ["body", "enabled"],
                    "msg": "Input should be a valid boolean, unable to interpret input",
                }
            ]
        }
        for response in (extra, bad_bool):
            for canary in CANARIES:
                assert canary not in response.text
            assert '"input"' not in response.text
        logs = " ".join(record.getMessage() for record in caplog.records)
        for canary in CANARIES:
            assert canary not in logs

    def test_the_redacting_422_handler_does_not_touch_other_routes(self, api_client, tmp_path, monkeypatch):
        """Another route keeps FastAPI's own 422, ``input`` included."""
        config_dir = tmp_path / "other-route-config"
        config_dir.mkdir()
        monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
        app.state.session_manager = MagicMock()
        with api_client(app) as client:
            response = client.post(
                "/api/v1/tasks",
                json={"type": 123},
            )
        assert response.status_code == 422, response.text
        detail = response.json()["detail"]
        assert isinstance(detail, list)
        assert detail[0]["loc"] == ["body", "type"]
        assert detail[0]["input"] == 123
        for attribute in ("session_manager",):
            if hasattr(app.state, attribute):
                delattr(app.state, attribute)

    def test_a_non_bool_flag_422_does_not_echo_the_token(self, notif_app):
        response = notif_app.client.patch(SETTINGS, json={"enabled": BOT_TOKEN})
        assert response.status_code == 422, response.text
        assert BOT_TOKEN not in response.text


# ── Test route ───────────────────────────────────────────────────────────────


class TestTestRoute:
    def test_agent_token_is_403(self, notif_app, tmp_path, monkeypatch):
        config_dir = tmp_path / "agent-config-2"
        config_dir.mkdir()
        monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
        write_token(SCOPE_AGENT, AGENT_TOKEN)
        response = notif_app.client.post(
            TEST,
            headers={"Authorization": f"Bearer {AGENT_TOKEN}"},
            json={},
        )
        assert (response.status_code, response.json()) == (
            403,
            {"detail": "This token does not grant access to this resource"},
        )

    def test_no_token_is_401(self, notif_app):
        response = TestClient(app).post(TEST, json={})
        assert (response.status_code, response.json()) == (
            401,
            {"detail": "Missing or invalid API token"},
        )

    def test_without_active_channels_it_answers_200_with_empty_results(
        self, notif_app, simulated_transport
    ):
        response = notif_app.client.post(TEST, json={})
        assert (response.status_code, response.json()) == (200, {"results": []})
        assert simulated_transport.requests == []

    def test_all_channels_switched_off_also_answers_200_with_empty_results(
        self, notif_app, simulated_transport
    ):
        notif_app.client.patch(SETTINGS, json=_full_patch())
        notif_app.client.patch(
            SETTINGS,
            json={
                "channels": {
                    name: {"enabled": False}
                    for name in ("telegram", "discord", "slack", "webhook")
                }
            },
        )
        response = notif_app.client.post(TEST, json={})
        assert (response.status_code, response.json()) == (200, {"results": []})
        assert simulated_transport.requests == []

    def test_it_tests_every_active_channel(self, notif_app, simulated_transport):
        notif_app.client.patch(SETTINGS, json=_full_patch())
        response = notif_app.client.post(TEST, json={})
        assert response.status_code == 200, response.text
        body = response.json()
        assert [r["channel"] for r in body["results"]] == [
            "telegram",
            "discord",
            "slack",
            "webhook",
        ]
        assert all(r["ok"] is True for r in body["results"])
        hosts = [r.url.host for r in simulated_transport.requests]
        assert sorted(hosts) == [
            "alert.example.test",
            "api.telegram.org",
            "discord.com",
            "hooks.slack.com",
        ]

    def test_naming_an_inactive_channel_tests_it_anyway(self, notif_app, simulated_transport):
        notif_app.client.patch(SETTINGS, json=_full_patch())
        # switch telegram off: the named test still uses it
        notif_app.client.patch(
            SETTINGS, json={"channels": {"telegram": {"enabled": False}}}
        )
        response = notif_app.client.post(TEST, json={"channel": "telegram"})
        assert response.status_code == 200, response.text
        assert response.json()["results"] == [
            {"channel": "telegram", "ok": True, "error": None}
        ]
        assert len(simulated_transport.requests) == 1

    def test_a_channel_without_its_datum_reports_the_reason(self, notif_app, simulated_transport):
        notif_app.client.patch(
            SETTINGS,
            json={"enabled": True, "channels": {"telegram": {"enabled": True, "chat_id": "42"}}},
        )
        reason = notif_app.client.get(SETTINGS).json()["channels"]["telegram"]["reason"]
        response = notif_app.client.post(TEST, json={})
        assert response.status_code == 200, response.text
        assert response.json()["results"] == [
            {"channel": "telegram", "ok": False, "error": reason}
        ]
        assert simulated_transport.requests == []

    def test_a_named_channel_without_its_datum_also_reports_the_reason(
        self, notif_app, simulated_transport
    ):
        notif_app.client.patch(
            SETTINGS,
            json={"channels": {"webhook": {"enabled": False}}},
        )
        response = notif_app.client.post(TEST, json={"channel": "webhook"})
        assert (response.status_code, response.json()) == (
            200,
            {
                "results": [
                    {"channel": "webhook", "ok": False, "error": "Webhook URL is not set"}
                ]
            },
        )
        assert simulated_transport.requests == []

    def test_an_unknown_channel_body_is_422(self, notif_app):
        response = notif_app.client.post(TEST, json={"channel": "pigeon"})
        assert response.status_code == 422, response.text
        assert response.json() == {
            "detail": {
                "reason": "unknown_channel",
                "field": "channel",
                "message": "Unknown channel",
            }
        }

    def test_the_answer_never_carries_a_secret(self, notif_app, simulated_transport):
        notif_app.client.patch(SETTINGS, json=_full_patch())
        response = notif_app.client.post(TEST, json={})
        for canary in CANARIES:
            assert canary not in response.text

    def test_a_failed_channel_reports_failed_without_leaking(self, notif_app, monkeypatch):
        module = importlib.import_module("pwnproxy.transport.rest.notifications")

        class FakeNotifier(Notifier):
            def __init__(self, *args, **kwargs):
                super().__init__(
                    client=httpx.AsyncClient(
                        transport=httpx.MockTransport(
                            lambda request: httpx.Response(500)
                        )
                    ),
                    sleep=_no_sleep,
                )

        monkeypatch.setattr(module, "Notifier", FakeNotifier)
        notif_app.client.patch(SETTINGS, json=_full_patch())
        response = notif_app.client.post(TEST, json={"channel": "telegram"})
        assert response.status_code == 200, response.text
        assert response.json()["results"] == [
            {"channel": "telegram", "ok": False, "error": "HTTP 500 from telegram"}
        ]
        for canary in CANARIES:
            assert canary not in response.text

    def test_second_call_within_the_second_is_429_with_retry_after(
        self, notif_app, simulated_transport
    ):
        notif_app.client.patch(SETTINGS, json=_full_patch())
        first = notif_app.client.post(TEST, json={})
        assert first.status_code == 200, first.text
        second = notif_app.client.post(TEST, json={})
        assert second.status_code == 429, second.text
        assert second.json() == {
            "detail": "Too many notification tests; wait a second and try again"
        }
        assert int(second.headers["Retry-After"]) >= 1

    def test_the_window_resets_after_the_interval(self, notif_app, simulated_transport):
        notif_app.client.patch(SETTINGS, json=_full_patch())
        assert notif_app.client.post(TEST, json={}).status_code == 200
        notifications_router._notifications_last_test = 0.0
        assert notif_app.client.post(TEST, json={}).status_code == 200

    def test_naming_one_channel_sends_only_to_it(self, notif_app, simulated_transport):
        """The route answers each channel's own result (contract section 3)."""
        notif_app.client.patch(SETTINGS, json=_full_patch())
        body = notif_app.client.post(TEST, json={"channel": "slack"}).json()
        assert body == {
            "results": [{"channel": "slack", "ok": True, "error": None}]
        }
        assert [r.url.host for r in simulated_transport.requests] == ["hooks.slack.com"]


class TestPersistence:
    def test_a_reopened_database_keeps_what_was_saved(self, notif_app, config_dir):
        notif_app.client.patch(
            SETTINGS,
            json={
                "enabled": True,
                "include_details": True,
                "events": {"brake": False},
                "channels": {"webhook": {"enabled": True, "url": WEBHOOK_URL}},
            },
        )
        # Drop the cached engine: a fresh process would rebuild it from disk.
        asyncio.run(ns.close_notifications_engine())
        response = notif_app.client.get(SETTINGS)
        body = response.json()
        assert body["enabled"] is True
        assert body["include_details"] is True
        assert body["events"]["brake"] is False
        assert body["channels"]["webhook"]["enabled"] is True
        assert body["channels"]["webhook"]["url"] == {"set": True}
        assert WEBHOOK_URL not in response.text

    def test_the_database_lives_in_its_own_file_not_in_a_session(self, notif_app, config_dir):
        notif_app.client.patch(SETTINGS, json={"enabled": True})
        assert (config_dir / "notifications.db").exists()
        # Never in agents.db nor inside the session's hunt.db.
        assert not (config_dir / "agents.db").exists()
        assert ns.notifications_db_path(config_dir).parent == config_dir


    def test_a_body_400_from_a_non_sleep_route_is_unchanged(self, notif_app):
        """A malformed body still answers the redacted list (contract section 4)."""
        response = notif_app.client.post(TEST, content=b"{not json")
        assert response.status_code == 422
        body = response.json()
        assert isinstance(body["detail"], list)
        assert all("input" not in error for error in body["detail"])
        assert body["detail"][0]["loc"][0] == "body"


class TestTestRouteContract:
    def test_no_session_is_needed_for_a_test(self, api_client, config_dir, tmp_path, monkeypatch):
        """The configuration is global: no 409/503 without a session (point 11)."""
        app.state.session_manager = None
        app.state.hook_bus = HookBus()
        try:
            with api_client(app) as client:
                # No active session: the route still answers from the global store.
                response = client.post(TEST, json={})
                assert (response.status_code, response.json()) == (200, {"results": []})
        finally:
            if hasattr(app.state, "session_manager"):
                delattr(app.state, "session_manager")

    def test_the_test_text_says_it_is_a_test(self, notif_app, simulated_transport):
        """The probe must not read like a real alert (point 11)."""
        notif_app.client.patch(SETTINGS, json=_full_patch())
        notif_app.client.post(TEST, json={"channel": "slack"})
        import json as _json

        payload = _json.loads(simulated_transport.requests[0].content)
        assert payload["text"] == (
            "✅ Test notification\n"
            "\n"
            "This is a test, not a real alert.\n"
            "\n"
            "PwnAgent\n"
            "http://127.0.0.1:17172/pwnagent"
        )
        assert "Run closed" not in payload["text"]
        # The probe carries no short id: no ``· #`` footer.
        assert "· #" not in payload["text"]

    def test_an_ascii_invalid_token_is_422(self, notif_app):
        """A unicode digit/letter is refused before it becomes a quoted URL (point 8)."""
        # Unicode carve: Telegram's bot id uses ``isdigit`` which accepts this.
        response = notif_app.client.patch(
            SETTINGS,
            json={"channels": {"telegram": {"bot_token": "１２３４56:AAabcdefghij"}}},
        )
        assert response.status_code == 422, response.text
        assert response.json()["detail"] == {
            "reason": "invalid_format",
            "field": "channels.telegram.bot_token",
            "message": "Bot token must look like <id>:<secret>",
        }

    def test_a_non_ascii_chat_id_is_422(self, notif_app):
        response = notif_app.client.patch(
            SETTINGS,
            json={"channels": {"telegram": {"chat_id": "١٢٣"}}},
        )
        assert response.status_code == 422, response.text
        assert response.json()["detail"] == {
            "reason": "invalid_format",
            "field": "channels.telegram.chat_id",
            "message": "Chat ID must be a number",
        }

    def test_two_concurrent_patches_keep_both_changes(self, notif_app, monkeypatch):
        """Two PATCHes on different fields never lose each other (point 9).

        ``save_patch`` is serialized with a per-loop lock. To make the
        lost-update window real (not a lucky scheduling accident) each read
        yields to the other coroutine after reading: without the lock both read
        the old row and the second write overwrites the first field; with the
        lock the second call cannot even reach its read until the first saved.
        """

        async def _run() -> None:
            original = ns.read_settings

            async def yielding_read() -> ns.NotificationSettings:
                settings = await original()
                await asyncio.sleep(0)  # hand control to the other coroutine
                return settings

            monkeypatch.setattr(ns, "read_settings", yielding_read)
            await asyncio.gather(
                ns.save_patch({"enabled": True}),
                ns.save_patch({"include_details": True}),
            )

        asyncio.run(_run())
        body = notif_app.client.get(SETTINGS).json()
        assert body["enabled"] is True
        assert body["include_details"] is True


async def _no_sleep(seconds: float) -> None:
    return None
