"""REST contract tests for the PwnAgent run limits (``/api/v1/pwnagent/limits``).

Two routes: ``GET`` (any token) returns the mode, the two modes and the five
limits in catalogue order; ``PUT`` (``full`` token) changes only what is sent,
``null`` restores a limit's factory value, and answers like ``GET``. An invalid
field (unknown key or mode, out of range, boolean, NaN) answers ``422`` naming
the field and its range and saves nothing. The factory value of ``cost_usd`` and
``idle_turns`` comes from ``config.toml`` only when the user wrote it explicitly
and it is in range; an out-of-range config value falls back with a warning. Both
routes work without an active session.

Every test runs over a temporary ``PWNPROXY_CONFIG_DIR``/``HOME``/``USERPROFILE``
(the suite's home guard already redirects them before any product import), so
``~/.pwnproxy`` is never read or written.
"""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.pwnagent import run_limits
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.transport.rest.app import app

BASE = "/api/v1/pwnagent/limits"
AGENT_TOKEN = "test-agent-token-pwnagent-limits-9a4c2e7b1d3f"

#: The catalogue the API must publish, in order, and the GET body on a clean
#: config dir (factory values, mode ask_me).
DEFAULT_LIMITS = [
    {
        "key": "cost_usd",
        "label": "Cost",
        "unit": "usd",
        "value": 5,
        "default": 5,
        "min": 0.5,
        "max": 500,
        "required_in": ["ask_me", "yolo"],
    },
    {
        "key": "duration_s",
        "label": "Duration",
        "unit": "seconds",
        "value": 14400,
        "default": 14400,
        "min": 600,
        "max": 259200,
        "required_in": ["ask_me", "yolo"],
    },
    {
        "key": "llm_calls",
        "label": "Model calls",
        "unit": "calls",
        "value": 1000,
        "default": 1000,
        "min": 10,
        "max": 50000,
        "required_in": ["ask_me", "yolo"],
    },
    {
        "key": "requests_per_host",
        "label": "Requests per host",
        "unit": "requests",
        "value": 1000,
        "default": 1000,
        "min": 1,
        "max": 100000,
        "required_in": ["ask_me", "yolo"],
    },
    {
        "key": "idle_turns",
        "label": "Turns without progress",
        "unit": "turns",
        "value": 5,
        "default": 5,
        "min": 1,
        "max": 50,
        "required_in": ["ask_me", "yolo"],
    },
]

DEFAULT_BODY = {
    "mode": "ask_me",
    "modes": [
        {"id": "ask_me", "label": "Ask me"},
        {"id": "yolo", "label": "YOLO"},
    ],
    "limits": DEFAULT_LIMITS,
}


def _body_with(**overrides: object) -> dict:
    """A copy of :data:`DEFAULT_BODY` with named limits replaced by *overrides*."""
    limits = [dict(entry) for entry in DEFAULT_LIMITS]
    for entry in limits:
        if entry["key"] in overrides:
            entry["value"] = overrides[entry["key"]]
    return {"mode": overrides.get("mode", "ask_me"), "modes": DEFAULT_BODY["modes"], "limits": limits}


@pytest.fixture
def config_root(tmp_path, monkeypatch):
    """A fresh config dir (config.toml and agents.db live here) with no active session."""
    root = tmp_path / "pwnagent-limits-config"
    root.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(root))
    monkeypatch.setenv("HOME", str(root))
    monkeypatch.setenv("USERPROFILE", str(root))
    return root


@pytest.fixture
def limits_app(config_root, api_client):
    """The real API app over a temporary config dir, with no session mounted.

    Clears a leftover ``app.state.agents_storage`` before yielding so this
    test never reads a previous test's temporary ``agents.db``.
    """
    for attribute in ("agents_storage", "session_manager"):
        if hasattr(app.state, attribute):
            delattr(app.state, attribute)
    with api_client(app) as client:
        yield SimpleNamespace(client=client, config_root=config_root)
    for attribute in ("agents_storage", "session_manager"):
        if hasattr(app.state, attribute):
            delattr(app.state, attribute)


@pytest.fixture
def agent_headers(config_root):
    write_token(SCOPE_AGENT, AGENT_TOKEN)
    return {"Authorization": f"Bearer {AGENT_TOKEN}"}


class TestGet:
    def test_default_get_is_the_factory_catalogue(self, limits_app):
        response = limits_app.client.get(BASE)
        assert (response.status_code, response.json()) == (200, DEFAULT_BODY)

    def test_get_works_without_an_active_session(self, limits_app):
        assert getattr(app.state, "session_manager", None) is None
        assert limits_app.client.get(BASE).status_code == 200


class TestPut:
    def test_partial_put_changes_only_what_it_sends_and_persists(self, limits_app):
        response = limits_app.client.put(BASE, json={"limits": {"llm_calls": 250}})
        assert (response.status_code, response.json()) == (
            200,
            _body_with(llm_calls=250),
        )
        # A later GET reads the saved value back, and the row is in agents.db.
        assert limits_app.client.get(BASE).json() == _body_with(llm_calls=250)
        engine = create_async_engine(
            f"sqlite+aiosqlite:///{(limits_app.config_root / 'agents.db').as_posix()}"
        )

        async def _stored() -> dict:
            async with engine.connect() as conn:
                row = (
                    await conn.execute(text("SELECT value FROM agent_run_limits WHERE key='run-limits'"))
                ).fetchone()
            await engine.dispose()
            return json.loads(row[0])

        assert asyncio.run(_stored()) == {"mode": None, "limits": {"llm_calls": 250}}

    def test_mode_only_put_saves_the_mode(self, limits_app):
        response = limits_app.client.put(BASE, json={"mode": "yolo"})
        assert (response.status_code, response.json()) == (200, _body_with(mode="yolo"))

    def test_decimal_cost_and_null_restores_the_factory_value(self, limits_app):
        saved = limits_app.client.put(
            BASE, json={"mode": "yolo", "limits": {"cost_usd": 12.5, "duration_s": 3600}}
        )
        assert saved.json() == _body_with(mode="yolo", cost_usd=12.5, duration_s=3600)

        restored = limits_app.client.put(BASE, json={"limits": {"cost_usd": None}})
        # Only cost_usd went back to 5; duration_s and the mode stay saved.
        assert (restored.status_code, restored.json()) == (
            200,
            _body_with(mode="yolo", duration_s=3600),
        )
        assert limits_app.client.get(BASE).json() == _body_with(mode="yolo", duration_s=3600)


class TestValidation:
    @pytest.mark.parametrize(
        ("body", "field", "range_text"),
        [
            ({"limits": {"cost_usd": 0.4}}, "limits.cost_usd", "0.5 and 500 usd"),
            ({"limits": {"cost_usd": 501}}, "limits.cost_usd", "0.5 and 500 usd"),
            ({"limits": {"duration_s": 599}}, "limits.duration_s", "600 and 259200 seconds"),
            ({"limits": {"duration_s": 259201}}, "limits.duration_s", "600 and 259200 seconds"),
            ({"limits": {"llm_calls": 9}}, "limits.llm_calls", "10 and 50000 calls"),
            ({"limits": {"llm_calls": 50001}}, "limits.llm_calls", "10 and 50000 calls"),
            ({"limits": {"requests_per_host": 0}}, "limits.requests_per_host", "1 and 100000 requests"),
            (
                {"limits": {"requests_per_host": 100001}},
                "limits.requests_per_host",
                "1 and 100000 requests",
            ),
            ({"limits": {"idle_turns": 0}}, "limits.idle_turns", "1 and 50 turns"),
            ({"limits": {"idle_turns": 51}}, "limits.idle_turns", "1 and 50 turns"),
        ],
    )
    def test_out_of_range_is_422_naming_the_field_and_range(self, limits_app, body, field, range_text):
        response = limits_app.client.put(BASE, json=body)
        assert response.status_code == 422
        detail = response.json()["detail"]
        assert (detail["field"], range_text in detail["message"]) == (field, True)
        # Nothing was saved: GET still answers the factory body.
        assert limits_app.client.get(BASE).json() == DEFAULT_BODY

    @pytest.mark.parametrize(
        ("body", "field"),
        [
            ({"limits": {"paused": 1}}, "limits.paused"),
            ({"mode": "turbo"}, "mode"),
            ({"limits": {"cost_usd": True}}, "limits.cost_usd"),
            ({"limits": {"llm_calls": False}}, "limits.llm_calls"),
            ({"limits": {"cost_usd": "5"}}, "limits.cost_usd"),
            ({"limits": {"llm_calls": 12.5}}, "limits.llm_calls"),
            ({"unexpected": 1}, "unexpected"),
        ],
    )
    def test_invalid_field_is_422_and_saves_nothing(self, limits_app, body, field):
        response = limits_app.client.put(BASE, json=body)
        assert (response.status_code, response.json()["detail"]["field"]) == (422, field)
        assert limits_app.client.get(BASE).json() == DEFAULT_BODY

    def test_nan_and_infinity_are_422(self, limits_app):
        # The HTTP client would encode JSON NaN; send the raw bytes JSON allows
        # Python to parse (json.loads accepts the non-standard literals).
        for raw_literal in ("NaN", "Infinity", "-Infinity"):
            response = limits_app.client.put(
                BASE,
                content=f'{{"limits": {{"cost_usd": {raw_literal}}}}}'.encode(),
                headers={"Content-Type": "application/json"},
            )
            assert (
                response.status_code,
                response.json()["detail"]["field"],
                "finite" in response.json()["detail"]["message"],
            ) == (422, "limits.cost_usd", True)
        assert limits_app.client.get(BASE).json() == DEFAULT_BODY

    def test_an_invalid_field_in_a_valid_body_saves_nothing(self, limits_app):
        response = limits_app.client.put(
            BASE, json={"mode": "yolo", "limits": {"llm_calls": 500, "duration_s": 1}}
        )
        assert (response.status_code, response.json()["detail"]["field"]) == (
            422,
            "limits.duration_s",
        )
        assert limits_app.client.get(BASE).json() == DEFAULT_BODY


class TestScope:
    def test_agent_token_can_read_the_limits(self, limits_app, agent_headers):
        response = limits_app.client.get(BASE, headers=agent_headers)
        assert (response.status_code, response.json()) == (200, DEFAULT_BODY)

    def test_agent_token_cannot_put(self, limits_app, agent_headers):
        response = limits_app.client.put(
            BASE, json={"limits": {"llm_calls": 250}}, headers=agent_headers
        )
        assert (response.status_code, response.json()) == (
            403,
            {"detail": "This token does not grant access to this resource"},
        )
        assert limits_app.client.get(BASE).json() == DEFAULT_BODY

    def test_agent_token_put_still_422s_a_bad_body(self, limits_app, agent_headers):
        response = limits_app.client.put(
            BASE, json={"limits": {"paused": 1}}, headers=agent_headers
        )
        assert response.status_code == 422


class TestConfigFactoryValues:
    def _write_config(self, config_root: Path, body: str) -> None:
        (config_root / "config.toml").write_text(f"[pwnagent]\n{body}\n", encoding="utf-8")

    def test_config_toml_sets_the_factory_value_of_cost_and_idle_turns(self, config_root, limits_app):
        self._write_config(
            config_root,
            "max_cost_per_run_usd = 12.5\nmax_turns_without_human = 20",
        )
        response = limits_app.client.get(BASE)
        expected = _body_with(cost_usd=12.5, idle_turns=20)
        # The config value is also the factory default column.
        for entry in expected["limits"]:
            entry["default"] = entry["value"]
        assert (response.status_code, response.json()) == (200, expected)

    def test_out_of_range_config_value_falls_back_with_a_warning(self, config_root, limits_app, caplog):
        caplog.set_level(logging.WARNING)
        self._write_config(
            config_root,
            "max_cost_per_run_usd = 9999\nmax_turns_without_human = 0",
        )
        response = limits_app.client.get(BASE)
        assert (response.status_code, response.json()) == (200, DEFAULT_BODY)
        warnings = [
            record.getMessage() for record in caplog.records if record.levelno == logging.WARNING
        ]
        assert any("max_cost_per_run_usd" in message for message in warnings)
        assert any("max_turns_without_human" in message for message in warnings)

    def test_config_values_of_the_wrong_kind_fall_back_with_a_warning(self, config_root, limits_app, caplog):
        caplog.set_level(logging.WARNING)
        self._write_config(
            config_root,
            "max_cost_per_run_usd = true\nmax_turns_without_human = 12.5",
        )
        response = limits_app.client.get(BASE)
        # max_cost_per_run_usd bool falls back; a whole-number check for idle_turns
        # sees 12.5 as out of kind and also falls back to the catalogue value.
        assert (response.status_code, response.json()) == (200, DEFAULT_BODY)
        warnings = [
            record.getMessage() for record in caplog.records if record.levelno == logging.WARNING
        ]
        assert (any("max_cost_per_run_usd" in m for m in warnings), any(
            "max_turns_without_human" in m for m in warnings
        )) == (True, True)

    def test_config_value_is_the_factory_default_a_saved_value_overrides(self, config_root, limits_app):
        self._write_config(config_root, "max_cost_per_run_usd = 12.5")
        saved = limits_app.client.put(BASE, json={"limits": {"cost_usd": 30}})
        expected = _body_with(cost_usd=30)
        # The default column still reports the config factory value.
        for entry in expected["limits"]:
            entry["default"] = 12.5 if entry["key"] == "cost_usd" else entry["value"]
        assert saved.json() == expected
        # null restores the factory value from config, not the hardcoded 5.
        restored = limits_app.client.put(BASE, json={"limits": {"cost_usd": None}})
        expected_restored = _body_with(cost_usd=12.5)
        for entry in expected_restored["limits"]:
            entry["default"] = entry["value"]
        assert restored.json() == expected_restored

    def test_absent_config_keys_keep_the_catalogue_defaults(self, config_root, limits_app):
        self._write_config(config_root, "max_parallel_tasks = 2")
        assert limits_app.client.get(BASE).json() == DEFAULT_BODY

    def test_factory_values_reads_only_explicit_config_keys(self, tmp_path):
        config_dir = tmp_path / "cfg"
        config_dir.mkdir()
        (config_dir / "config.toml").write_text(
            "[pwnagent]\nmax_turns_without_human = 7\n", encoding="utf-8"
        )
        factory = run_limits.factory_values(config_dir)
        assert factory == {
            "cost_usd": 5,
            "duration_s": 14400,
            "llm_calls": 1000,
            "requests_per_host": 1000,
            "idle_turns": 7,
        }


OLD_AGENTS_SQL = """
CREATE TABLE agents (
    key VARCHAR(60) NOT NULL,
    name VARCHAR(120) NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    system_prompt TEXT NOT NULL DEFAULT '',
    model VARCHAR(120),
    enabled BOOLEAN NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    updated_at VARCHAR(40) NOT NULL DEFAULT ''
    , PRIMARY KEY (key)
)
"""


class TestOldAgentsDbMigration:
    def test_old_agents_db_gains_the_run_limits_table_without_losing_roles(self, config_root, limits_app):
        engine = create_async_engine(
            f"sqlite+aiosqlite:///{(config_root / 'agents.db').as_posix()}"
        )

        async def _seed_old() -> None:
            async with engine.begin() as conn:
                await conn.execute(text(OLD_AGENTS_SQL))
                await conn.execute(
                    text(
                        "INSERT INTO agents (key, name, description, system_prompt, model, enabled, version, updated_at) "
                        "VALUES ('my-role', 'My role', 'kept', 'prompt', NULL, 1, 1, '2026-12-01T00:00:00+00:00')"
                    )
                )

        asyncio.run(_seed_old())
        # The route resolves its storage from app.state (default_agents_engine()
        # points at this temporary config dir's agents.db) and migrates on first use.
        response = limits_app.client.get(BASE)
        assert (response.status_code, response.json()) == (200, DEFAULT_BODY)

        async def _after() -> tuple[list[str], list[str]]:
            async with engine.connect() as conn:
                tables = [
                    row[0]
                    for row in (
                        await conn.execute(
                            text("SELECT name FROM sqlite_master WHERE type='table'")
                        )
                    ).fetchall()
                ]
                keys = [
                    row[0]
                    for row in (await conn.execute(text("SELECT key FROM agents"))).fetchall()
                ]
            await engine.dispose()
            return tables, keys

        tables, keys = asyncio.run(_after())
        assert ("agent_run_limits" in tables, keys) == (True, ["my-role"])
