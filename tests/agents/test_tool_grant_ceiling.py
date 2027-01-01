"""One tool-grant rule for every path that writes grants (D12/D13 ceiling).

``PUT /api/v1/agents/{key}/tools`` caps an ``allow`` on ``web_search`` or on an
untrusted ``mcp.<server>.<tool>`` at ``ask`` (``422``).  Three more paths write
grants and must apply the SAME known-tool set and the SAME ceiling:

- the role import (``role_import``, CLI and REST, through ``validate_role_content``);
- the role creation with ``tools`` (``AgentsStorage.create_agent`` / seeds);
- the version restore (``versions.restore_plan`` / ``POST /{key}/versions/{v}/restore``).

They all go through the one shared function
:func:`pwnproxy.services.agents.role_validation.tool_grants_violation`.

The test file also pins the role-key slug: the regex ``$`` matches before a
trailing newline, so ``match`` used to accept ``"api-audit\\n"``.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import create_async_engine
from typer.testing import CliRunner

from apps.terminal.cli import app as cli_app
from pwnproxy.services.agents.role_files import (
    RoleFileError,
    export_role,
    is_safe_role_key,
)
from pwnproxy.services.agents.role_import import build_plan, parse_directory
from pwnproxy.services.agents.role_validation import (
    RoleValidationError,
    enforce_tool_grant,
    external_tool_ceiling,
    tool_grants_violation,
    validate_role_content,
)
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.transport.rest.app import app

BASE = "/api/v1/agents"
runner = CliRunner()


def _write_config(tmp_path: Path) -> None:
    """A config.toml with a trusted and an untrusted MCP server plus web_search."""
    (tmp_path / "config.toml").write_text(
        "\n".join(
            [
                "[pwnagent.web_search]",
                'provider = "searxng"',
                'base_url = "https://searx.example.test"',
                "",
                "[pwnagent.mcp_servers.files]",
                'command = "x"',
                "trusted = true",
                "",
                "[pwnagent.mcp_servers.untrusted]",
                'command = "x"',
                "trusted = false",
                "",
            ]
        ),
        encoding="utf-8",
    )


@pytest.fixture
def config_dir(tmp_path, monkeypatch):
    """A throwaway config dir holding ``[pwnagent]`` external config."""
    directory = tmp_path / "cfg"
    directory.mkdir()
    _write_config(directory)
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(directory))
    return directory


class TestSharedRule:
    """``tool_grants_violation`` is the one rule (no HTTP layer needed)."""

    def test_allow_on_web_search_is_refused_with_the_exact_detail(self, config_dir):
        assert tool_grants_violation("web_search", "allow") == (
            "allow needs a trusted server (trusted = true in config.toml); "
            "max mode for 'web_search' is ask"
        )

    def test_ask_on_web_search_is_accepted(self, config_dir):
        assert tool_grants_violation("web_search", "ask") is None

    def test_allow_on_trusted_mcp_server_is_accepted(self, config_dir):
        assert tool_grants_violation("mcp.files.read", "allow") is None

    def test_allow_on_untrusted_mcp_server_is_refused(self, config_dir):
        assert tool_grants_violation("mcp.untrusted.read", "allow") == (
            "allow needs a trusted server (trusted = true in config.toml); "
            "max mode for 'mcp.untrusted.read' is ask"
        )

    def test_unknown_tool_is_refused_with_the_exact_detail(self, config_dir):
        assert tool_grants_violation("ghost", "allow", known={"search_flows"}) == (
            "Unknown tool: 'ghost'"
        )

    def test_enforce_raises_the_api_detail(self, config_dir):
        with pytest.raises(RoleValidationError) as excinfo:
            enforce_tool_grant("web_search", "allow")
        assert excinfo.value.detail == (
            "allow needs a trusted server (trusted = true in config.toml); "
            "max mode for 'web_search' is ask"
        )

    def test_ceiling_of_a_closed_tool_and_a_trusted_server_is_allow(self, config_dir):
        assert external_tool_ceiling("search_flows") == "allow"
        assert external_tool_ceiling("mcp.files.read") == "allow"
        assert external_tool_ceiling("mcp.untrusted.read") == "ask"
        assert external_tool_ceiling("mcp.missing.read") == "ask"
        assert external_tool_ceiling("web_search") == "ask"


class TestValidateRoleContentAppliesTheCeiling:
    """``validate_role_content`` (import path) refuses what PUT /tools refuses."""

    def _content(self, tools: dict[str, str]) -> dict:
        return {
            "name": "X",
            "description": "",
            "system_prompt": "p",
            "model": None,
            "llm": {"provider": None, "model": None, "effort": None, "thinking": None},
            "enabled": True,
            "skills": [],
            "tools": tools,
        }

    def test_allow_on_web_search_is_refused(self, config_dir):
        with pytest.raises(RoleValidationError) as excinfo:
            validate_role_content(
                self._content({"web_search": "allow"}),
                known_tools={"web_search"},
            )
        assert excinfo.value.detail == (
            "allow needs a trusted server (trusted = true in config.toml); "
            "max mode for 'web_search' is ask"
        )

    def test_ask_on_web_search_is_accepted(self, config_dir):
        content = validate_role_content(
            self._content({"web_search": "ask"}), known_tools={"web_search"}
        )
        assert content["tools"] == {"web_search": "ask"}

    def test_allow_on_trusted_mcp_is_accepted(self, config_dir):
        content = validate_role_content(
            self._content({"mcp.files.read": "allow"}), known_tools={"mcp.files.read"}
        )
        assert content["tools"] == {"mcp.files.read": "allow"}

    def test_allow_on_untrusted_mcp_is_refused(self, config_dir):
        with pytest.raises(RoleValidationError) as excinfo:
            validate_role_content(
                self._content({"mcp.untrusted.read": "allow"}),
                known_tools={"mcp.untrusted.read"},
            )
        assert excinfo.value.detail == (
            "allow needs a trusted server (trusted = true in config.toml); "
            "max mode for 'mcp.untrusted.read' is ask"
        )

    def test_unknown_tool_is_refused(self, config_dir):
        with pytest.raises(RoleValidationError) as excinfo:
            validate_role_content(
                self._content({"ghost": "ask"}), known_tools={"search_flows"}
            )
        assert excinfo.value.detail == "Unknown tool: 'ghost'"


def _role_file(directory: Path) -> Path:
    role_dir = directory / "api-audit"
    export_role(
        directory,
        {
            "key": "api-audit",
            "name": "API Audit",
            "description": "",
            "system_prompt": "prompt",
            "model": None,
            "llm": {"provider": None, "model": None, "effort": None, "thinking": None},
            "enabled": True,
            "tools": {},
            "skills": [],
        },
    )
    (role_dir / "tools.toml").write_text('[tools]\nweb_search = "allow"\n', encoding="utf-8")
    return directory


class TestRoleImportAppliesTheCeiling:
    """``parse_directory`` and ``build_plan`` refuse an ``allow`` over the ceiling."""

    def test_parse_directory_refuses_allow_on_web_search(self, tmp_path, config_dir):
        directory = _role_file(tmp_path / "roles")
        with pytest.raises(RoleValidationError) as excinfo:
            parse_directory(directory, known_tools={"web_search"})
        assert excinfo.value.detail["message"].endswith(
            "allow needs a trusted server (trusted = true in config.toml); "
            "max mode for 'web_search' is ask"
        )

    def test_build_plan_refuses_allow_on_untrusted_mcp(self, tmp_path, config_dir):
        directory = _role_file(tmp_path / "roles")
        (directory / "api-audit" / "tools.toml").write_text(
            '[tools]\n"mcp.untrusted.read" = "allow"\n', encoding="utf-8"
        )
        # Parse the folder on its own (parse_role_dir does no validation), then
        # hand it to build_plan: the plan validates again and must refuse.
        from pwnproxy.services.agents.role_files import parse_role_dir

        roles = [parse_role_dir(directory / "api-audit")]
        with pytest.raises(RoleValidationError) as excinfo:
            build_plan(
                directory,
                roles,
                {},
                known_tools={"mcp.untrusted.read"},
            )
        assert excinfo.value.detail == (
            "allow needs a trusted server (trusted = true in config.toml); "
            "max mode for 'mcp.untrusted.read' is ask"
        )


class TestCliImportRefusesTheCeiling:
    """``pwnproxy agents import`` refuses ``allow`` over the ceiling, naming tools.toml."""

    def test_cli_import_refuses_allow_on_web_search(self, tmp_path, config_dir, monkeypatch):
        # The CLI's ``_known_tools()`` adds ``web_search`` when configured; the
        # ceiling then refuses the ``allow``.
        engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
        )
        storage = AgentsStorage(engine)
        asyncio.run(storage.create_table())
        directory = _role_file(tmp_path / "roles")
        result = runner.invoke(
            cli_app, ["agents", "import", str(directory), "--yes"]
        )
        assert result.exit_code != 0
        assert "tools.toml" in result.output
        assert "allow needs a trusted server" in result.output
        assert asyncio.run(storage.get_agent("api-audit")) is None


class TestRoleCreatedWithToolsIsValidated:
    """Role creation with ``tools`` (seeds/create) must not bypass the ceiling."""

    @pytest.mark.asyncio
    async def test_create_agent_refuses_allow_on_web_search(self, tmp_path, config_dir):
        engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
        )
        storage = AgentsStorage(engine)
        await storage.create_table()
        with pytest.raises(ValueError) as excinfo:
            await storage.create_agent(
                "demo",
                name="Demo",
                tools={"web_search": "allow"},
            )
        assert str(excinfo.value) == (
            "allow needs a trusted server (trusted = true in config.toml); "
            "max mode for 'web_search' is ask"
        )

    @pytest.mark.asyncio
    async def test_create_agent_accepts_ask_on_web_search(self, tmp_path, config_dir):
        engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
        )
        storage = AgentsStorage(engine)
        await storage.create_table()
        await storage.create_agent("demo", name="Demo", tools={"web_search": "ask"})
        assert await storage.list_tools("demo") == {"web_search": "ask"}


@pytest.fixture
def catalog(api_client, tmp_path, config_dir):
    """A fresh global catalog with one seeded role and its v1 photo."""
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
    )
    storage = AgentsStorage(engine)

    async def _seed() -> None:
        await storage.create_table()
        await storage.create_agent(
            "demo",
            name="Demo",
            description="demo role",
            system_prompt="v1 prompt",
            version=1,
            tools={"search_flows": "allow"},
        )

    asyncio.run(_seed())
    app.state.agents_storage = storage
    with api_client(app) as client:
        yield client, storage
    asyncio.run(engine.dispose())
    if hasattr(app.state, "agents_storage"):
        delattr(app.state, "agents_storage")


def _state(client) -> str:
    response = client.get(f"{BASE}/demo/versions/diff", params={"from": 1})
    assert response.status_code == 200, response.text
    return response.json()["state"]


class TestRestoreAppliesTheCeiling:
    """The restore refuses (422) a version granting ``allow`` over the ceiling."""

    def test_restore_refuses_a_version_granting_allow_on_web_search(self, catalog):
        client, storage = catalog
        # v2 grants ``allow`` on web_search (a raw write bypasses the PUT gate).
        asyncio.run(
            storage.set_tools(
                "demo", [("web_search", "allow")], bump=True, created_by="t"
            )
        )
        # v3 changes the prompt so restoring v2 changes something.
        client.put(f"{BASE}/demo", json={"system_prompt": "v3 prompt"})
        state = _state(client)
        restored = client.post(
            f"{BASE}/demo/versions/2/restore", json={"expected_state": state}
        )
        assert (restored.status_code, restored.json()) == (
            422,
            {
                "detail": (
                    "allow needs a trusted server (trusted = true in config.toml); "
                    "max mode for 'web_search' is ask"
                )
            },
        )

    def test_restore_of_a_trusted_mcp_allow_is_accepted(self, catalog):
        client, storage = catalog
        # mcp.files.read is trusted: allow is within the ceiling. Use a trusted
        # server's name the live surface reports as available (a stub manager).
        from types import SimpleNamespace

        manager = SimpleNamespace(
            tools={
                "files": SimpleNamespace(
                    available=True,
                    tools=[
                        SimpleNamespace(
                            offered=True, full_name="mcp.files.read"
                        )
                    ],
                )
            }
        )
        app.state.mcp_manager = manager
        try:
            asyncio.run(
                storage.set_tools(
                    "demo", [("mcp.files.read", "allow")], bump=True, created_by="t"
                )
            )
            client.put(f"{BASE}/demo", json={"system_prompt": "v3 prompt"})
            state = _state(client)
            restored = client.post(
                f"{BASE}/demo/versions/2/restore", json={"expected_state": state}
            )
            assert restored.status_code == 200, restored.text
            assert restored.json()["tools"]["mcp.files.read"] == "allow"
        finally:
            if hasattr(app.state, "mcp_manager"):
                delattr(app.state, "mcp_manager")


class TestOfflineMcpGrantDoesNotBreakReads:
    """A stored ``mcp.*`` grant whose server is offline never breaks a read.

    ``_known_tool_names`` only lists an ``mcp.*`` tool when its server is
    available, so such a name is "unknown" to the ceiling gate.  The READ routes
    (detail, versions, diff) must still answer 200: the diff reports it
    ``available: false`` and the restore skips it (``skipped_tools``), the same
    rule a tool the registry no longer knows follows.
    """

    def test_reads_and_diff_answer_200_for_an_offline_mcp_grant(self, catalog):
        client, storage = catalog
        # No mcp_manager on the app: mcp.offline.read is out of the known set.
        asyncio.run(
            storage.set_tools(
                "demo",
                [("mcp.offline.read", "allow")],
                bump=True,
                created_by="t",
            )
        )
        detail = client.get(f"{BASE}/demo")
        versions = client.get(f"{BASE}/demo/versions")
        diff = client.get(f"{BASE}/demo/versions/diff", params={"from": 1})
        assert (
            detail.status_code,
            versions.status_code,
            diff.status_code,
            detail.json()["tools"]["mcp.offline.read"],
            [entry["tool"] for entry in diff.json()["tools"]],
            diff.json()["tools"][0]["available"],
            diff.json()["tools"][0]["restorable"],
        ) == (200, 200, 200, "allow", ["mcp.offline.read"], False, False)


class TestRoleKeySlugRejectsTrailingNewline:
    """``_ROLE_KEY_RE`` uses ``fullmatch``: ``$`` accepts a trailing newline."""

    def test_trailing_newline_is_not_a_safe_role_key(self):
        assert is_safe_role_key("api-audit") is True
        assert is_safe_role_key("api-audit\n") is False
        assert is_safe_role_key("api-audit\r\n") is False

    def test_export_refuses_a_trailing_newline_in_the_key(self, tmp_path):
        with pytest.raises(RoleFileError):
            export_role(
                tmp_path,
                {
                    "key": "api-audit\n",
                    "name": "X",
                    "system_prompt": "p",
                    "tools": {},
                    "skills": [],
                },
            )
