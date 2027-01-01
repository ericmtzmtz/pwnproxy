"""CLI contract for ``pwnproxy agents export|import`` (task 8.2, design D16).

The rules under test, the ones the spec names:

- round trip: exporting and importing untouched reports no difference and
  bumps no version;
- an invalid import (a role naming a tool the registry does not know) fails
  naming the file and changes no role;
- a preview shows the difference before writing, and widened permissions and
  a role turning on are called out;
- with no terminal and no ``--yes`` the command writes nothing and exits
  non-zero; ``--yes`` applies it;
- export refuses a non-empty foreign folder without ``--force`` and never
  deletes a foreign file; never writes API keys or config;
- a role in the database with no folder is untouched and reported.

Every test points ``PWNPROXY_CONFIG_DIR`` at ``tmp_path`` so the real
``~/.pwnproxy`` is never touched.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from typer.testing import CliRunner

from apps.terminal.cli import app as cli_app
from pwnproxy.services.agents.role_files import export_role
from pwnproxy.services.agents.storage import AgentsStorage, default_agents_engine

runner = CliRunner()


def _seed(storage: AgentsStorage, key: str = "api-audit") -> None:
    async def _go() -> None:
        await storage.create_table()
        await storage.create_agent(
            key,
            name="API Audit",
            description="Finds API bugs",
            system_prompt="You audit APIs.",
            tools={"search_flows": "allow"},
            skills=[
                {"name": "alpha", "content": "alpha body", "enabled": True, "position": 0}
            ],
        )

    asyncio.run(_go())


async def _set_disabled(storage: AgentsStorage, key: str) -> None:
    await storage.update_agent(key, enabled=False)


@pytest.fixture
def catalog(tmp_path, monkeypatch):
    """A fresh ``agents.db`` under a temp config dir with one seeded role."""
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path / "config"))
    (tmp_path / "config").mkdir()
    storage = AgentsStorage(default_agents_engine())
    _seed(storage)
    return storage


def _export_dir(tmp_path: Path) -> Path:
    return tmp_path / "roles"


def _run_export(directory: Path, *extra: str):
    return runner.invoke(cli_app, ["agents", "export", str(directory), *extra])


def _run_import(directory: Path, *extra: str):
    return runner.invoke(cli_app, ["agents", "import", str(directory), *extra])


class TestExport:
    def test_export_writes_one_folder_per_role(self, catalog, tmp_path):
        result = _run_export(_export_dir(tmp_path))
        assert result.exit_code == 0, result.output
        role_dir = _export_dir(tmp_path) / "api-audit"
        assert (role_dir / "role.md").is_file()
        assert (role_dir / "tools.toml").is_file()
        assert list((role_dir / "skills").glob("*.md"))

    def test_export_never_writes_config_or_keys(self, catalog, tmp_path):
        (tmp_path / "config" / "config.toml").write_text("[ai]\napi_key='secret'\n", encoding="utf-8")
        result = _run_export(_export_dir(tmp_path))
        assert result.exit_code == 0, result.output
        files = list(_export_dir(tmp_path).rglob("*"))
        assert all("secret" not in p.read_text(encoding="utf-8", errors="ignore") for p in files if p.is_file())

    def test_export_refuses_a_foreign_non_empty_folder_without_force(self, catalog, tmp_path):
        target = _export_dir(tmp_path)
        target.mkdir()
        (target / "foreign.txt").write_text("keep me", encoding="utf-8")
        refused = _run_export(target)
        assert refused.exit_code != 0
        assert (target / "foreign.txt").read_text(encoding="utf-8") == "keep me"
        # --force writes the role folders and still leaves the foreign file.
        forced = _run_export(target, "--force")
        assert forced.exit_code == 0, forced.output
        assert (target / "api-audit" / "role.md").is_file()
        assert (target / "foreign.txt").read_text(encoding="utf-8") == "keep me"


class TestRoundTrip:
    def test_export_then_import_untouched_reports_no_change_and_bumps_nothing(self, catalog, tmp_path):
        assert _run_export(_export_dir(tmp_path)).exit_code == 0
        before = asyncio.run(catalog.get_agent("api-audit"))
        assert before is not None
        versions_before = [v.version for v in asyncio.run(catalog.list_versions("api-audit"))]
        result = _run_import(_export_dir(tmp_path), "--yes")
        assert result.exit_code == 0, result.output
        assert "No changes" in result.output
        after = asyncio.run(catalog.get_agent("api-audit"))
        assert after is not None and after.version == before.version
        assert [v.version for v in asyncio.run(catalog.list_versions("api-audit"))] == versions_before


class TestImportValidation:
    def test_unknown_tool_fails_naming_the_file_and_changes_nothing(self, catalog, tmp_path):
        assert _run_export(_export_dir(tmp_path)).exit_code == 0
        role_dir = _export_dir(tmp_path) / "api-audit"
        (role_dir / "tools.toml").write_text('[tools]\nghost_tool = "allow"\n', encoding="utf-8")
        # A second role that IS valid must not be written either (all or nothing).
        ok_dir = _export_dir(tmp_path) / "new-role"
        export_role(
            _export_dir(tmp_path),
            {
                "key": "new-role",
                "name": "New Role",
                "system_prompt": "Brand new.",
                "tools": {"search_flows": "allow"},
                "skills": [],
                "llm": {"provider": None, "model": None, "effort": None, "thinking": None},
                "enabled": True,
            },
        )
        before = asyncio.run(catalog.get_agent("api-audit"))
        result = _run_import(_export_dir(tmp_path), "--yes")
        assert result.exit_code != 0
        assert "tools.toml" in result.output
        assert "Unknown tool" in result.output
        after = asyncio.run(catalog.get_agent("api-audit"))
        assert after is not None and after.version == before.version
        assert asyncio.run(catalog.get_agent("new-role")) is None
        assert ok_dir.is_dir()


class TestPreviewAndConfirmation:
    def test_non_interactive_without_yes_writes_nothing(self, catalog, tmp_path, monkeypatch):
        assert _run_export(_export_dir(tmp_path)).exit_code == 0
        role_md = _export_dir(tmp_path) / "api-audit" / "role.md"
        role_md.write_text(
            role_md.read_text(encoding="utf-8").replace("You audit APIs.", "You audit APIs v2."),
            encoding="utf-8",
        )
        monkeypatch.setattr("sys.stdin.isatty", lambda: False)
        result = _run_import(_export_dir(tmp_path))
        assert result.exit_code != 0
        assert asyncio.run(catalog.get_agent("api-audit")).version == 1

    def test_yes_applies_and_bumps_and_shows_the_field_difference(self, catalog, tmp_path):
        assert _run_export(_export_dir(tmp_path)).exit_code == 0
        role_md = _export_dir(tmp_path) / "api-audit" / "role.md"
        role_md.write_text(
            role_md.read_text(encoding="utf-8").replace("You audit APIs.", "You audit APIs v2."),
            encoding="utf-8",
        )
        result = _run_import(_export_dir(tmp_path), "--yes")
        assert result.exit_code == 0, result.output
        assert "system_prompt" in result.output
        role = asyncio.run(catalog.get_agent("api-audit"))
        assert role is not None and role.version == 2 and role.system_prompt == "You audit APIs v2."

    def test_widened_permission_is_called_out_with_yes(self, catalog, tmp_path):
        assert _run_export(_export_dir(tmp_path)).exit_code == 0
        tools_toml = _export_dir(tmp_path) / "api-audit" / "tools.toml"
        tools_toml.write_text('[tools]\nsearch_flows = "allow"\nget_flow = "allow"\n', encoding="utf-8")
        result = _run_import(_export_dir(tmp_path), "--yes")
        assert result.exit_code == 0, result.output
        assert "widened permissions" in result.output and "get_flow" in result.output

    def test_a_role_turning_on_is_called_out_and_written(self, catalog, tmp_path):
        # Disable the role in the database, export it (the file says
        # ``enabled = false``), then flip the file back on: importing turns the
        # role back on and the preview says so.
        asyncio.run(_set_disabled(catalog, "api-audit"))
        assert _run_export(_export_dir(tmp_path)).exit_code == 0
        role_md = _export_dir(tmp_path) / "api-audit" / "role.md"
        text = role_md.read_text(encoding="utf-8")
        assert "enabled = false" in text
        role_md.write_text(text.replace("enabled = false", "enabled = true"), encoding="utf-8")
        # An export with an unchanged file reports no change; the flip is the
        # one difference.
        result = _run_import(_export_dir(tmp_path), "--yes")
        assert result.exit_code == 0, result.output
        assert "role turns on" in result.output
        role = asyncio.run(catalog.get_agent("api-audit"))
        assert role is not None and role.enabled is True


class TestUntouchedRole:
    def test_role_in_db_without_a_folder_is_untouched_and_reported(self, catalog, tmp_path):
        # Seed the second role BEFORE exporting so both have a folder, then
        # drop one folder: that role exists only in the database now.
        _seed(catalog, "other-role")
        assert _run_export(_export_dir(tmp_path)).exit_code == 0
        for child in sorted((_export_dir(tmp_path) / "other-role").rglob("*"), reverse=True):
            if child.is_file():
                child.unlink()
        for child in sorted((_export_dir(tmp_path) / "other-role").rglob("*"), reverse=True):
            if child.is_dir():
                child.rmdir()
        (_export_dir(tmp_path) / "other-role").rmdir()
        result = _run_import(_export_dir(tmp_path), "--yes")
        assert result.exit_code == 0, result.output
        assert "other-role" in result.output
        other = asyncio.run(catalog.get_agent("other-role"))
        assert other is not None and other.version == 1
