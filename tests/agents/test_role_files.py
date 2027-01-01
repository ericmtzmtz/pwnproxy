"""Roles-as-files round trip and safety tests (task 8.2, design D16).

Covers the file layout (:mod:`pwnproxy.services.agents.role_files`):

- byte-exact round trip of the prompt and each skill (CRLF, no trailing
  newline, ``+++`` inside the text, unicode) and of each skill's position and
  enabled flag;
- path safety: a role folder name that is not a slug is refused, a skill name
  can never escape the role folder or overwrite a sibling (case-colliding
  names included);
- a symlink in the tree is refused;
- the export never writes a file it does not own and never deletes a foreign
  file.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from pwnproxy.services.agents.role_files import (
    RoleFileError,
    export_role,
    is_safe_role_key,
    list_role_dirs,
    parse_role_dir,
    skill_file_name,
)

ROLE = {
    "key": "api-audit",
    "name": "API Audit",
    "description": "Finds API bugs",
    "system_prompt": "Line one\r\nLine two\n```\n+++\n```\nno trailing newline",
    "model": "openrouter/meta/muse#HIGH",
    "llm": {
        "provider": "openai",
        "model": "gpt-x",
        "effort": "low",
        "thinking": "on",
    },
    "enabled": False,
    "tools": {"search_flows": "allow", "get_flow": "ask", "repeater_send": "deny"},
    "skills": [
        {"name": "alpha", "content": "alpha body\r\n+++\nend", "enabled": True, "position": 0},
        {"name": "Alpha", "content": "upper case body", "enabled": False, "position": 2},
        {"name": "with/slash and .. dots", "content": "unicode: ñ 你好", "enabled": True, "position": 1},
    ],
}


def _export(tmp_path: Path, role: dict = ROLE) -> Path:
    directory = tmp_path / "roles"
    export_role(directory, role)
    return directory / role["key"]


class TestRoundTrip:
    def test_prompt_is_byte_exact(self, tmp_path):
        role_dir = _export(tmp_path)
        parsed = parse_role_dir(role_dir)
        assert parsed.system_prompt == ROLE["system_prompt"]

    def test_skills_are_byte_exact_with_their_flags_and_positions(self, tmp_path):
        role_dir = _export(tmp_path)
        parsed = parse_role_dir(role_dir)
        assert [
            (skill["name"], skill["content"], skill["enabled"], skill["position"])
            for skill in parsed.skills
        ] == [
            ("alpha", "alpha body\r\n+++\nend", True, 0),
            ("with/slash and .. dots", "unicode: ñ 你好", True, 1),
            ("Alpha", "upper case body", False, 2),
        ]

    def test_fields_tools_and_llm_round_trip(self, tmp_path):
        role_dir = _export(tmp_path)
        parsed = parse_role_dir(role_dir)
        assert (
            parsed.key,
            parsed.name,
            parsed.description,
            parsed.model,
            parsed.enabled,
            parsed.llm,
            parsed.tools,
        ) == (
            "api-audit",
            "API Audit",
            "Finds API bugs",
            "openrouter/meta/muse#HIGH",
            False,
            {"provider": "openai", "model": "gpt-x", "effort": "low", "thinking": "on"},
            {"search_flows": "allow", "get_flow": "ask", "repeater_send": "deny"},
        )

    def test_skill_names_that_only_differ_by_case_get_different_files(self, tmp_path):
        role_dir = _export(tmp_path)
        skill_files = sorted(p.name for p in (role_dir / "skills").glob("*.md"))
        # Three skills that all collapse to the slug "alpha" (or contain unsafe
        # characters) still get three distinct files.
        assert len(skill_files) == 3 and len(set(skill_files)) == 3


class TestPathSafety:
    @pytest.mark.parametrize(
        "key",
        ["../escape", "a/b", "a\\b", ".hidden", "", "CON", "UPPER", "1starts-digit", "x" * 65],
    )
    def test_unsafe_role_key_is_refused(self, key, tmp_path):
        assert is_safe_role_key(key) is False
        with pytest.raises(RoleFileError):
            export_role(tmp_path, {**ROLE, "key": key})

    def test_skill_file_name_never_escapes_and_never_collides(self):
        names = ["../evil", "a/b", "CON", "con", "NUL", "x" * 200, "", "same", "SAME"]
        files = [skill_file_name(name) for name in names]
        assert len(set(files)) == len(names)
        for name in files:
            assert "/" not in name and "\\" not in name and name.endswith(".md")

    def test_symlink_in_the_tree_is_refused(self, tmp_path):
        role_dir = _export(tmp_path)
        outside = tmp_path / "outside.md"
        outside.write_bytes(b"+++\nname = \"x\"\n+++\nsecret")
        (role_dir / "skills" / "link.md").symlink_to(outside)
        with pytest.raises(RoleFileError):
            parse_role_dir(role_dir)

    def test_folder_name_that_is_not_a_slug_is_refused(self, tmp_path):
        bad = tmp_path / "roles" / "Not A Slug"
        bad.mkdir(parents=True)
        (bad / "role.md").write_text("+++\nname = \"x\"\n+++\nprompt", encoding="utf-8")
        with pytest.raises(RoleFileError):
            parse_role_dir(bad)

    def test_symlinked_role_folder_is_refused_when_listing(self, tmp_path):
        directory = tmp_path / "roles"
        directory.mkdir()
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "role.md").write_text("+++\nname = \"x\"\n+++\nprompt", encoding="utf-8")
        (directory / "linked").symlink_to(outside, target_is_directory=True)
        with pytest.raises(RoleFileError):
            list_role_dirs(directory)


class TestExportWrites:
    def test_export_does_not_delete_a_foreign_file(self, tmp_path):
        role_dir = _export(tmp_path)
        foreign = role_dir / "skills" / "notes.txt"
        foreign.write_text("mine", encoding="utf-8")
        other = role_dir / "README.txt"
        other.write_text("also mine", encoding="utf-8")
        # A second export refreshes the owned files and removes a stale skill
        # file (a .md that is no longer in the role), but never the foreign ones.
        export_role(tmp_path / "roles", ROLE)
        assert foreign.exists() and other.exists()

    def test_export_removes_a_stale_skill_file_it_owned(self, tmp_path):
        role_dir = _export(tmp_path)
        stale = role_dir / "skills" / skill_file_name("old skill")
        stale.write_bytes(b"+++\nname = \"old skill\"\n+++\nstale")
        export_role(tmp_path / "roles", ROLE)
        assert not stale.exists()
