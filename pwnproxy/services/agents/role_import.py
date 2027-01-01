"""Import roles from files: validate everything, show the difference, apply once (8.2).

Design D16: the database stays the source of truth.  An import reads the role
folders under a directory, validates every role with the SAME rules the API
uses (:func:`~pwnproxy.services.agents.role_validation.validate_role_content`),
and shows what would change before writing.  Rules:

- **All or nothing.** Every role is validated first; one bad file aborts the
  import naming the file, and no role is touched.
- **Only what changed.** A role whose content equals its file is left alone
  (no version bump).  A new role is created (v1 photo).  A changed role takes
  the file's fields, skills and grants and bumps one version.  A role that
  exists in the database but has no folder is untouched and reported.
- **One transaction.** Every write of a confirmed import happens in one
  transaction on the shared storage.
- **The preview says the risky part.** Widened permissions (``deny`` -> ``ask``
  or ``allow``, ``ask`` -> ``allow``) and a role turning on (``enabled``
  false -> true) are listed apart so the person sees what an import would
  allow.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pwnproxy.services.agents.role_files import (
    ROLE_FILE,
    SKILLS_DIR,
    TOOLS_FILE,
    ParsedRole,
    list_role_dirs,
    parse_role_dir,
)
from pwnproxy.services.agents.role_validation import (
    RoleValidationError,
    external_tool_ceiling,
    validate_role_content,
)
from pwnproxy.services.agents.versions import normalize_state, restore_plan

__all__ = [
    "ImportDiff",
    "ImportPlan",
    "RoleChange",
    "build_plan",
    "parse_directory",
]

#: Tool modes ordered from least to most permissive.
_MODE_RANK = {"deny": 0, "ask": 1, "allow": 2}


@dataclass(frozen=True)
class RoleChange:
    """One role's difference between the database and its file folder."""

    key: str
    kind: str  # "new" | "changed"
    path: Path
    fields_changed: tuple[str, ...]
    skills_changed: bool
    tools_changed: tuple[str, ...]
    tool_widened: tuple[str, ...]
    enabled_now_on: bool
    content: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "kind": self.kind,
            "path": str(self.path),
            "fields": list(self.fields_changed),
            "skills_changed": self.skills_changed,
            "tools_changed": list(self.tools_changed),
            "tool_widened": list(self.tool_widened),
            "enabled_now_on": self.enabled_now_on,
        }


@dataclass(frozen=True)
class ImportDiff:
    """The whole preview of an import."""

    changes: tuple[RoleChange, ...]
    unchanged: tuple[str, ...]
    untouched: tuple[str, ...]
    directory: Path

    @property
    def empty(self) -> bool:
        return not self.changes


@dataclass(frozen=True)
class ImportPlan:
    """A parsed and validated import: what would change and the content to write."""

    diff: ImportDiff
    contents: dict[str, dict[str, Any]]


def parse_directory(
    directory: Path, *, known_tools: Iterable[str]
) -> list[ParsedRole]:
    """Parse and validate every role folder under *directory*.

    Raises:
        RoleFileError: a malformed or unsafe file/layout (names the file).
        RoleValidationError: a role fails the API validation (names the file).
    """
    parsed: list[ParsedRole] = []
    known = set(known_tools)
    for role_dir in list_role_dirs(directory):
        role = parse_role_dir(role_dir)
        try:
            validate_role_content(
                role.content(), known_tools=known, ceiling=external_tool_ceiling
            )
        except RoleValidationError as exc:
            culprit = _validation_culprit(role_dir, exc)
            message = exc.detail.get("message") if isinstance(exc.detail, dict) else exc.detail
            raise RoleValidationError(
                {"reason": getattr(exc, "reason", "invalid_value"), "message": f"{culprit}: {message}"}
            ) from None
        parsed.append(role)
    return parsed


def _validation_culprit(role_dir: Path, exc: RoleValidationError) -> Path:
    """The file a validation rejection is about (the spec asks to name it).

    Tools failures are about ``tools.toml``; a skill content failure names the
    first skill file (the message does not carry the skill); anything else is
    the role itself (``role.md``).
    """
    detail = exc.detail if isinstance(exc.detail, dict) else {"message": str(exc.detail)}
    message = str(detail.get("message", ""))
    field = str(detail.get("field", ""))
    if (
        field in ("tools", "tool")
        or "Unknown tool" in message
        or "tool mode" in message
        or "allow needs a trusted server" in message
    ):
        return role_dir / TOOLS_FILE
    if field == "skills" or message.startswith("content exceeds"):
        skills_dir = role_dir / SKILLS_DIR
        if skills_dir.is_dir():
            skill_files = sorted(skills_dir.glob("*.md"))
            if skill_files:
                return skill_files[0]
    return role_dir / ROLE_FILE


def _mode_widened(before: str, after: str) -> bool:
    return _MODE_RANK.get(after, 0) > _MODE_RANK.get(before, 0)


def build_plan(
    directory: Path,
    file_roles: list[ParsedRole],
    db_roles: dict[str, dict[str, Any]],
    *,
    known_tools: Iterable[str],
) -> ImportPlan:
    """Compare the parsed file roles against the database roles.

    *db_roles* maps key -> normalized content dict (``name`` .. ``tools`` /
    ``skills``, and ``enabled``).  See the module docstring for the rules.
    """
    known = set(known_tools)
    changes: list[RoleChange] = []
    unchanged: list[str] = []
    contents: dict[str, dict[str, Any]] = {}
    seen: set[str] = set()
    for role in file_roles:
        seen.add(role.key)
        content = validate_role_content(
            role.content(), known_tools=known, ceiling=external_tool_ceiling
        )
        contents[role.key] = content
        existing = db_roles.get(role.key)
        if existing is None:
            changes.append(
                RoleChange(
                    key=role.key,
                    kind="new",
                    path=role.path or directory,
                    fields_changed=("name", "description", "system_prompt", "model", "llm", "enabled"),
                    skills_changed=bool(content["skills"]),
                    tools_changed=tuple(sorted(content["tools"])),
                    tool_widened=tuple(
                        tool for tool, mode in sorted(content["tools"].items()) if mode != "deny"
                    ),
                    enabled_now_on=bool(content["enabled"]),
                    content=content,
                )
            )
            continue
        target_state = normalize_state(
            name=content["name"],
            description=content["description"],
            system_prompt=content["system_prompt"],
            model=content["model"],
            llm=content["llm"],
            enabled=content["enabled"],
            tools=content["tools"],
            skills=content["skills"],
        )
        current_state = normalize_state(
            name=existing.get("name", ""),
            description=existing.get("description", ""),
            system_prompt=existing.get("system_prompt", ""),
            model=existing.get("model"),
            llm=existing.get("llm"),
            enabled=existing.get("enabled", True),
            tools=existing.get("tools"),
            skills=existing.get("skills"),
        )
        # `restore_plan` ignores `enabled` but this comparison must care: a file
        # turning a role off/on IS a change of the role to write.
        plan = restore_plan(
            target_state, current_state, known_tools=known, ceiling=external_tool_ceiling
        )
        fields_changed = tuple(
            name
            for name in ("name", "description", "system_prompt", "model", "llm")
            if getattr(target_state, name) != getattr(current_state, name)
        )
        enabled_changed = target_state.enabled != current_state.enabled
        skills_changed = list(target_state.skills) != list(current_state.skills)
        tools_changed = tuple(sorted(change.tool for change in plan.tools_changed))
        if not (fields_changed or enabled_changed or skills_changed or tools_changed):
            unchanged.append(role.key)
            continue
        changes.append(
            RoleChange(
                key=role.key,
                kind="changed",
                path=role.path or directory,
                fields_changed=fields_changed + (("enabled",) if enabled_changed else ()),
                skills_changed=skills_changed,
                tools_changed=tools_changed,
                tool_widened=tuple(
                    change.tool
                    for change in plan.tools_changed
                    if _mode_widened(change.before, change.after)
                ),
                enabled_now_on=enabled_changed and target_state.enabled,
                content=content,
            )
        )
    untouched = tuple(sorted(key for key in db_roles if key not in seen))
    diff = ImportDiff(
        changes=tuple(changes),
        unchanged=tuple(sorted(unchanged)),
        untouched=untouched,
        directory=directory,
    )
    return ImportPlan(diff=diff, contents=contents)
