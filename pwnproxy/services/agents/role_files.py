"""Roles as files: export/import layout and comparison (task 8.2, design D16).

A role directory is one folder per role::

    <dir>/<role-key>/
        role.md          # TOML front matter between +++ markers, then the prompt
        tools.toml       # [tools] tool = "allow" | "ask" | "deny"
        skills/<name>.md # TOML front matter (name, enabled, position), then content

The layout is deliberately plain text: people edit it.  The database remains
the source of truth (D16): an export writes the files, an import validates
them, shows the difference and writes back only what changed.

Rules the module keeps on its own:

- **Byte-exact bodies.** A prompt or a skill content is everything after the
  closing ``+++`` line, bytes untouched (CRLF, no trailing newline, ``+++``
  inside the text, unicode).  The front matter is TOML, so a value with
  quotes/newlines is escaped by the writer, not by hand.
- **Path safety.** A role key is a slug (``[a-z][a-z0-9-]{0,63}``) and a skill
  file name is derived from the skill name with a hash suffix, so no name a
  user can type (``..``, slashes, backslashes, Windows reserved names, names
  differing only by case) can read or write outside ``<dir>`` or overwrite a
  sibling.  Symlinks inside the directory are refused on import.
- **No secrets.** Only the role's own fields, skills and tool modes are
  written: no API keys, no config, nothing from ``config.toml``.
"""

from __future__ import annotations

import hashlib
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__all__ = [
    "ROLE_FILE",
    "SKILLS_DIR",
    "TOOLS_FILE",
    "ParsedRole",
    "RoleFileError",
    "export_role",
    "is_safe_role_key",
    "parse_role_dir",
    "serialize_role",
    "skill_file_name",
]

ROLE_FILE = "role.md"
TOOLS_FILE = "tools.toml"
SKILLS_DIR = "skills"

#: The front matter fence: a line that is exactly three plus signs.
_FENCE = b"+++"

#: Windows reserved device names (case-insensitive) that cannot be a file name.
_WINDOWS_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)

#: A role key is the slug the API accepts (D11).
_ROLE_KEY_RE = re.compile(r"^[a-z][a-z0-9-]{0,63}$")


class RoleFileError(ValueError):
    """A role file (or the directory layout around it) is invalid or unsafe.

    ``path`` is the file involved (when there is one) so the CLI can name it,
    which the spec requires ("el comando falla nombrando el archivo").
    """

    def __init__(self, message: str, *, path: Path | None = None) -> None:
        super().__init__(message)
        self.path = path


def is_safe_role_key(key: str) -> bool:
    """``True`` when *key* is the slug the API accepts (and therefore a safe
    directory name: no separators, no dots, no reserved name, 1-64 chars).

    ``fullmatch`` (not ``match``): ``$`` in a regex also matches before a
    trailing newline, so ``match`` would accept ``"api-audit\\n"`` -- a key the
    API rejects and a folder name that is not a slug.
    """
    if not _ROLE_KEY_RE.fullmatch(key):
        return False
    # Windows refuses these device names as a path component even with no
    # extension; a role key is a directory name so it must not be one.
    return key.split(".")[0].upper() not in _WINDOWS_RESERVED


def skill_file_name(skill_name: str) -> str:
    """A file name for a skill that is safe on every OS and never collides.

    The readable part is the name reduced to ``[a-z0-9-]``; the hash of the
    exact name is appended so two names that reduce to the same slug (``"API
    Audit"`` and ``"api-audit"``) -- and names that differ only by case on a
    case-insensitive filesystem -- get different files.  The real name lives
    in the front matter.
    """
    slug = re.sub(r"[^a-z0-9-]+", "-", skill_name.lower()).strip("-") or "skill"
    slug = slug[:60]
    if slug.upper() in _WINDOWS_RESERVED:
        slug = f"_{slug}"
    digest = hashlib.sha256(skill_name.encode("utf-8")).hexdigest()[:10]
    return f"{slug}-{digest}.md"


def _toml_string(value: str) -> str:
    """A TOML basic string with everything that needs escaping escaped."""
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


def _toml_literal(value: Any) -> str:
    """A TOML scalar: bool, int, None (empty string marker) or str."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if value is None:
        return '""'
    return _toml_string(str(value))


@dataclass(frozen=True)
class ParsedRole:
    """One role directory read from disk, before validation.

    Field values are whatever the files said (not yet validated).  ``path`` is
    the directory, so an error can name the file it came from.
    """

    key: str
    name: str
    description: str
    system_prompt: str
    model: str | None
    llm: dict[str, str | None]
    enabled: bool
    tools: dict[str, str]
    skills: list[dict[str, Any]] = field(default_factory=list)
    path: Path | None = None

    def content(self) -> dict[str, Any]:
        """The dict :func:`pwnproxy.services.agents.role_validation.validate_role_content`
        takes and the diff compares."""
        return {
            "name": self.name,
            "description": self.description,
            "system_prompt": self.system_prompt,
            "model": self.model,
            "llm": self.llm,
            "enabled": self.enabled,
            "tools": self.tools,
            "skills": self.skills,
        }


# ── Writing ──────────────────────────────────────────────────────────────────


def _split_skill_content(skill: dict[str, Any]) -> tuple[str, str]:
    """``(front matter, body)`` of one skill file; body byte-exact."""
    meta = "".join(
        [
            "+++\n",
            f"name = {_toml_string(skill['name'])}\n",
            f"enabled = {_toml_literal(bool(skill.get('enabled', True)))}\n",
            f"position = {_toml_literal(int(skill.get('position', 0)))}\n",
            "+++\n",
        ]
    )
    return meta, str(skill.get("content", ""))


def _serialize_role_md(role: Mapping[str, Any]) -> str:
    """``role.md``: TOML front matter (name/description/model/llm/enabled),
    then the prompt body, byte-exact after the closing fence line."""
    llm = role.get("llm") or {}
    lines = [
        "+++\n",
        f"name = {_toml_string(role.get('name', ''))}\n",
        f"description = {_toml_string(role.get('description', ''))}\n",
        f"model = {_toml_string(role.get('model') or '')}\n",
        f"enabled = {_toml_literal(bool(role.get('enabled', True)))}\n",
        "[llm]\n",
        f"provider = {_toml_string(llm.get('provider') or '')}\n",
        f"model = {_toml_string(llm.get('model') or '')}\n",
        f"effort = {_toml_string(llm.get('effort') or '')}\n",
        f"thinking = {_toml_string(llm.get('thinking') or '')}\n",
        "+++\n",
    ]
    return "".join(lines) + str(role.get("system_prompt", ""))


def _serialize_tools(tools: dict[str, str]) -> str:
    lines = ["# Tool grants: allow | ask | deny. A tool not listed is deny.\n", "[tools]\n"]
    for tool in sorted(tools):
        lines.append(f"{_toml_key(tool)} = {_toml_string(tools[tool])}\n")
    return "".join(lines)


def _toml_key(key: str) -> str:
    """A TOML key: bare when it is simple, quoted otherwise."""
    if re.fullmatch(r"[A-Za-z0-9_-]+", key):
        return key
    return _toml_string(key)


def serialize_role(role: Mapping[str, Any]) -> dict[str, str]:
    """``{relative file name: exact text}`` for one role (no directories).

    ``role`` is the normalized content dict (name, description, system_prompt,
    model, llm, enabled, tools, skills).  The caller writes the files; this
    function only builds their bytes, which is what the round-trip test
    checks.
    """
    files: dict[str, str] = {
        ROLE_FILE: _serialize_role_md(role),
        TOOLS_FILE: _serialize_tools(role.get("tools") or {}),
    }
    skills = role.get("skills") or []
    for skill in skills:
        meta, body = _split_skill_content(skill)
        files[f"{SKILLS_DIR}/{skill_file_name(str(skill['name']))}"] = meta + body
    return files


def export_role(directory: Path, role: Mapping[str, Any]) -> list[Path]:
    """Write one role's directory under *directory*; return the files written.

    Refuses to touch symlinks and never deletes a file it did not write.  The
    role key must be a safe slug (it is a directory name).
    """
    key = str(role.get("key", ""))
    if not is_safe_role_key(key):
        raise RoleFileError(f"unsafe role key {key!r}")
    role_dir = directory / key
    role_dir.mkdir(parents=True, exist_ok=True)
    if role_dir.is_symlink():
        raise RoleFileError(f"refusing to write through a symlink: {role_dir}", path=role_dir)
    skills_dir = role_dir / SKILLS_DIR
    written: list[Path] = []
    files = serialize_role(role)
    for relative, text in files.items():
        target = role_dir / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.is_symlink():
            raise RoleFileError(f"refusing to write through a symlink: {target}", path=target)
        target.write_bytes(text.encode("utf-8"))
        written.append(target)
    # A skill that disappeared must not linger in the folder (it would be
    # imported back); only files this layout owns (`*.md` in skills/) are
    # removed, never anything foreign.
    expected = {(role_dir / relative).name for relative in files if relative.startswith(SKILLS_DIR + "/")}
    if skills_dir.is_dir():
        for child in skills_dir.iterdir():
            if (
                child.is_file()
                and not child.is_symlink()
                and child.suffix == ".md"
                and child.name not in expected
                and not child.name.startswith(".")
            ):
                child.unlink()
    return written


# ── Reading ──────────────────────────────────────────────────────────────────


def _split_front_matter(raw: bytes, path: Path) -> tuple[bytes, bytes]:
    """``(front matter bytes, body bytes)`` of a ``+++``-fenced file.

    The body is everything after the closing fence's newline, byte-exact; it
    is not decoded until the caller needs it (so a CRLF body stays CRLF).
    """
    lines = raw.splitlines(keepends=True)
    if not lines or lines[0].rstrip(b"\r\n") != _FENCE:
        raise RoleFileError(f"{path}: missing '+++' front matter", path=path)
    for index in range(1, len(lines)):
        if lines[index].rstrip(b"\r\n") == _FENCE:
            front = b"".join(lines[1:index])
            body = b"".join(lines[index + 1 :])
            return front, body
    raise RoleFileError(f"{path}: unterminated '+++' front matter", path=path)


def _decode_utf8(data: bytes, path: Path) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RoleFileError(f"{path}: not valid UTF-8", path=path) from exc


def _parse_toml(raw: bytes, path: Path) -> dict[str, Any]:
    try:
        return tomllib.loads(raw.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise RoleFileError(f"{path}: invalid TOML: {exc}", path=path) from exc


def _parse_role_md(path: Path, fallback_key: str) -> dict[str, Any]:
    front, body = _split_front_matter(path.read_bytes(), path)
    data = _parse_toml(front, path)
    llm_raw: dict[str, Any] = data["llm"] if isinstance(data.get("llm"), dict) else {}
    llm = {
        "provider": llm_raw.get("provider") or None,
        "model": llm_raw.get("model") or None,
        "effort": llm_raw.get("effort") or None,
        "thinking": llm_raw.get("thinking") or None,
    }
    return {
        "key": fallback_key,
        "name": data.get("name", ""),
        "description": data.get("description", ""),
        "model": data.get("model") or None,
        "llm": llm,
        "enabled": bool(data.get("enabled", True)),
        "system_prompt": _decode_utf8(body, path),
    }


def _parse_tools_file(path: Path) -> dict[str, str]:
    if not path.is_file():
        return {}
    data = _parse_toml(path.read_bytes(), path)
    tools = data.get("tools")
    if tools is None:
        return {}
    if not isinstance(tools, dict):
        raise RoleFileError(f"{path}: [tools] must be a table", path=path)
    return {str(name): str(mode) for name, mode in tools.items()}


def _parse_skill_file(path: Path) -> dict[str, Any]:
    front, body = _split_front_matter(path.read_bytes(), path)
    data = _parse_toml(front, path)
    return {
        "name": str(data.get("name", "")),
        "content": _decode_utf8(body, path),
        "enabled": bool(data.get("enabled", True)),
        "position": int(data.get("position", 0)),
    }


def _ensure_within(directory: Path, candidate: Path) -> None:
    """Refuse a path that escapes *directory* (or is a symlink)."""
    resolved_root = directory.resolve()
    try:
        candidate.resolve().relative_to(resolved_root)
    except ValueError:
        raise RoleFileError(f"{candidate}: outside {directory}", path=candidate) from None
    if candidate.is_symlink() or any(parent.is_symlink() for parent in candidate.parents):
        raise RoleFileError(f"{candidate}: refusing a symlink", path=candidate)


def parse_role_dir(role_dir: Path) -> ParsedRole:
    """Read one role folder into a :class:`ParsedRole` (not yet validated).

    Raises:
        RoleFileError: a missing/invalid file, an unsafe layout (symlink,
            folder name that is not a role key) -- always naming the path.
    """
    if not role_dir.is_dir() or role_dir.is_symlink():
        raise RoleFileError(f"{role_dir}: not a role directory", path=role_dir)
    key = role_dir.name
    if not is_safe_role_key(key):
        raise RoleFileError(f"{role_dir}: folder name is not a valid role key", path=role_dir)
    role_md = role_dir / ROLE_FILE
    if not role_md.is_file() or role_md.is_symlink():
        raise RoleFileError(f"{role_dir}: missing {ROLE_FILE}", path=role_md)
    _ensure_within(role_dir.parent, role_dir)
    fields = _parse_role_md(role_md, key)
    tools_path = role_dir / TOOLS_FILE
    tools = _parse_tools_file(tools_path) if tools_path.exists() else {}
    if tools_path.exists():
        _ensure_within(role_dir, tools_path)

    skills: list[dict[str, Any]] = []
    skills_dir = role_dir / SKILLS_DIR
    if skills_dir.exists():
        if skills_dir.is_symlink() or not skills_dir.is_dir():
            raise RoleFileError(f"{skills_dir}: must be a directory", path=skills_dir)
        _ensure_within(role_dir, skills_dir)
        for child in sorted(skills_dir.iterdir()):
            if child.suffix != ".md":
                continue
            if child.is_symlink() or not child.is_file():
                raise RoleFileError(f"{child}: refusing a symlink", path=child)
            _ensure_within(skills_dir, child)
            skills.append(_parse_skill_file(child))
    skills.sort(key=lambda skill: (skill["position"], skill["name"]))
    return ParsedRole(
        key=key,
        name=str(fields["name"]),
        description=str(fields["description"]),
        system_prompt=fields["system_prompt"],
        model=fields["model"],
        llm=fields["llm"],
        enabled=fields["enabled"],
        tools=tools,
        skills=skills,
        path=role_dir,
    )


def list_role_dirs(directory: Path) -> list[Path]:
    """The role folders under *directory* (sorted by name), symlinks refused."""
    if not directory.is_dir():
        raise RoleFileError(f"{directory}: not a directory", path=directory)
    dirs: list[Path] = []
    for child in sorted(directory.iterdir()):
        if child.name.startswith("."):
            continue
        if child.is_symlink():
            raise RoleFileError(f"{child}: refusing a symlinked role folder", path=child)
        if child.is_dir():
            dirs.append(child)
    return dirs
