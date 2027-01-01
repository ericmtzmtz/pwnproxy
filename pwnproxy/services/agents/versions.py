"""Role version snapshots: normalized state, diffs and restore decisions (8.1).

Contract: ``openspec/changes/pwnagent-framework-gaps/contracts/role-versions-api.md`` (v2).

A version is an append-only ``agent_versions`` row whose ``snapshot`` column
holds the JSON :meth:`~pwnproxy.services.agents.storage.AgentsStorage._build_snapshot`
writes: the role's fields (``key``, ``name``, ``description``, ``system_prompt``,
``model``, ``llm``, ``enabled``, ``version``, ``updated_at``) plus its ``tools``
mapping and ordered ``skills`` list.

**One normalized state, one rule.**  This module is the only place that
decides what a snapshot's *content* is:

- ``version`` and ``updated_at`` are bookkeeping, never compared.
- A snapshot written before ``llm`` existed (no ``"llm"`` key) reads as the four
  ``null`` -- everything inherits, exactly like a ``NULL`` column does.
- A tool with no row means ``deny``: absent and ``"deny"`` are the same state,
  so a healthy database never looks changed.
- ``enabled`` is part of the state (``state`` quotes the whole role), but
  restoring a version never changes it (contract §2).

Everything the API publishes (``state``, ``identical``, ``restorable``, the diff
entries and what a restore writes) is derived from these two functions, so the
Web, the diff route and the restore route can never disagree.

The snapshot hashing lives here, not in ``storage.py``: the storage layer opens
the database and writes rows, this module says what the content means.
"""

from __future__ import annotations

import difflib
import hashlib
import json
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "DIFFABLE_FIELDS",
    "ChangedTool",
    "FieldDiff",
    "NormalizedState",
    "RestorePlan",
    "SkillDiff",
    "ToolDiff",
    "VersionDiff",
    "diff_states",
    "normalize_state",
    "restore_plan",
    "state_from_snapshot",
    "state_hash",
]

#: Role fields a diff can report, in the order the contract lists them.  The
#: bookkeeping columns (``version``, ``updated_at``, ``key``) are not compared.
DIFFABLE_FIELDS: tuple[str, ...] = (
    "name",
    "description",
    "system_prompt",
    "model",
    "llm",
    "enabled",
)

#: Fields whose change is a line diff (contract §1: ``unified_diff`` only comes
#: for ``system_prompt`` and the skills).
_DIFFABLE_TEXT_FIELDS: frozenset[str] = frozenset({"system_prompt"})

#: The four fields of an ``llm`` object (contract §0).
_LLM_FIELDS: tuple[str, ...] = ("provider", "model", "effort", "thinking")

#: Decision for a tool with no ``agent_tools`` row (opt-in catalog).
_DEFAULT_TOOL_MODE = "deny"

#: ``enabled`` is quoted by ``state`` but never restored, so its diff entry is
#: always ``restorable: false``.
_NEVER_RESTORED_FIELDS: frozenset[str] = frozenset({"enabled"})

#: The sentinel for "this snapshot did not carry a ``tools`` mapping at all",
#: which reads as "no grants" (= every tool deny) like an empty role.
_EMPTY_TOOLS: Mapping[str, str] = {}


@dataclass(frozen=True)
class NormalizedState:
    """One role's content, with bookkeeping dropped (see module docstring).

    Built from a snapshot dict or from the live rows; both paths go through
    :func:`normalize_state` so they compare equal when the content is equal.
    """

    name: str
    description: str
    system_prompt: str
    model: str | None
    llm: dict[str, str | None]
    enabled: bool
    tools: dict[str, str] = field(default_factory=dict)
    skills: tuple[dict[str, Any], ...] = ()

    def as_dict(self) -> dict[str, Any]:
        """The canonical JSON-serializable form (what :func:`state_hash` hashes)."""
        return {
            "name": self.name,
            "description": self.description,
            "system_prompt": self.system_prompt,
            "model": self.model,
            "llm": {name: self.llm.get(name) for name in _LLM_FIELDS},
            "enabled": self.enabled,
            "tools": {tool: self.tools[tool] for tool in sorted(self.tools)},
            "skills": [dict(skill) for skill in self.skills],
        }


def _normalized_llm(raw: Any) -> dict[str, str | None]:
    """The four-field ``llm`` object; absent/non-dict reads as four nulls.

    Contract §1: a snapshot saved before ``llm`` existed (no key) reads with the
    four fields in ``null`` -- same as a ``NULL`` column.
    """
    data = raw if isinstance(raw, Mapping) else {}
    out: dict[str, str | None] = {}
    for name in _LLM_FIELDS:
        value = data.get(name)
        out[name] = value if isinstance(value, str) and value != "" else None
    return out


def _normalized_skills(raw: Any) -> tuple[dict[str, Any], ...]:
    """The ordered skills list, dropping anything that is not a dict.

    A skill is ``{name, content, enabled, position}``; missing values take the
    storage defaults (empty name/content, enabled, position 0) so a hand-edited
    or old snapshot still compares cleanly.
    """
    entries: list[dict[str, Any]] = []
    if not isinstance(raw, list):
        return ()
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        name = item.get("name")
        content = item.get("content")
        enabled = item.get("enabled")
        position = item.get("position")
        entries.append(
            {
                "name": name if isinstance(name, str) else "",
                "content": content if isinstance(content, str) else "",
                "enabled": bool(enabled) if isinstance(enabled, bool) else True,
                "position": position if isinstance(position, int) else 0,
            }
        )
    # Storage orders by position; a tie keeps insertion order, like SQLite does
    # for equal sort keys in practice.  Sorting here makes the comparison depend
    # on content only, never on how the rows happened to come back.
    entries.sort(key=lambda skill: (skill["position"], skill["name"], skill["content"]))
    return tuple(entries)


def _normalized_tools(raw: Any) -> dict[str, str]:
    """``tool -> mode`` with an absent row pinned to ``deny``.

    Contract §1: a tool with no row means ``deny``; not having a row and having
    ``deny`` is not a change.  Dropping the ``deny`` entries makes that true by
    construction -- the dict only holds the tools that are MORE permissive than
    the default.
    """
    tools: dict[str, str] = {}
    if not isinstance(raw, Mapping):
        return tools
    for tool, mode in raw.items():
        if not isinstance(tool, str) or not tool:
            continue
        value = mode if isinstance(mode, str) and mode else _DEFAULT_TOOL_MODE
        if value == _DEFAULT_TOOL_MODE:
            continue
        tools[tool] = value
    return tools


def normalize_state(
    *,
    name: Any = "",
    description: Any = "",
    system_prompt: Any = "",
    model: Any = None,
    llm: Any = None,
    enabled: Any = True,
    tools: Any = None,
    skills: Any = None,
) -> NormalizedState:
    """One :class:`NormalizedState` from either a snapshot dict or live rows.

    Called with a snapshot's values lifted out by key (see
    :func:`state_from_snapshot`) or with the live role's columns and rows (see
    :meth:`pwnproxy.services.agents.storage.AgentsStorage.live_state`).  Both
    end here, so a healthy database compares equal to its last snapshot.
    """
    return NormalizedState(
        name=name if isinstance(name, str) else "",
        description=description if isinstance(description, str) else "",
        system_prompt=system_prompt if isinstance(system_prompt, str) else "",
        model=model if isinstance(model, str) and model != "" else None,
        llm=_normalized_llm(llm),
        enabled=bool(enabled),
        tools=_normalized_tools(tools if tools is not None else _EMPTY_TOOLS),
        skills=_normalized_skills(skills),
    )


def state_from_snapshot(snapshot: Mapping[str, Any]) -> NormalizedState:
    """The :class:`NormalizedState` of one stored ``agent_versions`` snapshot."""
    return normalize_state(
        name=snapshot.get("name", ""),
        description=snapshot.get("description", ""),
        system_prompt=snapshot.get("system_prompt", ""),
        model=snapshot.get("model"),
        llm=snapshot.get("llm"),
        enabled=snapshot.get("enabled", True),
        tools=snapshot.get("tools"),
        skills=snapshot.get("skills"),
    )


def state_hash(state: NormalizedState) -> str:
    """The opaque ``state`` text: sha256 of the canonical JSON of *state*.

    Contract §1: it identifies the role's content (fields, skills, permissions
    and ``enabled``) and is sent back verbatim when restoring.  A prefix (17
    hex characters) keeps the ``state`` compact in a request body; the full
    digest is what gets compared.
    """
    payload = json.dumps(state.as_dict(), sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


# ---------------------------------------------------------------------------
# Diff (contract §1)
# ---------------------------------------------------------------------------


def _unified_diff(before: str, after: str, from_label: str, to_label: str) -> str:
    """``difflib`` unified diff with the version labels the contract shows."""
    lines = list(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=from_label,
            tofile=to_label,
            lineterm="",
        )
    )
    # ``difflib`` emits a trailing newline on every header/hunk line and none on
    # the content lines; the contract shows plain text, so join with "\n".
    return "\n".join(line.rstrip("\n") for line in lines)


@dataclass(frozen=True)
class FieldDiff:
    """One changed role field (contract §1 ``fields[]``)."""

    field: str
    restorable: bool
    before: Any
    after: Any
    unified_diff: str | None = None

    def as_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "field": self.field,
            "restorable": self.restorable,
            "from": self.before,
            "to": self.after,
        }
        if self.unified_diff is not None:
            data["unified_diff"] = self.unified_diff
        return data


@dataclass(frozen=True)
class SkillDiff:
    """One changed skill (contract §1 ``skills[]``)."""

    name: str
    change: str
    restorable: bool
    before: dict[str, Any] | None
    after: dict[str, Any] | None
    unified_diff: str | None = None

    def as_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "name": self.name,
            "change": self.change,
            "restorable": self.restorable,
            "from": self.before,
            "to": self.after,
        }
        if self.unified_diff is not None:
            data["unified_diff"] = self.unified_diff
        return data


@dataclass(frozen=True)
class ToolDiff:
    """One changed tool permission (contract §1 ``tools[]``)."""

    tool: str
    before: str
    after: str
    available: bool
    restorable: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "from": self.before,
            "to": self.after,
            "available": self.available,
            "restorable": self.restorable,
        }


@dataclass(frozen=True)
class VersionDiff:
    """The whole diff between two :class:`NormalizedState` values."""

    identical: bool
    fields: tuple[FieldDiff, ...]
    skills: tuple[SkillDiff, ...]
    tools: tuple[ToolDiff, ...]


def _tool_mode(state: NormalizedState, tool: str) -> str:
    return state.tools.get(tool, _DEFAULT_TOOL_MODE)


def diff_states(
    before: NormalizedState,
    after: NormalizedState,
    *,
    current: NormalizedState | None = None,
    known_tools: Iterable[str] | None = None,
    ceiling: Callable[[str], str] | None = None,
    from_label: str = "from",
    to_label: str = "to",
) -> VersionDiff:
    """Compare *before* to *after* (contract §1), with the ``restorable`` flags.

    ``restorable`` on each entry answers "would restoring *before* change this
    thing right now?": it is computed against *current* (defaults to *after*)
    and never against *after* alone, because the diff may compare two old
    versions while "restore" would land on the live role.

    ``known_tools`` is the real tool registry (``available`` is ``false`` for a
    name it no longer knows).  ``None`` skips that check (a diff with
    ``to=current`` never reaches it anyway); the REST layer always passes it.
    ``ceiling`` (default the external ceiling) decides a grant the ceiling no
    longer allows (``allow`` on ``web_search`` or an untrusted ``mcp.*`` tool):
    it stays ``available: true`` (the registry knows it) and is not
    ``restorable``, the same rule :func:`restore_plan` applies.
    """
    reference = current if current is not None else after
    known = set(known_tools) if known_tools is not None else None
    cap = ceiling

    fields: list[FieldDiff] = []
    for name in DIFFABLE_FIELDS:
        before_value = getattr(before, name)
        after_value = getattr(after, name)
        if before_value == after_value:
            continue
        # Would restoring `before` change this field on the role as it is now?
        restorable = getattr(reference, name) != before_value
        if name in _NEVER_RESTORED_FIELDS:
            restorable = False
        unified = None
        if name in _DIFFABLE_TEXT_FIELDS:
            unified = _unified_diff(
                str(before_value or ""),
                str(after_value or ""),
                f"v{from_label}" if from_label.isdigit() else from_label,
                f"v{to_label}" if to_label.isdigit() else to_label,
            )
        fields.append(
            FieldDiff(
                field=name,
                restorable=restorable,
                before=before_value,
                after=after_value,
                unified_diff=unified,
            )
        )

    skills = _diff_skills(before.skills, after.skills, reference.skills, from_label, to_label)
    tools = _diff_tools(before, after, reference, known, cap)
    return VersionDiff(
        identical=not fields and not skills and not tools,
        fields=tuple(fields),
        skills=tuple(skills),
        tools=tuple(tools),
    )


def _skills_by_name(skills: tuple[dict[str, Any], ...]) -> dict[str, dict[str, Any]]:
    """``name -> skill`` for comparison (a role names each skill once)."""
    return {skill["name"]: skill for skill in skills}


def _skill_public(skill: dict[str, Any] | None) -> dict[str, Any] | None:
    """``{content, enabled, position}`` as the contract publishes a skill."""
    if skill is None:
        return None
    return {
        "content": skill["content"],
        "enabled": skill["enabled"],
        "position": skill["position"],
    }


def _skill_changed(before: dict[str, Any], after: dict[str, Any]) -> bool:
    return (
        before["content"] != after["content"]
        or before["enabled"] != after["enabled"]
        or before["position"] != after["position"]
    )


def _diff_skills(
    before_skills: tuple[dict[str, Any], ...],
    after_skills: tuple[dict[str, Any], ...],
    current_skills: tuple[dict[str, Any], ...],
    from_label: str,
    to_label: str,
) -> list[SkillDiff]:
    before = _skills_by_name(before_skills)
    after = _skills_by_name(after_skills)
    current = _skills_by_name(current_skills)
    entries: list[SkillDiff] = []
    for name in sorted(set(before) | set(after)):
        old, new = before.get(name), after.get(name)
        if old is None and new is not None:
            change = "added"
        elif old is not None and new is None:
            change = "removed"
        elif old is not None and new is not None and _skill_changed(old, new):
            change = "changed"
        else:
            continue
        # Restoring `before` would land `old` (or remove it) on the live role:
        # it changes something when the live role does not already hold that.
        restorable = current.get(name) != old
        unified = _unified_diff(
            old["content"] if old is not None else "",
            new["content"] if new is not None else "",
            f"v{from_label}" if from_label.isdigit() else from_label,
            f"v{to_label}" if to_label.isdigit() else to_label,
        )
        entries.append(
            SkillDiff(
                name=name,
                change=change,
                restorable=restorable,
                before=_skill_public(old),
                after=_skill_public(new),
                unified_diff=unified,
            )
        )
    return entries


def _diff_tools(
    before: NormalizedState,
    after: NormalizedState,
    current: NormalizedState,
    known: set[str] | None,
    ceiling: Callable[[str], str] | None = None,
) -> list[ToolDiff]:
    from pwnproxy.services.agents.role_validation import (
        MODE_RANK,
        external_tool_ceiling,
    )

    cap = ceiling or external_tool_ceiling
    entries: list[ToolDiff] = []
    for tool in sorted(set(before.tools) | set(after.tools)):
        old, new = _tool_mode(before, tool), _tool_mode(after, tool)
        if old == new:
            continue
        available = True if known is None else tool in known
        # Contract §1/§2 over a tool the registry no longer knows: it is
        # reported in the diff (`available: false`) and never restored, so its
        # entry is never restorable -- restoring `before` would silently skip it.
        # A grant the ceiling no longer allows is the same: never restorable,
        # but ``available`` stays true (the registry still knows the tool).
        within_ceiling = MODE_RANK.get(old, 99) <= MODE_RANK.get(cap(tool), 0)
        restorable = available and within_ceiling and _tool_mode(current, tool) != old
        entries.append(
            ToolDiff(
                tool=tool,
                before=old,
                after=new,
                available=available,
                restorable=restorable,
            )
        )
    return entries


# ---------------------------------------------------------------------------
# Restore plan (contract §2)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ChangedTool:
    """One tool permission the restore would change (``tools_changed[]``)."""

    tool: str
    before: str
    after: str

    def as_dict(self) -> dict[str, str]:
        return {"tool": self.tool, "from": self.before, "to": self.after}


@dataclass(frozen=True)
class RestorePlan:
    """What restoring a chosen version would write onto the live role.

    Contract §1 root ``restorable`` and §2 ``nothing_to_restore`` are THIS
    dataclass's answers: ``restorable`` is ``bool(changed)`` and
    ``nothing_to_restore`` is its negation.  The storage applies exactly the
    collections below, so diff and restore can never drift apart.
    """

    target: NormalizedState
    tools_changed: tuple[ChangedTool, ...]
    skipped_tools: tuple[str, ...]
    skills_changed: bool
    fields_changed: bool

    @property
    def restorable(self) -> bool:
        return self.fields_changed or self.skills_changed or bool(self.tools_changed)

    @property
    def nothing_to_restore(self) -> bool:
        return not self.restorable


def restore_plan(
    target: NormalizedState,
    current: NormalizedState,
    *,
    known_tools: Iterable[str],
    ceiling: Callable[[str], str] | None = None,
) -> RestorePlan:
    """Everything restoring *target* would change on *current* (contract §2).

    - ``enabled`` is never restored (contract §2: restoring does not turn an
      off role on), so it cannot decide ``restorable`` nor count as a change.
    - A permission for a tool ``known_tools`` no longer lists is skipped and
      reported in ``skipped_tools``; tools the registry knows and *target* did
      not grant are left at ``deny`` (their absence from ``target.tools``).
    - A grant the ceiling no longer allows (*ceiling*, default
      :func:`~pwnproxy.services.agents.role_validation.external_tool_ceiling`:
      ``allow`` on ``web_search`` or an untrusted ``mcp.*`` tool) is treated the
      same way a grant of a vanished tool is: not restored and reported in
      ``skipped_tools``.  The diff marks it ``restorable: false`` and
      ``available: true`` (the route's ``_validate_restored_version`` refuses it
      422 before the storage runs, so it is never a silent skip).
    - Skills are replaced by the target's (``skills_changed``).

    This is the ONE function both the diff's root ``restorable`` and the
    restore route use (contract §1: "la MISMA función decide ``restorable``,
    ``nothing_to_restore`` y lo que restaurar escribe").
    """
    from pwnproxy.services.agents.role_validation import (
        MODE_RANK,
        external_tool_ceiling,
    )

    known = set(known_tools)
    cap = ceiling or external_tool_ceiling
    tools_changed: list[ChangedTool] = []
    skipped: list[str] = []
    for tool in sorted(set(target.tools) | set(current.tools)):
        wanted = target.tools.get(tool, _DEFAULT_TOOL_MODE)
        held = current.tools.get(tool, _DEFAULT_TOOL_MODE)
        if tool not in known or MODE_RANK.get(wanted, 99) > MODE_RANK.get(cap(tool), 0):
            # Contract §2: a permission of a tool that no longer exists is not
            # restored and is reported.  Only when target actually asked for
            # one (deny is not a grant worth reporting).  A grant above the
            # ceiling (web_search/untrusted MCP ``allow``) is refused the same
            # way here; the route answers 422 before reaching the storage.
            if wanted != _DEFAULT_TOOL_MODE:
                skipped.append(tool)
            continue
        if wanted != held:
            tools_changed.append(ChangedTool(tool=tool, before=held, after=wanted))
    fields_changed = any(
        getattr(target, name) != getattr(current, name)
        for name in ("name", "description", "system_prompt", "model", "llm")
    )
    skills_changed = list(target.skills) != list(current.skills)
    return RestorePlan(
        target=target,
        tools_changed=tuple(tools_changed),
        skipped_tools=tuple(skipped),
        skills_changed=skills_changed,
        fields_changed=fields_changed,
    )
