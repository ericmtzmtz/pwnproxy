"""Human-readable catalog of the PwnAgent tool registry.

The specialist loop (`tools.py`) describes every tool to the *model*: terse
technical English plus a JSON schema. That text is not what a person configuring
a role needs. This module is the single source of the catalog the API publishes
at ``GET /api/v1/pwnagent/tools`` (contract
``openspec/changes/pwnagent-framework-gaps/contracts/tools-catalog-api.md``):
one label and one description per tool, its group and its effect, and the mode
and effect vocabularies the Web UI renders.

It never changes what the model receives: `tools.py` keeps its own descriptions
and schemas untouched.

The catalog only publishes tools that exist in the real registry: an entry whose
tool is missing is a bug (a text for a tool that does not exist), so building the
catalog raises instead of hiding it.

Nothing here reaches the target, reads storage or touches the network.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from pwnproxy.services.agents.storage import DEFAULT_TOOL_MODE

#: Modes of a tool grant, in presentation order. `id` is the `ToolMode` value.
MODES: tuple[dict[str, str], ...] = (
    {"id": "deny", "label": "Off", "description": "The role cannot use this tool."},
    {"id": "ask", "label": "Ask first", "description": "Each use waits for a person's approval."},
    {
        "id": "allow",
        "label": "Allowed",
        "description": (
            "The role can use it without asking, inside the session scope, "
            "unless a policy restricts it."
        ),
    },
)

#: Effects of a tool, in presentation order.
EFFECTS: tuple[dict[str, str], ...] = (
    {"id": "read", "label": "Reads data", "description": "Only reads data stored in pwnproxy."},
    {
        "id": "write",
        "label": "Saves data",
        "description": "Saves or changes data in pwnproxy. Sends nothing to the target.",
    },
    {
        "id": "request",
        "label": "Contacts the target",
        "description": "Can send traffic to the target.",
    },
)

#: Groups of tools, in presentation order. A group with no tool is not published.
GROUPS: tuple[dict[str, str], ...] = (
    {"id": "traffic", "label": "Captured traffic"},
    {"id": "map", "label": "Application map"},
    {"id": "scans", "label": "Scans and plugins"},
    {"id": "send", "label": "Send requests"},
    {"id": "findings", "label": "Findings and candidates"},
    {"id": "memory", "label": "Lessons"},
    {"id": "report", "label": "Reports"},
    {"id": "data", "label": "Data tools"},
    {"id": "context", "label": "Scope and people"},
    {"id": "control", "label": "Task control"},
)

#: Tools the loop controls itself: shown, but never a role permission.
NON_CONFIGURABLE: frozenset[str] = frozenset({"finish_task", "finish_review"})

#: Effect of one tool, keyed by registry name. Order is the presentation order.
#: Only tools that exist in the registry on this base are listed.
TOOL_TEXTS: dict[str, dict[str, str]] = {
    # traffic — Captured traffic
    "search_flows": {
        "label": "Search captured requests",
        "description": "Finds captured requests by host, path, method or status.",
        "group": "traffic",
        "effect": "read",
    },
    "get_flow": {
        "label": "Read a captured request",
        "description": "Shows one captured request and its response.",
        "group": "traffic",
        "effect": "read",
    },
    # map — Application map
    "get_app_map": {
        "label": "Read the application map",
        "description": "Shows what the Cartographer learned: endpoints, fields and hidden routes.",
        "group": "map",
        "effect": "read",
    },
    "get_app_tree": {
        "label": "Browse hosts and paths",
        "description": "Explores the application's hosts and paths level by level.",
        "group": "map",
        "effect": "read",
    },
    "list_discards": {
        "label": "List hidden branches",
        "description": "Shows which parts of the map were discarded and why.",
        "group": "map",
        "effect": "read",
    },
    "propose_discard": {
        "label": "Suggest hiding a branch",
        "description": "Suggests hiding part of the map. Nothing is hidden until a person confirms.",
        "group": "map",
        "effect": "write",
    },
    "run_cartographer": {
        "label": "Update the application map",
        "description": "Runs the Cartographer. It can download the application's JavaScript files.",
        "group": "map",
        "effect": "request",
    },
    # scans — Scans and plugins
    "trigger_scan": {
        "label": "Run a security scan",
        "description": "Tests a URL for vulnerabilities by sending many requests.",
        "group": "scans",
        "effect": "request",
    },
    "get_scan_results": {
        "label": "Read scan results",
        "description": "Shows the status, findings and coverage of a scan.",
        "group": "scans",
        "effect": "read",
    },
    "get_task": {
        "label": "Check a background job",
        "description": "Shows the progress of a scan, map update or plugin action.",
        "group": "scans",
        "effect": "read",
    },
    "plugin_action": {
        "label": "Run a plugin action",
        "description": "Runs an action offered by an installed plugin. Many of them send traffic.",
        "group": "scans",
        "effect": "request",
    },
    "plugin_collection_list": {
        "label": "Read plugin data",
        "description": "Shows data saved by a plugin, such as its test identities.",
        "group": "scans",
        "effect": "read",
    },
    # send — Send requests
    "replay_flow": {
        "label": "Repeat a captured request",
        "description": (
            "Sends a captured request again, with changes if needed, reusing its saved login."
        ),
        "group": "send",
        "effect": "request",
    },
    "repeater_send": {
        "label": "Send a custom request",
        "description": "Writes and sends a new request to the target.",
        "group": "send",
        "effect": "request",
    },
    "request_canary": {
        "label": "Create a callback address",
        "description": "Creates a one-time address that reveals whether the target contacts us.",
        "group": "send",
        "effect": "write",
    },
    # findings — Findings and candidates
    "list_findings": {
        "label": "List findings",
        "description": "Shows the findings already saved.",
        "group": "findings",
        "effect": "read",
    },
    "add_finding": {
        "label": "Save a finding",
        "description": "Adds a new finding to the session.",
        "group": "findings",
        "effect": "write",
    },
    "set_finding_cvss": {
        "label": "Rate a finding",
        "description": "Saves the CVSS severity score of a finding.",
        "group": "findings",
        "effect": "write",
    },
    "propose_chain_candidate": {
        "label": "Suggest a possible vulnerability",
        "description": "Saves a suspicion that combines several clues, to be checked later.",
        "group": "findings",
        "effect": "write",
    },
    "update_chain_candidate": {
        "label": "Update a possible vulnerability",
        "description": "Changes the status of a suspicion.",
        "group": "findings",
        "effect": "write",
    },
    "triage_candidate": {
        "label": "Judge a possible vulnerability",
        "description": "Records whether a suspicion is worth reporting.",
        "group": "findings",
        "effect": "write",
    },
    # memory — Lessons
    "recall_lessons": {
        "label": "Recall lessons",
        "description": "Searches lessons a person approved in earlier work.",
        "group": "memory",
        "effect": "read",
    },
    "propose_lesson": {
        "label": "Suggest a lesson",
        "description": "Suggests something worth remembering. A person must approve it.",
        "group": "memory",
        "effect": "write",
    },
    # report - Saved reports
    "save_report": {
        "label": "Save a report",
        "description": "Saves the Markdown report of a finding so a person can read it later.",
        "group": "report",
        "effect": "write",
    },
    # data — Local transforms and comparison
    "transform_data": {
        "label": "Transform data locally",
        "description": "Decodes, hashes or extracts from data you already have, without sending anything.",
        "group": "data",
        "effect": "read",
    },
    "compare_flows": {
        "label": "Compare two requests",
        "description": "Shows how two captured requests differ, with credentials hidden.",
        "group": "data",
        "effect": "read",
    },
    # context — Scope and people
    "get_scope": {
        "label": "Read the scope",
        "description": "Shows which hosts may be tested.",
        "group": "context",
        "effect": "read",
    },
    "ask_human": {
        "label": "Ask a person",
        "description": "Asks you a question and waits for the answer.",
        "group": "context",
        "effect": "write",
    },
    # control — Task control
    "finish_task": {
        "label": "Finish the task",
        "description": "Closes the task with its result.",
        "group": "control",
        "effect": "write",
    },
    "finish_review": {
        "label": "Finish the review",
        "description": "Closes a review with its verdict.",
        "group": "control",
        "effect": "write",
    },
    "propose_task": {
        "label": "Suggest a task for another role",
        "description": "Leaves a lead on the shared board for another role; a person or the orchestrator decides.",
        "group": "control",
        "effect": "write",
    },
}

#: Every :data:`TOOL_TEXTS` entry with its text, complete. Kept beside the map
#: above so a missing or empty label/description is caught by the tests.
_REQUIRED_TEXT_KEYS: tuple[str, ...] = ("label", "description")


@dataclass(frozen=True)
class CatalogTool:
    """One published tool: its registry name and its human texts."""

    name: str
    label: str
    description: str
    group: str
    effect: str
    configurable: bool

    def as_dict(self) -> dict[str, Any]:
        """The wire shape of the contract (`tools[]` entry)."""
        return {
            "name": self.name,
            "label": self.label,
            "description": self.description,
            "group": self.group,
            "effect": self.effect,
            "configurable": self.configurable,
        }


@dataclass(frozen=True)
class ToolCatalog:
    """The whole `GET /api/v1/pwnagent/tools` answer, in presentation order."""

    tools: tuple[CatalogTool, ...]

    def as_dict(self) -> dict[str, Any]:
        """The wire shape of the contract (section 1)."""
        published_groups = {tool.group for tool in self.tools}
        return {
            "default_mode": DEFAULT_TOOL_MODE,
            "modes": [dict(mode) for mode in MODES],
            "effects": [dict(effect) for effect in EFFECTS],
            "groups": [dict(group) for group in GROUPS if group["id"] in published_groups],
            "tools": [tool.as_dict() for tool in self.tools],
        }


def _empty_text_problem(name: str, entry: Mapping[str, str]) -> str | None:
    """Describe the first missing or blank required text of *entry*, if any."""
    for key in _REQUIRED_TEXT_KEYS:
        value = entry.get(key)
        if not isinstance(value, str) or not value.strip():
            return f"tool {name!r} has no {key}"
    return None


def build_tool_catalog(registry: Mapping[str, Any]) -> ToolCatalog:
    """Build the published catalog from the real tool registry.

    Args:
        registry: ``{name: ToolDefinition}`` as :func:`tools.build_tool_registry`
            returns it.

    Returns:
        The catalog with one :class:`CatalogTool` per registry tool, ordered as
        :data:`TOOL_TEXTS` (the presentation order of the contract).

    Raises:
        ValueError: A registry tool has no catalog text (it would be published
            with no label), a catalog entry names a tool not in *registry*
            (a text for a tool that does not exist), or a ``request``-class
            tool declares an effect other than ``request``.
    """
    unknown = [name for name in TOOL_TEXTS if name not in registry]
    if unknown:
        raise ValueError(f"catalog texts for unknown tools: {sorted(unknown)}")
    missing = [name for name in registry if name not in TOOL_TEXTS]
    if missing:
        raise ValueError(f"registry tools with no catalog text: {sorted(missing)}")

    tools: list[CatalogTool] = []
    for name, entry in TOOL_TEXTS.items():
        problem = _empty_text_problem(name, entry)
        if problem is not None:
            raise ValueError(problem)
        definition = registry[name]
        effect = entry["effect"]
        if definition.tool_class == "request" and effect != "request":
            raise ValueError(
                f"request tool {name!r} must declare effect 'request', not {effect!r}"
            )
        tools.append(
            CatalogTool(
                name=name,
                label=entry["label"],
                description=entry["description"],
                group=entry["group"],
                effect=effect,
                configurable=name not in NON_CONFIGURABLE,
            )
        )
    return ToolCatalog(tools=tuple(tools))


__all__ = [
    "EFFECTS",
    "GROUPS",
    "MODES",
    "NON_CONFIGURABLE",
    "TOOL_TEXTS",
    "CatalogTool",
    "ToolCatalog",
    "build_tool_catalog",
]
