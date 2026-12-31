"""``[pwnagent.web_search]`` and ``[pwnagent.mcp_servers.<name>]`` (D12/D13).

The ONE surface that declares external tools. **There is no REST route that
creates or edits a server**: a ``command`` writable through the API would be
code execution (D12). Everything here is read-only from ``config.toml``,
re-read on every call like ``[pwnagent]`` itself, and a bad key falls back to
its default with one ERROR naming the key (never a server value).

Shapes::

    [pwnagent]
    max_external_calls_per_task = 10       # shared by web_search and MCP (D12/D13)

    [pwnagent.web_search]
    provider = "searxng"                   # "searxng" | "brave" | "" (unconfigured)
    base_url = "https://searx.example.test"
    api_key_env = "BRAVE_API_KEY"          # variable NAME, never the key itself

    [pwnagent.mcp_servers.files]
    command = "npx"
    args = ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]
    env = ["HOME"]                         # variables the child may inherit
    cwd = "/tmp"
    trusted = false                        # allow needs true; otherwise max ask
    timeout_s = 20.0

An ``env`` entry is a variable NAME that is copied from *this* process's
environment into the child's; no other variable is inherited (the child gets a
minimal fixed environment: PATH, SystemRoot and the declared names — see
``mcp_client.child_environment``). Declaring an env entry that is not set in
the parent simply passes nothing for it.
"""

from __future__ import annotations

import logging
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pwnproxy.shared.config_dir import CONFIG_FILE_NAME
from pwnproxy.shared.config_dir import config_dir as shared_config_dir

logger = logging.getLogger(__name__)

#: Default external-call ceiling per task (shared by web_search and MCP).
DEFAULT_MAX_EXTERNAL_CALLS_PER_TASK = 10

#: Providers ``web_search`` understands.
WEB_SEARCH_PROVIDERS = ("searxng", "brave")

#: A server name in ``[pwnagent.mcp_servers.<name>]``: a simple slug.
_SERVER_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")

#: Default per-call timeout of an MCP request (seconds).
DEFAULT_MCP_TIMEOUT_S = 20.0


@dataclass(frozen=True)
class WebSearchConfig:
    """The ``[pwnagent.web_search]`` table, validated key by key.

    ``provider == ""`` means unconfigured: the registry does not offer the
    tool at all (spec: "sin proveedor configurado NO SHALL ofrecerse").
    """

    provider: str = ""
    base_url: str = ""
    api_key_env: str = ""

    @property
    def configured(self) -> bool:
        """Whether a provider and its needed address are set."""
        if self.provider == "searxng":
            return bool(self.base_url.strip())
        return self.provider == "brave"


@dataclass(frozen=True)
class McpServerConfig:
    """One ``[pwnagent.mcp_servers.<name>]`` table.

    Attributes:
        name: The table's key (the ``<servidor>`` of ``mcp.<servidor>.<tool>``).
        command: Executable to spawn; empty means the table is unusable.
        args: Its arguments.
        env: Variable NAMES to copy from the parent environment (only these).
        cwd: Working directory, or ``None``.
        trusted: The operator's explicit trust; ``allow`` needs it (D12).
        timeout_s: Per-call timeout; a hung server never blocks the turn.
    """

    name: str
    command: str = ""
    args: tuple[str, ...] = ()
    env: tuple[str, ...] = ()
    cwd: str | None = None
    trusted: bool = False
    timeout_s: float = DEFAULT_MCP_TIMEOUT_S

    @property
    def usable(self) -> bool:
        """A server with a command and a valid name can be spawned."""
        return bool(self.command.strip()) and bool(_SERVER_NAME_RE.fullmatch(self.name))


@dataclass(frozen=True)
class ExternalConfig:
    """Everything the external-tool surface reads from ``[pwnagent]``."""

    max_external_calls_per_task: int = DEFAULT_MAX_EXTERNAL_CALLS_PER_TASK
    web_search: WebSearchConfig = field(default_factory=WebSearchConfig)
    mcp_servers: Mapping[str, McpServerConfig] = field(default_factory=dict)


def _section(config_dir: Path) -> dict[str, Any]:
    """The raw ``[pwnagent]`` table, or ``{}`` when there is nothing usable."""
    config_path = config_dir / CONFIG_FILE_NAME
    if not config_path.exists():
        return {}
    try:
        data = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        logger.error(
            "could not read [pwnagent] external configuration from %s (%s); using defaults",
            config_path,
            exc,
        )
        return {}
    section = data.get("pwnagent", {})
    return section if isinstance(section, dict) else {}


def _invalid(key: str) -> None:
    # The value is deliberately not printed: a server table carries a command
    # and possibly env names, and an error line is the one place it must not.
    logger.error("invalid [pwnagent] %s value; using default", key)


def _positive_int(raw: Any, default: int) -> int:
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 1:
        _invalid("max_external_calls_per_task")
        return default
    return raw


def _str(raw: Any, default: str, key: str) -> str:
    if raw is None:
        return default
    if not isinstance(raw, str):
        _invalid(key)
        return default
    return raw


def _bool(raw: Any, default: bool, key: str) -> bool:
    if raw is None:
        return default
    if not isinstance(raw, bool):
        _invalid(key)
        return default
    return raw


def _float_positive(raw: Any, default: float, key: str) -> float:
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, int | float) or raw <= 0:
        _invalid(key)
        return default
    return float(raw)


def _str_list(raw: Any, key: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        _invalid(key)
        return ()
    return tuple(raw)


def load_web_search_config(section: Mapping[str, Any]) -> WebSearchConfig:
    """Parse ``[pwnagent.web_search]``; an unknown provider is unconfigured."""
    raw = section.get("web_search")
    if raw is None:
        return WebSearchConfig()
    if not isinstance(raw, dict):
        _invalid("web_search")
        return WebSearchConfig()
    provider = _str(raw.get("provider"), "", "web_search.provider").strip().lower()
    if provider and provider not in WEB_SEARCH_PROVIDERS:
        _invalid("web_search.provider")
        provider = ""
    return WebSearchConfig(
        provider=provider,
        base_url=_str(raw.get("base_url"), "", "web_search.base_url"),
        api_key_env=_str(raw.get("api_key_env"), "", "web_search.api_key_env"),
    )


def load_mcp_servers(section: Mapping[str, Any]) -> dict[str, McpServerConfig]:
    """Parse every ``[pwnagent.mcp_servers.<name>]`` table.

    A table whose name is not a slug, or that is not a table, is skipped with
    one error; its entries are never merged into a sibling.
    """
    raw = section.get("mcp_servers")
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        _invalid("mcp_servers")
        return {}
    servers: dict[str, McpServerConfig] = {}
    for name, table in raw.items():
        if not isinstance(table, dict) or not _SERVER_NAME_RE.fullmatch(name):
            _invalid("mcp_servers.<name>")
            continue
        servers[name] = McpServerConfig(
            name=name,
            command=_str(table.get("command"), "", f"mcp_servers.{name}.command").strip(),
            args=_str_list(table.get("args"), f"mcp_servers.{name}.args"),
            env=_str_list(table.get("env"), f"mcp_servers.{name}.env"),
            cwd=_str(table.get("cwd"), "", f"mcp_servers.{name}.cwd") or None,
            trusted=_bool(table.get("trusted"), False, f"mcp_servers.{name}.trusted"),
            timeout_s=_float_positive(
                table.get("timeout_s"), DEFAULT_MCP_TIMEOUT_S, f"mcp_servers.{name}.timeout_s"
            ),
        )
    return servers


def load_external_config(config_dir: Path | None = None) -> ExternalConfig:
    """Load the external-tool surface from ``config.toml``.

    Args:
        config_dir: Folder holding ``config.toml``. ``None`` resolves the
            shared configuration directory (honouring ``PWNPROXY_CONFIG_DIR``).

    Returns:
        The validated external configuration; a missing file or section is
        the pure default (nothing configured, nothing offered).
    """
    section = _section(config_dir or shared_config_dir())
    return ExternalConfig(
        max_external_calls_per_task=_positive_int(
            section.get("max_external_calls_per_task"), DEFAULT_MAX_EXTERNAL_CALLS_PER_TASK
        ),
        web_search=load_web_search_config(section),
        mcp_servers=load_mcp_servers(section),
    )


__all__ = [
    "DEFAULT_MAX_EXTERNAL_CALLS_PER_TASK",
    "DEFAULT_MCP_TIMEOUT_S",
    "WEB_SEARCH_PROVIDERS",
    "ExternalConfig",
    "McpServerConfig",
    "WebSearchConfig",
    "load_external_config",
    "load_mcp_servers",
    "load_web_search_config",
]
