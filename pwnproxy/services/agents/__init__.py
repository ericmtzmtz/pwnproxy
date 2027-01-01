"""Native agent-role catalog: ``agents.db`` storage, seeding and model resolution."""

from pwnproxy.services.agents.resolution import ResolvedRoleLLM, resolve_role_llm
from pwnproxy.services.agents.seeds import (
    DEFAULT_AGENTS,
    LOCAL_TOOLS,
    REQUEST_TOOLS,
    SEED_KEYS,
    AgentSeed,
    seed_default_agents,
)
from pwnproxy.services.agents.storage import (
    DEFAULT_TOOL_MODE,
    AgentNotFoundError,
    AgentORM,
    AgentRecord,
    AgentSkillORM,
    AgentSkillRecord,
    AgentsStorage,
    AgentToolORM,
    AgentVersionORM,
    AgentVersionRecord,
    ToolMode,
    default_agents_engine,
)

__all__ = [
    "DEFAULT_AGENTS",
    "DEFAULT_TOOL_MODE",
    "LOCAL_TOOLS",
    "REQUEST_TOOLS",
    "SEED_KEYS",
    "AgentNotFoundError",
    "AgentORM",
    "AgentRecord",
    "AgentSeed",
    "AgentSkillORM",
    "AgentSkillRecord",
    "AgentToolORM",
    "AgentVersionORM",
    "AgentVersionRecord",
    "AgentsStorage",
    "ResolvedRoleLLM",
    "ToolMode",
    "default_agents_engine",
    "resolve_role_llm",
    "seed_default_agents",
]
