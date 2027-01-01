"""SQLite persistence for the native agent-role catalog (``agents.db``).

Global, not per-session: like :mod:`pwnproxy.ai.llm.usage`, the database lives
at ``config_dir() / "agents.db"`` (see :func:`default_agents_engine`) — the
roles pwnagent offers are account-wide and reused across engagements, not tied
to any one hunting session.

Four tables (``openspec/changes/pwnagent/design.md`` D11):

- ``agents``         — one row per role: key, display name, description,
  system prompt, an optional pinned model (``NULL`` means "use the ``[ai]``
  config default"), an enabled flag and a version counter.
- ``agent_skills``   — ordered, optionally-disabled skill snippets attached to
  a role. Best effort: a role can have zero.
- ``agent_tools``    — per-role tool allowlist: ``(agent_key, tool) -> mode``
  with ``mode in {"allow", "ask", "deny"}``. A tool with no row for a role is
  ``deny`` (see :func:`AgentsStorage.get_tool_mode`): the catalog is opt-in,
  never opt-out.
- ``agent_versions`` — append-only snapshot history, one row per version bump
  (:meth:`AgentsStorage.bump_version`).

``agent_tools.tool`` is a free-form string at THIS layer (the storage
cannot know which tools exist); the REST save path
(``PUT /api/v1/agents/{key}/tools``, D6/D13) validates every name against
the real registry in ``pwnproxy/services/pwnagent/tools.py`` before it
ever reaches :meth:`AgentsStorage.set_tool`.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from sqlalchemy import Boolean, Integer, String, Text, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from pwnproxy.shared.config_dir import config_dir

logger = logging.getLogger(__name__)

#: Sentinel for "argument not passed" where ``None`` is a real value
#: (:meth:`AgentsStorage.update_agent`'s ``model``: clear it vs leave it).
#: The REST layer forwards this exact object when a PUT body omits
#: ``model`` -- identity is the contract, so there is precisely one.
UNSET: Any = object()
_UNSET: Any = UNSET

#: Decision for one role's use of one tool. Enforced in Python at the one
#: write path (:meth:`AgentsStorage.set_tool`); there is no SQL-level
#: constraint, matching the rest of this codebase's SQLite tables.
ToolMode = Literal["allow", "ask", "deny"]

#: Valid values of :data:`ToolMode`, for the runtime guard in :meth:`AgentsStorage.set_tool`.
VALID_TOOL_MODES: frozenset[str] = frozenset({"allow", "ask", "deny"})

#: Decision for a tool with no row in ``agent_tools`` — the catalog is
#: opt-in: a role can use a tool only once someone explicitly grants it.
DEFAULT_TOOL_MODE: ToolMode = "deny"


def _check_grant_mode(tool: str, mode: str) -> None:
    """Refuse an invalid mode or a grant above the external ceiling (D12/D13).

    ``create_agent`` and ``apply_import`` (role creation with ``tools``, the
    role import write) pass every grant here: the SAME rule ``PUT /{key}/tools``
    applies, so an ``allow`` on ``web_search`` or on an untrusted ``mcp.*`` tool
    cannot slip in through those paths either.
    """
    if mode not in VALID_TOOL_MODES:
        raise ValueError(f"invalid tool mode {mode!r}")
    from pwnproxy.services.agents.role_validation import tool_grants_violation

    detail = tool_grants_violation(str(tool), str(mode))
    if detail is not None:
        raise ValueError(detail)

__all__ = [
    "CREATE_ACTOR",
    "DEFAULT_TOOL_MODE",
    "RECONCILE_ACTOR",
    "RESTORE_ACTOR",
    "UNSET",
    "VALID_TOOL_MODES",
    "AgentDefaultsORM",
    "AgentNotFoundError",
    "AgentORM",
    "AgentRecord",
    "AgentRunLimitsORM",
    "AgentSkillORM",
    "AgentSkillRecord",
    "AgentToolORM",
    "AgentVersionORM",
    "AgentVersionRecord",
    "AgentsBase",
    "AgentsStorage",
    "NothingToRestoreError",
    "RestoreResult",
    "RoleChangedError",
    "ToolMode",
    "VersionNotFoundError",
    "default_agents_engine",
]


def _utc_now_iso() -> str:
    """Current UTC timestamp, ISO-8601 — called fresh for every row written."""
    return datetime.now(UTC).isoformat()


class AgentsBase(DeclarativeBase):
    pass


class AgentORM(AgentsBase):
    """One native role: ``agents`` table."""

    __tablename__ = "agents"

    key: Mapped[str] = mapped_column(String(60), primary_key=True)
    name: Mapped[str] = mapped_column(String(120), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    system_prompt: Mapped[str] = mapped_column(Text, default="")
    #: ``NULL`` means "use the ``[ai]`` config default" — see
    #: :mod:`pwnproxy.services.agents.resolution`.
    model: Mapped[str | None] = mapped_column(String(120), nullable=True, default=None)
    #: JSON of the role's ``llm`` object (contract §3: ``provider``, ``model``,
    #: ``effort``, ``thinking``; ``null`` = default). ``NULL`` means every
    #: field inherits (added by the additive migration of task 1.5b: an old
    #: ``agents.db`` upgrades without losing data or changing versions).
    llm: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    version: Mapped[int] = mapped_column(Integer, default=1)
    updated_at: Mapped[str] = mapped_column(String(40), default=_utc_now_iso)


class AgentSkillORM(AgentsBase):
    """One skill snippet attached to a role: ``agent_skills`` table."""

    __tablename__ = "agent_skills"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    agent_key: Mapped[str] = mapped_column(String(60), index=True)
    name: Mapped[str] = mapped_column(String(120), default="")
    content: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    position: Mapped[int] = mapped_column(Integer, default=0)


class AgentToolORM(AgentsBase):
    """One role's permission for one tool: ``agent_tools`` table.

    Composite primary key ``(agent_key, tool)`` — a role has at most one row
    per tool, following the same repeated-``primary_key=True`` pattern as
    :class:`pwnproxy.services.cartographer.storage.NodeLabelORM` rather than an
    explicit ``PrimaryKeyConstraint``.
    """

    __tablename__ = "agent_tools"

    agent_key: Mapped[str] = mapped_column(String(60), primary_key=True)
    tool: Mapped[str] = mapped_column(String(120), primary_key=True)
    mode: Mapped[str] = mapped_column(String(10), default=DEFAULT_TOOL_MODE)


class AgentVersionORM(AgentsBase):
    """One frozen snapshot of a role at the version it was saved: ``agent_versions``.

    Composite primary key ``(agent_key, version)``; append-only — nothing ever
    updates or deletes a row here, :meth:`AgentsStorage.bump_version` only inserts.
    """

    __tablename__ = "agent_versions"

    agent_key: Mapped[str] = mapped_column(String(60), primary_key=True)
    version: Mapped[int] = mapped_column(Integer, primary_key=True)
    snapshot: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[str] = mapped_column(String(40), default=_utc_now_iso)
    created_by: Mapped[str | None] = mapped_column(String(80), nullable=True, default=None)


class AgentMetaORM(AgentsBase):
    """Key/value metadata for the role catalog: ``agents_meta`` table (D16/2.4).

    ``seed_version`` records which seed pack a database has already received,
    so a NEW seed can be added to an existing database without touching any
    role it already holds (design D16; tasks.md 2.4).
    """

    __tablename__ = "agents_meta"

    key: Mapped[str] = mapped_column(String(60), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[str] = mapped_column(String(40), default=_utc_now_iso)


class AgentDefaultsORM(AgentsBase):
    """PwnAgent-wide role model defaults, one key/value row (contract §4).

    Stored in ``agents.db`` (never in ``config.toml``: the UI never writes the
    file holding the provider keys). One row, ``key = "agent-defaults"``,
    ``value`` = JSON of the ``llm`` object (contract §0, all four fields, a
    missing key means all-null). Created by the additive migration on an old
    ``agents.db`` too (``create_all`` adds missing tables and leaves existing
    ones untouched).
    """

    __tablename__ = "agent_defaults"

    key: Mapped[str] = mapped_column(String(60), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[str] = mapped_column(String(40), default=_utc_now_iso)


class AgentRunLimitsORM(AgentsBase):
    """PwnAgent run limits and mode, one key/value row: ``agent_run_limits``.

    Same shape as :class:`AgentDefaultsORM` (and created on an old ``agents.db``
    by ``create_all`` in the additive migration): one row, ``key =
    "run-limits"``, ``value`` = JSON of ``{"mode": str, "limits": {key: number}}``
    holding ONLY what the user saved. A missing row means "nothing saved": every
    limit and the mode read from their factory values.
    """

    __tablename__ = "agent_run_limits"

    key: Mapped[str] = mapped_column(String(60), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[str] = mapped_column(String(40), default=_utc_now_iso)


@dataclass(frozen=True)
class AgentRecord:
    """Read-model for one ``agents`` row."""

    key: str
    name: str
    description: str
    system_prompt: str
    model: str | None
    enabled: bool
    version: int
    updated_at: str
    #: Stored ``llm`` object (contract §3) as a plain dict; all-null when the
    #: role never saved one (old row or a create without ``llm``).
    llm: dict[str, str | None] = field(default_factory=dict)


@dataclass(frozen=True)
class AgentSkillRecord:
    """Read-model for one ``agent_skills`` row."""

    id: int
    agent_key: str
    name: str
    content: str
    enabled: bool
    position: int


@dataclass(frozen=True)
class AgentVersionRecord:
    """Read-model for one ``agent_versions`` row."""

    agent_key: str
    version: int
    snapshot: str
    created_at: str
    created_by: str | None


@dataclass(frozen=True)
class RestoreResult:
    """What :meth:`AgentsStorage.restore_version` did and what it wrote.

    Contract §2 response pieces: the fresh role (``restored_from`` is the
    version asked for), the version the previous content was saved as when it
    differed from its last photo (``None`` when it already matched, or when
    there was no photo to compare), the tool grants that changed and the
    grants skipped because the tool registry no longer knows the tool.
    """

    record: AgentRecord
    saved_current_as: int | None
    tools_changed: tuple[Any, ...]
    skipped_tools: tuple[str, ...]
    restored_from: int


class AgentNotFoundError(LookupError):
    """Raised when an operation needs an existing ``agents`` row but ``key`` has none."""

    def __init__(self, key: str) -> None:
        super().__init__(f"no agent with key {key!r}")
        self.key = key


class VersionNotFoundError(LookupError):
    """Raised when a role has no ``agent_versions`` row for the asked version."""

    def __init__(self, key: str, version: int) -> None:
        super().__init__(f"no version {version} for agent {key!r}")
        self.key = key
        self.version = version


class RoleChangedError(RuntimeError):
    """Raised by a restore whose ``expected_state`` no longer matches the role.

    Contract §2: another change landed between the compare and the restore, so
    nothing is written and the caller answers ``409 role_changed``.
    """


class NothingToRestoreError(RuntimeError):
    """Raised by a restore that would not change anything (``409 nothing_to_restore``)."""


#: ``created_by`` recorded on a version born from restoring another one.
RESTORE_ACTOR = "restore"
#: ``created_by`` recorded on a version born from creating a role.
CREATE_ACTOR = "create"
#: ``created_by`` recorded by the reconcile pass that runs on database open.
RECONCILE_ACTOR = "reconcile"


def _column_ddl(column: Any) -> str:  # noqa: ANN401 - mirrors hunt/pwnagent _column_ddl
    """DDL fragment for the additive migration (``ALTER TABLE ADD COLUMN``).

    Near-verbatim mirror of :func:`pwnproxy.services.pwnagent.storage._column_ddl`
    (not imported -- a leading underscore is this codebase's "do not import
    elsewhere" signal). SQLite cannot add a PRIMARY KEY column after the fact,
    so PK columns are never emitted here.
    """
    if isinstance(column.type, Boolean):
        base = "BOOLEAN"
        null_clause = "" if column.nullable else " NOT NULL"
        default = " DEFAULT 0" if not column.nullable else ""
        return f"{base}{null_clause}{default}".strip()
    if isinstance(column.type, Integer):
        base = "INTEGER"
        if column.nullable:
            return base
        value = column.default.arg if column.default is not None else 0
        return f"{base} NOT NULL DEFAULT {value}"
    # String / Text family.
    base = "TEXT"
    if column.nullable:
        return base
    value = column.default.arg if column.default is not None else ""
    if isinstance(value, str):
        escaped = value.replace("'", "''")
        return f"{base} NOT NULL DEFAULT '{escaped}'"
    return f"{base} NOT NULL DEFAULT ''"


def default_agents_engine() -> AsyncEngine:
    """Build the async engine for the global ``agents.db``.

    Mirrors :func:`pwnproxy.ai.llm.usage.default_ledger_engine`: the same
    ``config_dir()``-based global-database pattern, so the role catalog lives
    account-wide next to ``ai_usage.db`` and ``findings.db``, not inside any
    one session folder. ``config_dir()`` itself resolves ``PWNPROXY_CONFIG_DIR``
    first, so pointing that variable at a temporary directory (every test in
    this suite does, via ``tests/home_guard.py``) is enough to keep this
    function away from the developer's real ``~/.pwnproxy``.

    Returns:
        A fresh :class:`~sqlalchemy.ext.asyncio.AsyncEngine` over
        ``<config_dir>/agents.db``. The directory is created if missing; the
        database file itself is created on first use by SQLite.
    """
    db_path = config_dir() / "agents.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    return create_async_engine(f"sqlite+aiosqlite:///{db_path.absolute().as_posix()}", echo=False)


#: The four fields of an ``llm`` object (contract §0), all defaulting to ``None``.
_LLM_FIELDS: tuple[str, ...] = ("provider", "model", "effort", "thinking")


def _llm_from_column(raw: str | None) -> dict[str, str | None]:
    """Decode the ``agents.llm`` JSON column into a full four-field dict."""
    out: dict[str, str | None] = {name: None for name in _LLM_FIELDS}
    if not raw:
        return out
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return out
    if isinstance(data, dict):
        for name in _LLM_FIELDS:
            value = data.get(name)
            if isinstance(value, str) and value != "":
                out[name] = value
    return out


#: The one limit whose value is a decimal (see ``services/pwnagent/run_limits``).
_COST_LIMIT_KEY = "cost_usd"


def _run_limits_from_column(raw: str | None) -> dict[str, Any]:
    """Decode the ``agent_run_limits.value`` JSON into ``{"mode", "limits"}``."""
    out: dict[str, Any] = {"mode": None, "limits": {}}
    if not raw:
        return out
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return out
    if not isinstance(data, dict):
        return out
    mode = data.get("mode")
    if isinstance(mode, str) and mode != "":
        out["mode"] = mode
    limits = data.get("limits")
    if isinstance(limits, dict):
        for key, value in limits.items():
            if isinstance(key, str) and isinstance(value, (int, float)) and not isinstance(value, bool):
                if key == _COST_LIMIT_KEY:
                    # The catalogue allows decimals for cost_usd only.
                    value = float(value) if not isinstance(value, float) else value
                out["limits"][key] = value
    return out


def _agent_to_record(row: AgentORM) -> AgentRecord:
    return AgentRecord(
        key=row.key,
        name=row.name,
        description=row.description,
        system_prompt=row.system_prompt,
        model=row.model,
        enabled=row.enabled,
        version=row.version,
        updated_at=row.updated_at,
        llm=_llm_from_column(row.llm),
    )


def _skill_to_record(row: AgentSkillORM) -> AgentSkillRecord:
    return AgentSkillRecord(
        id=row.id,
        agent_key=row.agent_key,
        name=row.name,
        content=row.content,
        enabled=row.enabled,
        position=row.position,
    )


def _version_to_record(row: AgentVersionORM) -> AgentVersionRecord:
    return AgentVersionRecord(
        agent_key=row.agent_key,
        version=row.version,
        snapshot=row.snapshot,
        created_at=row.created_at,
        created_by=row.created_by,
    )


class AgentsStorage:
    """CRUD and seeding over the four ``agents.db`` tables.

    One instance per engine, same shape as
    :class:`pwnproxy.services.cartographer.storage.CartographerStorage`: table
    creation is lazy and idempotent (:meth:`create_table`, guarded by a lock so
    concurrent callers never race each other's ``CREATE TABLE``), every public
    method calls it first so a caller never has to remember to.
    """

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine
        self._factory = async_sessionmaker(engine, expire_on_commit=False)
        self._ready = False
        self._lock = asyncio.Lock()

    @property
    def engine(self) -> AsyncEngine:
        return self._engine

    async def create_table(self) -> None:
        """Create the tables if they do not exist yet and apply the additive
        migration (new columns/tables on a pre-existing ``agents.db``).
        Idempotent."""
        if self._ready:
            return
        async with self._lock:
            if not self._ready:
                async with self._engine.begin() as conn:
                    await conn.run_sync(AgentsBase.metadata.create_all)
                await self._additive_migration()
                await self._reconcile_versions()
                self._ready = True

    # -- catalog metadata (agents_meta, tasks.md 2.4) --------------------

    async def get_meta(self, key: str) -> str | None:
        """Return the value stored under *key*, or ``None`` when unset."""
        await self.create_table()
        async with self._factory() as session:
            row = await session.get(AgentMetaORM, key)
            return row.value if row is not None else None

    async def set_meta(self, key: str, value: str) -> None:
        """Write *value* under *key* (upsert), with a fresh ``updated_at``."""
        await self.create_table()
        async with self._factory() as session:
            row = await session.get(AgentMetaORM, key)
            now = _utc_now_iso()
            if row is None:
                session.add(AgentMetaORM(key=key, value=value, updated_at=now))
            else:
                row.value = value
                row.updated_at = now
            await session.commit()

    # -- additive migration (old agents.db, both lots) --------------------

    async def _additive_migration(self) -> int:
        """Add the columns an old ``agents.db`` is missing, never recreating it.

        Follows the same pattern as
        :meth:`pwnproxy.services.pwnagent.storage.PwnAgentStorage._additive_migration`:
        ``PRAGMA table_info`` per table, then ``ALTER TABLE ADD COLUMN`` for
        every non-PK column missing. Existing rows keep their data (a new
        nullable column reads as ``NULL`` = "never saved") and their version
        numbers are untouched: the migration never calls ``bump_version``.
        """
        added = 0
        async with self._engine.begin() as conn:
            for table in AgentsBase.metadata.sorted_tables:
                result = await conn.execute(
                    text(f"SELECT name FROM pragma_table_info('{table.name}')")
                )
                existing = {row[0] for row in result.fetchall()}
                if not existing:
                    continue  # table was just created complete
                for column in table.columns:
                    if column.name in existing or column.primary_key:
                        continue
                    ddl = _column_ddl(column)
                    try:
                        await conn.execute(
                            text(f"ALTER TABLE {table.name} ADD COLUMN {column.name} {ddl}")
                        )
                    except Exception as exc:  # noqa: BLE001 - only the duplicate-column race is tolerated
                        # Two stores can migrate the same file at once (the role
                        # catalog and the policy store both open agents.db): the
                        # other one just added this column and the error message
                        # says so. Every other failure is real and re-raised.
                        if "duplicate column name" not in str(exc).lower():
                            raise
                        logger.info(
                            "Migrated %s table: %s column already added by another store",
                            table.name,
                            column.name,
                        )
                        continue
                    added += 1
                    logger.info("Migrated %s table: added %s column", table.name, column.name)
        return added

    # -- version snapshots (contract role-versions-api v2) ----------------

    async def _live_state(self, session: AsyncSession, row: AgentORM) -> Any:
        """The live role as a :class:`~pwnproxy.services.agents.versions.NormalizedState`.

        Same rows :meth:`_build_snapshot` reads, through the same
        ``normalize_state`` a snapshot goes through, so a healthy database
        compares equal to its last photo.
        """
        from pwnproxy.services.agents.versions import normalize_state

        tools = (
            await session.execute(select(AgentToolORM).where(AgentToolORM.agent_key == row.key))
        ).scalars().all()
        skills = (
            await session.execute(
                select(AgentSkillORM)
                .where(AgentSkillORM.agent_key == row.key)
                .order_by(AgentSkillORM.position)
            )
        ).scalars().all()
        return normalize_state(
            name=row.name,
            description=row.description,
            system_prompt=row.system_prompt,
            model=row.model,
            llm=_llm_from_column(row.llm),
            enabled=row.enabled,
            tools={tool.tool: tool.mode for tool in tools},
            skills=[
                {
                    "name": skill.name,
                    "content": skill.content,
                    "enabled": skill.enabled,
                    "position": skill.position,
                }
                for skill in skills
            ],
        )

    async def live_state(self, key: str) -> Any:
        """Public read of :meth:`_live_state` for the diff route (``404`` -> ``None``)."""
        await self.create_table()
        async with self._factory() as session:
            row = await session.get(AgentORM, key)
            if row is None:
                return None
            return await self._live_state(session, row)

    async def all_role_contents(self) -> dict[str, dict[str, Any]]:
        """Every role's current content as a plain dict (the CLI import reads this).

        Same normalized shape the diff and the restore compare: name,
        description, system_prompt, model, llm, enabled, tools, skills.
        """
        await self.create_table()
        async with self._factory() as session:
            rows = (await session.execute(select(AgentORM).order_by(AgentORM.key))).scalars().all()
            out: dict[str, dict[str, Any]] = {}
            for row in rows:
                state = await self._live_state(session, row)
                out[row.key] = state.as_dict()
            return out

    async def apply_import(
        self,
        contents: dict[str, dict[str, Any]],
        *,
        created_by: str | None = "import",
    ) -> list[str]:
        """Write every role of an import in ONE transaction (task 8.2, D16).

        *contents* maps key -> normalized content dict (the output of
        :func:`~pwnproxy.services.agents.role_validation.validate_role_content`).
        A key with no row is created with its v1 photo; a key with a row is
        updated (fields, skills, grants, ``enabled``) and bumps one version.
        Returns the keys written, in order.  Every grant is checked against the
        same external-tool ceiling ``PUT /{key}/tools`` applies (the content was
        already validated by ``validate_role_content``; this is the last line).
        """
        await self.create_table()
        written: list[str] = []
        async with self._factory() as session:
            for key, content in contents.items():
                row = await session.get(AgentORM, key)
                tools = content.get("tools") or {}
                skills = content.get("skills") or []
                if row is None:
                    row = AgentORM(
                        key=key,
                        name=str(content.get("name", "")),
                        description=str(content.get("description", "")),
                        system_prompt=str(content.get("system_prompt", "")),
                        model=content.get("model"),
                        llm=json.dumps(dict(content.get("llm") or {}), sort_keys=True),
                        enabled=bool(content.get("enabled", True)),
                        version=1,
                        updated_at=_utc_now_iso(),
                    )
                    session.add(row)
                    for tool, mode in tools.items():
                        _check_grant_mode(tool, mode)
                        session.add(AgentToolORM(agent_key=key, tool=tool, mode=mode))
                    for skill in skills:
                        session.add(
                            AgentSkillORM(
                                agent_key=key,
                                name=str(skill.get("name", "")),
                                content=str(skill.get("content", "")),
                                enabled=bool(skill.get("enabled", True)),
                                position=int(skill.get("position", 0)),
                            )
                        )
                    await session.flush()
                    await self._insert_snapshot(session, row, 1, created_by=created_by)
                    written.append(key)
                    continue

                row.name = str(content.get("name", ""))
                row.description = str(content.get("description", ""))
                row.system_prompt = str(content.get("system_prompt", ""))
                row.model = content.get("model")
                row.llm = json.dumps(dict(content.get("llm") or {}), sort_keys=True)
                row.enabled = bool(content.get("enabled", True))
                # Skills are replaced whole.
                for skill in (
                    await session.execute(
                        select(AgentSkillORM).where(AgentSkillORM.agent_key == key)
                    )
                ).scalars().all():
                    await session.delete(skill)
                await session.flush()
                for skill in skills:
                    session.add(
                        AgentSkillORM(
                            agent_key=key,
                            name=str(skill.get("name", "")),
                            content=str(skill.get("content", "")),
                            enabled=bool(skill.get("enabled", True)),
                            position=int(skill.get("position", 0)),
                        )
                    )
                # Grants: set every grant the file lists and clear the rest to deny.
                for existing in (
                    await session.execute(
                        select(AgentToolORM).where(AgentToolORM.agent_key == key)
                    )
                ).scalars().all():
                    await session.delete(existing)
                await session.flush()
                for tool, mode in tools.items():
                    _check_grant_mode(tool, mode)
                    session.add(AgentToolORM(agent_key=key, tool=tool, mode=mode))
                await session.flush()
                await self._bump_in_session(session, row, created_by=created_by)
                written.append(key)
            await session.commit()
        return written

    async def _latest_snapshot_version(self, session: AsyncSession, key: str) -> int | None:
        row = (
            await session.execute(
                select(AgentVersionORM.version)
                .where(AgentVersionORM.agent_key == key)
                .order_by(AgentVersionORM.version.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        return int(row) if row is not None else None

    async def _insert_snapshot(
        self, session: AsyncSession, row: AgentORM, version: int, *, created_by: str | None
    ) -> None:
        """Insert the ``agent_versions`` photo of *row*'s CURRENT state at *version*."""
        snapshot = await self._build_snapshot(session, row)
        snapshot["version"] = version
        session.add(
            AgentVersionORM(
                agent_key=row.key,
                version=version,
                snapshot=json.dumps(snapshot, sort_keys=True),
                created_at=_utc_now_iso(),
                created_by=created_by,
            )
        )

    async def _bump_in_session(
        self, session: AsyncSession, row: AgentORM, *, created_by: str | None
    ) -> int:
        """Bump *row*'s version and record the snapshot, in the caller's transaction."""
        row.version += 1
        row.updated_at = _utc_now_iso()
        await self._insert_snapshot(session, row, row.version, created_by=created_by)
        return row.version

    async def _reconcile_versions(self) -> None:
        """Bring every role's history in line with its content (contract §0).

        Runs inside :meth:`create_table`'s open pass, before the storage is
        marked ready, and is idempotent:

        - the role's current version has no ``agent_versions`` row -> the photo
          is written with that SAME version number (the version IS the photo);
        - the photo of the current version differs from the role's normalized
          content -> a new version is created with ``created_by = "reconcile"``;
        - a healthy role (photo equal to content) is left untouched.

        Runs once per open: ``create_table`` returns early afterwards, so a
        second open of the same database writes nothing.
        """
        from pwnproxy.services.agents.versions import state_from_snapshot, state_hash

        async with self._factory() as session:
            rows = (await session.execute(select(AgentORM).order_by(AgentORM.key))).scalars().all()
            for row in rows:
                photo = await session.get(AgentVersionORM, (row.key, row.version))
                if photo is None:
                    await self._insert_snapshot(
                        session, row, row.version, created_by=RECONCILE_ACTOR
                    )
                    continue
                try:
                    recorded = json.loads(photo.snapshot)
                except (ValueError, TypeError):
                    recorded = {}
                current = await self._live_state(session, row)
                if state_hash(state_from_snapshot(recorded if isinstance(recorded, dict) else {})) != state_hash(
                    current
                ):
                    await self._bump_in_session(session, row, created_by=RECONCILE_ACTOR)
            await session.commit()

    # -- agents ---------------------------------------------------------

    async def get_agent(self, key: str) -> AgentRecord | None:
        """Return the role stored under *key*, or ``None`` when it has no row."""
        await self.create_table()
        async with self._factory() as session:
            row = await session.get(AgentORM, key)
            return _agent_to_record(row) if row is not None else None

    async def list_agents(self, *, enabled_only: bool = False) -> list[AgentRecord]:
        """Return every role, ordered by key.

        Args:
            enabled_only: When ``True``, skip disabled roles.
        """
        await self.create_table()
        async with self._factory() as session:
            stmt = select(AgentORM).order_by(AgentORM.key)
            if enabled_only:
                stmt = stmt.where(AgentORM.enabled.is_(True))
            rows = (await session.execute(stmt)).scalars().all()
            return [_agent_to_record(row) for row in rows]

    async def create_agent(
        self,
        key: str,
        *,
        name: str,
        description: str = "",
        system_prompt: str = "",
        model: str | None = None,
        llm: dict[str, str | None] | None = None,
        enabled: bool = True,
        version: int = 1,
        tools: dict[str, str] | None = None,
        skills: list[dict[str, Any]] | None = None,
    ) -> None:
        """Insert a new role and its version photo, in ONE transaction.

        Contract §0: creating a role saves the snapshot of its version.  The
        snapshot of version 1 is written here with the SAME number, together
        with the role, its tool grants (*tools*, ``tool -> mode``) and its
        skills (*skills*, ``{name, content, enabled, position}``) — that is
        what keeps seeding and the CLI import from writing a photo per
        intermediate write: it is all one transaction and one version.

        This is insert-only: it does not check for an existing row first and
        relies on the ``key`` primary key to reject a duplicate. Creating a
        role through the REST ``POST /api/v1/agents`` route uses it too (that
        route checks for a duplicate first and answers ``409``); editing an
        existing role's fields is the REST ``PUT /api/v1/agents/{key}`` route's
        job (pass ``bump=True`` to bump in the same transaction).
        """
        await self.create_table()
        llm_json = None if llm is None else json.dumps(
            {name_: llm.get(name_) for name_ in _LLM_FIELDS}, sort_keys=True
        )
        async with self._factory() as session:
            row = AgentORM(
                key=key,
                name=name,
                description=description,
                system_prompt=system_prompt,
                model=model,
                llm=llm_json,
                enabled=enabled,
                version=version,
                updated_at=_utc_now_iso(),
            )
            session.add(row)
            for tool, mode in (tools or {}).items():
                # The same ceiling every other grant path applies (D12/D13):
                # a role created with ``tools`` cannot grant ``allow`` on
                # web_search or an untrusted MCP server either.
                _check_grant_mode(tool, mode)
                session.add(AgentToolORM(agent_key=key, tool=tool, mode=mode))
            for position, skill in enumerate(skills or []):
                session.add(
                    AgentSkillORM(
                        agent_key=key,
                        name=str(skill.get("name", "")),
                        content=str(skill.get("content", "")),
                        enabled=bool(skill.get("enabled", True)),
                        position=int(skill.get("position", position)),
                    )
                )
            await session.flush()
            await self._insert_snapshot(session, row, version, created_by=CREATE_ACTOR)
            await session.commit()

    async def update_agent(
        self,
        key: str,
        *,
        name: str | None = None,
        description: str | None = None,
        system_prompt: str | None = None,
        model: Any = _UNSET,
        llm: Any = _UNSET,
        enabled: bool | None = None,
        bump: bool = False,
        created_by: str | None = None,
    ) -> AgentRecord:
        """Apply the given field edits to role *key* and return the fresh row.

        The REST ``PUT /api/v1/agents/{key}`` edit path (D13): only the
        fields passed change; ``model=None`` explicitly stores ``NULL``
        again (the ``[ai]`` default), while leaving *model* at its default
        leaves the stored value untouched.

        ``bump=True`` (what the route passes) bumps the version and records the
        snapshot in the SAME transaction as the edit — contract §0's "the edit,
        the version and the photo, one transaction".  ``False`` (the default)
        leaves the version alone so a caller can still bump explicitly with
        :meth:`bump_version` (the seeding path and the tests that pre-compute
        versions).

        Raises:
            AgentNotFoundError: No role is stored under *key*.
        """
        await self.create_table()
        async with self._factory() as session:
            row = await session.get(AgentORM, key)
            if row is None:
                raise AgentNotFoundError(key)
            if name is not None:
                row.name = name
            if description is not None:
                row.description = description
            if system_prompt is not None:
                row.system_prompt = system_prompt
            if model is not _UNSET:
                # A legacy ``model`` write without ``llm`` names a different
                # model (or clears the pin): the stored ``llm`` object is
                # replaced in the same transaction so the new pin is what
                # resolves (otherwise the old ``llm`` provider/model would keep
                # winning over the text). An equal value (including
                # ``None == None``) leaves ``llm`` untouched.
                if llm is _UNSET and model != row.model:
                    row.llm = None
                row.model = model
            if llm is not _UNSET:
                # ``llm`` is replaced whole (contract §3): all four fields.
                row.llm = (
                    None
                    if llm is None
                    else json.dumps(
                        {name_: llm.get(name_) for name_ in _LLM_FIELDS}, sort_keys=True
                    )
                )
                # Contract §5: a write carrying ``llm`` replaces a legacy pin
                # too (even the four nulls or an effort alone), in the same
                # transaction; a write without ``llm`` keeps the pin.
                if model is _UNSET:
                    row.model = None
            if enabled is not None:
                row.enabled = enabled
            row.updated_at = _utc_now_iso()
            if bump:
                await self._bump_in_session(session, row, created_by=created_by)
            await session.commit()
            return _agent_to_record(row)

    # -- agent_tools ------------------------------------------------------

    async def set_tool(
        self,
        agent_key: str,
        tool: str,
        mode: ToolMode,
        *,
        bump: bool = False,
        created_by: str | None = None,
    ) -> None:
        """Grant, ask-gate or deny *tool* for *agent_key*. Insert-or-replace.

        ``bump=True`` (the REST write path) creates a version in the same
        transaction when the grant really changes (contract §0: a write that
        changes nothing writes no version; a missing row reads as ``deny`` so
        ``deny`` over an absent row is not a change).

        Raises:
            ValueError: *mode* is not one of :data:`VALID_TOOL_MODES`.
        """
        if mode not in VALID_TOOL_MODES:
            raise ValueError(f"invalid tool mode {mode!r}; expected one of {sorted(VALID_TOOL_MODES)}")
        await self.create_table()
        async with self._factory() as session:
            existing = (
                await session.execute(
                    select(AgentToolORM).where(AgentToolORM.agent_key == agent_key, AgentToolORM.tool == tool)
                )
            ).scalar_one_or_none()
            old_mode = existing.mode if existing is not None else DEFAULT_TOOL_MODE
            if existing is not None:
                existing.mode = mode
            else:
                session.add(AgentToolORM(agent_key=agent_key, tool=tool, mode=mode))
            if bump and old_mode != mode:
                row = await session.get(AgentORM, agent_key)
                if row is not None:
                    await self._bump_in_session(session, row, created_by=created_by)
            await session.commit()

    async def set_tools(
        self,
        agent_key: str,
        grants: list[tuple[str, str]],
        *,
        bump: bool = False,
        created_by: str | None = None,
    ) -> bool:
        """Apply several ``(tool, mode)`` grants as ONE transaction and ONE version.

        That is what ``PUT /api/v1/agents/{key}/tools`` needs: contract §0
        says a multi-tool save creates a single version (and none at all when
        nothing really changed).  Returns whether anything changed.
        """
        await self.create_table()
        async with self._factory() as session:
            changed = False
            for tool, mode in grants:
                if mode not in VALID_TOOL_MODES:
                    raise ValueError(
                        f"invalid tool mode {mode!r}; expected one of {sorted(VALID_TOOL_MODES)}"
                    )
                existing = (
                    await session.execute(
                        select(AgentToolORM).where(
                            AgentToolORM.agent_key == agent_key, AgentToolORM.tool == tool
                        )
                    )
                ).scalar_one_or_none()
                old_mode = existing.mode if existing is not None else DEFAULT_TOOL_MODE
                if existing is not None:
                    existing.mode = mode
                else:
                    session.add(AgentToolORM(agent_key=agent_key, tool=tool, mode=mode))
                if old_mode != mode:
                    changed = True
            if bump and changed:
                row = await session.get(AgentORM, agent_key)
                if row is not None:
                    await self._bump_in_session(session, row, created_by=created_by)
            await session.commit()
            return changed

    async def get_tool_mode(self, agent_key: str, tool: str) -> ToolMode:
        """Return the stored mode for *tool*, or :data:`DEFAULT_TOOL_MODE` when unset.

        This is the read rule task 6.1 fixes: a missing ``agent_tools`` row is
        not an error, it is an explicit ``deny`` — the catalog is opt-in.
        """
        await self.create_table()
        async with self._factory() as session:
            row = (
                await session.execute(
                    select(AgentToolORM).where(AgentToolORM.agent_key == agent_key, AgentToolORM.tool == tool)
                )
            ).scalar_one_or_none()
            return row.mode if row is not None else DEFAULT_TOOL_MODE  # type: ignore[return-value]

    async def list_tools(self, agent_key: str) -> dict[str, str]:
        """Return every ``tool -> mode`` row stored for *agent_key* (no defaults filled in)."""
        await self.create_table()
        async with self._factory() as session:
            rows = (
                await session.execute(select(AgentToolORM).where(AgentToolORM.agent_key == agent_key))
            ).scalars().all()
            return {row.tool: row.mode for row in rows}

    # -- agent_skills -----------------------------------------------------

    async def add_skill(
        self,
        agent_key: str,
        name: str,
        content: str,
        *,
        enabled: bool = True,
        position: int = 0,
        bump: bool = False,
        created_by: str | None = None,
    ) -> AgentSkillRecord:
        """Attach one skill snippet to *agent_key* and return the created row.

        Best effort — a role can have zero. The created record (with its
        assigned id) is what the REST ``POST .../skills`` route answers.

        ``bump=True`` (the REST write path) creates a version in the same
        transaction: contract §0 requires it, because a task runs with the
        photo of the role version it was born with, so a skill edit with no
        version would never reach the specialist.
        """
        await self.create_table()
        async with self._factory() as session:
            row = AgentSkillORM(
                agent_key=agent_key, name=name, content=content, enabled=enabled, position=position
            )
            session.add(row)
            await session.flush()
            if bump:
                agent_row = await session.get(AgentORM, agent_key)
                if agent_row is not None:
                    await self._bump_in_session(session, agent_row, created_by=created_by)
            await session.commit()
            await session.refresh(row)
            return _skill_to_record(row)

    async def list_skills(self, agent_key: str, *, enabled_only: bool = False) -> list[AgentSkillRecord]:
        """Return *agent_key*'s skills, ordered by ``position``."""
        await self.create_table()
        async with self._factory() as session:
            stmt = (
                select(AgentSkillORM)
                .where(AgentSkillORM.agent_key == agent_key)
                .order_by(AgentSkillORM.position)
            )
            if enabled_only:
                stmt = stmt.where(AgentSkillORM.enabled.is_(True))
            rows = (await session.execute(stmt)).scalars().all()
            return [_skill_to_record(row) for row in rows]

    async def update_skill(
        self,
        agent_key: str,
        skill_id: int,
        *,
        name: str | None = None,
        content: str | None = None,
        enabled: bool | None = None,
        position: int | None = None,
        bump: bool = False,
        created_by: str | None = None,
    ) -> AgentSkillRecord | None:
        """Edit one skill of *agent_key*; ``None`` when that skill is not its.

        The REST ``PUT .../skills/{id}`` edit path (D13): only the fields
        passed change. A skill id belonging to another role (or unknown)
        answers ``None`` exactly like a missing one -- the caller cannot
        tell them apart, by design.

        ``bump=True`` creates a version in the same transaction when the
        skill's content/name/enabled/position really changed (contract §0).
        """
        await self.create_table()
        async with self._factory() as session:
            row = await session.get(AgentSkillORM, skill_id)
            if row is None or row.agent_key != agent_key:
                return None
            changed = False
            if name is not None and row.name != name:
                row.name = name
                changed = True
            if content is not None and row.content != content:
                row.content = content
                changed = True
            if enabled is not None and row.enabled != enabled:
                row.enabled = enabled
                changed = True
            if position is not None and row.position != position:
                row.position = position
                changed = True
            if bump and changed:
                agent_row = await session.get(AgentORM, agent_key)
                if agent_row is not None:
                    await self._bump_in_session(session, agent_row, created_by=created_by)
            await session.commit()
            await session.refresh(row)
            return _skill_to_record(row)

    async def delete_skill(
        self,
        agent_key: str,
        skill_id: int,
        *,
        bump: bool = False,
        created_by: str | None = None,
    ) -> bool:
        """Delete one skill of *agent_key*; ``False`` when that skill is not its.

        ``bump=True`` creates a version in the same transaction (contract §0).
        """
        await self.create_table()
        async with self._factory() as session:
            row = await session.get(AgentSkillORM, skill_id)
            if row is None or row.agent_key != agent_key:
                return False
            await session.delete(row)
            if bump:
                agent_row = await session.get(AgentORM, agent_key)
                if agent_row is not None:
                    await self._bump_in_session(session, agent_row, created_by=created_by)
            await session.commit()
            return True

    # -- agent_versions (task 6.4) -----------------------------------------

    async def bump_version(self, key: str, *, created_by: str | None = None) -> int:
        """Bump *key*'s version by one and record a full snapshot of its current state.

        This is the service-level versioning primitive of task 6.4. It does
        **not** change any of the role's own fields — the caller (the REST
        ``PUT /api/v1/agents/{key}`` route, a later lot) is expected to have
        already applied whatever edit it is saving before calling this, so the
        snapshot this writes reflects the edit. Freezing which ``role_version``
        a running task should keep using (``openspec/changes/pwnagent`` D11) is
        the pwnagent task loop's responsibility, not this function's.

        Args:
            key: The role to bump.
            created_by: Who made the change (a participant name, or ``"seed"``
                for the initial seeding). Stored as-is, no validation.

        Returns:
            The new version number.

        Raises:
            AgentNotFoundError: No role is stored under *key*.
        """
        await self.create_table()
        async with self._factory() as session:
            row = await session.get(AgentORM, key)
            if row is None:
                raise AgentNotFoundError(key)
            version = await self._bump_in_session(session, row, created_by=created_by)
            await session.commit()
            return version

    async def restore_version(
        self,
        key: str,
        version: int,
        *,
        expected_state: str,
        known_tools: Iterable[str],
        ceiling: Callable[[str], str] | None = None,
        created_by: str | None,
    ) -> RestoreResult:
        """Restore role *key* to the content recorded at *version* (contract §2).

        Everything below happens in ONE transaction, so a failure writes
        nothing:

        1. the role must exist (``AgentNotFoundError``) and carry a snapshot
           for *version* (``VersionNotFoundError``);
        2. the live role's normalized state must still hash to
           *expected_state* (``RoleChangedError`` when another change landed
           between the compare and this call);
        3. when the live content differs from the last recorded snapshot, it
           is saved first as its own version (``saved_current_as``);
        4. the target's fields, skills and known tool grants are written --
           never ``enabled`` -- with the tools the registry no longer knows
           skipped and reported;
        5. if that would not change anything, nothing is written and
           ``NothingToRestoreError`` is raised;
        6. the new state is recorded as the next version (``restore``) and the
           fresh role returned.

        ``tools_changed``/``skipped_tools`` come from the SAME
        :func:`~pwnproxy.services.agents.versions.restore_plan` the diff uses.
        """
        from pwnproxy.services.agents.versions import (
            restore_plan,
            state_from_snapshot,
            state_hash,
        )

        await self.create_table()
        async with self._factory() as session:
            row = await session.get(AgentORM, key)
            if row is None:
                raise AgentNotFoundError(key)
            target_row = await session.get(AgentVersionORM, (key, version))
            if target_row is None:
                raise VersionNotFoundError(key, version)
            try:
                target_json = json.loads(target_row.snapshot)
            except (ValueError, TypeError) as exc:  # pragma: no cover - corrupt row
                raise VersionNotFoundError(key, version) from exc
            current = await self._live_state(session, row)
            if state_hash(current) != expected_state:
                raise RoleChangedError(
                    f"role {key!r} changed since the state was sampled"
                )
            target = state_from_snapshot(target_json if isinstance(target_json, dict) else {})
            plan = restore_plan(target, current, known_tools=known_tools, ceiling=ceiling)
            if plan.nothing_to_restore:
                raise NothingToRestoreError(
                    f"restoring {key!r} to version {version} would not change anything"
                )

            # Save the content being replaced first, if it is not already the
            # last recorded photo (contract §2: "saved_current_as").
            latest_version = await self._latest_snapshot_version(session, key)
            saved_current_as: int | None = None
            last_photo = (
                await session.get(AgentVersionORM, (key, latest_version))
                if latest_version is not None
                else None
            )
            last_matches = False
            if last_photo is not None:
                try:
                    recorded = json.loads(last_photo.snapshot)
                except (ValueError, TypeError):
                    recorded = {}
                last_matches = state_hash(
                    state_from_snapshot(recorded if isinstance(recorded, dict) else {})
                ) == state_hash(current)
            if not last_matches:
                saved_current_as = await self._bump_in_session(
                    session, row, created_by=RESTORE_ACTOR
                )

            # Apply the target: fields (except enabled), skills and grants.
            row.name = target.name
            row.description = target.description
            row.system_prompt = target.system_prompt
            row.model = target.model
            row.llm = json.dumps(dict(target.llm), sort_keys=True)
            row.updated_at = _utc_now_iso()
            if plan.skills_changed:
                for skill in (
                    await session.execute(
                        select(AgentSkillORM).where(AgentSkillORM.agent_key == key)
                    )
                ).scalars().all():
                    await session.delete(skill)
                await session.flush()
                for skill in target.skills:
                    session.add(
                        AgentSkillORM(
                            agent_key=key,
                            name=skill["name"],
                            content=skill["content"],
                            enabled=skill["enabled"],
                            position=skill["position"],
                        )
                    )
            known = set(known_tools)
            for change in plan.tools_changed:
                if change.tool not in known:
                    continue
                existing = (
                    await session.execute(
                        select(AgentToolORM).where(
                            AgentToolORM.agent_key == key, AgentToolORM.tool == change.tool
                        )
                    )
                ).scalar_one_or_none()
                if change.after == DEFAULT_TOOL_MODE:
                    if existing is not None:
                        await session.delete(existing)
                elif existing is not None:
                    existing.mode = change.after
                else:
                    session.add(AgentToolORM(agent_key=key, tool=change.tool, mode=change.after))
            await session.flush()
            await self._bump_in_session(session, row, created_by=created_by or RESTORE_ACTOR)
            await session.commit()
            return RestoreResult(
                record=_agent_to_record(row),
                saved_current_as=saved_current_as,
                tools_changed=plan.tools_changed,
                skipped_tools=plan.skipped_tools,
                restored_from=version,
            )

    async def list_versions(self, key: str) -> list[AgentVersionRecord]:
        """Return every snapshot recorded for *key*, oldest first."""
        await self.create_table()
        async with self._factory() as session:
            rows = (
                await session.execute(
                    select(AgentVersionORM)
                    .where(AgentVersionORM.agent_key == key)
                    .order_by(AgentVersionORM.version)
                )
            ).scalars().all()
            return [_version_to_record(row) for row in rows]

    async def _build_snapshot(self, session: AsyncSession, row: AgentORM) -> dict[str, Any]:
        """Full serialized state of *row* plus its tools and skills, same session."""
        tools = (
            await session.execute(select(AgentToolORM).where(AgentToolORM.agent_key == row.key))
        ).scalars().all()
        skills = (
            await session.execute(
                select(AgentSkillORM).where(AgentSkillORM.agent_key == row.key).order_by(AgentSkillORM.position)
            )
        ).scalars().all()
        return {
            "key": row.key,
            "name": row.name,
            "description": row.description,
            "system_prompt": row.system_prompt,
            "model": row.model,
            "llm": _llm_from_column(row.llm),
            "enabled": row.enabled,
            "version": row.version,
            "updated_at": row.updated_at,
            "tools": {tool.tool: tool.mode for tool in tools},
            "skills": [
                {"name": s.name, "content": s.content, "enabled": s.enabled, "position": s.position}
                for s in skills
            ],
        }

    # -- version snapshot read (task 1.6, D3) --------------------------------

    async def get_version(self, key: str, version: int) -> AgentVersionRecord | None:
        """One recorded snapshot of *key*, or ``None`` when it does not exist.

        Used by the specialist loop to read the prompt, skills and model of the
        ``role_version`` a task was born with (``design.md`` D3). Tool
        permissions are NOT read from here: they are read live on every call.
        """
        await self.create_table()
        async with self._factory() as session:
            row = await session.get(AgentVersionORM, (key, version))
            return _version_to_record(row) if row is not None else None

    # -- agent default llm (contract §4, task 1.5d) -------------------------

    async def get_agent_llm_defaults(self) -> dict[str, str | None]:
        """The stored PwnAgent-wide ``llm`` defaults (contract §4), all four fields.

        Missing row or never-saved -> all four ``None`` (inherit ``[ai]``).
        """
        await self.create_table()
        async with self._factory() as session:
            row = await session.get(AgentDefaultsORM, "agent-defaults")
            return _llm_from_column(row.value if row is not None else None)

    async def set_agent_llm_defaults(self, llm: dict[str, str | None]) -> dict[str, str | None]:
        """Save the PwnAgent-wide ``llm`` defaults (contract §4), replaced whole.

        Returns the stored four-field dict.
        """
        await self.create_table()
        payload = {name: llm.get(name) for name in _LLM_FIELDS}
        encoded = json.dumps(payload, sort_keys=True)
        async with self._factory() as session:
            row = await session.get(AgentDefaultsORM, "agent-defaults")
            if row is None:
                session.add(
                    AgentDefaultsORM(key="agent-defaults", value=encoded, updated_at=_utc_now_iso())
                )
            else:
                row.value = encoded
                row.updated_at = _utc_now_iso()
            await session.commit()
        return payload

    # -- run limits (PwnAgent-wide, one key/value row) ----------------------

    async def get_run_limits(self) -> dict[str, Any]:
        """What the user saved for the run limits, as stored.

        Returns:
            ``{"mode": str | None, "limits": {key: number}}`` — a missing row or
            an unreadable value yields ``{"mode": None, "limits": {}}`` (the
            caller applies the factory defaults). Only keys the user saved
            appear; a key that was restored to default is absent.
        """
        await self.create_table()
        async with self._factory() as session:
            row = await session.get(AgentRunLimitsORM, "run-limits")
            return _run_limits_from_column(row.value if row is not None else None)

    async def set_run_limits(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Save the run limits payload (``{"mode", "limits"}``) as given."""
        await self.create_table()
        encoded = json.dumps(payload, sort_keys=True)
        async with self._factory() as session:
            row = await session.get(AgentRunLimitsORM, "run-limits")
            if row is None:
                session.add(
                    AgentRunLimitsORM(key="run-limits", value=encoded, updated_at=_utc_now_iso())
                )
            else:
                row.value = encoded
                row.updated_at = _utc_now_iso()
            await session.commit()
        return payload
