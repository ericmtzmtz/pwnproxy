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
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from sqlalchemy import Boolean, Integer, String, Text, select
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

__all__ = [
    "DEFAULT_TOOL_MODE",
    "UNSET",
    "VALID_TOOL_MODES",
    "AgentNotFoundError",
    "AgentORM",
    "AgentRecord",
    "AgentSkillORM",
    "AgentSkillRecord",
    "AgentToolORM",
    "AgentVersionORM",
    "AgentVersionRecord",
    "AgentsBase",
    "AgentsStorage",
    "ToolMode",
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


class AgentNotFoundError(LookupError):
    """Raised when an operation needs an existing ``agents`` row but ``key`` has none."""

    def __init__(self, key: str) -> None:
        super().__init__(f"no agent with key {key!r}")
        self.key = key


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
        """Create the tables if they do not exist yet. Idempotent."""
        if self._ready:
            return
        async with self._lock:
            if not self._ready:
                async with self._engine.begin() as conn:
                    await conn.run_sync(AgentsBase.metadata.create_all)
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
        enabled: bool = True,
        version: int = 1,
    ) -> None:
        """Insert a new role. Used by seeding (:mod:`pwnproxy.services.agents.seeds`).

        This is insert-only: it does not check for an existing row first and
        relies on the ``key`` primary key to reject a duplicate. Creating a
        role through the REST ``POST /api/v1/agents`` route uses it too (that
        route checks for a duplicate first and answers ``409``); editing an
        existing role's fields is the REST ``PUT /api/v1/agents/{key}`` route's
        job, paired with :meth:`bump_version`.
        """
        await self.create_table()
        async with self._factory() as session:
            session.add(
                AgentORM(
                    key=key,
                    name=name,
                    description=description,
                    system_prompt=system_prompt,
                    model=model,
                    enabled=enabled,
                    version=version,
                    updated_at=_utc_now_iso(),
                )
            )
            await session.commit()

    async def update_agent(
        self,
        key: str,
        *,
        name: str | None = None,
        description: str | None = None,
        system_prompt: str | None = None,
        model: Any = _UNSET,
        enabled: bool | None = None,
    ) -> AgentRecord:
        """Apply the given field edits to role *key* and return the fresh row.

        The REST ``PUT /api/v1/agents/{key}`` edit path (D13): only the
        fields passed change; ``model=None`` explicitly stores ``NULL``
        again (the ``[ai]`` default), while leaving *model* at its default
        leaves the stored value untouched. Does NOT bump the version: the
        caller calls :meth:`bump_version` right after, so the snapshot it
        records reflects this edit.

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
                row.model = model
            if enabled is not None:
                row.enabled = enabled
            row.updated_at = _utc_now_iso()
            await session.commit()
            return _agent_to_record(row)

    # -- agent_tools ------------------------------------------------------

    async def set_tool(self, agent_key: str, tool: str, mode: ToolMode) -> None:
        """Grant, ask-gate or deny *tool* for *agent_key*. Insert-or-replace.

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
            if existing is not None:
                existing.mode = mode
            else:
                session.add(AgentToolORM(agent_key=agent_key, tool=tool, mode=mode))
            await session.commit()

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
    ) -> AgentSkillRecord:
        """Attach one skill snippet to *agent_key* and return the created row.

        Best effort — a role can have zero. The created record (with its
        assigned id) is what the REST ``POST .../skills`` route answers.
        """
        await self.create_table()
        async with self._factory() as session:
            row = AgentSkillORM(
                agent_key=agent_key, name=name, content=content, enabled=enabled, position=position
            )
            session.add(row)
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
    ) -> AgentSkillRecord | None:
        """Edit one skill of *agent_key*; ``None`` when that skill is not its.

        The REST ``PUT .../skills/{id}`` edit path (D13): only the fields
        passed change. A skill id belonging to another role (or unknown)
        answers ``None`` exactly like a missing one -- the caller cannot
        tell them apart, by design.
        """
        await self.create_table()
        async with self._factory() as session:
            row = await session.get(AgentSkillORM, skill_id)
            if row is None or row.agent_key != agent_key:
                return None
            if name is not None:
                row.name = name
            if content is not None:
                row.content = content
            if enabled is not None:
                row.enabled = enabled
            if position is not None:
                row.position = position
            await session.commit()
            await session.refresh(row)
            return _skill_to_record(row)

    async def delete_skill(self, agent_key: str, skill_id: int) -> bool:
        """Delete one skill of *agent_key*; ``False`` when that skill is not its."""
        await self.create_table()
        async with self._factory() as session:
            row = await session.get(AgentSkillORM, skill_id)
            if row is None or row.agent_key != agent_key:
                return False
            await session.delete(row)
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
            row.version += 1
            row.updated_at = _utc_now_iso()
            snapshot = await self._build_snapshot(session, row)
            session.add(
                AgentVersionORM(
                    agent_key=key,
                    version=row.version,
                    snapshot=json.dumps(snapshot, sort_keys=True),
                    created_at=_utc_now_iso(),
                    created_by=created_by,
                )
            )
            await session.commit()
            return row.version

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
            "enabled": row.enabled,
            "version": row.version,
            "updated_at": row.updated_at,
            "tools": {tool.tool: tool.mode for tool in tools},
            "skills": [
                {"name": s.name, "content": s.content, "enabled": s.enabled, "position": s.position}
                for s in skills
            ],
        }
