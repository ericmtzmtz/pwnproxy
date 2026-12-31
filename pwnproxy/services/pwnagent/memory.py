"""Lessons the agent proposes and a person approves (D7, tasks 4.1-4.2).

The store is the global ``config_dir()/memory.db`` (same location as
``agents.db`` and ``ai_usage.db``, see :func:`default_memory_engine`): a
lesson is meant to outlive the session that taught it. Two tables:

* ``agent_lessons`` -- one row per lesson: ``kind`` (``technique``,
  ``false_positive``, ``target_fact`` or ``preference``), ``text`` (up to
  1000 characters), ``tags``, ``session`` / ``host`` (the engagement a
  ``target_fact`` belongs to), ``source_run`` / ``source_task`` (where it
  came from), ``status`` (``proposed``, ``active`` or ``archived``), author,
  approval and use counters.
* ``agent_lesson_uses`` -- one row per recall, saying which run and task
  used which lesson (D7: "cuántas veces se usó", the spec's "registrar qué
  lecciones usó la tarea").

Only ``active`` lessons are ever recalled or sent to a model: a text written
after reading the target could be a persistent injection (D7), so nothing
proposed by the agent is recalled until a person with the ``full`` token
approves it.

Search is FTS5 when the SQLite build has it (``agent_lessons_fts``, an
external-content virtual table kept in sync by triggers), and a ``LIKE`` pass
otherwise; :meth:`LessonStorage.search_lessons` detects the two and never
raises on query text that FTS5 would reject (the query comes from a model):
every token is quoted, so operators like ``OR``/``NEAR``/``:``/``*`` are
plain words, and the ``LIKE`` fallback escapes ``%`` and ``_``. **Both paths
use OR**: one matching token is enough, so a multi-word query does not lose
its hits on ``LIKE``.

Validation lives in :func:`validate_lesson`, shared by propose, edit and
approve: a ``target_fact`` needs a host and a session, and is only recalled in
its own session; every other kind is refused when it names a host of the
scope (via :func:`pwnproxy.services.pwnagent.host_mentions.target_mention`,
the one host-mention detector of the project); any lesson is refused when
:func:`sanitize_text` detects a secret (compared with the original: anything
redacted means a secret was there) and when :func:`strip_hidden_chars`
detects invisible/bidi characters (a person would approve a text different
from what they see).

The session of a ``target_fact`` is never taken from the caller: the service
takes it from the live :class:`~pwnproxy.services.session.manager.SessionManager`
the route passes in (the server decides which engagement a fact belongs to).
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from sqlalchemy import Integer, String, Text, delete, func, select, text, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from pwnproxy.services.hunt.sanitize import normalize_host, sanitize_text
from pwnproxy.services.pwnagent.content_guard import strip_hidden_chars
from pwnproxy.services.pwnagent.host_mentions import target_mention
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.config_dir import config_dir

#: Maximum length of a lesson's text (D7: "hasta 1000 caracteres").
MAX_TEXT_CHARS = 1000

#: Maximum length of one tag; the stored list is capped too.
MAX_TAG_CHARS = 64
MAX_TAGS = 20

#: The four kinds and three statuses of the spec.
LessonKind = Literal["technique", "false_positive", "target_fact", "preference"]
LessonStatus = Literal["proposed", "active", "archived"]

KINDS: tuple[str, ...] = ("technique", "false_positive", "target_fact", "preference")
STATUSES: tuple[str, ...] = ("proposed", "active", "archived")

#: How many lessons ``recall_lessons`` answers and how many the digest carries.
RECALL_LIMIT = 10
DIGEST_LIMIT = 5

#: Characters kept from one lesson in the digest, so 5 lessons cannot eat the
#: whole 6144-byte digest cap on their own.
DIGEST_TEXT_CHARS = 240

#: Reason reported when a lesson is refused for naming an in-scope host.
HOST_IN_LESSON_DETAIL = "lesson names a host that is in the current scope"

#: Reason reported when the text carries something :func:`sanitize_text` redacts.
SECRET_IN_LESSON_DETAIL = "lesson contains a detected secret"

#: Reason reported when the text or tags carry invisible/bidi characters.
HIDDEN_CHARS_DETAIL = "lesson contains hidden characters"

#: Reason reported when a ``target_fact`` has no host.
TARGET_FACT_NEEDS_HOST_DETAIL = "target_fact requires a host"

#: Reason reported when a ``target_fact`` has no session (no active session).
TARGET_FACT_NEEDS_SESSION_DETAIL = "target_fact requires an active session"

#: Reason reported when the host does not look like a host name.
INVALID_HOST_DETAIL = "host is not a valid host name"

#: Hostname label: letters/digits hyphen-separated, no leading/trailing hyphen.
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?$")

__all__ = [
    "DIGEST_LIMIT",
    "DIGEST_TEXT_CHARS",
    "HIDDEN_CHARS_DETAIL",
    "HOST_IN_LESSON_DETAIL",
    "INVALID_HOST_DETAIL",
    "KINDS",
    "MAX_TAGS",
    "MAX_TAG_CHARS",
    "MAX_TEXT_CHARS",
    "RECALL_LIMIT",
    "SECRET_IN_LESSON_DETAIL",
    "STATUSES",
    "TARGET_FACT_NEEDS_HOST_DETAIL",
    "TARGET_FACT_NEEDS_SESSION_DETAIL",
    "AgentLessonORM",
    "AgentLessonUseORM",
    "LessonKind",
    "LessonNotFound",
    "LessonRefusal",
    "LessonService",
    "LessonStatus",
    "LessonStorage",
    "LessonValidationError",
    "MemoryBase",
    "default_memory_engine",
    "fts5_available",
    "lesson_from_row",
    "sanitize_tags",
    "validate_host",
    "validate_lesson",
]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


class MemoryBase(DeclarativeBase):
    pass


class AgentLessonORM(MemoryBase):
    """One lesson: ``agent_lessons`` table (D7)."""

    __tablename__ = "agent_lessons"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(String(20), default="technique")
    text: Mapped[str] = mapped_column(Text, default="")
    #: Space-separated, lowercased labels.
    tags: Mapped[str] = mapped_column(String(512), default="")
    #: ``target_fact`` only: the session it belongs to and the host it is about.
    session: Mapped[str | None] = mapped_column(String(128), nullable=True, default=None)
    host: Mapped[str | None] = mapped_column(String(253), nullable=True, default=None)
    #: Where the lesson came from (D7's "de qué corrida y tarea salió").
    source_run: Mapped[str | None] = mapped_column(String(64), nullable=True, default=None)
    source_task: Mapped[str | None] = mapped_column(String(64), nullable=True, default=None)
    status: Mapped[str] = mapped_column(String(20), default="proposed")
    #: Who proposed it (role key or participant id).
    author: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[str] = mapped_column(String(40), default=_utc_now_iso)
    updated_at: Mapped[str] = mapped_column(String(40), default=_utc_now_iso)
    approved_by: Mapped[str | None] = mapped_column(String(64), nullable=True, default=None)
    approved_at: Mapped[str | None] = mapped_column(String(40), nullable=True, default=None)
    #: How many times a recall returned it and when the last one was.
    use_count: Mapped[int] = mapped_column(Integer, default=0)
    last_used_at: Mapped[str | None] = mapped_column(String(40), nullable=True, default=None)


class AgentLessonUseORM(MemoryBase):
    """One recall: ``agent_lesson_uses`` tracks which task used which lesson."""

    __tablename__ = "agent_lesson_uses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    lesson_id: Mapped[int] = mapped_column(Integer, index=True)
    run_id: Mapped[str | None] = mapped_column(String(64), nullable=True, default=None)
    task_id: Mapped[str | None] = mapped_column(String(64), nullable=True, default=None)
    used_at: Mapped[str] = mapped_column(String(40), default=_utc_now_iso)


def default_memory_engine() -> AsyncEngine:
    """Build the async engine for the global ``memory.db`` (D7).

    Mirrors :func:`pwnproxy.services.agents.storage.default_agents_engine`:
    the same ``config_dir()``-based global pattern, so the lessons live next
    to ``agents.db`` and ``ai_usage.db`` and not inside one session folder.
    """
    db_path = config_dir() / "memory.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    return create_async_engine(f"sqlite+aiosqlite:///{db_path.absolute().as_posix()}", echo=False)


def fts5_available() -> bool:
    """Whether this SQLite build answers ``fts5`` queries.

    Checked on an in-memory connection so no file is touched; a build without
    FTS5 is a supported deployment (spec: the search falls back to ``LIKE``).
    """
    import sqlite3

    try:
        conn = sqlite3.connect(":memory:")
    except sqlite3.Error:
        return False
    try:
        conn.execute("CREATE VIRTUAL TABLE _probe USING fts5(x)")
        return True
    except sqlite3.OperationalError:
        return False
    finally:
        conn.close()


# ── Validation ───────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class LessonRefusal:
    """Why a lesson was refused: a code and the human sentence."""

    code: str
    detail: str


def sanitize_tags(tags: Iterable[str] | str | None) -> str:
    """Normalize tags to the stored space-separated lowercase form."""
    if tags is None:
        return ""
    if isinstance(tags, str):
        items = tags.replace(",", " ").split()
    else:
        items = [part for tag in tags for part in str(tag).replace(",", " ").split()]
    cleaned: list[str] = []
    for item in items:
        slug = re.sub(r"\s+", "-", item.strip().lower())[:MAX_TAG_CHARS]
        if slug and slug not in cleaned:
            cleaned.append(slug)
    return " ".join(cleaned[:MAX_TAGS])


def validate_host(host: str | None) -> str | None:
    """The normalized host, or ``None`` when *host* does not look like a host.

    Accepts a hostname (dotted labels, each one :data:`_LABEL_RE`) or an IPv4
    literal; a single label without a dot is accepted only as ``localhost``
    (or with a port). Anything else -- free text, a URL path, a sentence --
    is not a host and is refused so it cannot travel into the digest.
    """
    import ipaddress

    normalized = normalize_host(host or "")
    if not normalized:
        return None
    hostname, _, port = normalized.partition(":")
    if port and not port.isdigit():
        return None
    candidate = hostname.strip("[]")
    try:
        ipaddress.ip_address(candidate)
        return normalized
    except ValueError:
        pass
    if "." not in candidate:
        return normalized if candidate == "localhost" else None
    labels = candidate.split(".")
    if not all(_LABEL_RE.match(label) for label in labels):
        return None
    return normalized


def validate_lesson(
    *,
    kind: str,
    text: str,
    host: str | None = None,
    session: str | None = None,
    scope: ScopeConfig | None = None,
    tags: str = "",
) -> LessonRefusal | None:
    """The ONE lesson validation rule, shared by propose, edit and approve.

    Order:

    1. ``kind``/``text`` shape (the body model checks lengths too; this keeps
       the service path honest when called directly).
    2. hidden characters: :func:`strip_hidden_chars` replaces an invisible or
       bidirectional character with a visible marker; if it changes the text
       or the tags, a person would approve something different from what they
       read -- refused.
    3. a detected secret: ``sanitize_text`` redacts something on *text* or
       *tags* -- the lesson would persist a secret, refused.
    4. ``target_fact``: needs a valid host and a session; it is the one kind
       allowed to name a host, and it is only recalled in its own session.
    5. any other kind: refused when *text* or *tags* names a host of the live
       scope (``host_mentions.target_mention``, the project's one detector:
       URLs, bare host:port, IPs, percent-encoded forms, ``*.x`` apexes).
    """
    if kind not in KINDS:
        return LessonRefusal("invalid_kind", f"invalid lesson kind {kind!r}")
    if not text or not text.strip():
        return LessonRefusal("empty_text", "lesson text is required")
    if len(text) > MAX_TEXT_CHARS:
        return LessonRefusal("text_too_long", f"lesson text exceeds {MAX_TEXT_CHARS} characters")
    if strip_hidden_chars(text) != text:
        return LessonRefusal("hidden_characters", HIDDEN_CHARS_DETAIL)
    if tags and strip_hidden_chars(tags) != tags:
        return LessonRefusal("hidden_characters", HIDDEN_CHARS_DETAIL)
    if sanitize_text(text) != text:
        return LessonRefusal("secret", SECRET_IN_LESSON_DETAIL)
    if tags and sanitize_text(tags) != tags:
        return LessonRefusal("secret", SECRET_IN_LESSON_DETAIL)
    if kind == "target_fact":
        if not validate_host(host):
            return LessonRefusal("host_required", TARGET_FACT_NEEDS_HOST_DETAIL)
        if not session:
            return LessonRefusal("session_required", TARGET_FACT_NEEDS_SESSION_DETAIL)
        return None
    if scope is not None:
        named = _scope_host_mention(scope, text) or (
            _scope_host_mention(scope, tags) if tags else ""
        )
        if named:
            return LessonRefusal("scope_host", f"{HOST_IN_LESSON_DETAIL}: {named}")
    return None


def _scope_host_mention(scope: ScopeConfig, value: str) -> str:
    """First host of the scope named in *value*, using the one detector.

    ``host_mentions.target_mention`` is the project's single host-mention
    detector (URLs, bare ``host:port``, IPs, percent-encoded forms, ``*.x``
    apexes). Its ``is_target_name`` also requires ``scope.enabled``; for a
    lesson the rule is "a host of the scope" -- one the operator wrote in
    either list -- no matter whether the gate is switched on right now: a
    lesson is recalled across sessions forever, so an off scope must not let
    the target's name be baked into one. With no patterns there is no name
    to refuse, which is what leaving the scope untouched gives.
    """
    if not (scope.in_scope or scope.out_of_scope):
        return ""
    if scope.enabled:
        return target_mention(scope, value)
    enabled_scope = ScopeConfig(
        {
            "in_scope": list(scope.in_scope),
            "out_of_scope": list(scope.out_of_scope),
            "enabled": True,
        }
    )
    return target_mention(enabled_scope, value)


# ── Row rendering ────────────────────────────────────────────────────────────


def lesson_from_row(row: AgentLessonORM) -> dict[str, Any]:
    """Read-model of one lesson row (the REST/service item shape)."""
    return {
        "id": row.id,
        "kind": row.kind,
        "text": row.text,
        "tags": [part for part in row.tags.split() if part],
        "session": row.session,
        "host": row.host,
        "source_run": row.source_run,
        "source_task": row.source_task,
        "status": row.status,
        "author": row.author,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
        "approved_by": row.approved_by,
        "approved_at": row.approved_at,
        "use_count": row.use_count,
        "last_used_at": row.last_used_at,
    }


# ── Query building (model text never reaches FTS5 as a query) ───────────────


def _query_tokens(query: str) -> list[str]:
    """Split a model-supplied query into plain words.

    Everything that is not a letter/digit is a separator; the tokens are
    quoted later, so FTS5 operators (``OR``, ``AND``, ``NOT``, ``NEAR``),
    column filters (``text:``) and prefix syntax (``*``) can never be parsed
    as syntax: they are literal words.
    """
    return [token for token in re.split(r"[^\w]+", query.lower()) if token]


def _fts_query(tokens: Sequence[str]) -> str:
    """Build the FTS5 MATCH expression for *tokens* (all quoted, OR'ed).

    Each token is a quoted string (internal quotes doubled), which FTS5 reads
    as a literal phrase; tokens are OR'ed so a query "login bruteforce"
    matches a lesson holding only one of the two words.
    """
    quoted = ['"' + token.replace('"', '""') + '"' for token in tokens]
    return " OR ".join(quoted)


def _session_visible(row: AgentLessonORM, session: str | None) -> bool:
    """One lesson's visibility from *session* (the spec's isolation rule)."""
    if row.kind != "target_fact":
        return True
    return row.session is not None and session is not None and row.session == session


def _like_match(row: AgentLessonORM, tokens: Sequence[str]) -> bool:
    """Whether *row* matches *tokens* the way FTS5 does (OR, literal words)."""
    haystack = f"{row.text} {row.tags}".lower()
    return any(re.search(re.escape(token), haystack) for token in tokens)


class LessonStorage:
    """Async repository over the global ``memory.db`` (D7, task 4.1)."""

    def __init__(self, engine: AsyncEngine, *, fts: bool | None = None) -> None:
        self._engine = engine
        self._factory = async_sessionmaker(engine, expire_on_commit=False)
        self._ready = False
        self._lock = asyncio.Lock()
        self._fts = fts

    @property
    def engine(self) -> AsyncEngine:
        return self._engine

    @property
    def fts_enabled(self) -> bool:
        """Whether this storage uses the FTS5 virtual table (detected once)."""
        if self._fts is None:
            self._fts = fts5_available()
        return self._fts

    async def create_table(self) -> None:
        """Create the tables, WAL, the FTS5 table and its triggers (idempotent)."""
        if self._ready:
            return
        async with self._lock:
            if self._ready:
                return
            async with self._engine.begin() as conn:
                await conn.run_sync(MemoryBase.metadata.create_all)
                await conn.exec_driver_sql("PRAGMA journal_mode=WAL")
                if self.fts_enabled:
                    await self._create_fts(conn)
            self._ready = True

    @staticmethod
    async def _create_fts(conn: Any) -> None:
        """FTS5 external-content table + the three sync triggers + rebuild."""
        await conn.exec_driver_sql(
            "CREATE VIRTUAL TABLE IF NOT EXISTS agent_lessons_fts "
            "USING fts5(text, tags, content='agent_lessons', content_rowid='id')"
        )
        await conn.exec_driver_sql(
            "CREATE TRIGGER IF NOT EXISTS agent_lessons_fts_ai "
            "AFTER INSERT ON agent_lessons BEGIN "
            "INSERT INTO agent_lessons_fts(rowid, text, tags) "
            "VALUES (new.id, new.text, new.tags); END"
        )
        await conn.exec_driver_sql(
            "CREATE TRIGGER IF NOT EXISTS agent_lessons_fts_ad "
            "AFTER DELETE ON agent_lessons BEGIN "
            "INSERT INTO agent_lessons_fts(agent_lessons_fts, rowid, text, tags) "
            "VALUES ('delete', old.id, old.text, old.tags); END"
        )
        await conn.exec_driver_sql(
            "CREATE TRIGGER IF NOT EXISTS agent_lessons_fts_au "
            "AFTER UPDATE OF text, tags ON agent_lessons BEGIN "
            "INSERT INTO agent_lessons_fts(agent_lessons_fts, rowid, text, tags) "
            "VALUES ('delete', old.id, old.text, old.tags); "
            "INSERT INTO agent_lessons_fts(rowid, text, tags) "
            "VALUES (new.id, new.text, new.tags); END"
        )
        await conn.exec_driver_sql(
            "INSERT INTO agent_lessons_fts(agent_lessons_fts) VALUES('rebuild')"
        )

    # ── writes ──

    async def create_lesson(
        self,
        *,
        kind: str,
        text: str,
        tags: str = "",
        session: str | None = None,
        host: str | None = None,
        source_run: str | None = None,
        source_task: str | None = None,
        status: str = "proposed",
        author: str = "",
    ) -> AgentLessonORM:
        await self.create_table()
        now = _utc_now_iso()
        row = AgentLessonORM(
            kind=kind,
            text=text,
            tags=sanitize_tags(tags),
            session=session,
            host=validate_host(host) if host else None,
            source_run=source_run,
            source_task=source_task,
            status=status,
            author=author,
            created_at=now,
            updated_at=now,
        )
        async with self._factory() as db:
            db.add(row)
            await db.commit()
            await db.refresh(row)
            return row

    async def get_lesson(self, lesson_id: int) -> AgentLessonORM | None:
        await self.create_table()
        async with self._factory() as db:
            return await db.get(AgentLessonORM, lesson_id)

    async def update_lesson(self, lesson_id: int, **fields: Any) -> AgentLessonORM | None:
        """Patch a lesson row in place; ``None`` if there is no such row."""
        await self.create_table()
        if "tags" in fields:
            fields["tags"] = sanitize_tags(fields["tags"])
        if "host" in fields and fields["host"] is not None:
            fields["host"] = validate_host(fields["host"])
        fields["updated_at"] = _utc_now_iso()
        async with self._factory() as db:
            row = await db.get(AgentLessonORM, lesson_id)
            if row is None:
                return None
            for key, value in fields.items():
                setattr(row, key, value)
            await db.commit()
            await db.refresh(row)
            return row

    async def delete_lesson(self, lesson_id: int) -> bool:
        """Delete one lesson and its use rows (``agent_lessons_fts`` follows the trigger)."""
        await self.create_table()
        async with self._factory() as db:
            result = await db.execute(delete(AgentLessonORM).where(AgentLessonORM.id == lesson_id))
            await db.execute(
                delete(AgentLessonUseORM).where(AgentLessonUseORM.lesson_id == lesson_id)
            )
            await db.commit()
            # ``rowcount`` exists on the CursorResult SQLAlchemy returns here
            # but is not on the ``Result`` typing of ``execute``.
            return bool(getattr(result, "rowcount", 0))

    async def record_use(
        self,
        lesson_ids: Sequence[int],
        *,
        run_id: str | None = None,
        task_id: str | None = None,
    ) -> None:
        """Record one recall: one use row per lesson and bump its counter."""
        if not lesson_ids:
            return
        await self.create_table()
        now = _utc_now_iso()
        async with self._factory() as db:
            for lesson_id in lesson_ids:
                db.add(
                    AgentLessonUseORM(
                        lesson_id=lesson_id, run_id=run_id, task_id=task_id, used_at=now
                    )
                )
            await db.execute(
                update(AgentLessonORM)
                .where(AgentLessonORM.id.in_(list(lesson_ids)))
                .values(use_count=AgentLessonORM.use_count + 1, last_used_at=now)
            )
            await db.commit()

    async def has_use_for_run(
        self, lesson_ids: Sequence[int], run_id: str, *, task_id: str | None = None
    ) -> set[int]:
        """Which of *lesson_ids* already carry a use row for *run_id*.

        A lesson counts once per run for the digest: a turn that repeats the
        same recall (the same run, again) must not add a second use row. With
        a *task_id*, the key is per (run, task): a specialist's own recall of
        a lesson the digest already counted for the run still records its use.
        """
        if not lesson_ids:
            return set()
        await self.create_table()
        stmt = select(AgentLessonUseORM.lesson_id).where(
            AgentLessonUseORM.run_id == run_id,
            AgentLessonUseORM.lesson_id.in_(list(lesson_ids)),
        )
        if task_id is None:
            stmt = stmt.where(AgentLessonUseORM.task_id.is_(None))
        else:
            stmt = stmt.where(AgentLessonUseORM.task_id == task_id)
        async with self._factory() as db:
            return {int(row[0]) for row in (await db.execute(stmt)).all()}

    # ── reads ──

    def _filtered_stmt(
        self,
        *,
        status: str | None = None,
        kind: str | None = None,
        session: str | None = None,
        host: str | None = None,
    ) -> Any:
        stmt = select(AgentLessonORM)
        if status is not None:
            stmt = stmt.where(AgentLessonORM.status == status)
        if kind is not None:
            stmt = stmt.where(AgentLessonORM.kind == kind)
        if session is not None:
            stmt = stmt.where(AgentLessonORM.session == session)
        if host is not None:
            normalized = validate_host(host)
            stmt = stmt.where(AgentLessonORM.host == (normalized if normalized is not None else host))
        return stmt

    async def list_lessons(
        self,
        *,
        status: str | None = None,
        kind: str | None = None,
        session: str | None = None,
        host: str | None = None,
        query: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[AgentLessonORM]:
        """List lessons filtered by status/kind/session/host and optional text.

        No ``status`` filter means every status -- this is the management
        listing; the recall path always asks for ``active`` and applies the
        session rule. *query* narrows the filtered rows further (FTS5 when
        available, ``LIKE`` otherwise), **before** the page is cut: the text
        runs on every matching row and only then ``limit``/``offset`` apply,
        so a match older than the first page is still found.
        """
        await self.create_table()
        stmt = self._filtered_stmt(status=status, kind=kind, session=session, host=host)
        tokens = _query_tokens(query) if query and query.strip() else []
        if not tokens:
            stmt = stmt.order_by(AgentLessonORM.id.desc()).limit(limit).offset(offset)
        else:
            stmt = stmt.order_by(AgentLessonORM.id.desc())
        async with self._factory() as db:
            rows = list((await db.execute(stmt)).scalars().all())
        if not tokens:
            return rows
        if self.fts_enabled:
            ids = await self._fts_matches(tokens)
            if ids is not None:
                matched = [row for row in rows if row.id in ids]
            else:
                matched = [row for row in rows if _like_match(row, tokens)]
        else:
            matched = [row for row in rows if _like_match(row, tokens)]
        return matched[offset : offset + limit]

    async def _fts_matches(self, tokens: Sequence[str]) -> set[int] | None:
        """Row ids the FTS5 table matches, or ``None`` when the query was refused."""
        await self.create_table()
        machine = _fts_query(tokens)
        try:
            async with self._factory() as db:
                result = await db.execute(
                    text("SELECT rowid FROM agent_lessons_fts WHERE agent_lessons_fts MATCH :query"),
                    {"query": machine},
                )
                return {int(row[0]) for row in result.all()}
        except OperationalError:
            return None

    async def _fts_ranked(self, tokens: Sequence[str]) -> list[int] | None:
        """Row ids FTS5 matches, ordered by relevance (``bm25``, lower = better).

        ``None`` when FTS5 refuses the query (caller falls back to ``LIKE``).
        """
        await self.create_table()
        machine = _fts_query(tokens)
        try:
            async with self._factory() as db:
                result = await db.execute(
                    text(
                        "SELECT rowid FROM agent_lessons_fts "
                        "WHERE agent_lessons_fts MATCH :query "
                        "ORDER BY bm25(agent_lessons_fts)"
                    ),
                    {"query": machine},
                )
                return [int(row[0]) for row in result.all()]
        except OperationalError:
            return None

    async def search_lessons(
        self,
        *,
        query: str,
        session: str | None,
        limit: int = RECALL_LIMIT,
    ) -> list[AgentLessonORM]:
        """Active lessons a session may recall for *query* (the spec's rule).

        Only ``status == "active"``; a ``target_fact`` only when its ``session``
        equals the caller's (other kinds cross sessions). Through FTS5 when
        available, else a ``LIKE`` pass; a query FTS5 refuses falls back too.

        Ordering: with a query, by relevance (``bm25``), then newest; without
        one, a ``target_fact`` of the session and a ``preference`` first, then
        the rest, and inside each group the most recently approved first.
        ``use_count`` never decides the order (a repeated recall would then
        freeze the first five forever and a new lesson would never surface).
        """
        await self.create_table()
        tokens = _query_tokens(query)
        async with self._factory() as db:
            rows = list(
                (await db.execute(select(AgentLessonORM).where(AgentLessonORM.status == "active")))
                .scalars()
                .all()
            )
        rows = [row for row in rows if _session_visible(row, session)]
        if not tokens:
            ranked = self._digest_order(rows)
            return ranked[:limit]
        if self.fts_enabled:
            order = await self._fts_ranked(tokens)
            if order is not None:
                position = {rowid: index for index, rowid in enumerate(order)}
                # A row absent from the FTS result does not match; a tie on
                # bm25 (the same position is impossible) keeps the newest first.
                matched = sorted(
                    (row for row in rows if row.id in position),
                    key=lambda r: (position[r.id], self._recency_key(r)),
                )
                return matched[:limit]
            matched = [row for row in rows if _like_match(row, tokens)]
        else:
            matched = [row for row in rows if _like_match(row, tokens)]
        matched.sort(key=self._recency_key, reverse=True)
        return matched[:limit]

    @staticmethod
    def _recency_key(row: AgentLessonORM) -> tuple[str, int]:
        """The most recently approved lesson first (ties: the newest id)."""
        return (row.approved_at or row.created_at or "", row.id)

    @staticmethod
    def _digest_order(rows: Sequence[AgentLessonORM]) -> list[AgentLessonORM]:
        """No-query order for the digest: session facts + preferences first."""
        preferred = {"target_fact", "preference"}
        first_group = [row for row in rows if row.kind in preferred]
        rest = [row for row in rows if row.kind not in preferred]
        first_group.sort(key=LessonStorage._recency_key, reverse=True)
        rest.sort(key=LessonStorage._recency_key, reverse=True)
        return first_group + rest

    async def uses_for(self, lesson_id: int) -> list[dict[str, Any]]:
        """Every recorded use of one lesson (who recalled it: run/task/time)."""
        await self.create_table()
        stmt = (
            select(AgentLessonUseORM)
            .where(AgentLessonUseORM.lesson_id == lesson_id)
            .order_by(AgentLessonUseORM.id.desc())
        )
        async with self._factory() as db:
            rows = (await db.execute(stmt)).scalars().all()
        return [
            {"run_id": row.run_id, "task_id": row.task_id, "used_at": row.used_at} for row in rows
        ]

    async def uses_for_many(self, lesson_ids: Sequence[int]) -> dict[int, list[dict[str, Any]]]:
        """Every lesson's uses in one query (the listing carries them too)."""
        if not lesson_ids:
            return {}
        await self.create_table()
        stmt = (
            select(AgentLessonUseORM)
            .where(AgentLessonUseORM.lesson_id.in_(list(lesson_ids)))
            .order_by(AgentLessonUseORM.id.desc())
        )
        async with self._factory() as db:
            rows = (await db.execute(stmt)).scalars().all()
        grouped: dict[int, list[dict[str, Any]]] = {lesson_id: [] for lesson_id in lesson_ids}
        for row in rows:
            grouped.setdefault(row.lesson_id, []).append(
                {"run_id": row.run_id, "task_id": row.task_id, "used_at": row.used_at}
            )
        return grouped

    async def count(self, *, status: str | None = None) -> int:
        await self.create_table()
        stmt = select(func.count()).select_from(AgentLessonORM)
        if status is not None:
            stmt = stmt.where(AgentLessonORM.status == status)
        async with self._factory() as db:
            return int((await db.execute(stmt)).scalar_one())


# ── Service: the single mutation point for lessons ───────────────────────────


class LessonNotFound(LookupError):
    """No lesson with this id (404)."""


class LessonValidationError(ValueError):
    """The lesson was refused by :func:`validate_lesson` (422)."""

    def __init__(self, refusal: LessonRefusal) -> None:
        super().__init__(refusal.detail)
        self.refusal = refusal


class LessonService:
    """Propose / edit / activate / archive / delete / recall over ``memory.db``.

    Every mutation goes through :func:`validate_lesson` (with the live scope
    when one is given) and the status machine of the spec:

    * ``propose`` always creates ``proposed`` -- the agent can never create an
      ``active`` lesson itself;
    * ``activate`` moves a lesson to ``active`` after re-validating it (a
      lesson edited by an older code path must not slip a secret or a scope
      host in through the approve button); activating an ``archived`` one is
      allowed -- a person may bring a lesson back to life, there is no
      conflict status because the state machine is a flat set of three;
    * ``edit`` may patch ``text``/``tags``/``kind``/``host`` -- the merged
      result is re-validated before it is written;
    * ``archive`` moves to ``archived`` (never recalled again);
    * ``delete`` removes the row (and its uses).

    The session of a ``target_fact`` is passed by the caller (the REST route
    takes it from the active :class:`SessionManager`, never from the request
    body), so a token cannot write a fact into another engagement.
    """

    def __init__(
        self,
        storage: LessonStorage,
        *,
        get_session_name: Callable[[], str | None] | None = None,
    ) -> None:
        self._storage = storage
        #: Fallback source of the active session name (the REST wiring passes
        #: ``lambda: session_manager.active_name``). ``None`` for a bare service
        #: in tests: then a caller must pass ``session`` explicitly.
        self._get_session_name = get_session_name

    @property
    def storage(self) -> LessonStorage:
        return self._storage

    def _resolve_session(self, session: str | None) -> str | None:
        """The explicit session if given, else the live active one, else ``None``."""
        if session is not None:
            return session
        if self._get_session_name is not None:
            return self._get_session_name()
        return None

    async def propose(
        self,
        *,
        kind: str,
        text: str,
        tags: str = "",
        host: str | None = None,
        session: str | None = None,
        source_run: str | None = None,
        source_task: str | None = None,
        author: str = "",
        scope: ScopeConfig | None = None,
    ) -> AgentLessonORM:
        """Create a ``proposed`` lesson (the agent's only way in)."""
        session = self._resolve_session(session)
        refusal = validate_lesson(kind=kind, text=text, host=host, session=session, tags=tags, scope=scope)
        if refusal is not None:
            raise LessonValidationError(refusal)
        kind_value = kind
        session_value = session if kind_value == "target_fact" else None
        host_value = host if kind_value == "target_fact" else None
        return await self._storage.create_lesson(
            kind=kind_value,
            text=text,
            tags=tags,
            session=session_value,
            host=host_value,
            source_run=source_run,
            source_task=source_task,
            status="proposed",
            author=author,
        )

    async def get(self, lesson_id: int) -> dict[str, Any]:
        row = await self._storage.get_lesson(lesson_id)
        if row is None:
            raise LessonNotFound("Lesson not found")
        item = lesson_from_row(row)
        item["uses"] = await self._storage.uses_for(lesson_id)
        return item

    async def list(
        self,
        *,
        status: str | None = None,
        kind: str | None = None,
        session: str | None = None,
        host: str | None = None,
        query: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Listing rows, each carrying its ``uses`` (the spec's provenance)."""
        rows = await self._storage.list_lessons(
            status=status, kind=kind, session=session, host=host, query=query, limit=limit, offset=offset
        )
        uses = await self._storage.uses_for_many([row.id for row in rows])
        items: list[dict[str, Any]] = []
        for row in rows:
            item = lesson_from_row(row)
            item["uses"] = uses.get(row.id, [])
            items.append(item)
        return items

    async def edit(
        self,
        lesson_id: int,
        *,
        text: str | None = None,
        tags: str | None = None,
        kind: str | None = None,
        host: str | None = None,
        session: str | None = None,
        scope: ScopeConfig | None = None,
    ) -> dict[str, Any]:
        """Patch a lesson; the merged result is re-validated before writing.

        *session* is the live active session (the route reads it from the
        ``SessionManager``): turning a lesson into a ``target_fact`` takes it
        from there, so the kind change is not refused for a missing session.
        """
        row = await self._storage.get_lesson(lesson_id)
        if row is None:
            raise LessonNotFound("Lesson not found")
        session = self._resolve_session(session)
        new_kind = kind if kind is not None else row.kind
        new_text = text if text is not None else row.text
        new_tags = tags if tags is not None else row.tags
        new_host = host if host is not None else row.host
        if new_kind == "target_fact":
            new_session = row.session if row.session is not None else session
        else:
            new_session = None
            new_host = None
        refusal = validate_lesson(
            kind=new_kind, text=new_text, host=new_host, session=new_session, tags=new_tags, scope=scope
        )
        if refusal is not None:
            raise LessonValidationError(refusal)
        fields: dict[str, Any] = {}
        if text is not None:
            fields["text"] = new_text
        if tags is not None:
            fields["tags"] = new_tags
        if kind is not None:
            fields["kind"] = new_kind
            fields["session"] = new_session
            fields["host"] = new_host
        elif host is not None and new_kind == "target_fact":
            fields["host"] = new_host
        updated = await self._storage.update_lesson(lesson_id, **fields)
        if updated is None:
            raise LessonNotFound("Lesson not found")
        return lesson_from_row(updated)

    async def activate(
        self,
        lesson_id: int,
        *,
        approver: str = "human",
        scope: ScopeConfig | None = None,
    ) -> dict[str, Any]:
        """Move a lesson to ``active`` (D7: only a ``full`` token gets here)."""
        row = await self._storage.get_lesson(lesson_id)
        if row is None:
            raise LessonNotFound("Lesson not found")
        refusal = validate_lesson(
            kind=row.kind, text=row.text, host=row.host, session=row.session, tags=row.tags, scope=scope
        )
        if refusal is not None:
            raise LessonValidationError(refusal)
        now = _utc_now_iso()
        updated = await self._storage.update_lesson(
            lesson_id, status="active", approved_by=approver, approved_at=now
        )
        if updated is None:
            raise LessonNotFound("Lesson not found")
        return lesson_from_row(updated)

    async def archive(self, lesson_id: int) -> dict[str, Any]:
        row = await self._storage.get_lesson(lesson_id)
        if row is None:
            raise LessonNotFound("Lesson not found")
        updated = await self._storage.update_lesson(lesson_id, status="archived")
        if updated is None:
            raise LessonNotFound("Lesson not found")
        return lesson_from_row(updated)

    async def delete(self, lesson_id: int) -> None:
        if not await self._storage.delete_lesson(lesson_id):
            raise LessonNotFound("Lesson not found")

    async def recall(
        self,
        *,
        query: str,
        session: str | None,
        run_id: str | None = None,
        task_id: str | None = None,
        limit: int = RECALL_LIMIT,
        record: bool = True,
    ) -> list[dict[str, Any]]:
        """Active lessons visible to *session* matching *query* (at most *limit*).

        Records the recall (``agent_lesson_uses`` + use counters) unless
        *record* is False (a dry listing). The dedupe key is per run and per
        TASK when a *task_id* is given: the spec asks to know which lessons
        each task used, so a specialist's ``recall_lessons`` call records its
        own use per (run, task) even when the digest already counted that
        lesson for the run. The digest path (``run_id`` only, no *task_id*)
        keeps one use per run: it is rebuilt every turn of the same run.
        """
        rows = await self._storage.search_lessons(query=query, session=session, limit=limit)
        if not rows:
            return []
        if record:
            ids = [row.id for row in rows]
            if run_id is not None:
                already = await self._storage.has_use_for_run(ids, run_id, task_id=task_id)
                ids = [lesson_id for lesson_id in ids if lesson_id not in already]
            await self._storage.record_use(ids, run_id=run_id, task_id=task_id)
        return [lesson_from_row(row) for row in rows]

    async def recall_for_digest(
        self,
        *,
        session: str | None,
        run_id: str,
        limit: int = DIGEST_LIMIT,
        record: bool = True,
    ) -> list[dict[str, Any]]:
        """Top active lessons for the digest; the use is counted once per run."""
        return await self.recall(
            query="", session=session, run_id=run_id, task_id=None, limit=limit, record=record
        )
