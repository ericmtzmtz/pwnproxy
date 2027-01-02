"""Self-cleanup memory: remember what a run CREATED with a POST, so deleting
exactly that resource later needs no human approval.

A specialist that creates throwaway objects while probing a target (a user, a
project, a note...) is expected to remove them before its run ends. Deleting
is normally a destructive action that asks for approval; this module records
the identity of each resource the run ITSELF created (read from the ``POST``
response) and lets :meth:`SelfCleanup.consume` prove, later, that a ``DELETE``
targets exactly one of them. The decision is made by this code, never by the
model, and only for the two repeatable request tools (``replay_flow`` and
``repeater_send``) whose method and URL the permission fold resolved.

The table ``hunt_created_resources`` lives in the SAME per-session ``hunt.db``
the rest of pwnagent lives in, on the same dedicated :class:`PwnAgentBase`
metadata as the work board and the host request counter (additive pass, like
every other table there: ``PwnAgentStorage.create_table`` imports this module
lazily so its table is always registered before ``create_all`` runs).

The match is deliberately narrow and purely textual:

* the ``run_id`` of the row must be the run asking (a second run never
  benefits from a first run's leftovers);
* the origin must be identical: ``<scheme>://<host>:<effective port>``. A
  ``DELETE`` to another scheme, host or port never matches even with the same
  path;
* the URL must carry no query and no fragment, and its raw path must be
  exactly ``<collection path>/<resource id>`` -- a literal string comparison
  with nothing removed. Percent-encoding tricks (``%2F``), ``..`` segments,
  extra path segments and dot segments never match, by construction (a
  different string simply does not equal the recorded one);
* the row is DELETED with a conditional ``DELETE ... WHERE id = :id`` whose
  ``rowcount`` must be 1, so two concurrent ``DELETE`` requests for the same
  resource cannot both win: exactly one consumer reads a row back.

Every database failure is a warning and reads as "no match": a broken table
never breaks the tool call, and it never grants anything either (the caller
then pauses for approval as it always did).
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import Integer, Text, delete, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker
from sqlalchemy.orm import Mapped, mapped_column

from pwnproxy.services.hunt.storage import utc_now_iso
from pwnproxy.services.pwnagent.storage import PwnAgentBase

logger = logging.getLogger(__name__)

#: The only tools whose POST records a creation and whose DELETE may consume
#: it (the same set :data:`pwnproxy.services.pwnagent.loop.REPEATABLE_REQUEST_TOOLS`
#: keeps for the sending mark).
SOURCE_TOOLS: frozenset[str] = frozenset({"replay_flow", "repeater_send"})

#: A valid resource id: starts with an URL-path-safe character and carries no
#: slash, no percent sign and no whitespace, at most 128 characters.
RESOURCE_ID_RE = re.compile(r"^[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,127}$")

#: Keys tried, in order, at the top level of a JSON object for its id.
_ID_KEYS = ("id", "Id", "ID")

#: Containers checked, in order, when the top level carries no id.
_NESTED_CONTAINERS = ("data", "result")


# ── ORM ──────────────────────────────────────────────────────────────────────


class HuntCreatedResourceORM(PwnAgentBase):
    """One resource a run created with a POST (self-cleanup memory).

    ``(run_id, origin, collection_path, resource_id)`` identifies the resource
    for the exact-match rule; ``task_id`` is returned on consume so the caller
    can credit the cleanup to the task that created the resource and
    ``source`` records which tool observed the POST.
    """

    __tablename__ = "hunt_created_resources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(Text, default="")
    task_id: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    #: ``<scheme>://<host>:<effective port>``, normalized by :func:`_origin_of`.
    origin: Mapped[str] = mapped_column(Text, default="")
    #: The POST target's path, with no query and no trailing slash.
    collection_path: Mapped[str] = mapped_column(Text, default="")
    resource_id: Mapped[str] = mapped_column(Text, default="")
    #: ``replay_flow`` or ``repeater_send``.
    source: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[str] = mapped_column(Text, default="")


@dataclass(frozen=True)
class CreatedResource:
    """A recorded creation that a ``DELETE`` just consumed (one-shot)."""

    run_id: str
    task_id: str | None
    origin: str
    collection_path: str
    resource_id: str
    source: str


# ── Pure helpers ─────────────────────────────────────────────────────────────


def _valid_id_payload(value: Any) -> str | None:
    """Normalize one candidate id value to a string, or ``None`` if invalid.

    A non-empty string or an integer (never a boolean, never a float) that
    matches :data:`RESOURCE_ID_RE` after stringification.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        text = str(value)
    elif isinstance(value, str):
        text = value
    else:
        return None
    if RESOURCE_ID_RE.fullmatch(text) is None:
        return None
    return text


def _id_from_json_object(payload: dict[str, Any]) -> str | None:
    """Read an id from a decoded JSON object: top level first, then ``data``/``result``."""
    for key in _ID_KEYS:
        if key in payload:
            candidate = _valid_id_payload(payload[key])
            if candidate is not None:
                return candidate
    for container in _NESTED_CONTAINERS:
        nested = payload.get(container)
        if isinstance(nested, dict):
            for key in _ID_KEYS:
                if key in nested:
                    candidate = _valid_id_payload(nested[key])
                    if candidate is not None:
                        return candidate
    return None


def _decode_json_body(body: Any) -> dict[str, Any] | None:
    """Decode a JSON object body (already-parsed dict or raw bytes/str)."""
    if isinstance(body, dict):
        return body
    if isinstance(body, (bytes, bytearray)):
        try:
            text = body.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return None
    elif isinstance(body, str):
        text = body
    else:
        return None
    stripped = text.strip()
    if not stripped:
        return None
    try:
        decoded = json.loads(stripped)
    except (ValueError, TypeError):
        return None
    if isinstance(decoded, dict):
        return decoded
    return None


def _header_value(headers: Any, name: str) -> str | None:
    """Case-insensitive header lookup over a mapping, tuple-list or ``None``."""
    if headers is None:
        return None
    if isinstance(headers, dict):
        for key, value in headers.items():
            if str(key).lower() == name:
                return str(value) if value is not None else None
        return None
    try:
        iterator = list(headers)
    except TypeError:
        return None
    for item in iterator:
        if isinstance(item, (tuple, list)) and len(item) == 2:
            key, value = item
            if str(key).lower() == name:
                return str(value) if value is not None else None
    return None


def _last_path_segment(location: str) -> str | None:
    """Last path segment of a ``Location`` header value, without query/fragment.

    Accepts both an absolute ``Location`` (``http://host/api/items/7``) and a
    relative one (``/api/items/7``, ``items/7``). Returns ``None`` when there
    is nothing usable to take.
    """
    candidate = location.strip()
    if not candidate:
        return None
    parts = urlsplit(candidate)
    path = parts.path
    if path.endswith("/"):
        path = path.rstrip("/")
    if not path:
        return None
    segment = path.rsplit("/", 1)[-1]
    if not segment:
        return None
    return segment


def created_resource_id(headers: Any, body: Any = None) -> str | None:
    """The created resource id from a ``POST`` response, or ``None``.

    Pure. Looks, in order, at:

    1. the ``Location`` header (case-insensitive name match) and its last path
       segment (query and fragment stripped, trailing slash removed);
    2. a shallow JSON read of the body -- ``id``/``Id``/``ID`` at the top
       level, then under ``data`` or ``result``.

    Accepts only a value matching :data:`RESOURCE_ID_RE` (a non-empty string or
    an integer, never a boolean). Anything else (missing header and body,
    invalid body, invalid id value) yields ``None``.
    """
    location = _header_value(headers, "location")
    if location is not None:
        segment = _last_path_segment(location)
        if segment is not None:
            candidate = _valid_id_payload(segment)
            if candidate is not None:
                return candidate

    payload = _decode_json_body(body)
    if payload is not None:
        return _id_from_json_object(payload)
    return None


def _origin_of(url: str) -> str | None:
    """``<scheme>://<host>:<effective port>`` of *url*, or ``None`` if unusable.

    The effective port is the URL's own port when present, else the scheme's
    default (80 for http, 443 for https); so ``http://h/a`` and
    ``http://h:80/a`` share the same origin, while an explicit non-default
    port does not.
    """
    parts = urlsplit(url.strip())
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if not scheme or not host:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    return f"{scheme}://{host}:{port}"


def _has_query_or_fragment(stripped_url: str) -> bool:
    """True when the URL text carries a ``?`` or ``#`` at all.

    Checked on the raw text, not on ``urlsplit``'s parsed fields: an empty
    query (``.../7?``) has ``parts.query == ""`` and would otherwise slip past
    a truthiness test, and the rule says any query string never matches.
    """
    return "?" in stripped_url or "#" in stripped_url


def _split_path(url: str) -> tuple[str, str] | None:
    """``(origin, path)`` of *url*: origin via :func:`_origin_of`, path as-is.

    Returns ``None`` when the URL has no usable scheme/host. The path is kept
    verbatim (no unquoting, no dot-segment collapsing): the exact-match rule
    compares raw strings, so an encoded trick or a ``..`` is simply unequal.
    """
    origin = _origin_of(url)
    if origin is None:
        return None
    parts = urlsplit(url.strip())
    path = parts.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    return origin, path


def _collection_path_of(url: str) -> str:
    """The collection path of a collection URL: its path with no trailing slash."""
    parts = urlsplit(url.strip())
    path = parts.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    return path


# ── Storage ──────────────────────────────────────────────────────────────────


def _ensure_factory(engine: AsyncEngine) -> async_sessionmaker[Any]:
    """A session factory bound to *engine*."""
    return async_sessionmaker(engine, expire_on_commit=False)


async def _record_created(
    engine: AsyncEngine,
    *,
    run_id: str,
    task_id: str | None,
    source: str,
    url: str,
    status: int,
    headers: Any,
    body: Any,
) -> int | None:
    """Store one created resource (2xx POST with a valid id) and return its row id.

    Nothing is stored for a non-2xx response or when :func:`created_resource_id`
    finds no valid id.
    """
    if not (200 <= status < 300):
        return None
    resource_id = created_resource_id(headers, body)
    if resource_id is None:
        return None
    origin = _origin_of(url)
    if origin is None:
        return None
    factory = _ensure_factory(engine)
    async with factory() as session:
        row = HuntCreatedResourceORM(
            run_id=run_id,
            task_id=task_id,
            origin=origin,
            collection_path=_collection_path_of(url),
            resource_id=resource_id,
            source=source,
            created_at=utc_now_iso(),
        )
        session.add(row)
        await session.commit()
        return int(row.id) if row.id is not None else None


async def _consume(engine: AsyncEngine, *, run_id: str, url: str) -> CreatedResource | None:
    """Atomically consume the one recorded creation a ``DELETE`` of *url* matches.

    Deletes the matching row with ``DELETE ... WHERE id = :id`` and answers it
    only when ``rowcount == 1``: a concurrent consumer that lost the race reads
    ``rowcount == 0`` and gets ``None``.
    """
    stripped = url.strip()
    if _has_query_or_fragment(stripped):
        return None
    split = _split_path(url)
    if split is None:
        return None
    origin, path = split
    factory = _ensure_factory(engine)
    async with factory() as session:
        rows = (
            (
                await session.execute(
                    select(
                        HuntCreatedResourceORM.id,
                        HuntCreatedResourceORM.run_id,
                        HuntCreatedResourceORM.task_id,
                        HuntCreatedResourceORM.origin,
                        HuntCreatedResourceORM.collection_path,
                        HuntCreatedResourceORM.resource_id,
                        HuntCreatedResourceORM.source,
                    )
                    .where(HuntCreatedResourceORM.run_id == run_id)
                    .where(HuntCreatedResourceORM.origin == origin)
                    .order_by(HuntCreatedResourceORM.id.asc())
                )
            )
            .all()
        )
        chosen: Any | None = None
        for row in rows:
            if path != f"{row.collection_path}/{row.resource_id}":
                continue
            chosen = row
            break
        if chosen is None:
            return None
        result = await session.execute(
            delete(HuntCreatedResourceORM).where(HuntCreatedResourceORM.id == chosen.id)
        )
        await session.commit()
        if result.rowcount != 1:
            return None
        return CreatedResource(
            run_id=str(chosen.run_id),
            task_id=str(chosen.task_id) if chosen.task_id is not None else None,
            origin=str(chosen.origin),
            collection_path=str(chosen.collection_path),
            resource_id=str(chosen.resource_id),
            source=str(chosen.source),
        )


async def list_created(engine: AsyncEngine, run_id: str | None = None) -> list[CreatedResource]:
    """The recorded creations of *run_id* (or of every run), for tests/audit."""
    factory = _ensure_factory(engine)
    async with factory() as session:
        query = select(
            HuntCreatedResourceORM.run_id,
            HuntCreatedResourceORM.task_id,
            HuntCreatedResourceORM.origin,
            HuntCreatedResourceORM.collection_path,
            HuntCreatedResourceORM.resource_id,
            HuntCreatedResourceORM.source,
        ).order_by(HuntCreatedResourceORM.id.asc())
        if run_id is not None:
            query = query.where(HuntCreatedResourceORM.run_id == run_id)
        rows = (await session.execute(query)).all()
    return [
        CreatedResource(
            run_id=str(row.run_id),
            task_id=str(row.task_id) if row.task_id is not None else None,
            origin=str(row.origin),
            collection_path=str(row.collection_path),
            resource_id=str(row.resource_id),
            source=str(row.source),
        )
        for row in rows
    ]


class SelfCleanup:
    """Per-run memory of the resources a run created, for approval-free cleanup.

    Args:
        engine_provider: Resolves the active session's ``hunt.db`` engine, or
            ``None`` when there is no active session (same shape as
            :class:`~pwnproxy.services.pwnagent.host_budget.HostBudget`).
    """

    def __init__(self, engine_provider: Callable[[], AsyncEngine | None]) -> None:
        self._engine_provider = engine_provider

    async def record(
        self,
        *,
        run_id: str,
        task_id: str | None,
        tool: str,
        method: str,
        url: str,
        status: int,
        headers: Any,
        body: Any,
    ) -> None:
        """Record what *run_id* created: only a 2xx ``POST`` carrying an id.

        A database failure is a warning: the call that produced the response
        already happened and its answer must never be replaced by this error.
        """
        if str(method).upper() != "POST":
            return
        engine = self._engine_provider()
        if engine is None:
            return
        try:
            await _record_created(
                engine,
                run_id=run_id,
                task_id=task_id,
                source=str(tool),
                url=str(url),
                status=int(status),
                headers=headers,
                body=body,
            )
        except (SQLAlchemyError, OSError, ValueError):
            logger.warning(
                "self-cleanup could not record the resource created by run %s (tool=%s)",
                run_id,
                tool,
                exc_info=True,
            )

    async def consume(self, *, run_id: str, url: str) -> CreatedResource | None:
        """Consume the one recorded creation a ``DELETE`` of *url* matches.

        Answers ``None`` on any database failure (a warning is logged): the
        caller then asks for approval exactly as it always did.
        """
        engine = self._engine_provider()
        if engine is None:
            return None
        try:
            return await _consume(engine, run_id=run_id, url=str(url))
        except (SQLAlchemyError, OSError, ValueError):
            logger.warning(
                "self-cleanup could not consume a created resource for run %s",
                run_id,
                exc_info=True,
            )
            return None

    async def discard_run(self, session: Any, run_id: str) -> int:
        """Delete the rows of *run_id* INSIDE the caller's own transaction.

        Used by hunt's close/abandon hooks (which hand over their live
        ``AsyncSession``): the deletion commits or rolls back with the run's
        own status change, so a reverted close leaves the rows in place.
        """
        result = await session.execute(
            delete(HuntCreatedResourceORM).where(HuntCreatedResourceORM.run_id == run_id)
        )
        return int(result.rowcount or 0)


__all__ = [
    "RESOURCE_ID_RE",
    "SOURCE_TOOLS",
    "CreatedResource",
    "HuntCreatedResourceORM",
    "SelfCleanup",
    "created_resource_id",
    "list_created",
]
