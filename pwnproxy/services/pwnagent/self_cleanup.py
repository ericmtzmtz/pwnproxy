"""Self-cleanup memory: remember what a run CREATED with a POST, so that
deleting exactly that resource later needs no human approval (unwired module).

A run that creates throwaway objects (users, projects, notes...) while probing
a target is expected to remove them before it ends. Deleting is normally a
destructive action that asks for approval; this module records the identity of
each resource the run itself created (from the ``POST`` response) and lets
:func:`consume_match` prove, later, that a ``DELETE`` targets exactly one of
them. Every ``delete``-shaped action stays inside the approved set, one
resource per recorded row.

The table ``hunt_created_resources`` lives in the SAME per-session ``hunt.db``
the rest of pwnagent lives in, on the same dedicated :class:`PwnAgentBase`
metadata as the work board and the saved reports (additive pass, like every
other table there). The ORM model lives here, next to the module that uses it,
and registers on :class:`PwnAgentStorage` the same way ``hunt_reports`` does.

The match is deliberately narrow and purely textual:

* the ``run_id`` of the row must be the run asking (a second run never benefits
  from a first run's leftovers);
* the origin must be identical: ``(scheme, host, effective port)``. A
  ``DELETE`` to another port, scheme or host never matches even with the same
  path;
* the final path of the URL must be exactly ``<collection path>/<id>`` -- a
  literal string comparison after removing nothing. Percent-encoding tricks
  (``%2F``, ``%2e%2e``), ``..`` segments, extra path segments, and any query
  string never match, by construction (there is nothing to parse: a different
  string simply does not equal the recorded one).

Consumption is a conditional ``UPDATE`` (``consumed_at`` set only when it is
still empty), so two concurrent ``DELETE`` requests for the same resource
cannot both win: SQLite's row-level write lock plus the ``WHERE consumed_at =
''`` clause means exactly one ``rowcount == 1``, and the other consumer reads
nothing back.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import Integer, Text, delete, select, update
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker
from sqlalchemy.orm import Mapped, mapped_column

from pwnproxy.services.hunt.storage import utc_now_iso
from pwnproxy.services.pwnagent.storage import PwnAgentBase

logger = logging.getLogger(__name__)

#: Longest resource id accepted (URL-path and JSON-value safety guard).
MAX_RESOURCE_ID_LENGTH = 200

#: Keys tried, in order, at the top level of a JSON object for its id.
_ID_KEYS = ("id", "Id", "ID")

#: Containers checked, in order, when the top level carries no id.
_NESTED_CONTAINERS = ("data", "result")


# ── ORM ──────────────────────────────────────────────────────────────────────


class HuntCreatedResourceORM(PwnAgentBase):
    """One resource a run created with a POST (unwired: self-cleanup memory).

    ``(run_id, origin, collection_path, resource_id)`` identifies the resource
    for the exact-match rule in :func:`consume_match`; ``task_id`` is returned
    to the caller on a successful consume so it can credit the cleanup to the
    task that created the resource. ``consumed_at`` is empty until a matching
    ``DELETE`` claims the row, and non-empty afterwards -- the conditional
    ``UPDATE ... WHERE consumed_at = ''`` is what makes consumption atomic.
    """

    __tablename__ = "hunt_created_resources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(Text, default="")
    origin: Mapped[str] = mapped_column(Text, default="")
    collection_path: Mapped[str] = mapped_column(Text, default="")
    resource_id: Mapped[str] = mapped_column(Text, default="")
    task_id: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    origin_ref: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[str] = mapped_column(Text, default="")
    consumed_at: Mapped[str] = mapped_column(Text, default="")


@dataclass(frozen=True)
class ConsumedResource:
    """A recorded creation that a ``DELETE`` just consumed (one-shot)."""

    run_id: str
    task_id: str | None
    origin: str
    collection_path: str
    resource_id: str
    origin_ref: str


# ── Pure helpers ─────────────────────────────────────────────────────────────


def _valid_id_payload(value: Any) -> str | None:
    """Normalize one candidate id value to a string, or ``None`` if invalid.

    A non-empty string or an integer (never a boolean, never a float), with no
    slash character anywhere, at most :data:`MAX_RESOURCE_ID_LENGTH` characters
    after stringification, and no percent-encoding (``%2F`` would smuggle a
    slash past the no-slash rule).
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        text = str(value)
    elif isinstance(value, str):
        text = value
    else:
        return None
    if not text or not text.strip():
        return None
    if "/" in text or "%" in text or len(text) > MAX_RESOURCE_ID_LENGTH:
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


def created_resource_id(
    headers: Any, body: Any = None
) -> str | None:
    """The created resource id from a ``POST`` response, or ``None``.

    Pure. Looks, in order, at:

    1. the ``Location`` header (case-insensitive name match) and its last path
       segment;
    2. a shallow JSON read of the body -- ``id``/``Id``/``ID`` at the top
       level, then under ``data`` or ``result``.

    Accepts only a non-empty string or integer (never a boolean), with no ``/``
    in it, of at most :data:`MAX_RESOURCE_ID_LENGTH` characters. Anything else
    (missing header and body, invalid body, invalid id value) yields ``None``.

    Args:
        headers: Response headers as a mapping (case-insensitive lookup),
            a list of ``(name, value)`` pairs, or ``None``.
        body: The JSON body, either already decoded (a ``dict``) or raw
            (``str``/``bytes``).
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


def _origin_of(url: str) -> str | None:
    """``<scheme>://<host>:<effective port>`` of *url*, or ``None`` if unusable.

    The effective port is the URL's own port when present, else the scheme's
    default (80 for http, 443 for https); so ``http://h/a`` and
    ``http://h:80/a`` share the same origin, while an explicit non-default
    port (``http://h:<other>/a``) does not.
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


# ── Storage ──────────────────────────────────────────────────────────────────


def _collection_path_of(url: str) -> str:
    """The collection path of a collection URL: its path with no trailing slash."""
    parts = urlsplit(url.strip())
    path = parts.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    return path


def _ensure_factory(engine: AsyncEngine) -> async_sessionmaker[Any]:
    """A session factory bound to *engine*."""
    return async_sessionmaker(engine, expire_on_commit=False)


async def record_created(
    engine: AsyncEngine,
    *,
    run_id: str,
    task_id: str | None,
    url: str,
    status: int,
    headers: Any,
    body: Any,
    origin: str | None = None,
) -> int | None:
    """Record what a run created when *status* is 2xx and the response carries an id.

    Nothing is stored for a non-2xx response, or when :func:`created_resource_id`
    finds no valid id.

    Args:
        engine: The session's ``hunt.db`` async engine.
        run_id: The run that created the resource (the only run that may delete
            it without approval -- the match requires an identical run id).
        task_id: The task that issued the ``POST``, returned on consume.
        url: The ``POST`` target collection URL.
        status: The HTTP status of the response.
        headers: The response headers (see :func:`created_resource_id`).
        body: The response body (see :func:`created_resource_id`).
        origin: Optional origin reference of the RESPONSE (the URL the request
            ultimately hit, e.g. after redirects); stored verbatim as
            ``origin_ref`` for audit. The collection path and origin that the
            match uses come from *url*.

    Returns:
        The new row's id, or ``None`` when nothing was stored.
    """
    if not (200 <= status < 300):
        return None
    resource_id = created_resource_id(headers, body)
    if resource_id is None:
        return None
    origin_value = _origin_of(url)
    if origin_value is None:
        return None
    collection_path = _collection_path_of(url)
    factory = _ensure_factory(engine)
    async with factory() as session:
        row = HuntCreatedResourceORM(
            run_id=run_id,
            origin=origin_value,
            collection_path=collection_path,
            resource_id=resource_id,
            task_id=task_id,
            origin_ref=origin if origin is not None else url,
            created_at=utc_now_iso(),
            consumed_at="",
        )
        session.add(row)
        await session.commit()
        return int(row.id) if row.id is not None else None


def match_delete_target(
    run_id: str,
    url: str,
    *,
    stored_run_id: str,
    stored_origin: str,
    stored_collection_path: str,
    stored_resource_id: str,
) -> bool:
    """Pure exact-match rule for a ``DELETE`` against one recorded creation.

    True only when the run ids and origins are identical, the URL carries no
    query string, and its raw path is exactly ``<collection path>/<id>``.
    """
    if run_id != stored_run_id:
        return False
    stripped = url.strip()
    if _has_query_or_fragment(stripped):
        return False
    split = _split_path(url)
    if split is None:
        return False
    origin, path = split
    if origin != stored_origin:
        return False
    expected = f"{stored_collection_path}/{stored_resource_id}"
    return path == expected


async def consume_match(engine: AsyncEngine, run_id: str, url: str) -> ConsumedResource | None:
    """Consume (atomically) the one recorded creation a ``DELETE`` of *url* matches.

    Looks at the rows of *run_id* whose exact-match rule
    (:func:`match_delete_target`) holds for *url*, and consumes the first one by
    a conditional ``UPDATE ... WHERE consumed_at = ''``. Returns the consumed
    row with its ``task_id``; a second call -- or a concurrent one that lost the
    race -- returns ``None``. Returns ``None`` too when *url* does not match
    exactly (another id, host, port, run; any query string; ``..``; an encoded
    slash; extra segments).
    """
    split = _split_path(url)
    if split is None:
        return None
    origin, path = split
    if _has_query_or_fragment(url.strip()):
        return None
    # Candidates are the unconsumed rows of this run at this origin; the pure
    # rule re-checks every field (run, origin, exact raw path) before the
    # conditional UPDATE decides who consumes the one that matches.
    factory = _ensure_factory(engine)
    async with factory() as session:
        rows = (
            (
                await session.execute(
                    select(
                        HuntCreatedResourceORM.id,
                        HuntCreatedResourceORM.run_id,
                        HuntCreatedResourceORM.origin,
                        HuntCreatedResourceORM.collection_path,
                        HuntCreatedResourceORM.resource_id,
                        HuntCreatedResourceORM.task_id,
                        HuntCreatedResourceORM.origin_ref,
                    )
                    .where(HuntCreatedResourceORM.run_id == run_id)
                    .where(HuntCreatedResourceORM.origin == origin)
                    .where(HuntCreatedResourceORM.consumed_at == "")
                    .order_by(HuntCreatedResourceORM.id.asc())
                )
            )
            .all()
        )
        chosen: Any | None = None
        for row in rows:
            if not match_delete_target(
                run_id,
                url,
                stored_run_id=str(row.run_id),
                stored_origin=str(row.origin),
                stored_collection_path=str(row.collection_path),
                stored_resource_id=str(row.resource_id),
            ):
                continue
            if path != f"{row.collection_path}/{row.resource_id}":
                continue
            chosen = row
            break
        if chosen is None:
            return None
        result = await session.execute(
            update(HuntCreatedResourceORM)
            .where(HuntCreatedResourceORM.id == chosen.id)
            .where(HuntCreatedResourceORM.consumed_at == "")
            .values(consumed_at=utc_now_iso())
        )
        await session.commit()
        if result.rowcount != 1:
            return None
        return ConsumedResource(
            run_id=str(chosen.run_id),
            task_id=str(chosen.task_id) if chosen.task_id is not None else None,
            origin=str(chosen.origin),
            collection_path=str(chosen.collection_path),
            resource_id=str(chosen.resource_id),
            origin_ref=str(chosen.origin_ref),
        )


async def discard_run(engine: AsyncEngine, run_id: str) -> int:
    """Delete every recorded creation of *run_id*; returns how many were removed."""
    factory = _ensure_factory(engine)
    async with factory() as session:
        result = await session.execute(
            delete(HuntCreatedResourceORM).where(HuntCreatedResourceORM.run_id == run_id)
        )
        await session.commit()
        return int(result.rowcount or 0)


async def list_created(
    engine: AsyncEngine, run_id: str | None = None
) -> list[ConsumedResource]:
    """The recorded creations of *run_id* (or of every run), for tests/audit.

    Read-only; consumed rows are included (``consumed_at`` is not exposed on
    :class:`ConsumedResource` -- the consume rule is the observable behaviour).
    """
    factory = _ensure_factory(engine)
    async with factory() as session:
        query = select(
            HuntCreatedResourceORM.run_id,
            HuntCreatedResourceORM.task_id,
            HuntCreatedResourceORM.origin,
            HuntCreatedResourceORM.collection_path,
            HuntCreatedResourceORM.resource_id,
            HuntCreatedResourceORM.origin_ref,
        ).order_by(HuntCreatedResourceORM.id.asc())
        if run_id is not None:
            query = query.where(HuntCreatedResourceORM.run_id == run_id)
        rows = (await session.execute(query)).all()
    return [
        ConsumedResource(
            run_id=str(row.run_id),
            task_id=str(row.task_id) if row.task_id is not None else None,
            origin=str(row.origin),
            collection_path=str(row.collection_path),
            resource_id=str(row.resource_id),
            origin_ref=str(row.origin_ref),
        )
        for row in rows
    ]
