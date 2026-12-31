"""SQLAlchemy filters for the surgical flow search (``GET /api/v1/flows``).

Kept in a sibling module so ``traffic.py`` only wires query params: the
filters are pure and testable without an app. ``host`` is applied twice on
purpose — a cheap SQL ``ILIKE`` pre-filter over the whole URL, then an exact
case-insensitive substring check on the parsed hostname, so a host never
matches through the path or the query string.
"""

from urllib.parse import urlparse

from sqlalchemy import and_, func, or_
from sqlalchemy.sql.elements import ColumnElement

from pwnproxy.shared.db import FlowRecord

#: Backslash used as the LIKE escape character (passed to ``ilike``).
LIKE_ESCAPE = "\\"


def _escape_like(value: str) -> str:
    """Escape LIKE wildcards so ``%`` and ``_`` match themselves, literally.

    Without this, ``path_contains="50%25-off"`` would turn ``%`` into a
    wildcard and match ``50X25-off`` too — a hit the agent never asked for.
    """
    return (
        value.replace(LIKE_ESCAPE, LIKE_ESCAPE * 2)
        .replace("%", LIKE_ESCAPE + "%")
        .replace("_", LIKE_ESCAPE + "_")
    )


#: Allowed hundreds digit for the ``status_class`` filter.
STATUS_CLASSES = (2, 3, 4, 5)


def build_flow_filters(
    *,
    host: str | None = None,
    path_contains: str | None = None,
    method: str | None = None,
    status_code: int | None = None,
    q: str | None = None,
    status_class: int | None = None,
) -> list[ColumnElement]:
    """Return the SQL conditions for the optional search filters (AND-ed).

    Every filter is optional; an empty result means "no filtering", which
    keeps ``since_id``/``limit``/``offset`` behaving exactly as before.

    ``q`` is a case-insensitive substring of the whole URL (host, path or
    query); ``status_class`` is the hundreds digit (2, 3, 4 or 5) and keeps
    only flows whose status is in that band. Wildcards in ``q`` match
    themselves, like every other substring filter here.
    """
    filters: list[ColumnElement] = []
    if host:
        # Authority-only pre-filter: "://<host>" followed by "/" (has path) or
        # by end-of-URL (bare host). A whole-URL ILIKE would match the host
        # string living in the path and hand millions of candidates to the
        # Python hostname check — this kills 99.9% of them at the SQL level.
        # It stays a pre-filter: host_matches() remains the authority.
        escaped = _escape_like(host)
        filters.append(
            or_(
                FlowRecord.url.ilike(f"%://%{escaped}%/%", escape=LIKE_ESCAPE),
                FlowRecord.url.ilike(f"%://%{escaped}", escape=LIKE_ESCAPE),
            )
        )
    if path_contains:
        filters.append(FlowRecord.url.ilike(f"%{_escape_like(path_contains)}%", escape=LIKE_ESCAPE))
    if q:
        filters.append(FlowRecord.url.ilike(f"%{_escape_like(q)}%", escape=LIKE_ESCAPE))
    if method:
        filters.append(func.upper(FlowRecord.method) == method.upper())
    if status_code is not None:
        filters.append(FlowRecord.status_code == status_code)
    if status_class is not None:
        if status_class not in STATUS_CLASSES:
            raise ValueError(f"status_class must be one of {STATUS_CLASSES}")
        filters.append(
            and_(
                FlowRecord.status_code >= status_class * 100,
                FlowRecord.status_code < status_class * 100 + 100,
            )
        )
    return filters


def host_matches(url: str, host: str) -> bool:
    """Case-insensitive substring check on the hostname of ``url``.

    Runs after the SQL pre-filter: ``host="studio.arc.io"`` must not match a
    flow whose URL only carries that string in its path (``/studio.arc.io/x``).
    A malformed URL simply does not match.
    """
    try:
        hostname = urlparse(url).hostname or ""
    except ValueError:
        return False
    return host.lower() in hostname