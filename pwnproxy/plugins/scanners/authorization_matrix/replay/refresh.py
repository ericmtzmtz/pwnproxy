"""One refresh attempt per identity, using the identity's own recipe.

A cookie or a token dies halfway through an audit. The design asks for a
per-identity recipe instead of a global one: ``method``, ``url``, ``body`` and the
``extract`` path of the field that carries the new credential. The matrix calls
:func:`refresh_identity` when a replay comes back ``401``/``403``, retries once, and
if the retry is refused again marks the identity ``expired``.

The request itself goes through the core's client (``RequestReplayer.send_clean``), never
through a client of our own, so this module opens no connection either.

**A refresh may only go to a host of its own identity.** The recipe carries the
credential, so it is exactly as sensitive as a replay: :func:`point_for_recipe`
returns ``None`` when the recipe's host is not declared by the identity, and
:func:`refresh_identity` then reports the refusal instead of sending anything. The
identity model checks the same rule when the recipe is stored
(:meth:`pwnproxy.plugins.scanners.authorization_matrix.identities.models.TestIdentity._check_refresh_host`);
checking twice is deliberate, because hosts can be edited after the recipe was written.

What the refreshed value replaces, when the recipe does not say (v1 keeps the recipe to
four fields):

* identity with ``Authorization``: the extracted value replaces it verbatim when it
  already carries a scheme (``"Bearer abc"``); otherwise the scheme of the previous
  value is reused (``Bearer`` by default);
* identity with only ``Cookie``: the extracted value replaces the first cookie's
  value when it is a bare value, or the whole header when it already looks like
  ``name=value``.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from pwnproxy.plugins.scanners.authorization_matrix import messages_identity
from pwnproxy.plugins.scanners.authorization_matrix.hosts import host_key, permits
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity
from pwnproxy.shared.scan import urls
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.replayer import RequestReplayer

logger = logging.getLogger(__name__)

#: Default scheme when the previous ``Authorization`` value had none.
DEFAULT_SCHEME = "Bearer"


def refresh_headers(identity: TestIdentity, body: str) -> dict[str, str]:
    """Headers of the refresh request: the identity's own credentials plus a type."""
    headers = dict(identity.credential_headers)
    if body.strip().startswith("{"):
        headers["Content-Type"] = "application/json"
    elif body.strip():
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    return headers


def point_for_recipe(identity: TestIdentity) -> InjectionPoint | None:
    """Build the refresh request of ``identity``, or ``None`` when it cannot be sent.

    Returns:
        The point, or ``None`` when the identity has no complete recipe **or** when
        the recipe's host is not one the identity declares. In the second case the
        caller must treat the refresh as failed: the credential never travels there.
    """
    recipe: dict[str, Any] = dict(identity.refresh_recipe or {})
    url = str(recipe.get("url") or "").strip()
    extract = str(recipe.get("extract") or "").strip()
    if not url or not extract:
        return None
    if not identity.is_anonymous and not permits(identity.hosts, host_key(url)):
        return None
    body = str(recipe.get("body") or "")
    return InjectionPoint(
        name="refresh",
        value="",
        location="header",
        flow_id="",
        method=str(recipe.get("method") or "POST").upper(),
        url=url,
        host=urls.netloc_of(url),
        path=urls.path_of(url),
        original_headers=refresh_headers(identity, body),
        original_body=body or None,
    )


def extract_value(text: str, extract: str) -> str | None:
    """Read ``extract`` (dotted path, list indexes allowed) out of a JSON document.

    Args:
        text: Response body of the refresh endpoint.
        extract: Field path, e.g. ``token`` or ``data.session.token``.

    Returns:
        The value as text, or ``None`` when the body is not JSON, the path is
        missing or the value is not a scalar.
    """
    try:
        current: Any = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return None
    for part in extract.split("."):
        if isinstance(current, dict):
            current = current.get(part)
        elif isinstance(current, list) and part.isdigit():
            index = int(part)
            current = current[index] if index < len(current) else None
        else:
            return None
        if current is None:
            return None
    if isinstance(current, bool) or not isinstance(current, (str, int, float)):
        return None
    return str(current)


def apply_refreshed(identity: TestIdentity, value: str) -> TestIdentity:
    """Return ``identity`` carrying the refreshed credential (same label and rules)."""
    headers = dict(identity.credential_headers)
    if "Authorization" in headers:
        headers["Authorization"] = _with_scheme(headers["Authorization"], value)
    elif "Cookie" in headers:
        headers["Cookie"] = _with_cookie_value(headers["Cookie"], value)
    else:  # pragma: no cover - an identity with a recipe always has a credential
        return identity
    return TestIdentity(
        label=identity.label,
        role_note=identity.role_note,
        credential_headers=headers,
        refresh_recipe=identity.refresh_recipe,
        seeded_markers=identity.seeded_markers,
        state="active",
        is_anonymous=identity.is_anonymous,
        # The hosts travel with the identity: a refreshed credential is exactly as
        # restricted as the one it replaced, never wider.
        hosts=identity.hosts,
    )


async def refresh_identity(
    replayer: RequestReplayer,
    identity: TestIdentity,
    *,
    timeout: float = 10.0,
) -> TestIdentity | None:
    """Run one refresh attempt for ``identity``.

    Args:
        replayer: The session's replayer (its client is the core's).
        identity: Identity whose recipe is executed.
        timeout: Timeout of the refresh request.

    Returns:
        The identity with the new credential, or ``None`` when there is no recipe,
        the recipe points outside the identity's hosts, the request failed, the
        status was not ``2xx`` or the field was not found.
    """
    point = point_for_recipe(identity)
    if point is None:
        recipe_url = str(dict(identity.refresh_recipe or {}).get("url") or "")
        if recipe_url and identity.hosts and not permits(identity.hosts, host_key(recipe_url)):
            logger.warning(
                messages_identity.refresh_host_refused(identity.label, host_key(recipe_url) or recipe_url)
            )
        return None
    response = await replayer.send_clean(point, timeout=timeout)
    if response is None or not 200 <= response.status_code < 300:
        return None
    value = extract_value(response.text, str(dict(identity.refresh_recipe or {}).get("extract") or ""))
    if not value:
        return None
    return apply_refreshed(identity, value)


def _with_scheme(previous: str, value: str) -> str:
    """Keep the scheme of ``previous`` when ``value`` is a bare token."""
    if " " in value.strip():
        return value.strip()
    scheme = previous.strip().split(" ", 1)[0] if previous.strip() else DEFAULT_SCHEME
    return f"{scheme} {value.strip()}"


def _with_cookie_value(previous: str, value: str) -> str:
    """Put ``value`` in the first cookie, or replace the whole header."""
    candidate = value.strip()
    if "=" in candidate:
        return candidate
    pairs = [pair.strip() for pair in previous.split(";") if pair.strip()]
    if not pairs:  # pragma: no cover - an identity with a recipe always sends a cookie
        return candidate
    name = pairs[0].partition("=")[0] or "session"
    pairs[0] = f"{name}={candidate}"
    return "; ".join(pairs)
