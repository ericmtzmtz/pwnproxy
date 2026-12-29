"""Best-effort redaction of untrusted hunt client content (D8).

Neither existing redaction helper is safe alone against the content an agent
client controls (verified by executing them, design D8): ``redact_secrets``
(:mod:`pwnproxy.ai.reports.redact`) lets through an unknown cookie name
(``{"cookie": "acme_sess=VALOR"}``), a colon-style ``Cookie:``/``api_key:``
line, a loose ``Bearer VALOR`` and a two-element ``["Cookie", value]`` pair;
``redact_wire`` (:mod:`pwnproxy.shared.wire.redaction`) lets through all of
those plus ``{"Authorization": "Bearer VALOR"}`` and masks by raw substring
(``sid`` matches ``inside``). Neither is modified here: this module adds a
structural pass and extra text regexes on top of ``redact_secrets``, reused
as one step.

Coverage (D8): ``payload``, ``model_policy``, ``summary``, ``hypothesis``,
``action`` (with its ``reason``), ``decision_reason``, ``shared_key``,
``write_endpoint``, ``read_endpoint``, ``model_used`` and ``target_host``
(also normalized). Applied before saving AND before publishing, through the
SAME :func:`sanitize_value` used by the REST layer and the publisher.

Best effort, not a promise of everything: an opaque token with no key name,
auth scheme or header context (a random string with no marker) is not
detected and is stored as-is.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from functools import lru_cache
from typing import Any

from pwnproxy.ai.reports.redact import redact_secrets

#: The mask every secret value is replaced with (same marker as the existing
#: redaction helpers).
REDACTED = "[redacted]"

#: Sensitive dict/header key names, ALREADY normalized (lowercase, ``_``/``-``
#: removed). A key matches when its own normalized form equals one of these
#: OR ends with one of these (suffix, never substring — the fix for
#: ``redact_wire``'s ``sid`` ⊂ ``inside`` false positive): ``jwt_token`` ->
#: ``jwttoken`` ends with ``token``; ``client_secret`` -> ``clientsecret``
#: ends with ``secret``; but ``inside`` does NOT end with ``sid``.
_SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "cookie",
        "setcookie",
        "authorization",
        "proxyauthorization",
        "apikey",
        "token",
        "password",
        "passwd",
        "pwd",
        "secret",
        "session",
        "sessionid",
        "sid",
        "credential",
        "credentials",
    }
)

#: Keys already fully handled by dedicated text-pass regexes (cookie/auth
#: headers, with scheme preservation for auth) — excluded from the generic
#: plain ``key: value`` pass so it never strips a scheme the dedicated pass
#: deliberately kept.
_GENERIC_COLON_EXCLUDED_KEYS: frozenset[str] = frozenset(
    {"cookie", "setcookie", "authorization", "proxyauthorization"}
)

_KEY_NOISE_RE = re.compile(r"[_-]")


def _normalize_key(key: str) -> str:
    """Lowercase *key* and drop ``_``/``-`` separators."""
    return _KEY_NOISE_RE.sub("", key.lower())


def _is_sensitive_key(key: str, *, exclude: frozenset[str] = frozenset()) -> bool:
    """Whether *key* (full or suffix, never substring) names a secret."""
    normalized = _normalize_key(key)
    if not normalized:
        return False
    for term in _SENSITIVE_KEYS:
        if term in exclude:
            continue
        if normalized == term or normalized.endswith(term):
            return True
    return False


# ── Text pass regexes (D8: what redact_secrets leaves passing) ──────────────

#: ``Cookie:``/``Set-Cookie:`` with ANY name (``redact_secrets`` only masks
#: KNOWN cookie names appearing as ``name=value``, never the header line).
_COOKIE_HEADER_RE = re.compile(r"(?i)\b(Set-Cookie|Cookie)\s*:\s*([^\r\n]+)")

#: A loose ``Bearer``/``Basic``/``Digest`` scheme + token with NO header name
#: in front (``redact_secrets`` only catches it after ``Authorization:``).
_LOOSE_SCHEME_RE = re.compile(r"(?i)\b(Bearer|Basic|Digest)\s+(\S+)")

#: JSON-style ``"key": "value"`` pair (quotes on both sides) — the quote
#: before the colon is exactly what keeps the generic colon regex below from
#: double-matching this form.
_JSON_PAIR_RE = re.compile(r'"([^"\\]+)"\s*:\s*"([^"\\]*)"')

#: Generic ``key: value`` (no quotes) up to a line/segment terminator.
_GENERIC_COLON_RE = re.compile(r"\b([A-Za-z][A-Za-z0-9_-]*)\s*:\s*([^\r\n;,}]+)")


def _redact_cookie_header(match: re.Match[str]) -> str:
    return f"{match.group(1)}: {REDACTED}"


def _redact_loose_scheme(match: re.Match[str]) -> str:
    return f"{match.group(1)} {REDACTED}"


def _redact_json_pair(match: re.Match[str]) -> str:
    key = match.group(1)
    if not _is_sensitive_key(key):
        return match.group(0)
    return f'"{key}": "{REDACTED}"'


def _redact_generic_colon(match: re.Match[str]) -> str:
    key = match.group(1)
    if not _is_sensitive_key(key, exclude=_GENERIC_COLON_EXCLUDED_KEYS):
        return match.group(0)
    return f"{key}: {REDACTED}"


def sanitize_text(text: str) -> str:
    """Best-effort redaction of a free-text string (D8 text pass).

    Order: (1) :func:`redact_secrets` (known cookies, ``Authorization:``/
    ``Proxy-Authorization:`` headers, known ``key=value`` secret pairs); then
    the gaps it leaves (2) ``Cookie:``/``Set-Cookie:`` with any name, (3) a
    loose ``Bearer``/``Basic``/``Digest`` token (scheme kept), (4) JSON-style
    ``"key": "value"`` with a sensitive key and (5) a plain ``key: value``
    with a sensitive key (cookie/auth excluded here — already handled by (2)
    and already scheme-aware via ``redact_secrets``, so the generic pass
    never strips a kept scheme).

    Never detects an opaque token with no key name, scheme or header context
    — documented best effort, not a promise of everything.
    """
    if not text:
        return text
    out = redact_secrets(text)
    out = _COOKIE_HEADER_RE.sub(_redact_cookie_header, out)
    out = _LOOSE_SCHEME_RE.sub(_redact_loose_scheme, out)
    out = _JSON_PAIR_RE.sub(_redact_json_pair, out)
    out = _GENERIC_COLON_RE.sub(_redact_generic_colon, out)
    return out


# ── Structural pass ──────────────────────────────────────────────────────────


def sanitize_value(value: Any) -> Any:
    """Recursively redact a hunt field value (D8 structural + text pass).

    - ``dict``: a key matching :func:`_is_sensitive_key` (full or suffix,
      never substring) has its ENTIRE value replaced with ``[redacted]``
      (never recursed into); every other key recurses.
    - ``list``: a two-element list whose first item is a sensitive header
      name has its second item replaced whole (covers
      ``[["Cookie", "acme_sess=VALOR"]]``); otherwise every item recurses.
    - ``str``: passed through :func:`sanitize_text` (the text pass runs on
      every string leaf, not only top-level fields, so a secret embedded in
      free text nested inside an allowed key is still caught).
    - Anything else (``int``, ``float``, ``bool``, ``None``): unchanged.

    This is the ONE function both the REST layer and the publisher call
    (D8/D5): sanitizing happens once, before the INSERT, and the already
    sanitized value is what gets published too.
    """
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for key, inner in value.items():
            if isinstance(key, str) and _is_sensitive_key(key):
                out[key] = REDACTED
            else:
                out[key] = sanitize_value(inner)
        return out
    if isinstance(value, list):
        if len(value) == 2 and isinstance(value[0], str) and _is_sensitive_key(value[0]):
            return [value[0], REDACTED]
        return [sanitize_value(item) for item in value]
    if isinstance(value, str):
        return sanitize_text(value)
    return value


# ── Host normalization (D8: target_host, clean_endpoint's host) ─────────────


def _split_host_port(value: str) -> tuple[str, str]:
    """Split ``host[:port]`` without choking on IPv6-like strings.

    A deliberate, verbatim copy of the private helper of the same name in
    :mod:`pwnproxy.services.cartographer.classification`: a dedicated
    architecture guard (``tests/architecture/test_cartographer_vocab_guard.py``)
    forbids importing that module from outside
    ``pwnproxy/services/cartographer/`` — ``classification.py`` is the single
    server-side classification RULE, and hunt is a consumer-less peer service,
    not an internal cartographer module. Host normalization itself is a
    generic, pure string utility with no classification vocabulary or scope
    dependency, so copying it here (rather than re-exporting through a new
    shared module, out of scope for this change) keeps the exact same
    behavior without crossing that boundary.
    """
    if value.startswith("["):
        close = value.find("]")
        if close == -1:
            return value, ""
        host = value[1:close]
        rest = value[close + 1 :]
        if rest.startswith(":") and rest[1:].isdigit():
            return host, rest[1:]
        return host, ""
    colons = value.count(":")
    if colons == 0:
        return value, ""
    if colons == 1:
        host, port = value.split(":", 1)
        if port.isdigit():
            return host, port
        return value, ""
    # Multiple colons without brackets: leave the whole string as the hostname
    # so the character check can reject it.
    return value, ""


#: Default ports dropped by :func:`normalize_host` (only with a known web scheme).
_DEFAULT_PORTS: dict[str, str] = {"https": "443", "wss": "443", "http": "80", "ws": "80"}


@lru_cache(maxsize=16384)
def normalize_host(raw: str) -> str:
    """Return the persisted form of a host: lowercase ``host[:port]``.

    Removes credentials (``user[:pass]@``), scheme, path/query/fragment and
    ONLY the default port of the scheme (``:443`` https/wss, ``:80`` http/ws);
    any other ``:port`` is preserved. An empty or blank input yields ``""``.

    Same verbatim-copy rationale as :func:`_split_host_port`: identical
    behavior to
    :func:`pwnproxy.services.cartographer.classification.normalize_host`,
    kept local because of the architecture guard against importing
    ``classification`` outside ``pwnproxy/services/cartographer/``.
    """
    if not raw:
        return ""
    text = raw.strip()
    if not text:
        return ""
    scheme = ""
    if "://" in text:
        scheme_part, _, remainder = text.partition("://")
        scheme = scheme_part.lower().strip()
        text = remainder
    if text.startswith("//"):
        text = text[2:]
    for separator in ("/", "?", "#"):
        index = text.find(separator)
        if index != -1:
            text = text[:index]
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    text = text.lower()
    host, port = _split_host_port(text)
    if port and _DEFAULT_PORTS.get(scheme) == port:
        port = ""
    return f"{host}:{port}" if port else host


def clean_endpoint(endpoint: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize one ``{method, host, route_template}`` endpoint (D7 notes).

    ``host`` is normalized with :func:`normalize_host`; ``route_template``
    has its query string and fragment stripped — only method, host and path
    template are kept, never the query string.
    """
    method = str(endpoint.get("method", "")).upper()
    host = normalize_host(str(endpoint.get("host", "")))
    template = str(endpoint.get("route_template", ""))
    template = template.split("?", 1)[0].split("#", 1)[0]
    return {"method": method, "host": host, "route_template": template}


# ── Field size caps (D8: exceeding -> 422, never silent truncation) ─────────

#: Byte cap per field name (UTF-8 for strings, compact JSON for objects).
FIELD_LIMITS: dict[str, int] = {
    "payload": 8 * 1024,
    "model_policy": 4 * 1024,
    "summary": 4 * 1024,
    "hypothesis": 2 * 1024,
    "action": 2 * 1024,
    "decision_reason": 1024,
    "shared_key": 256,
    "write_endpoint": 512,
    "read_endpoint": 512,
    "model_used": 128,
    "target_host": 253,
}


class FieldTooLarge(ValueError):
    """A field exceeds its D8 byte cap (``422`` in the API; never truncated)."""

    def __init__(self, field: str, limit: int) -> None:
        self.field = field
        self.limit = limit
        super().__init__(f"{field} exceeds the {limit}-byte limit")


def _byte_length(value: Any) -> int:
    """UTF-8 byte length of *value* (objects measured as compact JSON)."""
    if isinstance(value, str):
        return len(value.encode("utf-8"))
    return len(json.dumps(value, separators=(",", ":")).encode("utf-8"))


def check_field_size(field: str, value: Any) -> None:
    """Raise :class:`FieldTooLarge` when *value* exceeds its D8 byte cap.

    Args:
        field: One of :data:`FIELD_LIMITS` (anything else is never capped).
        value: ``None`` (always within cap), a string, or a JSON-able object.
    """
    if value is None:
        return
    limit = FIELD_LIMITS.get(field)
    if limit is None:
        return
    if _byte_length(value) > limit:
        raise FieldTooLarge(field, limit)
