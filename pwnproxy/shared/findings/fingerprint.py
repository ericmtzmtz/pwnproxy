"""Fingerprint of a logical finding: one identity, one row.

Two detections are the *same* finding when they come from the same scanner and
point at the same spot: method, normalized URL, parameter location/name,
technique and (optionally) an explicit ``extra["dedup_key"]``. Payload,
evidence, timestamp, severity, confidence and every other ``extra`` entry do
**not** identify a finding — they describe one occurrence of it.

The fingerprint is a sha256 hex digest stored in ``findings.fingerprint``
(backed by a unique index); ``FindingStorage.save_or_merge`` uses it to keep a
single row per logical finding and bump ``occurrences``/``last_seen`` on
repeats. The very same function computes the fingerprint for pre-existing rows
during the additive migration in ``create_table()``, so there is exactly one
definition of identity here — never copy it.

``extra["dedup_key"]`` is a public, generic contract for plugin authors: any
free text that distinguishes otherwise-identical findings (for example a
matrix cell or an injection point label) goes there; without it, everything
the hash sees is derived from the standard ``Finding`` fields.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qsl, urlsplit

#: Default ports are not part of the identity: ``http://h:80/`` == ``http://h/``.
DEFAULT_PORTS: Mapping[str, int] = {"http": 80, "https": 443}

#: Canonical confidence vocabulary (weak → strong), the one ``Finding``'s
#: docstring and ``POST /api/v1/findings`` already enforce. Unknown values rank
#: below every known one so a typo can never outrank a real level.
CONFIDENCE_RANK: Mapping[str, int] = {"tentative": 0, "inferred": 1, "confirmed": 2}

#: Canonical severity vocabulary (low → critical), the same one the REST layer
#: validates against.
SEVERITY_RANK: Mapping[str, int] = {"low": 0, "medium": 1, "high": 2, "critical": 3}

#: Rank given to a value outside the canonical vocabulary.
UNKNOWN_RANK = -1


def strength(confidence: str | None, severity: str | None) -> tuple[int, int]:
    """Return the ``(confidence, severity)`` rank pair used to compare findings.

    Confidence dominates: a stronger confidence always wins, severity only
    breaks ties within the same confidence. Values outside the canonical
    vocabularies rank below every known value (``UNKNOWN_RANK``).
    """
    return (
        CONFIDENCE_RANK.get((confidence or "").lower(), UNKNOWN_RANK),
        SEVERITY_RANK.get((severity or "").lower(), UNKNOWN_RANK),
    )


def normalize_url(url: str) -> str:
    """Normalize a URL to its identity form for fingerprinting.

    Lowercases scheme and host, drops the fragment and any userinfo, removes
    the port when it is the default for the scheme, and keeps **only the names**
    of the query parameters, sorted (values differ per payload and must not
    split the identity).

    Args:
        url: The raw finding URL.

    Returns:
        ``scheme://host[:port]/path?name1&name2`` — unparseable input is
        returned stripped and lowercased rather than raised on: a broken URL is
        still a stable string to hash.
    """
    text = (url or "").strip()
    try:
        parts = urlsplit(text)
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        try:
            port = parts.port
        except ValueError:
            port = None
    except ValueError:
        return text.lower()
    netloc = host
    if port is not None and DEFAULT_PORTS.get(scheme) != port:
        netloc = f"{host}:{port}"
    names = sorted({name for name, _ in parse_qsl(parts.query, keep_blank_values=True)})
    query = f"?{'&'.join(names)}" if names else ""
    return f"{scheme}://{netloc}{parts.path}{query}"


def finding_fingerprint(finding: Any) -> str:
    """Return the sha256 hex digest identifying the logical finding.

    Inputs: ``scanner``, ``method`` (upper-cased), the normalized ``url``,
    ``param_location``, ``param_name``, ``technique`` and
    ``extra["dedup_key"]`` when present (any other ``extra`` content is
    ignored). Everything else about an occurrence — payload, evidence,
    timestamps, severity, confidence — is deliberately absent.

    Args:
        finding: Anything exposing the attributes above (the ``Finding``
            dataclass or a dict-like producer object); missing optional
            attributes read as empty.

    Returns:
        A 64-character lowercase hex digest, stable across processes.
    """
    extra = getattr(finding, "extra", None)
    dedup_key = ""
    if isinstance(extra, Mapping):
        raw_key = extra.get("dedup_key")
        if raw_key is not None:
            dedup_key = str(raw_key)
    components = {
        "scanner": getattr(finding, "scanner", "") or "",
        "method": (getattr(finding, "method", "") or "").upper(),
        "url": normalize_url(getattr(finding, "url", "") or ""),
        "param_location": getattr(finding, "param_location", "") or "",
        "param_name": getattr(finding, "param_name", "") or "",
        "technique": getattr(finding, "technique", "") or "",
        "dedup_key": dedup_key,
    }
    canonical = json.dumps(components, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
