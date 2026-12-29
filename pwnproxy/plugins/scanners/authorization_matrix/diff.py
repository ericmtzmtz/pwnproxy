"""Structural comparison of two responses.

The question is never "are these bytes equal": two JSON documents for the same
object differ in timestamps, request ids and nonces on every request, and two HTML
pages differ in the CSRF token hidden in a form. Both would make a byte diff
useless in one direction (noise) and dangerous in the other (a page that merely
looks the same is not a leak).

So the comparison is:

* **JSON**: flatten both bodies into ``path -> (type, value)``, drop the volatile
  keys of the ignore list, and report whether the **shape** (same paths, same
  types) and the **values** match.
* **anything else** (HTML, XML, plain text): compare a coarse structural signature
  (the sequence of tag names and the number of text chunks). A matching signature
  is deliberately *not* enough to confirm anything; the caller only uses it to
  degrade a cell to ``inferred``.

The core's ``Fingerprint``/``similarity`` comparator is not used: it is calibrated
for boolean-blind injection, not for JSON trees.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

#: Keys whose value changes on every response and says nothing about ownership.
VOLATILE_KEYS = frozenset({"timestamp", "requestid", "traceid", "nonce"})

#: Key prefixes ignored in the same way (``csrf``, ``csrfToken``, ``csrf_token``...).
VOLATILE_PREFIXES = ("csrf",)

#: Response headers listed as volatile (kept here for the report draft).
VOLATILE_HEADERS = frozenset({"date", "etag", "set-cookie"})

_TAG = re.compile(r"<\s*([a-zA-Z][a-zA-Z0-9]*)")

JSON_FORMAT = "json"
TEXT_FORMAT = "text"


@dataclass(frozen=True)
class DiffResult:
    """Outcome of comparing a baseline response with an attacker response.

    Attributes:
        body_format: :data:`JSON_FORMAT` when both sides parsed as JSON,
            :data:`TEXT_FORMAT` otherwise.
        same_shape: Same key paths and types (JSON) or same signature (text).
        identical_values: ``same_shape`` plus equal values on every compared path.
        compared_paths: How many paths were compared (JSON only, ``0`` for text).
        volatile_ignored: Volatile keys that were actually present and dropped.
    """

    body_format: str
    same_shape: bool
    identical_values: bool
    compared_paths: int
    volatile_ignored: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        """Serialise for ``Finding.extra["pro"]["diff"]``."""
        return {
            "format": self.body_format,
            "same_shape": self.same_shape,
            "identical_values": self.identical_values,
            "compared_paths": self.compared_paths,
            "volatile_ignored": list(self.volatile_ignored),
        }


def is_volatile(key: str) -> bool:
    """Whether ``key`` (any case) belongs to the volatile ignore list."""
    lowered = key.strip().lower()
    return lowered in VOLATILE_KEYS or lowered.startswith(VOLATILE_PREFIXES)


def parse_json(body: bytes | str | None) -> Any | None:
    """Parse ``body`` as JSON, or ``None`` when it is not JSON.

    An empty body is *not* JSON: it has nothing to compare and the caller marks the
    cell ``tentative`` instead.
    """
    if body is None:
        return None
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else body
    if not text.strip():
        return None
    try:
        return json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return None


def flatten(value: Any, prefix: str = "", seen: set[str] | None = None) -> dict[str, tuple[str, Any]]:
    """Flatten a JSON value into ``path -> (type name, value)``.

    Lists are compared element by element with their index in the path, so a
    response with three records and one with two are different shapes.
    """
    volatile = seen if seen is not None else set()
    flat: dict[str, tuple[str, Any]] = {}
    if isinstance(value, dict):
        for key, item in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if is_volatile(str(key)):
                volatile.add(str(key))
                continue
            flat.update(flatten(item, path, volatile))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            flat.update(flatten(item, f"{prefix}[{index}]", volatile))
    else:
        flat[prefix or "$"] = (type(value).__name__, value)
    return flat


def text_signature(body: bytes | str | None) -> tuple[tuple[str, ...], int]:
    """Coarse signature of a non-JSON body: tag names in order and text chunks.

    It is a *shape* only: two pages with the same tags and the same number of text
    chunks match, whatever the text says. That is why the caller never confirms a
    leak from it.
    """
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else (body or "")
    tags = tuple(match.group(1).lower() for match in _TAG.finditer(text))
    chunks = len([chunk for chunk in re.split(r"<[^>]*>", text) if chunk.strip()])
    return tags, chunks


def compare(baseline: bytes | None, attacker: bytes | None) -> DiffResult:
    """Compare two response bodies structurally.

    Args:
        baseline: Body the origin identity received (the captured flow).
        attacker: Body the attacker identity received.

    Returns:
        The comparison; ``same_shape`` is what allows a cell to be degraded to
        ``inferred`` and ``identical_values`` is carried for the report draft.
    """
    baseline_json = parse_json(baseline)
    attacker_json = parse_json(attacker)
    if baseline_json is not None and attacker_json is not None:
        return _compare_json(baseline_json, attacker_json)
    baseline_tags, baseline_chunks = text_signature(baseline)
    attacker_tags, attacker_chunks = text_signature(attacker)
    same = (baseline_tags, baseline_chunks) == (attacker_tags, attacker_chunks)
    baseline_text = _normalise(baseline)
    attacker_text = _normalise(attacker)
    return DiffResult(
        body_format=TEXT_FORMAT,
        same_shape=same,
        identical_values=same and baseline_text == attacker_text,
        compared_paths=0,
    )


def _compare_json(baseline: Any, attacker: Any) -> DiffResult:
    volatile: set[str] = set()
    left = flatten(baseline, seen=volatile)
    right = flatten(attacker, seen=volatile)
    same_shape = set(left) == set(right) and all(left[path][0] == right[path][0] for path in left)
    identical = same_shape and all(left[path][1] == right[path][1] for path in left)
    return DiffResult(
        body_format=JSON_FORMAT,
        same_shape=same_shape,
        identical_values=identical,
        compared_paths=len(left),
        volatile_ignored=tuple(sorted(volatile)),
    )


def _normalise(body: bytes | None) -> str:
    """Whitespace-insensitive form of a text body (for ``identical_values``)."""
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else (body or "")
    return re.sub(r"\s+", " ", text).strip()
