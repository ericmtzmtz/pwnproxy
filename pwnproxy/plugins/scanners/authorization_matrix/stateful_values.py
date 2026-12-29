"""Pure value helpers of the ghost-field probe.

Kept apart from :mod:`pwnproxy.plugins.scanners.authorization_matrix.stateful_ghost_fields`
to keep both modules small: nothing here sends, reads the session or knows the
wire — it is dict/string logic only, and the unit tests import it directly.

The dotted-key rule: the cartographer emits nested ghost fields with dot notation
(``data.urlId``, as seen on ``studio.arc.io``). Reading walks the dotted path
through dicts; writing deep-clones the captured body and creates the missing
intermediate objects. A path step that exists and is not a dict refuses the write
(:data:`None` out), so a scalar in the way is never clobbered.

The benign-value rule for fields the read model does not carry *yet* (half of the
real unsent ghosts): a missing or ``null`` observation is not a reason to skip —
numbers start at ``1`` and arrays at the canary — because the whole point of an
unsent ghost is that Read_before cannot show it until it is written.
"""

from __future__ import annotations

import copy
import secrets
from collections.abc import Sequence
from typing import Any

#: Prefix of the benign string canary (``pwn_probe_`` + 4 hex digits).
CANARY_PREFIX = "pwn_probe_"

#: The benign value written into an absent, ``null`` or empty array.
ARRAY_CANARY = ["pwn_probe"]

#: Sentinel of "the key was not in the document" (distinct from a ``None`` value).
MISSING = object()


def _walk(node: Any, parts: Sequence[str]) -> Any:
    """Walk the dotted ``parts`` through nested dicts (:data:`MISSING` on any miss)."""
    for part in parts:
        if not isinstance(node, dict) or part not in node:
            return MISSING
        node = node[part]
    return node


def find_key(value: Any, key: str) -> Any:
    """The value of ``key`` in the JSON document, or :data:`MISSING`.

    A dotted ``key`` (``data.urlId``) walks that exact path through nested dicts;
    a plain key is searched recursively (dicts first, then lists of dicts).
    """
    if "." in key:
        return _walk(value, key.split("."))
    if isinstance(value, dict):
        if key in value:
            return value[key]
        for item in value.values():
            found = find_key(item, key)
            if found is not MISSING:
                return found
    elif isinstance(value, list):
        for item in value:
            found = find_key(item, key)
            if found is not MISSING:
                return found
    return MISSING


def inject_key(doc: dict[str, Any], key: str, value: Any) -> dict[str, Any] | None:
    """Deep-clone ``doc`` with ``key`` (dotted paths included) set to ``value``.

    Missing intermediate objects are created; a path step that exists and is not a
    dict refuses the write (``None`` out), so a scalar in the way never gets
    clobbered and the caller skips the field.
    """
    clone = copy.deepcopy(doc)
    parts = key.split(".")
    node = clone
    for part in parts[:-1]:
        if part not in node:
            node[part] = {}
        elif not isinstance(node[part], dict):
            return None
        node = node[part]
    node[parts[-1]] = value
    return clone


def benign_value(value_type: str, before: Any) -> Any:
    """The benign value to write for ``value_type``, or :data:`MISSING` to skip.

    Args:
        value_type: The map's ``inferred_value_type`` for the field.
        before: The value Read_before observed (or :data:`MISSING`).

    Returns:
        Booleans inject ``true`` only when the observed value was not already
        ``true``; strings get the ``pwn_probe_`` canary; numbers get the observed
        value plus one (``1`` when the field is absent or ``null``, ``+1.0`` for
        floats, and a skip for anything else — booleans included); arrays get
        ``["pwn_probe"]`` when absent, ``null`` or empty, and are skipped when
        they already carry elements; objects and unknown types are always skipped.
    """
    if value_type == "boolean":
        return MISSING if before is True else True
    if value_type == "string":
        return CANARY_PREFIX + secrets.token_hex(2)
    if value_type == "number":
        if before is MISSING or before is None:
            return 1
        if isinstance(before, bool):
            return MISSING
        if isinstance(before, int):
            return before + 1
        if isinstance(before, float):
            return before + 1.0
        return MISSING
    if value_type == "array":
        if before is MISSING or before is None or before == []:
            return list(ARRAY_CANARY)
        return MISSING
    return MISSING
