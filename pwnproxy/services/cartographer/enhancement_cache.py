"""Negative cache for slices the provider could not answer (output-cap skips).

When a slice's LLM answer terminates at the output-token cap
(``finish_reason=length``), retrying it in future runs burns tokens for
nothing — the cap, not the schema, is the ceiling. The skip is therefore
recorded under the SAME key family as the positive slice-annotation cache:
``(slice_sha1, LLM_PROMPT_VERSION, model_id)`` via
:meth:`CartographerStorage.put_cached_slice_annotation`, with ``model_id``
carrying the ``base#effort`` suffix (see ``model_with_effort``). Invalidation
follows automatically and exactly: changing the model or the reasoning effort
changes ``model_id``, changing the slice text changes ``slice_sha1``; nothing
else invalidates a skip.

Why a marker payload inside the existing table instead of a new one: the
invalidation contract IS the existing cache's contract, and a separate table
would duplicate it forever. The marker is never a valid annotation, so
readers MUST check :func:`is_len_skip_payload` BEFORE validating a cached
payload as ``SliceSemanticAnnotation``.
"""

from __future__ import annotations

from typing import Any

#: Marker key stored in ``annotation_json`` for cap-skipped slices.
LEN_SKIP_MARKER = "__len_skip__"


def len_skip_payload() -> dict[str, Any]:
    """The negative-cache payload recorded for one cap-skipped slice."""
    return {LEN_SKIP_MARKER: True}


def is_len_skip_payload(payload: dict[str, Any] | None) -> bool:
    """True when *payload* is a cap-skip marker (not an annotation)."""
    return bool(payload) and payload.get(LEN_SKIP_MARKER) is True
