"""Route evidence and JS-mention flags of the cartographer view (D20, J3a).

Pure module: no SQLAlchemy, no database, no network. It is the SINGLE
definition of ``evidence`` and ``in_js`` for the map view (``storage.py``
applies the rule when it builds the cached view, ``tree.py`` and
``discards.py`` read what the rule stored, never statuses on their own), and
the rule that turns a visible row nobody confirmed into the hidden
``unconfirmed`` view category.

Evidence vocabulary (``EndpointEvidence`` in ``schemas.py``). With mixed
observed statuses the first rule that applies wins:

- any status outside ``{404, 410, 429, 502, 503, 504}`` -> ``confirmed``;
- otherwise any ``404`` or ``410`` -> ``not_found``;
- otherwise any ``429``/``502``/``503``/``504`` -> ``inconclusive``;
- no observed status at all -> ``none``.

Values that are not integers (``bool`` included) are ignored. The
``generic_block`` evidence of D20 needs response bodies and belongs to the
run rules (J3b/J3c); the vocabulary of this lot has the four values above.

``in_js`` is true when the row's ``kind`` is ``shadow`` or it carries a
non-empty ``source_asset`` (a bundle mentions the route).

The view rule (D20): a row whose category is visible, whose evidence is not
``confirmed`` and which is NOT mentioned by the JS is published as
``unconfirmed`` with ``risk = "low"``. The category lives in TWO places on a
view record: ``data["category"]`` and ``MergeRecord.alternatives`` (D19);
both are rewritten, otherwise opening a discarded branch would place the row
back under its stored visible category.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from pwnproxy.services.cartographer.merge_sections import is_visible_category
from pwnproxy.services.cartographer.schemas import (
    EndpointEvidence,
)

#: Statuses that do NOT confirm a route on their own (D20 table).
UNCONFIRMED_STATUSES: frozenset[int] = frozenset({404, 410, 429, 502, 503, 504})

#: Statuses that mean "the route does not exist".
NOT_FOUND_STATUSES: frozenset[int] = frozenset({404, 410})

#: View-only category of a visible row nobody confirmed (D20).
UNCONFIRMED_CATEGORY = "unconfirmed"


def is_unconfirmed(data: Mapping[str, Any]) -> bool:
    """Whether a view row carries the view-only ``unconfirmed`` category."""
    return data.get("category") == UNCONFIRMED_CATEGORY


def _status_codes(statuses: Iterable[object]) -> list[int]:
    """Integer status codes of *statuses*; anything else (bools too) is ignored."""
    codes: list[int] = []
    for value in statuses:
        if isinstance(value, bool) or not isinstance(value, int):
            continue
        codes.append(value)
    return codes


def evidence_from_statuses(statuses: Iterable[object]) -> EndpointEvidence:
    """Derive the ``evidence`` value from a row's observed statuses (D20).

    Precedence (first that applies): some status outside
    :data:`UNCONFIRMED_STATUSES` -> ``confirmed``; else some 404/410 ->
    ``not_found``; else some of the remaining inconclusive statuses ->
    ``inconclusive``; no status at all -> ``none``. Non-integer values and
    ``bool`` are ignored.

    Args:
        statuses: Observed status codes, in any order and of any mix of types.

    Returns:
        One of ``confirmed``, ``not_found``, ``inconclusive``, ``none``.
    """
    codes = _status_codes(statuses)
    if not codes:
        return "none"
    for code in codes:
        if code not in UNCONFIRMED_STATUSES:
            return "confirmed"
    for code in codes:
        if code in NOT_FOUND_STATUSES:
            return "not_found"
    return "inconclusive"


def in_js_from_data(data: Mapping[str, Any]) -> bool:
    """Whether a script bundle mentions the route (``in_js`` of D20).

    True when the row's ``kind`` is ``shadow`` or it carries a non-empty
    ``source_asset``.
    """
    if data.get("kind") == "shadow":
        return True
    asset = data.get("source_asset")
    return isinstance(asset, str) and bool(asset)


def apply_view_evidence(record: Any) -> None:
    """Apply the D20 view rule to ONE merged/grouped record, in place.

    Writes ``evidence`` and ``in_js`` into ``record.data`` (so the cached view
    already carries them and no read recomputes them) and, when the row is a
    visible category whose evidence is not ``confirmed`` and which no script
    mentions, turns it into the hidden ``unconfirmed`` category with
    ``risk = "low"``. The category is also rewritten in
    ``MergeRecord.alternatives`` (the candidate attrs of D19).

    Rows already hidden (``third_party``, ``static``, ``noise``,
    ``out_of_scope``, ``unconfirmed``) keep their category and risk. The
    stored ``kind``, ``risk`` and category of the database row are untouched:
    this runs on the view record only, before frequencies and D12 sort keys.

    Args:
        record: A :class:`~pwnproxy.services.cartographer.merge.MergeRecord`
            (duck-typed: only ``data`` and ``alternatives`` are used).
    """
    data = record.data
    evidence = evidence_from_statuses(data.get("observed_statuses") or ())
    in_js = in_js_from_data(data)
    data["evidence"] = evidence
    data["in_js"] = in_js
    if evidence == "confirmed" or in_js:
        return
    if not is_visible_category(data.get("category")):
        return
    data["category"] = UNCONFIRMED_CATEGORY
    data["risk"] = "low"
    alternatives = getattr(record, "alternatives", ())
    if alternatives:
        record.alternatives = tuple(
            (
                host,
                host_source,
                (
                    UNCONFIRMED_CATEGORY
                    if is_visible_category(category)
                    else category
                ),
                source_asset,
            )
            for host, host_source, category, source_asset in alternatives
        )
