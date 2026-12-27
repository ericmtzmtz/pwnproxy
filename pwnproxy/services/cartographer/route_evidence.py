"""The ONE evidence/kind/risk table of the cartographer view and run (D20).

Pure module: no SQLAlchemy, no database, no network. Every consumer reads the
vocabulary and the rules from here: the run decides ``evidence`` per method+route
(``traffic_routes``), the cross-run fusion settles it (:mod:`run_merge`), the
view derives what the stored rows still lack (:func:`evidence_from_statuses`,
applied when it builds the cached view) and the D12 order counts the leads
(:func:`is_lead`). ``tree.py`` and ``discards.py`` read what the rule stored,
never statuses on their own.

Evidence vocabulary (``EndpointEvidence`` in ``schemas.py``, strongest first):

- any status outside ``{404, 410, 429, 502, 503, 504}`` -> ``confirmed``;
- otherwise a repeated block page (response bodies are its only source; the
  run rules decide it) -> ``generic_block``;
- otherwise any ``404`` or ``410`` -> ``not_found``;
- otherwise any ``429``/``502``/``503``/``504`` -> ``inconclusive``;
- no observed status at all -> ``none``.

Values that are not integers (``bool`` included) are ignored. On joining, the
JS-mention exemption settles a stored value (:func:`settle_evidence`); the
kind table (:func:`route_kind`), its base risk (:func:`base_risk`) and the
D12 lead flag (:func:`is_lead`) all read the settled evidence.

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

from pwnproxy.services.cartographer.schemas import (
    EndpointEvidence,
    EndpointKind,
    RiskLevel,
    is_visible_category,
)

#: Statuses that do NOT confirm a route on their own (D20 table).
UNCONFIRMED_STATUSES: frozenset[int] = frozenset({404, 410, 429, 502, 503, 504})

#: Statuses that mean "the route does not exist".
NOT_FOUND_STATUSES: frozenset[int] = frozenset({404, 410})

#: Statuses that mean "access denied" (the blocked edge of the kind table).
DENIED_STATUSES: frozenset[int] = frozenset({401, 403})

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


def settle_evidence(evidence: EndpointEvidence, in_js: bool) -> EndpointEvidence:
    """Apply the JS-mention exemption to a stored ``evidence`` value (D20).

    A ``generic_block`` label on a route a script mentions is own evidence —
    the repeat-block rule only labels what nobody mentioned — so it settles
    to ``confirmed``. Every other value passes through unchanged.
    """
    if evidence == "generic_block" and in_js:
        return "confirmed"
    return evidence


def route_kind(evidence: EndpointEvidence, statuses: Iterable[object], in_js: bool) -> EndpointKind:
    """The D20 kind table, in its order.

    ``shadow`` when the JS mentions the route and no response confirms it (a
    404-only traffic included); else ``blocked`` when a 401/403 was seen and
    nothing below 400; else ``observed``. Non-integer status values are
    ignored.
    """
    codes = _status_codes(statuses)
    if in_js and evidence != "confirmed":
        return "shadow"
    if any(code in DENIED_STATUSES for code in codes) and not any(code < 400 for code in codes):
        return "blocked"
    return "observed"


def access_varies(kind: EndpointKind | str, statuses: Iterable[object]) -> bool:
    """Whether an ``observed`` route sometimes answers 401/403 and sometimes succeeds."""
    if kind != "observed":
        return False
    codes = _status_codes(statuses)
    return any(code in DENIED_STATUSES for code in codes) and any(code < 400 for code in codes)


def base_risk(kind: str, statuses: Iterable[object]) -> RiskLevel:
    """Base risk of a kind (D20 table): the risk column before any LLM upgrade.

    ``observed`` rises to ``medium`` when the route sometimes answers
    401/403 and sometimes succeeds (:func:`access_varies`). A ``blocked`` row
    without a 401/403 — which only old-format runs stored — keeps ``medium``.
    An empty or unknown kind keeps the deterministic middle.
    """
    codes = _status_codes(statuses)
    if kind == "shadow":
        return "medium"
    if kind == "blocked":
        return "high" if any(code in DENIED_STATUSES for code in codes) else "medium"
    if kind == "observed":
        return "medium" if access_varies("observed", codes) else "low"
    return "medium"


def is_lead(data: Mapping[str, Any]) -> bool:
    """Whether a row is a signal lead for the D12 rarity population.

    Leads are ``shadow``, ``blocked`` and ``observed`` rows whose access
    varies; normal rows use the leads' frequencies without adding to them, so
    hundreds of normal routes carrying a word never erase the rarity of the
    single lead that carries it.
    """
    kind = data.get("kind")
    if kind in ("shadow", "blocked"):
        return True
    return access_varies(kind if isinstance(kind, str) else "", data.get("observed_statuses") or ())


def in_js_from_data(data: Mapping[str, Any]) -> bool:
    """Whether a script bundle mentions the route (``in_js`` of D20).

    True when the row's ``kind`` is ``shadow`` or it carries a non-empty
    ``source_asset``.
    """
    if data.get("kind") == "shadow":
        return True
    asset = data.get("source_asset")
    return isinstance(asset, str) and bool(asset)


def confirmed_or_in_js(evidence: object, in_js: object) -> bool:
    """Whether a row carries positive route evidence (D20 novelty population).

    Confirmed by traffic OR mentioned by the JS. The discard novelty counters
    (``discarded_new_count`` / ``new_since_count``) look only at these rows,
    hidden categories included, and a row qualifies to carry ``first_run_id``
    with the same test. ``None`` inputs are old-format values and never
    qualify on their own.
    """
    return evidence == "confirmed" or bool(in_js)


def _turn_unconfirmed(record: Any, evidence: object, in_js: object) -> None:
    """The ONE decision of the view-only ``unconfirmed`` category (D20).

    A row whose category is visible, whose evidence is not ``confirmed`` and
    which no script mentions becomes the hidden ``unconfirmed`` category with
    ``risk = "low"``; the category is rewritten in ``MergeRecord.alternatives``
    too (the candidate attrs of D19), otherwise opening a discarded branch
    would place the row back under its stored visible category. Rows already
    hidden keep their category and risk. Both view paths reach this through
    here — the old one derives the two inputs from statuses, the fused one
    reads the row's own settled values.

    Args:
        record: A :class:`~pwnproxy.services.cartographer.merge.MergeRecord`
            (duck-typed: only ``data`` and ``alternatives`` are used).
        evidence: The row's evidence value (may be ``None`` on old rows).
        in_js: Whether the row carries the JS mark (may be ``None``).
    """
    if confirmed_or_in_js(evidence, in_js):
        return
    data = record.data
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


def apply_view_evidence(record: Any) -> None:
    """Apply the D20 view rule to ONE merged/grouped record, in place.

    Writes ``evidence`` and ``in_js`` into ``record.data`` derived from the
    observed statuses (the old-format path: the derivation runs even when the
    row carries another stored value) and delegates the category decision to
    :func:`_turn_unconfirmed`.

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
    _turn_unconfirmed(record, evidence, in_js)


def apply_fused_verdict(record: Any) -> None:
    """Apply the D20 verdict to ONE FUSED record, in place (new-format path).

    The fusion already settled ``evidence`` and ``in_js`` (the module's table,
    strongest-first), so the row decides its own ``unconfirmed`` category
    through the SAME single decision (:func:`_turn_unconfirmed`) instead of
    deriving anything from statuses. Runs after grouping and BEFORE the signal
    frequencies and the D12 sort keys, exactly like :func:`apply_view_evidence`.

    Args:
        record: A :class:`~pwnproxy.services.cartographer.merge.MergeRecord`
            whose ``data`` carries the fused ``evidence``/``in_js`` values.
    """
    _turn_unconfirmed(record, record.data.get("evidence"), record.data.get("in_js"))
