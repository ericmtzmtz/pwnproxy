"""Tests for the route evidence module (D20, J3a)."""

from __future__ import annotations

from typing import get_args

import pytest

from pwnproxy.services.cartographer.merge import MergeRecord
from pwnproxy.services.cartographer.route_evidence import (
    access_varies,
    apply_view_evidence,
    base_risk,
    evidence_from_statuses,
    in_js_from_data,
    is_lead,
    route_kind,
    settle_evidence,
)
from pwnproxy.services.cartographer.schemas import EndpointEvidence

EVIDENCE_VALUES = tuple(get_args(EndpointEvidence))


def _record(data: dict, alternatives: tuple = ()) -> MergeRecord:
    return MergeRecord(data=dict(data), row_id=1, run_ordinal=0, alternatives=alternatives)


class TestEvidenceFromStatuses:
    @pytest.mark.parametrize(
        "code",
        [200, 201, 204, 301, 302, 400, 401, 403, 405, 418, 500, 999],
    )
    def test_confirmed_codes(self, code):
        assert evidence_from_statuses([code]) == "confirmed"

    @pytest.mark.parametrize("code", [404, 410])
    def test_not_found_codes(self, code):
        assert evidence_from_statuses([code]) == "not_found"

    @pytest.mark.parametrize("code", [429, 502, 503, 504])
    def test_inconclusive_codes(self, code):
        assert evidence_from_statuses([code]) == "inconclusive"

    def test_empty_is_none(self):
        assert evidence_from_statuses([]) == "none"
        assert evidence_from_statuses(()) == "none"

    @pytest.mark.parametrize(
        "statuses",
        [
            [404, 200],
            [200, 404],
            [503, 401],
            [401, 503],
            [410, 200],
            [204, 404, 502],
        ],
    )
    def test_confirmed_wins_over_any_other(self, statuses):
        assert evidence_from_statuses(statuses) == "confirmed"

    @pytest.mark.parametrize(
        "statuses", [[404, 503], [503, 404], [410, 504], [504, 410], [404, 410]]
    )
    def test_not_found_wins_over_inconclusive(self, statuses):
        assert evidence_from_statuses(statuses) == "not_found"

    @pytest.mark.parametrize("statuses", [[429, 502], [502, 429], [503, 504, 503]])
    def test_inconclusive_mix(self, statuses):
        assert evidence_from_statuses(statuses) == "inconclusive"

    def test_weird_values_are_ignored(self):
        assert evidence_from_statuses([None, "200", 3.5, {"code": 200}, []]) == "none"
        assert evidence_from_statuses([True]) == "none"
        assert evidence_from_statuses([False]) == "none"
        # A bool is not an int: it must not confirm a 404.
        assert evidence_from_statuses([True, 404]) == "not_found"
        assert evidence_from_statuses([404, True]) == "not_found"
        assert evidence_from_statuses([None, "404", 3.0, 503]) == "inconclusive"
        # Empty input is the callers' ``data.get(...) or ()``; there is no None.
        assert evidence_from_statuses(()) == "none"

    def test_every_value_in_vocabulary(self):
        for statuses in ([200], [404], [503], []):
            assert evidence_from_statuses(statuses) in EVIDENCE_VALUES


class TestInJs:
    def test_shadow_is_in_js(self):
        assert in_js_from_data({"kind": "shadow"}) is True
        assert in_js_from_data({"kind": "shadow", "source_asset": ""}) is True

    def test_source_asset_means_in_js(self):
        assert in_js_from_data({"kind": "blocked", "source_asset": "app.js"}) is True

    def test_blocked_without_asset_is_not_in_js(self):
        assert in_js_from_data({"kind": "blocked", "source_asset": ""}) is False
        assert in_js_from_data({"kind": "blocked"}) is False
        assert in_js_from_data({"kind": "blocked", "source_asset": None}) is False
        assert in_js_from_data({"kind": "blocked", "source_asset": 5}) is False


class TestApplyViewEvidence:
    def test_only_404_without_js_becomes_unconfirmed_low(self):
        record = _record(
            {
                "kind": "blocked",
                "category": "in_scope",
                "risk": "high",
                "observed_statuses": [404],
                "source_asset": "",
            }
        )
        apply_view_evidence(record)
        assert record.data["category"] == "unconfirmed"
        assert record.data["risk"] == "low"
        assert record.data["evidence"] == "not_found"
        assert record.data["in_js"] is False

    def test_never_answered_becomes_unconfirmed_too(self):
        record = _record({"kind": "blocked", "category": "related", "risk": "medium", "observed_statuses": []})
        apply_view_evidence(record)
        assert record.data["category"] == "unconfirmed"
        assert record.data["risk"] == "low"
        assert record.data["evidence"] == "none"

    def test_inconclusive_without_js_becomes_unconfirmed(self):
        record = _record({"kind": "blocked", "category": "unknown", "risk": "medium", "observed_statuses": [503]})
        apply_view_evidence(record)
        assert record.data["category"] == "unconfirmed"
        assert record.data["risk"] == "low"
        assert record.data["evidence"] == "inconclusive"

    def test_confirmed_keeps_visible_category(self):
        record = _record({"kind": "blocked", "category": "in_scope", "risk": "medium", "observed_statuses": [404, 200]})
        apply_view_evidence(record)
        assert record.data["category"] == "in_scope"
        assert record.data["risk"] == "medium"
        assert record.data["evidence"] == "confirmed"
        assert record.data["in_js"] is False

    def test_js_mention_never_unconfirmed(self):
        record = _record(
            {
                "kind": "shadow",
                "category": "in_scope",
                "risk": "medium",
                "observed_statuses": [404],
                "source_asset": "app.js",
            }
        )
        apply_view_evidence(record)
        assert record.data["category"] == "in_scope"
        assert record.data["risk"] == "medium"
        assert record.data["evidence"] == "not_found"
        assert record.data["in_js"] is True

    def test_hidden_category_keeps_category_and_risk(self):
        for category in ("third_party", "static", "noise", "out_of_scope"):
            record = _record(
                {
                    "kind": "blocked",
                    "category": category,
                    "risk": "medium",
                    "observed_statuses": [404],
                    "source_asset": "",
                }
            )
            apply_view_evidence(record)
            assert record.data["category"] == category
            assert record.data["risk"] == "medium"
            assert record.data["evidence"] == "not_found"
            assert record.data["in_js"] is False

    def test_alternatives_rewritten_with_unconfirmed(self):
        record = _record(
            {
                "kind": "blocked",
                "category": "in_scope",
                "risk": "medium",
                "observed_statuses": [404],
                "source_asset": "",
                "candidate_hosts": ["a.acme.example", "b.acme.example"],
            },
            alternatives=(
                ("a.acme.example", "page", "in_scope", "app.js"),
                ("b.acme.example", "asset", "related", ""),
            ),
        )
        apply_view_evidence(record)
        assert record.data["category"] == "unconfirmed"
        assert record.alternatives == (
            ("a.acme.example", "page", "unconfirmed", "app.js"),
            ("b.acme.example", "asset", "unconfirmed", ""),
        )

    def test_alternatives_untouched_when_confirmed(self):
        alternatives = (("a.acme.example", "literal", "in_scope", "x.js"),)
        record = _record(
            {
                "kind": "blocked",
                "category": "in_scope",
                "risk": "medium",
                "observed_statuses": [200],
                "source_asset": "",
            },
            alternatives=alternatives,
        )
        apply_view_evidence(record)
        assert record.data["category"] == "in_scope"
        assert record.alternatives == alternatives


# ── The ONE evidence/kind/risk table (D20) ────────────────────────────────────


class TestSettleEvidence:
    def test_generic_block_with_js_settles_to_confirmed(self):
        assert settle_evidence("generic_block", True) == "confirmed"

    def test_everything_else_passes_through(self):
        for value in ("confirmed", "not_found", "inconclusive", "none"):
            for flag in (True, False):
                assert settle_evidence(value, flag) == value


class TestRouteKind:
    def test_js_mention_without_confirmation_is_shadow(self):
        assert route_kind("none", [], True) == "shadow"
        assert route_kind("not_found", [404], True) == "shadow"
        # A 401/403 alone does NOT save a mentioned row from shadow.
        assert route_kind("inconclusive", [403], True) == "shadow"

    def test_confirmed_mention_is_not_shadow(self):
        assert route_kind("confirmed", [404], True) == "observed"

    def test_denied_without_success_is_blocked(self):
        assert route_kind("none", [401], False) == "blocked"
        assert route_kind("inconclusive", [403, 503], False) == "blocked"

    def test_denied_with_success_is_observed(self):
        assert route_kind("confirmed", [401, 200], False) == "observed"

    def test_plain_traffic_is_observed(self):
        assert route_kind("not_found", [404], False) == "observed"
        assert route_kind("none", [], False) == "observed"

    def test_weird_statuses_are_ignored(self):
        assert route_kind("none", [None, True, "403"], False) == "observed"
        assert route_kind("none", [True, 403], False) == "blocked"


class TestAccessVaries:
    def test_observed_with_denied_and_success_varies(self):
        assert access_varies("observed", [401, 200]) is True
        assert access_varies("observed", [200, 403]) is True

    def test_other_kinds_never_vary(self):
        assert access_varies("shadow", [401, 200]) is False
        assert access_varies("blocked", [401, 200]) is False

    def test_observed_single_tiers_do_not_vary(self):
        assert access_varies("observed", [200]) is False
        assert access_varies("observed", [403]) is False
        assert access_varies("observed", []) is False

    def test_weird_values_are_ignored(self):
        assert access_varies("observed", [True, 403, None, 200]) is True
        assert access_varies("observed", ["403", None, 200]) is False
        assert access_varies("observed", [True, 403]) is False


class TestBaseRisk:
    def test_shadow_is_medium(self):
        assert base_risk("shadow", []) == "medium"
        assert base_risk("shadow", [403]) == "medium"

    def test_blocked_with_denied_is_high(self):
        assert base_risk("blocked", [401]) == "high"
        assert base_risk("blocked", [403, 200]) == "high"

    def test_blocked_without_denied_stays_medium(self):
        # Only old-format runs stored such a row; the tier is preserved.
        assert base_risk("blocked", []) == "medium"
        assert base_risk("blocked", [404]) == "medium"

    def test_observed_low_unless_access_varies(self):
        assert base_risk("observed", [200]) == "low"
        assert base_risk("observed", [404]) == "low"
        assert base_risk("observed", [401, 200]) == "medium"

    def test_empty_or_unknown_kind_keeps_the_middle(self):
        assert base_risk("", [403]) == "medium"
        assert base_risk("banana", [200]) == "medium"


class TestIsLead:
    def test_shadow_and_blocked_are_leads(self):
        assert is_lead({"kind": "shadow"}) is True
        assert is_lead({"kind": "blocked", "source_asset": ""}) is True

    def test_observed_is_a_lead_only_when_access_varies(self):
        assert is_lead({"kind": "observed", "observed_statuses": [401, 200]}) is True
        assert is_lead({"kind": "observed", "observed_statuses": [200]}) is False
        assert is_lead({"kind": "observed", "observed_statuses": []}) is False

    def test_missing_or_odd_kind_is_not_a_lead(self):
        assert is_lead({}) is False
        assert is_lead({"kind": ""}) is False
        assert is_lead({"kind": "banana", "observed_statuses": [401, 200]}) is False
