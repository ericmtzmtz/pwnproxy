"""Cross-run fusion of the endpoint rows of one session (:mod:`run_merge`, D20).

Synthetic fixtures only (``*.acme.example`` and the other hosts from the
change header); never real hosts or program names. Every rule carries its
negative case, and the comparisons look at the WHOLE row (kind, evidence,
in_js, risk, statuses, hits, provenance), not just ``kind``.
"""

from __future__ import annotations

import copy
import time
from typing import Any

from pwnproxy.services.cartographer.merge import MergeRecord
from pwnproxy.services.cartographer.run_merge import merge_session_rows
from pwnproxy.services.cartographer.schemas import CART_RULES_VERSION

LEGACY_RULES = ""


def _data(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "kind": "shadow",
        "method": "GET",
        "host": "app.acme.example",
        "path_template": "/api/items",
        "operation_key": "",
        "source_asset": "",
        "risk": "medium",
        "body_keys": [],
        "query_keys": [],
        "required_gates": [],
        "sink_tags": [],
        "observed_statuses": [],
        "hit_count": 0,
        "slice_snippet": "",
        "semantic_notes": "",
        "category": "unknown",
        "host_source": "",
        "bundle_offset": -1,
    }
    base.update(overrides)
    return base


def _legacy(row_id: int, ordinal: int, *, first: int | None = None, **overrides: Any) -> MergeRecord:
    """An old-FORMAT row: ``evidence``/``in_js`` null, as the base stores them."""
    overrides.setdefault("evidence", None)
    overrides.setdefault("in_js", None)
    return MergeRecord(
        data=_data(**overrides),
        row_id=row_id,
        run_ordinal=ordinal,
        run_rules_version=LEGACY_RULES,
        first_run_ordinal=ordinal if first is None else first,
    )


def _new(
    row_id: int,
    ordinal: int,
    *,
    first: int | None = None,
    rules_version: str = CART_RULES_VERSION,
    **overrides: Any,
) -> MergeRecord:
    """A new-FORMAT row: carries ``evidence`` and ``in_js`` as stored."""
    overrides.setdefault("evidence", "none")
    overrides.setdefault("in_js", True)
    return MergeRecord(
        data=_data(**overrides),
        row_id=row_id,
        run_ordinal=ordinal,
        run_rules_version=rules_version,
        first_run_ordinal=ordinal if first is None else first,
    )


def _key(record: MergeRecord) -> tuple:
    data = record.data
    return (data["method"], data["host"], data["operation_key"], data["path_template"])


def _by_key(records: list[MergeRecord]) -> dict[tuple, MergeRecord]:
    return {_key(record): record for record in records}


# ── The headline scenario: three runs, no false leads ────────────────────────


class TestThreeRuns:
    def test_three_runs_mention_wins_over_withdrawn_old_rows(self):
        records = [
            # Run 0 (legacy): a JS mention and a blocked row without bundle
            # reference — the blocked one is stale traffic and withdraws.
            _legacy(1, 0, kind="shadow", path_template="/api/users/{id}/settings", hit_count=0),
            _legacy(2, 0, kind="blocked", path_template="/api/admin", observed_statuses=[403], risk="high"),
            # Run 1 (new format): a traffic row seen WITHOUT the JS mark —
            # withdrawn; its literal path must never become a lead.
            _new(3, 1, kind="observed", evidence="confirmed", in_js=False,
                 path_template="/api/users/123/settings", observed_statuses=[200], hit_count=4),
            # Run 2 (N): the traffic of the marked path, only 404.
            _new(4, 2, kind="observed", evidence="not_found", in_js=False,
                 path_template="/api/users/{id}/settings", observed_statuses=[404], hit_count=2,
                 category="in_scope"),
        ]
        result = merge_session_rows(records, newest_ordinal=2)
        rows = _by_key(result.records)
        assert set(rows) == {("GET", "app.acme.example", "", "/api/users/{id}/settings")}
        row = rows[("GET", "app.acme.example", "", "/api/users/{id}/settings")]
        assert (row.data["kind"], row.data["evidence"], row.data["in_js"]) == ("shadow", "not_found", True)
        assert row.data["observed_statuses"] == [404]
        assert row.data["hit_count"] == 2
        assert row.data["risk"] == "medium"
        assert row.first_run_ordinal == 0
        assert result.joined[_key(row)] == [(0, 1)]

    def test_negative_without_the_old_mention_only_n_survives(self):
        records = [
            _new(4, 2, kind="observed", evidence="not_found", in_js=False,
                 path_template="/api/users/{id}/settings", observed_statuses=[404], hit_count=2),
        ]
        result = merge_session_rows(records, newest_ordinal=2)
        row = result.records[0]
        assert (row.data["kind"], row.data["evidence"], row.data["in_js"]) == ("observed", "not_found", False)
        assert result.joined[_key(row)] == []

    def test_merged_row_equals_the_whole_expected_dict(self):
        records = [
            _legacy(1, 0, kind="shadow", path_template="/api/users/{id}/settings"),
            _legacy(2, 0, kind="blocked", path_template="/api/admin", observed_statuses=[403], risk="high"),
            _new(3, 1, kind="observed", evidence="confirmed", in_js=False,
                 path_template="/api/users/123/settings", observed_statuses=[200], hit_count=4, risk="low"),
            _new(4, 2, kind="observed", evidence="not_found", in_js=False, risk="low",
                 path_template="/api/users/{id}/settings", observed_statuses=[404], hit_count=2,
                 category="in_scope"),
        ]
        result = merge_session_rows(records, newest_ordinal=2)
        assert len(result.records) == 1
        row = result.records[0]
        assert row.data == {
            "kind": "shadow",
            "method": "GET",
            "host": "app.acme.example",
            "path_template": "/api/users/{id}/settings",
            "operation_key": "",
            "source_asset": "",
            "risk": "medium",
            "body_keys": [],
            "query_keys": [],
            "required_gates": [],
            "sink_tags": [],
            "observed_statuses": [404],
            "hit_count": 2,
            "slice_snippet": "",
            "semantic_notes": "",
            "category": "in_scope",
            "host_source": "",
            "bundle_offset": -1,
            "evidence": "not_found",
            "in_js": True,
        }
        assert (row.row_id, row.run_ordinal, row.first_run_ordinal) == (1, 0, 0)
        assert result.joined == {("GET", "app.acme.example", "", "/api/users/{id}/settings"): [(0, 1)]}


# ── Literal vs marker mentions (steps 5-6) ───────────────────────────────────


class TestLiteralBeatsMarker:
    def test_marker_mention_stays_shadow_next_to_the_literal_one(self):
        records = [
            # Old run: two JS mentions, one literal and one marked.
            _legacy(1, 0, kind="shadow", path_template="/users/me/settings", host_source="page"),
            _legacy(2, 0, kind="shadow", path_template="/users/{param}/settings", host_source="page"),
            # N: the traffic confirming the literal path.
            _new(3, 1, kind="observed", evidence="confirmed", in_js=False,
                 path_template="/users/me/settings", observed_statuses=[200], hit_count=9),
        ]
        result = merge_session_rows(records, newest_ordinal=1)
        rows = _by_key(result.records)
        literal = rows[("GET", "app.acme.example", "", "/users/me/settings")]
        marked = rows[("GET", "app.acme.example", "", "/users/{param}/settings")]
        # The literal mention reached the traffic row (whole-row comparison).
        assert (literal.data["kind"], literal.data["evidence"], literal.data["in_js"]) == ("observed", "confirmed", True)
        assert literal.data["observed_statuses"] == [200]
        assert literal.data["hit_count"] == 9
        # The marked mention kept its own key as a shadow lead.
        assert (marked.data["kind"], marked.data["evidence"], marked.data["in_js"]) == ("shadow", "none", True)
        assert marked.data["observed_statuses"] == []
        assert marked.data["hit_count"] == 0

    def test_negative_marker_alone_pairs_with_the_literal_traffic(self):
        records = [
            _legacy(1, 0, kind="shadow", path_template="/users/{param}/settings", host_source="page"),
            _new(2, 1, kind="observed", evidence="confirmed", in_js=False,
                 path_template="/users/me/settings", observed_statuses=[200], hit_count=9),
        ]
        result = merge_session_rows(records, newest_ordinal=1)
        rows = _by_key(result.records)
        assert set(rows) == {("GET", "app.acme.example", "", "/users/me/settings")}
        row = rows[("GET", "app.acme.example", "", "/users/me/settings")]
        # The mention joined the traffic row: traffic facts stay N's, the mark arrives.
        assert (row.data["kind"], row.data["evidence"], row.data["in_js"]) == ("observed", "confirmed", True)
        assert row.data["observed_statuses"] == [200]
        assert row.data["hit_count"] == 9
        assert result.joined[_key(row)] == [(0, 1)]

    def test_specificity_is_decided_before_the_method_so_nobody_joins(self):
        records = [
            # N traffic: GET confirmed on a literal path.
            _new(1, 1, kind="observed", evidence="confirmed", in_js=False, risk="low",
                 path_template="/users/me/settings", observed_statuses=[200], hit_count=3),
            # Old run: a POST-only literal mention and a marked GET mention.
            _legacy(2, 0, kind="shadow", path_template="/users/me/settings", method="POST", host_source="page"),
            _legacy(3, 0, kind="shadow", path_template="/users/{param}/settings", host_source="page"),
        ]
        result = merge_session_rows(records, newest_ordinal=1)
        rows = _by_key(result.records)
        assert len(rows) == 3
        # The method does NOT count yet: specificity keeps the route slot for
        # the pattern spending the fewest markers — the POST literal (zero) —
        # and THEN the method filters: POST has no fallback, so it joins
        # nothing; the marked GET already lost the slot to it. Nobody reaches
        # the traffic row: it keeps in_js False and an EMPTY joined.
        traffic = rows[("GET", "app.acme.example", "", "/users/me/settings")]
        assert (traffic.data["kind"], traffic.data["evidence"], traffic.data["in_js"]) == ("observed", "confirmed", False)
        assert traffic.data["observed_statuses"] == [200]
        assert traffic.data["hit_count"] == 3
        assert result.joined[_key(traffic)] == []
        # Both mentions stay shadow at their own keys.
        post = rows[("POST", "app.acme.example", "", "/users/me/settings")]
        marked = rows[("GET", "app.acme.example", "", "/users/{param}/settings")]
        for row in (post, marked):
            assert (row.data["kind"], row.data["evidence"], row.data["in_js"]) == ("shadow", "none", True)
            assert row.data["observed_statuses"] == []


# ── Evidence outcomes of an old mention (step 8) ─────────────────────────────


class TestEvidenceOutcomes:
    def _pair_case(self, n_overrides: dict[str, Any]) -> MergeRecord:
        records = [
            _legacy(1, 0, kind="shadow", path_template=n_overrides["path_template"], host_source="page"),
            _new(2, 1, in_js=False, **n_overrides),
        ]
        return merge_session_rows(records, newest_ordinal=1).records[0]

    def test_404_mention_becomes_shadow_with_n_statuses(self):
        row = self._pair_case(
            {
                "path_template": "/api/reports",
                "kind": "observed",
                "evidence": "not_found",
                "observed_statuses": [404],
                "hit_count": 5,
            }
        )
        assert (row.data["kind"], row.data["evidence"], row.data["in_js"]) == ("shadow", "not_found", True)
        assert row.data["observed_statuses"] == [404]
        assert row.data["hit_count"] == 5
        assert row.data["risk"] == "medium"

    def test_generic_block_mention_becomes_blocked_visible(self):
        row = self._pair_case(
            {
                "path_template": "/api/secret",
                "kind": "blocked",
                "evidence": "generic_block",
                "observed_statuses": [403],
                "hit_count": 2,
                "risk": "high",
            }
        )
        # The JS saves the repeat-block label: own evidence, and the kind table
        # still reads blocked (403 and nothing below 400).
        assert (row.data["kind"], row.data["evidence"], row.data["in_js"]) == ("blocked", "confirmed", True)
        assert row.data["category"] == "unknown"  # visible
        assert row.data["observed_statuses"] == [403]
        assert row.data["risk"] == "high"

    def test_200_mention_becomes_observed(self):
        row = self._pair_case(
            {
                "path_template": "/api/open",
                "kind": "observed",
                "evidence": "confirmed",
                "observed_statuses": [200],
                "hit_count": 1,
                "risk": "low",
            }
        )
        assert (row.data["kind"], row.data["evidence"], row.data["in_js"]) == ("observed", "confirmed", True)
        assert row.data["observed_statuses"] == [200]
        assert row.data["risk"] == "low"

    def test_negative_generic_block_without_js_keeps_its_label(self):
        # No JS mention reaches the row: the stored label survives untouched.
        records = [
            _new(1, 1, kind="blocked", evidence="generic_block", in_js=False, path_template="/api/secret",
                 observed_statuses=[403], hit_count=2, risk="high"),
        ]
        result = merge_session_rows(records, newest_ordinal=1)
        row = result.records[0]
        assert (row.data["kind"], row.data["evidence"], row.data["in_js"]) == ("blocked", "generic_block", False)
        assert row.data["risk"] == "high"


# ── LLM uplifts (steps 1 and 8) ──────────────────────────────────────────────


class TestLlmUplift:
    def test_current_old_mention_keeps_its_uplift_and_notes(self):
        records = [
            _new(1, 0, kind="shadow", path_template="/api/admin", risk="high",
                 semantic_notes="admin panel reachable"),
            _new(2, 1, kind="observed", evidence="confirmed", in_js=False, path_template="/api/items",
                 observed_statuses=[200], hit_count=1, risk="low"),
        ]
        result = merge_session_rows(records, newest_ordinal=1)
        row = _by_key(result.records)[("GET", "app.acme.example", "", "/api/admin")]
        assert row.data["risk"] == "high"
        assert row.data["semantic_notes"] == "admin panel reachable"

    def test_legacy_mention_loses_its_uplift_when_a_current_run_exists(self):
        records = [
            _legacy(1, 0, kind="shadow", path_template="/api/admin", risk="high",
                    semantic_notes="admin panel reachable"),
            _new(2, 1, kind="observed", evidence="confirmed", in_js=False, path_template="/api/items",
                 observed_statuses=[200], hit_count=1, risk="low"),
        ]
        result = merge_session_rows(records, newest_ordinal=1)
        row = _by_key(result.records)[("GET", "app.acme.example", "", "/api/admin")]
        # D9 strips the legacy annotation BEFORE anything else looks at it.
        assert row.data["risk"] == "medium"
        assert row.data["semantic_notes"] == ""

    def test_rules_2_0_mention_keeps_uplift_and_notes_next_to_a_2_1_run(self):
        """The legacy floor is 2.0, not the CURRENT version: bumping the rules
        to 2.1 must not turn a 2.0 run into a legacy one (C.3)."""
        records = [
            _new(1, 0, kind="shadow", path_template="/api/admin", risk="high",
                 semantic_notes="admin panel reachable", rules_version="2.0"),
            _new(2, 1, kind="observed", evidence="confirmed", in_js=False, path_template="/api/items",
                 observed_statuses=[200], hit_count=1, risk="low"),
        ]
        result = merge_session_rows(records, newest_ordinal=1)
        row = _by_key(result.records)[("GET", "app.acme.example", "", "/api/admin")]
        assert (row.data["risk"], row.data["semantic_notes"]) == ("high", "admin panel reachable")

    def test_negative_row_at_base_risk_carries_no_uplift(self):
        records = [
            _legacy(1, 0, kind="shadow", path_template="/api/plain", risk="medium"),
            _new(2, 1, kind="observed", evidence="confirmed", in_js=False, path_template="/api/items",
                 observed_statuses=[200], hit_count=1, risk="low"),
        ]
        result = merge_session_rows(records, newest_ordinal=1)
        row = _by_key(result.records)[("GET", "app.acme.example", "", "/api/plain")]
        assert row.data["risk"] == "medium"  # the base of shadow, not an uplift

    def test_current_mention_reaching_a_traffic_row_carries_the_uplift_and_notes(self):
        records = [
            # Old run under CURRENT rules: a marked mention with an LLM uplift
            # and a note; paired by matching (distinct paths), NOT by key.
            _new(1, 0, kind="shadow", path_template="/users/{param}/settings", host_source="page",
                 risk="high", semantic_notes="account settings exposed"),
            # N: the ordinary traffic the matcher pairs with that mention.
            _new(2, 1, kind="observed", evidence="confirmed", in_js=False, risk="low",
                 path_template="/users/me/settings", observed_statuses=[200], hit_count=6),
        ]
        result = merge_session_rows(records, newest_ordinal=1)
        rows = _by_key(result.records)
        assert set(rows) == {("GET", "app.acme.example", "", "/users/me/settings")}
        row = rows[("GET", "app.acme.example", "", "/users/me/settings")]
        # Whole-row comparison: N keeps its identity, the mark and the
        # uplift/notes of the current-rules mention arrive on top.
        assert (row.data["kind"], row.data["evidence"], row.data["in_js"]) == ("observed", "confirmed", True)
        assert row.data["risk"] == "high"
        assert row.data["semantic_notes"] == "account settings exposed"
        assert row.data["observed_statuses"] == [200]
        assert row.data["hit_count"] == 6
        assert result.joined[_key(row)] == [(0, 1)]

    def test_legacy_mention_reaching_a_traffic_row_leaves_no_uplift_and_no_notes(self):
        records = [
            # Same pairing as above, but the mention comes from OLD rules.
            _legacy(1, 0, kind="shadow", path_template="/users/{param}/settings", host_source="page",
                    risk="high", semantic_notes="account settings exposed"),
            _new(2, 1, kind="observed", evidence="confirmed", in_js=False, risk="low",
                 path_template="/users/me/settings", observed_statuses=[200], hit_count=6),
        ]
        result = merge_session_rows(records, newest_ordinal=1)
        rows = _by_key(result.records)
        assert set(rows) == {("GET", "app.acme.example", "", "/users/me/settings")}
        row = rows[("GET", "app.acme.example", "", "/users/me/settings")]
        # The legacy suppression runs BEFORE anything else looks at it: the
        # traffic row keeps its own risk and carries no note.
        assert (row.data["kind"], row.data["evidence"], row.data["in_js"]) == ("observed", "confirmed", True)
        assert row.data["risk"] == "low"
        assert row.data["semantic_notes"] == ""
        assert row.data["observed_statuses"] == [200]
        assert row.data["hit_count"] == 6


# ── Withdrawal and deleted traffic (steps 3-4, 7) ────────────────────────────


class TestWithdrawal:
    def test_old_traffic_without_the_mark_is_retired(self):
        records = [
            _new(1, 0, kind="observed", evidence="confirmed", in_js=False,
                 path_template="/api/gone", observed_statuses=[200], hit_count=8),
            _new(2, 1, kind="shadow", evidence="none", in_js=True, path_template="/api/stays"),
        ]
        result = merge_session_rows(records, newest_ordinal=1)
        assert [_key(r) for r in result.records] == [("GET", "app.acme.example", "", "/api/stays")]

    def test_legacy_blocked_without_bundle_reference_is_retired(self):
        records = [
            _legacy(1, 0, kind="blocked", path_template="/api/admin", observed_statuses=[403], risk="high"),
            _new(2, 1, kind="shadow", evidence="none", in_js=True, path_template="/api/stays"),
        ]
        result = merge_session_rows(records, newest_ordinal=1)
        assert [_key(r) for r in result.records] == [("GET", "app.acme.example", "", "/api/stays")]

    def test_legacy_blocked_is_withdrawn_even_with_a_bundle_reference(self):
        records = [
            _legacy(1, 0, kind="blocked", path_template="/api/admin", source_asset="https://app.acme.example/app.js",
                    observed_statuses=[403], risk="high"),
            _new(2, 1, kind="shadow", evidence="none", in_js=True, path_template="/api/stays"),
        ]
        result = merge_session_rows(records, newest_ordinal=1)
        # Old-format blocked rows are neither traffic (only NEW format carries
        # the mark and travels as traffic) nor mentions: they withdraw like
        # any stale row, bundle reference or not.
        assert [_key(r) for r in result.records] == [("GET", "app.acme.example", "", "/api/stays")]


class TestDeletedTraffic:
    def test_old_marked_traffic_lands_at_its_own_key_as_shadow(self):
        records = [
            # Old run (new format): traffic row WITH the mark; N no longer has
            # that traffic, so the mark is all that is left.
            _new(1, 0, kind="observed", evidence="confirmed", in_js=True, path_template="/api/old",
                 observed_statuses=[200], hit_count=6),
            _new(2, 1, kind="shadow", evidence="none", in_js=True, path_template="/api/new"),
        ]
        result = merge_session_rows(records, newest_ordinal=1)
        rows = _by_key(result.records)
        old = rows[("GET", "app.acme.example", "", "/api/old")]
        assert (old.data["kind"], old.data["evidence"], old.data["in_js"]) == ("shadow", "none", True)
        assert old.data["observed_statuses"] == []
        assert old.data["hit_count"] == 0

    def test_unpaired_old_mention_stays_visible_without_traffic(self):
        records = [
            _legacy(1, 0, kind="shadow", path_template="/api/never-called", host_source="page"),
            # N: new format, an unrelated traffic row.
            _new(2, 1, kind="observed", evidence="not_found", in_js=False, path_template="/api/other",
                 observed_statuses=[404], hit_count=1),
        ]
        result = merge_session_rows(records, newest_ordinal=1)
        rows = _by_key(result.records)
        assert set(rows) == {
            ("GET", "app.acme.example", "", "/api/never-called"),
            ("GET", "app.acme.example", "", "/api/other"),
        }
        ghost = rows[("GET", "app.acme.example", "", "/api/never-called")]
        assert (ghost.data["kind"], ghost.data["evidence"], ghost.data["in_js"]) == ("shadow", "none", True)
        assert (ghost.row_id, ghost.run_ordinal) == (1, 0)


# ── Additive rule onto N traffic (step 7) ────────────────────────────────────


class TestAdditiveRule:
    def test_lists_and_notes_grow_oldest_first_and_identity_stays_n(self):
        records = [
            # Old run with CURRENT rules: its notes survive the D9 suppression.
            _new(1, 0, kind="shadow", path_template="/api/join", host_source="page",
                 body_keys=["token"], query_keys=["q"], required_gates=["auth"], sink_tags=["exec"],
                 semantic_notes="old note"),
            _new(2, 1, kind="observed", evidence="confirmed", in_js=False, path_template="/api/join",
                 observed_statuses=[200], hit_count=4, body_keys=["id"], query_keys=[],
                 required_gates=[], sink_tags=[], semantic_notes="n note",
                 category="in_scope", source_asset="https://app.acme.example/n.js", bundle_offset=10),
        ]
        result = merge_session_rows(records, newest_ordinal=1)
        row = result.records[0]
        # Oldest sighting first: the old run's "token" before N's "id".
        assert row.data["body_keys"] == ["token", "id"]
        assert row.data["query_keys"] == ["q"]
        assert row.data["required_gates"] == ["auth"]
        assert row.data["sink_tags"] == ["exec"]
        assert row.data["semantic_notes"] == "old note\nn note"
        # Identity fields stay the traffic row's.
        assert row.data["observed_statuses"] == [200]
        assert row.data["hit_count"] == 4
        assert row.data["category"] == "in_scope"
        assert row.data["method"] == "GET"
        assert row.data["host"] == "app.acme.example"
        assert row.data["host_source"] == ""
        assert row.data["path_template"] == "/api/join"
        assert row.data["operation_key"] == ""
        assert (row.data["kind"], row.data["evidence"], row.data["in_js"]) == ("observed", "confirmed", True)

    def test_source_asset_backfill_takes_the_newest_donor_offset_as_is(self):
        records = [
            # Oldest donor: a known offset.
            _legacy(1, 0, kind="shadow", path_template="/api/join", host_source="page",
                    source_asset="https://old.acme.example/old.js", bundle_offset=3),
            # Newest donor: NO offset (-1 = unknown). Its asset wins, and so
            # does ITS offset — the reference travels with its own row.
            _legacy(2, 1, kind="shadow", path_template="/api/join", host_source="asset",
                    source_asset="https://mid.acme.example/mid.js", bundle_offset=-1),
            _new(3, 2, kind="observed", evidence="confirmed", in_js=False, path_template="/api/join",
                 observed_statuses=[200], hit_count=1, source_asset="", bundle_offset=77),
        ]
        result = merge_session_rows(records, newest_ordinal=2)
        row = result.records[0]
        # The destination lacks source_asset: the newest arriver carrying one
        # donates it TOGETHER with its own bundle_offset, even when that is
        # -1 (the destination's known 77 does NOT survive).
        assert row.data["source_asset"] == "https://mid.acme.example/mid.js"
        assert row.data["bundle_offset"] == -1

    def test_negative_destination_keeps_its_own_source_asset(self):
        records = [
            _legacy(1, 0, kind="shadow", path_template="/api/join", host_source="page",
                    source_asset="https://old.acme.example/old.js", bundle_offset=7),
            _new(2, 1, kind="observed", evidence="confirmed", in_js=False, path_template="/api/join",
                 observed_statuses=[200], hit_count=1, source_asset="https://app.acme.example/n.js",
                 bundle_offset=42),
        ]
        result = merge_session_rows(records, newest_ordinal=1)
        row = result.records[0]
        assert row.data["source_asset"] == "https://app.acme.example/n.js"
        assert row.data["bundle_offset"] == 42


# ── Multiple hosts and join-all (steps 5-7) ──────────────────────────────────


class TestMultipleHosts:
    def test_mentions_of_each_host_keep_their_own_keys(self):
        records = [
            _legacy(1, 0, kind="shadow", path_template="/api/items", host="app.acme.example", host_source="page"),
            _legacy(2, 0, kind="shadow", path_template="/api/items", host="cdn.acme.example", host_source="page"),
            _new(3, 1, kind="observed", evidence="confirmed", in_js=False, path_template="/api/items",
                 host="app.acme.example", observed_statuses=[200], hit_count=2),
            _new(4, 1, kind="observed", evidence="confirmed", in_js=False, path_template="/api/items",
                 host="cdn.acme.example", observed_statuses=[200], hit_count=1),
        ]
        result = merge_session_rows(records, newest_ordinal=1)
        rows = _by_key(result.records)
        assert len(rows) == 2
        app = rows[("GET", "app.acme.example", "", "/api/items")]
        cdn = rows[("GET", "cdn.acme.example", "", "/api/items")]
        assert (app.data["kind"], app.data["in_js"], app.data["hit_count"]) == ("observed", True, 2)
        assert (cdn.data["kind"], cdn.data["in_js"], cdn.data["hit_count"]) == ("observed", True, 1)
        assert result.joined[_key(app)] == [(0, 1)]
        assert result.joined[_key(cdn)] == [(0, 2)]

    def test_hostless_mention_joins_every_confirmed_route_it_matches(self):
        records = [
            # Empty host + page source: the foreign branch is open, and the
            # mention joins ALL confirmed routes with that literal path.
            _legacy(1, 0, kind="shadow", path_template="/api/items", host="", host_source="page"),
            _new(2, 1, kind="observed", evidence="confirmed", in_js=False, path_template="/api/items",
                 host="app.acme.example", observed_statuses=[200], hit_count=1),
            _new(3, 1, kind="observed", evidence="confirmed", in_js=False, path_template="/api/items",
                 host="mirror.acme.example", observed_statuses=[200], hit_count=1),
        ]
        result = merge_session_rows(records, newest_ordinal=1)
        rows = _by_key(result.records)
        assert len(rows) == 2  # the mention produced NO standalone row
        for host in ("app.acme.example", "mirror.acme.example"):
            row = rows[("GET", host, "", "/api/items")]
            assert row.data["in_js"] is True
            assert result.joined[_key(row)] == [(0, 1)]

    def test_one_joiner_pulls_the_whole_key_group_to_the_route(self):
        records = [
            # Two old mentions sharing ONE key: a strict (literal) source and
            # a page source opening the foreign branch.
            _legacy(1, 0, kind="shadow", path_template="/api/shared", host_source="literal"),
            _legacy(2, 0, kind="shadow", path_template="/api/shared", host_source="page"),
            # N: the confirmed traffic sits on ANOTHER host.
            _new(3, 1, kind="observed", evidence="confirmed", in_js=False, path_template="/api/shared",
                 host="cdn.acme.example", observed_statuses=[200], hit_count=5),
        ]
        result = merge_session_rows(records, newest_ordinal=1)
        rows = _by_key(result.records)
        # No standalone shadow row: mentions fold by key FIRST, and the page
        # source's join pulls the WHOLE group (its literal sibling included)
        # to the confirmed foreign route — both arrive together.
        assert len(rows) == 1
        row = rows[("GET", "cdn.acme.example", "", "/api/shared")]
        assert (row.data["kind"], row.data["evidence"], row.data["in_js"]) == ("observed", "confirmed", True)
        assert row.data["hit_count"] == 5
        assert result.joined[_key(row)] == [(0, 1), (0, 2)]


# ── Provenance and joined (steps 9, envelope) ────────────────────────────────


class TestProvenance:
    def test_first_run_ordinal_spans_paired_rows_while_id_takes_the_same_key(self):
        records = [
            _legacy(7, 0, kind="shadow", path_template="/api/join", host_source="page", first=0),
            _new(8, 3, kind="observed", evidence="confirmed", in_js=False, path_template="/api/join",
                 observed_statuses=[200], hit_count=1, first=3),
            _new(9, 4, kind="observed", evidence="confirmed", in_js=False, path_template="/api/unrelated",
                 observed_statuses=[200], hit_count=1, first=4),
        ]
        result = merge_session_rows(records, newest_ordinal=4)
        row = _by_key(result.records)[("GET", "app.acme.example", "", "/api/join")]
        # Paired by matching: first_run_ordinal sees EVERY forming row (the
        # oldest is the run-0 mention), while row_id/run_ordinal come from the
        # oldest SAME-KEY row — the arrival shares the key here, so it is row 7.
        assert row.first_run_ordinal == 0
        assert (row.row_id, row.run_ordinal) == (7, 0)

    def test_duplicate_mentions_of_one_run_fold_into_one_row(self):
        records = [
            _new(1, 2, kind="shadow", evidence="none", in_js=True, path_template="/api/dup", first=2),
            _new(2, 2, kind="shadow", evidence="none", in_js=True, path_template="/api/dup", first=2),
        ]
        result = merge_session_rows(records, newest_ordinal=2)
        assert len(result.records) == 1
        row = result.records[0]
        assert (row.row_id, row.run_ordinal) == (1, 2)
        assert row.first_run_ordinal == 2

    def test_joined_covers_every_n_key_and_excludes_key_arrivals(self):
        records = [
            # Arrives by KEY (same template as an N mention row): not joined.
            _legacy(1, 0, kind="shadow", path_template="/api/same", host_source="page"),
            _new(2, 1, kind="shadow", evidence="none", in_js=True, path_template="/api/same"),
            # An N key nothing reaches: empty list.
            _new(3, 1, kind="shadow", evidence="none", in_js=True, path_template="/api/lonely"),
        ]
        result = merge_session_rows(records, newest_ordinal=1)
        assert set(result.joined) == {
            ("GET", "app.acme.example", "", "/api/same"),
            ("GET", "app.acme.example", "", "/api/lonely"),
        }
        assert result.joined[("GET", "app.acme.example", "", "/api/same")] == []
        assert result.joined[("GET", "app.acme.example", "", "/api/lonely")] == []


# ── Purity and determinism ───────────────────────────────────────────────────


class TestPurity:
    def test_inputs_are_never_mutated(self):
        records = [
            _legacy(1, 0, kind="shadow", path_template="/api/users/{id}", host_source="page",
                    observed_statuses=[404], hit_count=3, risk="high", semantic_notes="keep me"),
            _new(2, 1, kind="observed", evidence="not_found", in_js=False, path_template="/api/users/{id}",
                 observed_statuses=[404], hit_count=2),
        ]
        snapshot = copy.deepcopy([(r.data, r.row_id, r.run_ordinal, r.run_rules_version, r.first_run_ordinal) for r in records])
        merge_session_rows(records, newest_ordinal=1)
        assert snapshot == [
            (r.data, r.row_id, r.run_ordinal, r.run_rules_version, r.first_run_ordinal) for r in records
        ]

    def test_input_order_does_not_change_the_output(self):
        records = [
            _legacy(1, 0, kind="shadow", path_template="/api/a", host_source="page"),
            _new(2, 1, kind="observed", evidence="confirmed", in_js=False, path_template="/api/b",
                 observed_statuses=[200], hit_count=1),
            _legacy(3, 0, kind="shadow", path_template="/api/c", host_source="page"),
            _new(4, 1, kind="shadow", evidence="none", in_js=True, path_template="/api/d"),
        ]
        forward = merge_session_rows(records, newest_ordinal=1)
        backward = merge_session_rows(list(reversed(records)), newest_ordinal=1)
        assert [(r.row_id, r.run_ordinal, r.data) for r in forward.records] == [
            (r.row_id, r.run_ordinal, r.data) for r in backward.records
        ]
        assert forward.joined == backward.joined

    def test_single_run_rows_fuse_among_themselves(self):
        records = [
            _new(1, 5, kind="shadow", evidence="none", in_js=True, path_template="/api/me", method="get"),
            _new(2, 5, kind="observed", evidence="inconclusive", in_js=False, path_template="/api/health",
                 observed_statuses=[429], hit_count=1),
        ]
        result = merge_session_rows(records, newest_ordinal=5)
        rows = _by_key(result.records)
        assert (rows[("get", "app.acme.example", "", "/api/me")].data["kind"]) == "shadow"
        assert (rows[("GET", "app.acme.example", "", "/api/health")].data["kind"]) == "observed"

# ── Step 4: old traffic NEVER serves as a pattern ────────────────────────────


class TestOldTrafficNeverCompetes:
    def test_marked_traffic_of_an_intermediate_run_lands_by_key_not_as_pattern(self):
        records = [
            # Run 0 (old format): one marked mention.
            _legacy(1, 0, kind="shadow", path_template="/users/{param}/settings", host_source="page"),
            # Run 1 (new format, intermediate): traffic WITH the mark.
            _new(2, 1, kind="observed", evidence="confirmed", in_js=True, path_template="/users/alice/settings",
                 observed_statuses=[200], hit_count=4),
            _new(3, 1, kind="observed", evidence="confirmed", in_js=True, path_template="/users/bob/settings",
                 observed_statuses=[200], hit_count=2),
            # N: the same two rows, marked.
            _new(4, 2, kind="observed", evidence="confirmed", in_js=True, path_template="/users/alice/settings",
                 observed_statuses=[200], hit_count=7),
            _new(5, 2, kind="observed", evidence="confirmed", in_js=True, path_template="/users/bob/settings",
                 observed_statuses=[200], hit_count=3),
        ]
        result = merge_session_rows(records, newest_ordinal=2)
        # Exactly the two literal rows and NOT ONE shadow: the old traffic
        # rows went to their keys (additive onto N), never competing as
        # patterns. Had they competed, their literals would have stolen the
        # specificity slot from the marked mention and revived it as shadow.
        assert len(result.records) == 2
        rows = _by_key(result.records)
        assert set(rows) == {
            ("GET", "app.acme.example", "", "/users/alice/settings"),
            ("GET", "app.acme.example", "", "/users/bob/settings"),
        }
        for row in rows.values():
            assert row.data["kind"] == "observed"
            assert row.data["in_js"] is True
            assert row.data["observed_statuses"] == [200]
        assert rows[("GET", "app.acme.example", "", "/users/alice/settings")].data["hit_count"] == 7
        assert rows[("GET", "app.acme.example", "", "/users/bob/settings")].data["hit_count"] == 3
        # The run-0 mention paired with both routes; the run-1 traffic rows
        # arrived by KEY (not joined).
        alice_key = ("GET", "app.acme.example", "", "/users/alice/settings")
        bob_key = ("GET", "app.acme.example", "", "/users/bob/settings")
        assert result.joined[alice_key] == [(0, 1)]
        assert result.joined[bob_key] == [(0, 1)]


# ── What reaches an N MENTION folds with every policy (step 7) ───────────────


class TestFoldOntoNMention:
    def test_old_mention_reaching_an_n_mention_folds_every_policy(self):
        records = [
            # Old run WITH current rules: its notes survive the D9 strip.
            _new(1, 0, kind="shadow", evidence="none", in_js=True, path_template="/api/fold", host_source="literal",
                 body_keys=["token"], query_keys=["q"], required_gates=["auth"], sink_tags=["exec"],
                 semantic_notes="old note"),
            _new(2, 1, kind="shadow", evidence="none", in_js=True, path_template="/api/fold",
                 host_source="page", body_keys=["id"], semantic_notes="n note"),
        ]
        result = merge_session_rows(records, newest_ordinal=1)
        assert len(result.records) == 1
        row = result.records[0]
        # host_source merges by PRECEDENCE: the old "literal" beats the newer
        # "page" (a later guess never degrades a fact).
        assert row.data["host_source"] == "literal"
        # Lists grow oldest-first; notes accumulate line-wise.
        assert row.data["body_keys"] == ["token", "id"]
        assert row.data["query_keys"] == ["q"]
        assert row.data["required_gates"] == ["auth"]
        assert row.data["sink_tags"] == ["exec"]
        assert row.data["semantic_notes"] == "old note\nn note"
        assert (row.row_id, row.run_ordinal) == (1, 0)


# ── Arrivals at a key N already holds as traffic (steps 4-5) ─────────────────


class TestArrivalsAtExistingKeys:
    def test_old_marked_traffic_at_an_n_404_key_settles_shadow_with_n_facts(self):
        records = [
            # Old run (new format): the SAME traffic but WITH the mark.
            _new(1, 0, kind="observed", evidence="not_found", in_js=True, path_template="/api/x",
                 observed_statuses=[500], hit_count=9),
            # N: today that route only gives 404 and carries NO mark.
            _new(2, 1, kind="observed", evidence="not_found", in_js=False, path_template="/api/x",
                 observed_statuses=[404], hit_count=2),
        ]
        result = merge_session_rows(records, newest_ordinal=1)
        assert len(result.records) == 1
        row = result.records[0]
        # The mark arrives, the traffic facts stay N's: the row settles
        # shadow (mentioned, never confirmed) over the 404 states and hits.
        assert (row.data["kind"], row.data["evidence"], row.data["in_js"]) == ("shadow", "not_found", True)
        assert row.data["observed_statuses"] == [404]
        assert row.data["hit_count"] == 2
        assert row.data["risk"] == "medium"  # the base of shadow
        assert result.joined[_key(row)] == []  # arrived by KEY, not paired

    def test_options_mention_joins_by_key_and_never_shows_in_joined(self):
        records = [
            _legacy(1, 0, kind="shadow", path_template="/api/preflight", method="OPTIONS", host_source="page"),
            _new(2, 1, kind="observed", evidence="inconclusive", in_js=False, path_template="/api/preflight",
                 method="OPTIONS", observed_statuses=[], hit_count=1),
        ]
        result = merge_session_rows(records, newest_ordinal=1)
        assert len(result.records) == 1
        row = result.records[0]
        assert _key(row) == ("OPTIONS", "app.acme.example", "", "/api/preflight")
        # An OPTIONS route matches NOTHING in the matcher, so the mention
        # cannot pair: it reaches the N traffic row through its KEY, and
        # joined stays empty for that key.
        assert result.joined[_key(row)] == []
        assert (row.data["kind"], row.data["evidence"], row.data["in_js"]) == ("shadow", "inconclusive", True)
        assert row.data["method"] == "OPTIONS"
        assert row.data["hit_count"] == 1


# ── Scale of a whole session ─────────────────────────────────────────────────


class TestScale:
    """10,000 traffic rows of N against 5,000 distinct old mentions."""

    TRAFFIC_ROWS = 10_000
    MENTION_ROWS = 5_000

    def _fixture(self) -> tuple[list[MergeRecord], int]:
        records: list[MergeRecord] = []
        row_id = 1
        for index in range(self.TRAFFIC_ROWS):
            # Literal paths sharing prefix words and segment count.
            records.append(_new(
                row_id, 1, kind="observed", evidence="confirmed", in_js=False, risk="low",
                path_template=f"/hub/r{index}/leaf/view", observed_statuses=[200],
                hit_count=index % 7 + 1,
            ))
            row_id += 1
        half = self.MENTION_ROWS // 2
        for index in range(half):
            # The marker slot matches exactly ONE traffic row each.
            records.append(_legacy(
                row_id, 0, kind="shadow", host_source="page",
                path_template=f"/hub/r{index}/{{param}}/view",
            ))
            row_id += 1
        for index in range(self.MENTION_ROWS - half):
            # Different shape entirely: matches nothing.
            records.append(_legacy(
                row_id, 0, kind="shadow", host_source="page",
                path_template=f"/vault/g{index}/sealed/detail",
            ))
            row_id += 1
        # Every traffic row plus every unmatched mention leaves a row; the
        # paired mentions fold into their traffic rows.
        expected_rows = self.TRAFFIC_ROWS + (self.MENTION_ROWS - half)
        return records, expected_rows

    def test_whole_session_fusion_stays_inside_the_budget(self):
        records, expected_rows = self._fixture()
        started = time.perf_counter()
        result = merge_session_rows(records, newest_ordinal=1)
        elapsed = time.perf_counter() - started
        # The contract is 3 s; the 10 s ceiling absorbs a loaded machine while
        # still catching a quadratic regression, which blows both figures.
        assert elapsed < 10.0
        assert len(result.records) == expected_rows
        # No paired mention leaked out as its own marker-template row.
        assert not any("{param}" in record.data["path_template"] for record in result.records)
        paired = sum(1 for pairs in result.joined.values() if pairs)
        assert paired == self.MENTION_ROWS // 2
