"""Pure contract tests for the discard rules (:mod:`...cartographer.discards`).

Expected values come from D19 of ``openspec/changes/cartographer-signal-map``:
coverage by ``host`` + raw stored prefix over canonical row segments, one
placement per request shared by map and tree, resolved attributes of the
remaining/opened candidate, ``discard`` annotations (active over proposed,
most specific first, branch node id in the displayed category) and the
``discarded_new_count`` aggregation (new only if new for EVERY covering active
discard; unknown instead of a false zero).
"""

from __future__ import annotations

from typing import Any

import pytest

from pwnproxy.services.cartographer.discards import (
    CONFLICT_MESSAGES,
    DISCARD_REASONS,
    AllowedActions,
    CountTarget,
    DiscardCounts,
    DiscardSet,
    InvalidDiscardDetail,
    InvalidDiscardNode,
    LiveDiscard,
    UnknownDiscardReason,
    allowed_actions,
    author_for_scope,
    clean_detail,
    count_discard_targets,
    count_new_discarded,
    discard_key_from_node,
    initial_status,
    normalize_scope,
    place_rows,
    prefix_segments,
    prepare_discard_detail,
    reason_label,
)
from pwnproxy.services.cartographer.merge import MergeRecord
from pwnproxy.services.cartographer.merge_sections import endpoint_sort_key
from pwnproxy.services.cartographer.tree import (
    InvalidNodeId,
    canonical_segments,
)


def _discard(
    discard_id: int,
    *,
    host: str = "app.acme.example",
    prefix: str = "",
    status: str = "active",
    reason: str = "static_content",
    decided_run_id: str | None = "run-2",
) -> LiveDiscard:
    return LiveDiscard(
        id=discard_id,
        host=host,
        path_prefix=prefix,
        status=status,
        reason=reason,
        decided_run_id=decided_run_id,
    )


def _record(
    row_id: int = 1,
    *,
    host: str = "app.acme.example",
    path: str = "/api/v1/users",
    category: str = "in_scope",
    host_source: str = "page",
    source_asset: str = "https://app.acme.example/app.js",
    candidates: list[str] | None = None,
    alternatives: tuple[tuple[str, str, str, str], ...] = (),
    first_run_ordinal: int = 0,
    run_ordinal: int = 0,
    risk: str = "medium",
    sink_tags: list[str] | None = None,
    evidence: str = "none",
    in_js: bool | None = None,
) -> MergeRecord:
    # The view stores ``evidence``/``in_js`` on EVERY row and the J3c2 novelty
    # rule reads them: a shadow carrying an asset is mentioned by the JS; a
    # view-only ``unconfirmed`` row never carries the mark (the D20 rule
    # guarantees it), so the fixture stays coherent with the pipeline.
    if in_js is None:
        in_js = False if category == "unconfirmed" else bool(source_asset)
    data: dict[str, Any] = {
        "kind": "shadow",
        "method": "GET",
        "host": host,
        "path_template": path,
        "operation_key": "",
        "source_asset": source_asset,
        "risk": risk,
        "body_keys": [],
        "query_keys": [],
        "required_gates": [],
        "sink_tags": list(sink_tags or []),
        "observed_statuses": [],
        "hit_count": 0,
        "slice_snippet": "",
        "semantic_notes": "",
        "category": category,
        "host_source": host_source,
        "bundle_offset": -1,
        "candidate_hosts": list(candidates) if candidates is not None else [host],
        "can_target": True,
        "evidence": evidence,
        "in_js": in_js,
    }
    return MergeRecord(
        data=data,
        row_id=row_id,
        run_ordinal=run_ordinal,
        run_rules_version="2.0",
        first_run_ordinal=first_run_ordinal,
        alternatives=alternatives,
    )


def _segments(*records: MergeRecord) -> dict[int, tuple[str, ...]]:
    return {
        id(record): canonical_segments(str(record.data.get("path_template") or ""))
        for record in records
    }


# ── Coverage index ───────────────────────────────────────────────────────────


class TestCoverage:
    def test_empty_prefix_covers_the_whole_host_only(self):
        discards = DiscardSet([_discard(1, host="app.acme.example", prefix="")])

        assert discards.is_covered("app.acme.example", ("api", "v1"))
        assert discards.is_covered("app.acme.example", ())
        assert not discards.is_covered("other.acme.example", ("api", "v1"))

    def test_prefix_matches_whole_segments_only(self):
        discards = DiscardSet([_discard(1, prefix="/api")])

        assert discards.is_covered("app.acme.example", ("api", "v1", "users"))
        assert discards.is_covered("app.acme.example", ("api", "v1"))
        assert discards.is_covered("app.acme.example", ("api",))
        assert not discards.is_covered("app.acme.example", ("apiary",))

    def test_stored_prefix_is_never_recanonicalized(self):
        # The row's segments are canonical ({id}); a stored literal id must
        # NOT match it, otherwise a discard would hide more than confirmed.
        discards = DiscardSet([_discard(1, prefix="/api/123")])

        assert prefix_segments("/api/123") == ("api", "123")
        assert not discards.is_covered("app.acme.example", ("api", "{id}", "users"))

        canonical_discard = DiscardSet([_discard(2, prefix="/api/{id}")])
        assert canonical_discard.is_covered(
            "app.acme.example", ("api", "{id}", "users")
        )

    def test_proposed_hides_nothing_but_is_returned_as_annotation(self):
        discards = DiscardSet(
            [_discard(5, prefix="/api", status="proposed", reason="dead_route")]
        )

        assert not discards.is_covered("app.acme.example", ("api", "v1"))
        assert discards.discard_at("app.acme.example", ("api", "v1"), "in_scope") == {
            "id": 5,
            "status": "proposed",
            "reason": "dead_route",
            "node": "in_scope|app.acme.example|/api",
        }

    def test_most_specific_active_wins_and_active_beats_proposed(self):
        discards = DiscardSet(
            [
                _discard(1, prefix=""),
                _discard(2, prefix="/api"),
                _discard(3, prefix="/api/v1", status="proposed"),
                _discard(4, prefix="/api/v1/users", status="rejected"),
            ]
        )

        assert discards.best_discard("app.acme.example", ("api", "v1", "users")).id == 2
        assert discards.best_discard("app.acme.example", ("api", "v1")).id == 2
        assert discards.best_discard("app.acme.example", ("other",)).id == 1
        assert [d.id for d in discards.active_covering("app.acme.example", ("api", "v1"))] == [
            2,
            1,
        ]

    def test_annotation_node_uses_the_displayed_category(self):
        host_discard = DiscardSet([_discard(1, host="app.acme.example", prefix="")])
        assert host_discard.discard_at("app.acme.example", (), "related") == {
            "id": 1,
            "status": "active",
            "reason": "static_content",
            "node": "related|app.acme.example",
        }
        path_discard = DiscardSet([_discard(2, prefix="/api")])
        assert path_discard.discard_at("app.acme.example", ("api", "v1"), "unknown") == {
            "id": 2,
            "status": "active",
            "reason": "static_content",
            "node": "unknown|app.acme.example|/api",
        }

    def test_annotation_requires_the_discard_to_cover_the_whole_location(self):
        discards = DiscardSet([_discard(1, prefix="/api/v1")])

        assert discards.discard_at("app.acme.example", ("api",), "in_scope") is None
        assert discards.discard_at("app.acme.example", ("api", "v1"), "in_scope") is not None
        assert discards.discard_at("other.host", ("api", "v1"), "in_scope") is None


# ── Placement ────────────────────────────────────────────────────────────────


class TestPlacement:
    def test_uncovered_row_is_the_cached_record_itself(self):
        record = _record()
        cached_key = (1, 2, 3)
        placed = place_rows(
            [record],
            discards=DiscardSet([_discard(1, host="other.host")]),
            segments=_segments(record),
            frequencies={},
            sort_keys={id(record): cached_key},
        )

        assert placed.rows == (record,)
        assert placed.rows[0] is record
        assert placed.discarded == frozenset()
        assert placed.sort_keys[id(record)] == cached_key
        assert placed.segments[id(record)] == ("api", "v1", "users")

    def test_no_live_discards_short_circuits_without_rebuilding_rows(self):
        record = _record()
        placed = place_rows(
            [record],
            discards=DiscardSet(),
            segments=_segments(record),
            frequencies={},
            sort_keys={id(record): (9,)},
        )

        assert placed.rows[0] is record
        assert placed.discarded == frozenset()
        assert placed.sort_keys == {id(record): (9,)}

    def test_fully_covered_grouped_row_stays_on_its_host_marked(self):
        record = _record(
            host="app.acme.example",
            candidates=["app.acme.example", "acme.saashost.test"],
            alternatives=(
                ("app.acme.example", "page", "in_scope", "https://app.acme.example/a.js"),
                ("acme.saashost.test", "asset", "related", "https://acme.saashost.test/a.js"),
            ),
        )
        discards = DiscardSet(
            [
                _discard(1, host="app.acme.example"),
                _discard(2, host="acme.saashost.test"),
            ]
        )
        placed = place_rows(
            [record],
            discards=discards,
            segments=_segments(record),
            frequencies={},
        )

        assert placed.rows[0] is record
        assert placed.discarded == frozenset({id(record)})
        assert placed.rows[0].data["host"] == "app.acme.example"
        assert placed.rows[0].data["candidate_hosts"] == [
            "app.acme.example",
            "acme.saashost.test",
        ]

    def test_fully_covered_row_opens_on_the_requested_node_host(self):
        record = _record(
            host="app.acme.example",
            category="in_scope",
            host_source="page",
            source_asset="https://app.acme.example/a.js",
            candidates=["app.acme.example", "acme.saashost.test"],
            alternatives=(
                ("app.acme.example", "page", "in_scope", "https://app.acme.example/a.js"),
                (
                    "acme.saashost.test",
                    "asset",
                    "related",
                    "https://acme.saashost.test/a.js",
                ),
            ),
        )
        record.data["can_target"] = False  # stale value: placement recalculates
        discards = DiscardSet(
            [
                _discard(1, host="app.acme.example"),
                _discard(2, host="acme.saashost.test"),
            ]
        )
        frequencies = {"export": 1}
        placed = place_rows(
            [record],
            discards=discards,
            segments=_segments(record),
            frequencies=frequencies,
            opened_host="acme.saashost.test",
        )

        placed_record = placed.rows[0]
        assert placed_record is not record
        assert placed.discarded == frozenset({id(placed_record)})
        assert placed_record.data["host"] == "acme.saashost.test"
        assert placed_record.data["host_source"] == "asset"
        assert placed_record.data["category"] == "related"
        assert placed_record.data["source_asset"] == "https://acme.saashost.test/a.js"
        assert placed_record.data["can_target"] is True
        assert placed_record.data["candidate_hosts"] == [
            "app.acme.example",
            "acme.saashost.test",
        ]
        assert placed_record.alternatives == record.alternatives
        assert placed_record.row_id == record.row_id == 1
        assert placed_record.first_run_ordinal == record.first_run_ordinal
        # The cached record is never mutated by the placement.
        assert record.data["host"] == "app.acme.example"
        assert record.data["can_target"] is False
        # Moved rows recalculate their D12 key with the cached frequencies.
        assert placed.sort_keys[id(placed_record)] == endpoint_sort_key(
            placed_record, frequencies
        )

    def test_partially_covered_row_moves_to_the_first_remaining_candidate(self):
        record = _record(
            host="app.acme.example",
            category="in_scope",
            host_source="page",
            source_asset="https://app.acme.example/a.js",
            candidates=[
                "app.acme.example",
                "acme.saashost.test",
                "cdn.globex.test",
            ],
            alternatives=(
                ("app.acme.example", "page", "in_scope", "https://app.acme.example/a.js"),
                (
                    "acme.saashost.test",
                    "asset",
                    "related",
                    "https://acme.saashost.test/a.js",
                ),
                (
                    "cdn.globex.test",
                    "asset",
                    "third_party",
                    "https://cdn.globex.test/a.js",
                ),
            ),
            first_run_ordinal=3,
            run_ordinal=5,
        )
        discards = DiscardSet([_discard(1, host="app.acme.example", prefix="/api")])
        frequencies = {"items": 2}
        placed = place_rows(
            [record],
            discards=discards,
            segments=_segments(record),
            frequencies=frequencies,
        )

        placed_record = placed.rows[0]
        assert placed_record is not record
        assert placed.discarded == frozenset()
        assert placed_record.data["host"] == "acme.saashost.test"
        assert placed_record.data["host_source"] == "asset"
        assert placed_record.data["category"] == "related"
        assert placed_record.data["source_asset"] == "https://acme.saashost.test/a.js"
        assert placed_record.data["candidate_hosts"] == [
            "acme.saashost.test",
            "cdn.globex.test",
        ]
        assert placed_record.data["can_target"] is True
        assert placed_record.alternatives == (
            ("acme.saashost.test", "asset", "related", "https://acme.saashost.test/a.js"),
            (
                "cdn.globex.test",
                "asset",
                "third_party",
                "https://cdn.globex.test/a.js",
            ),
        )
        assert (placed_record.row_id, placed_record.run_ordinal) == (1, 5)
        assert placed_record.first_run_ordinal == 3
        # Category changed -> D12 key recomputed with the cached frequencies.
        assert placed.sort_keys[id(placed_record)] == endpoint_sort_key(
            placed_record, frequencies
        )
        assert record.data["host"] == "app.acme.example"

    def test_remaining_candidate_that_cannot_be_targeted_recalculates_can_target(self):
        record = _record(
            host="app.acme.example",
            candidates=["app.acme.example", "www.{param}.acme.example"],
            alternatives=(
                ("app.acme.example", "page", "in_scope", "https://app.acme.example/a.js"),
                (
                    "www.{param}.acme.example",
                    "asset",
                    "in_scope",
                    "https://app.acme.example/a.js",
                ),
            ),
        )
        discards = DiscardSet([_discard(1, host="app.acme.example")])
        placed = place_rows(
            [record],
            discards=discards,
            segments=_segments(record),
            frequencies={},
        )

        placed_record = placed.rows[0]
        assert placed_record.data["host"] == "www.{param}.acme.example"
        assert placed_record.data["can_target"] is False
        assert placed_record.data["candidate_hosts"] == ["www.{param}.acme.example"]

    def test_primary_host_not_covered_keeps_attributes_and_trims_candidates(self):
        record = _record(
            host="app.acme.example",
            candidates=["app.acme.example", "acme.saashost.test"],
            alternatives=(
                ("app.acme.example", "page", "in_scope", "https://app.acme.example/a.js"),
                ("acme.saashost.test", "asset", "related", "https://acme.saashost.test/a.js"),
            ),
        )
        discards = DiscardSet([_discard(1, host="acme.saashost.test")])
        placed = place_rows(
            [record],
            discards=discards,
            segments=_segments(record),
            frequencies={},
        )

        placed_record = placed.rows[0]
        assert placed_record is not record
        assert placed.discarded == frozenset()
        assert placed_record.data["host"] == "app.acme.example"
        assert placed_record.data["category"] == "in_scope"
        assert placed_record.data["candidate_hosts"] == ["app.acme.example"]

    def test_hostless_row_belongs_to_the_empty_host(self):
        record = _record(
            host="",
            host_source="",
            source_asset="",
            category="unknown",
            candidates=[],
        )
        discards = DiscardSet([_discard(1, host="", prefix="/api")])
        placed = place_rows(
            [record],
            discards=discards,
            segments=_segments(record),
            frequencies={},
        )

        assert placed.rows[0] is record
        assert placed.discarded == frozenset({id(record)})
        assert placed.rows[0].data["candidate_hosts"] == []


# ── New discarded rows ───────────────────────────────────────────────────────


class TestDiscardedNewCount:
    def test_no_discarded_rows_is_zero_even_for_explicit_reads(self):
        assert (
            count_new_discarded(
                [],
                discards=DiscardSet([_discard(1)]),
                segments={},
                ordinals={"run-2": 1},
                explicit_read=True,
            )
            == 0
        )

    def test_row_first_seen_after_the_decision_is_new(self):
        record = _record(first_run_ordinal=2)
        assert (
            count_new_discarded(
                [record],
                discards=DiscardSet([_discard(1, decided_run_id="run-2")]),
                segments=_segments(record),
                ordinals={"run-1": 0, "run-2": 1, "run-3": 2},
                explicit_read=False,
            )
            == 1
        )

    def test_row_seen_on_or_before_the_decision_is_not_new(self):
        record = _record(first_run_ordinal=1)
        assert (
            count_new_discarded(
                [record],
                discards=DiscardSet([_discard(1, decided_run_id="run-2")]),
                segments=_segments(record),
                ordinals={"run-1": 0, "run-2": 1},
                explicit_read=False,
            )
            == 0
        )

    def test_unknown_run_only_matters_when_no_other_discard_saw_the_row(self):
        record = _record(first_run_ordinal=1)
        saw_it = DiscardSet(
            [
                _discard(1, prefix="", decided_run_id="run-2"),
                _discard(2, prefix="/api", decided_run_id="gone-run"),
            ]
        )
        # Discard 2 has an unknown run (not among the runs read) but discard 1
        # already saw the row: it is not new, not unknown.
        assert (
            count_new_discarded(
                [record],
                discards=saw_it,
                segments=_segments(record),
                ordinals={"run-1": 0, "run-2": 1},
                explicit_read=False,
            )
            == 0
        )

    def test_no_discard_saw_it_and_one_run_unknown_is_none(self):
        record = _record(
            first_run_ordinal=2,
            candidates=["app.acme.example", "acme.saashost.test"],
        )
        discards = DiscardSet(
            [
                _discard(1, host="app.acme.example", decided_run_id="run-2"),
                _discard(2, host="acme.saashost.test", decided_run_id="gone-run"),
            ]
        )
        assert (
            count_new_discarded(
                [record],
                discards=discards,
                segments=_segments(record),
                ordinals={"run-1": 0, "run-2": 1, "run-3": 2},
                explicit_read=False,
            )
            is None
        )

    def test_explicit_read_has_no_new_data(self):
        record = _record(first_run_ordinal=0)
        assert (
            count_new_discarded(
                [record],
                discards=DiscardSet([_discard(1, decided_run_id="run-2")]),
                segments=_segments(record),
                ordinals={"run-2": 0},
                explicit_read=True,
            )
            is None
        )

    def test_one_unknown_row_makes_the_total_none(self):
        new_row = _record(row_id=1, first_run_ordinal=2)
        unknown_row = _record(row_id=2, first_run_ordinal=2, path="/api/v2/x")
        discards = DiscardSet([_discard(1, prefix="", decided_run_id=None)])
        rows = [new_row, unknown_row]
        segments = _segments(*rows)
        assert (
            count_new_discarded(
                rows,
                discards=discards,
                segments=segments,
                ordinals={"run-2": 1},
                explicit_read=False,
            )
            is None
        )


# ── Ghost fields ─────────────────────────────────────────────────────────────


class TestGhostFieldDiscarded:
    def test_write_side_decides_never_the_read_side(self):
        discards = DiscardSet([_discard(1, host="app.acme.example", prefix="/api")])

        assert discards.ghost_field_discarded(
            {
                "write_host": "app.acme.example",
                "write_path_template": "/api/users/{id}",
                "read_host": "other.host",
                "read_path_template": "/other",
            }
        )
        # Only the READ side falls in the branch: not discarded.
        assert not discards.ghost_field_discarded(
            {
                "write_host": "other.host",
                "write_path_template": "/api/users/{id}",
                "read_host": "app.acme.example",
                "read_path_template": "/api/users/{id}",
            }
        )
        # Sibling segment /apiary is not /api.
        assert not discards.ghost_field_discarded(
            {
                "write_host": "app.acme.example",
                "write_path_template": "/apiary/users",
                "read_host": "",
                "read_path_template": "",
            }
        )


# ── J2b: key from a tree node ────────────────────────────────────────────────


class TestDiscardKeyFromNode:
    def test_host_node_keys_the_whole_host(self):
        assert discard_key_from_node("in_scope|app.acme.example") == (
            "app.acme.example",
            "",
        )

    def test_path_node_canonicalizes_id_segments(self):
        assert discard_key_from_node("in_scope|app.acme.example|/users/123") == (
            "app.acme.example",
            "/users/{id}",
        )
        assert discard_key_from_node(
            "related|cdn.acme.test|/a/12345678-1234-4234-8234-123456789abc/b"
        ) == ("cdn.acme.test", "/a/{id}/b")
        assert discard_key_from_node("in_scope|app.acme.example|/static") == (
            "app.acme.example",
            "/static",
        )

    def test_prefix_under_the_hostless_node_is_a_valid_key(self):
        assert discard_key_from_node("unknown||/vendor") == ("", "/vendor")

    def test_category_node_is_refused_with_fixed_text(self):
        with pytest.raises(InvalidDiscardNode) as excinfo:
            discard_key_from_node("in_scope")
        assert str(excinfo.value) == "a category node cannot be discarded"

    def test_the_whole_hostless_node_is_refused_with_fixed_text(self):
        with pytest.raises(InvalidDiscardNode) as excinfo:
            discard_key_from_node("unknown|")
        assert str(excinfo.value) == "the hostless node cannot be discarded as a whole"

    @pytest.mark.parametrize(
        "node",
        [
            "",
            "a|b|c|d",
            "nope|app.acme.example",
            "in_scope|app.acme.example|/",
            "in_scope|app.acme.example|no-slash",
            "in_scope|app.acme.example|/api/extra/",
        ],
    )
    def test_malformed_node_raises_invalid_node_id(self, node):
        with pytest.raises(InvalidNodeId) as excinfo:
            discard_key_from_node(node)
        assert str(excinfo.value) in (
            "node must be a tree node id",
            "node category is unknown",
            "node path prefix is invalid",
        )


# ── J2b: published reasons and detail cleaning ───────────────────────────────


class TestReasonsAndDetail:
    def test_published_reasons_are_the_eight_of_the_contract_in_order(self):
        assert [reason.to_dict() for reason in DISCARD_REASONS] == [
            {"key": "third_party_service", "label": "Third-party service", "requires_detail": False},
            {"key": "static_content", "label": "Static content", "requires_detail": False},
            {"key": "telemetry", "label": "Telemetry", "requires_detail": False},
            {"key": "framework_internal", "label": "Framework internal", "requires_detail": False},
            {"key": "dead_route", "label": "Dead route", "requires_detail": False},
            {"key": "already_tested", "label": "Already tested", "requires_detail": False},
            {"key": "out_of_program", "label": "Out of program", "requires_detail": False},
            {"key": "other", "label": "Other", "requires_detail": True},
        ]

    def test_reason_label_of_a_stored_key(self):
        assert reason_label("telemetry") == "Telemetry"
        assert reason_label("other") == "Other"
        assert reason_label("not-a-reason") == "not-a-reason"

    def test_clean_detail_drops_non_printable_characters(self):
        assert clean_detail("a\x00b\u200bc\u202ed\ufeffe\x7ff") == "abcdef"

    def test_clean_detail_keeps_ascii_whitespace_until_the_collapse(self):
        assert clean_detail("  a\t\n\r\v\f b  ") == "a b"

    def test_clean_detail_collapses_spaces_and_strips(self):
        assert clean_detail("  a   b\tc ") == "a b c"
        assert clean_detail("\u00a0x\u00a0") == "x"

    def test_clean_detail_keeps_non_ascii_whitespace_in_the_cleanup(self):
        assert (
            clean_detail("a\u00a0b\u2003c\u2028d\u202ee\u200bf\ng")
            == "a b c def g"
        )

    def test_prepare_accepts_the_clean_result(self):
        assert prepare_discard_detail("static_content", None) == ""
        assert prepare_discard_detail("static_content", "   ") == ""
        assert prepare_discard_detail("static_content", "  x\t\n y  ") == "x y"
        assert prepare_discard_detail("other", "  why  ") == "why"

    def test_unknown_reason_is_refused_with_the_valid_list_and_no_echo(self):
        with pytest.raises(UnknownDiscardReason) as excinfo:
            prepare_discard_detail("secret-reason", None)
        assert str(excinfo.value) == (
            "reason must be one of: third_party_service, static_content, telemetry, "
            "framework_internal, dead_route, already_tested, out_of_program, other"
        )

    @pytest.mark.parametrize("raw", [None, "", "   ", "\x00\u200b\t\n"])
    def test_other_requires_a_detail(self, raw):
        with pytest.raises(InvalidDiscardDetail) as excinfo:
            prepare_discard_detail("other", raw)
        assert str(excinfo.value) == "detail is required for this reason"

    def test_raw_limit_is_checked_before_cleaning(self):
        with pytest.raises(InvalidDiscardDetail) as excinfo:
            prepare_discard_detail("static_content", "a" * 4097)
        assert str(excinfo.value) == "detail must be at most 4096 characters"
        # 4096 raw characters that collapse to "a b": raw passes, clean is short.
        assert prepare_discard_detail("static_content", "a" + " " * 4094 + "b") == "a b"

    def test_clean_limit_applies_after_cleaning(self):
        assert prepare_discard_detail("static_content", "a" * 500) == "a" * 500
        with pytest.raises(InvalidDiscardDetail) as excinfo:
            prepare_discard_detail("static_content", "a" * 501)
        assert str(excinfo.value) == "detail must be at most 500 characters"
        # Raw text under the raw cap whose cleaned form still exceeds 500.
        with pytest.raises(InvalidDiscardDetail) as excinfo:
            prepare_discard_detail("static_content", " ".join(["ab"] * 251))
        assert str(excinfo.value) == "detail must be at most 500 characters"


# ── J2b: who may do what ─────────────────────────────────────────────────────


class TestAllowedActions:
    @pytest.mark.parametrize(
        ("status", "created_by", "scope", "expected"),
        [
            ("proposed", "agent", "full", AllowedActions(True, True, True)),
            ("proposed", "user", "full", AllowedActions(True, True, True)),
            ("active", "agent", "full", AllowedActions(False, False, True)),
            ("active", "user", "full", AllowedActions(False, False, True)),
            ("rejected", "agent", "full", AllowedActions(False, False, False)),
            ("revoked", "user", "full", AllowedActions(False, False, False)),
            ("proposed", "agent", "agent", AllowedActions(False, False, True)),
            ("proposed", "user", "agent", AllowedActions(False, False, False)),
            ("active", "agent", "agent", AllowedActions(False, False, False)),
            ("active", "user", "agent", AllowedActions(False, False, False)),
            ("rejected", "agent", "agent", AllowedActions(False, False, False)),
            ("revoked", "agent", "agent", AllowedActions(False, False, False)),
            ("proposed", "agent", None, AllowedActions(False, False, True)),
            ("proposed", "agent", "bogus", AllowedActions(False, False, True)),
            ("active", "user", None, AllowedActions(False, False, False)),
            ("proposed", "user", "bogus", AllowedActions(False, False, False)),
        ],
    )
    def test_matrix(self, status, created_by, scope, expected):
        assert (
            allowed_actions(status=status, created_by=created_by, scope=scope)
            == expected
        )

    def test_scope_helpers_fail_closed_to_agent(self):
        assert normalize_scope("full") == "full"
        assert normalize_scope("agent") == "agent"
        assert normalize_scope(None) == "agent"
        assert normalize_scope("director") == "agent"
        assert author_for_scope("full") == "user"
        assert author_for_scope("agent") == "agent"
        assert author_for_scope(None) == "agent"
        assert initial_status("full") == "active"
        assert initial_status("agent") == "proposed"
        assert initial_status(None) == "proposed"

    def test_every_conflict_reason_has_a_fixed_sentence(self):
        assert sorted(CONFLICT_MESSAGES) == [
            "already_live",
            "covered_by_active",
            "decided_by_user",
            "not_live",
            "not_proposed",
            "too_many_live",
            "too_many_proposed",
        ]
        assert all(
            isinstance(message, str) and message and message[0].isupper()
            for message in CONFLICT_MESSAGES.values()
        )


# ── J2b: per-item counts in ONE pass ─────────────────────────────────────────

_ZERO_RISK = {"high": 0, "medium": 0, "low": 0}


def _target(
    target_id: int,
    host: str = "app.acme.example",
    prefix: str = "",
    *,
    status: str = "proposed",
    decided_run_id: str | None = None,
) -> CountTarget:
    return CountTarget(
        id=target_id,
        host=host,
        path_prefix=prefix,
        status=status,
        decided_run_id=decided_run_id,
    )


def _counts(
    targets: list[CountTarget],
    rows: list[MergeRecord],
    *,
    discards: list[LiveDiscard] = (),
    ordinals: dict[str, int] | None = None,
) -> dict[int, DiscardCounts]:
    return count_discard_targets(
        targets,
        rows=rows,
        segments=_segments(*rows),
        discards=DiscardSet(discards),
        ordinals=ordinals,
    )


class TestCountDiscardTargets:
    def test_no_targets_is_empty_and_no_rows_is_zero(self):
        row = _record(1, path="/static/a")
        assert _counts([], [row]) == {}
        assert _counts([_target(1, prefix="/static")], []) == {
            1: DiscardCounts(
                endpoint_count=0,
                shared_count=0,
                risk_counts=dict(_ZERO_RISK),
                new_since_count=None,
                node=None,
            )
        }

    def test_single_host_rows_give_endpoint_count_risk_and_node(self):
        rows = [
            _record(1, path="/static/a", risk="low"),
            _record(2, path="/static/b", risk="high"),
            _record(3, path="/api/users", risk="medium"),
        ]
        result = _counts(
            [_target(7, prefix="/static")],
            rows,
            discards=[_discard(7, prefix="/static", status="proposed")],
        )
        assert result == {
            7: DiscardCounts(
                endpoint_count=2,
                shared_count=0,
                risk_counts={"high": 1, "medium": 0, "low": 1},
                new_since_count=None,
                node="in_scope|app.acme.example|/static",
            )
        }

    def test_host_key_covers_every_path_of_the_host_and_has_no_prefix_in_node(self):
        rows = [
            _record(1, path="/x", risk="high"),
            _record(2, host="other.acme.example", path="/x", risk="low"),
        ]
        result = _counts([_target(1, prefix="")], rows)
        assert result == {
            1: DiscardCounts(
                endpoint_count=1,
                shared_count=0,
                risk_counts={"high": 1, "medium": 0, "low": 0},
                new_since_count=None,
                node="in_scope|app.acme.example",
            )
        }

    def test_a_row_with_another_free_host_is_shared_not_hidden(self):
        rows = [
            _record(1, path="/api/a"),
            _record(
                2,
                path="/api/b",
                candidates=["app.acme.example", "cdn.acme.test"],
            ),
        ]
        result = _counts([_target(1, prefix="/api")], rows)
        assert result == {
            1: DiscardCounts(
                endpoint_count=1,
                shared_count=1,
                risk_counts={"high": 0, "medium": 1, "low": 0},
                new_since_count=None,
                node="in_scope|app.acme.example|/api",
            )
        }

    def test_endpoint_count_is_the_same_just_before_and_after_confirming(self):
        rows = [
            _record(1, path="/api/a"),
            _record(2, path="/api/b", candidates=["app.acme.example", "cdn.acme.test"]),
            _record(3, path="/api/c", candidates=["app.acme.example", "cdn.acme.test"]),
        ]
        before = _counts(
            [_target(1, prefix="/api", status="proposed")],
            rows,
            discards=[_discard(1, prefix="/api", status="proposed")],
        )
        after = _counts(
            [_target(1, prefix="/api", status="active", decided_run_id="run-2")],
            rows,
            discards=[_discard(1, prefix="/api", status="active")],
            ordinals={"run-2": 1},
        )
        assert before == {
            1: DiscardCounts(
                endpoint_count=1,
                shared_count=2,
                risk_counts={"high": 0, "medium": 1, "low": 0},
                new_since_count=None,
                node="in_scope|app.acme.example|/api",
            )
        }
        assert after == {
            1: DiscardCounts(
                endpoint_count=1,
                shared_count=2,
                risk_counts={"high": 0, "medium": 1, "low": 0},
                new_since_count=0,
                node="in_scope|app.acme.example|/api",
            )
        }

    def test_another_active_covering_the_other_host_turns_the_row_into_hidden(self):
        rows = [
            _record(1, path="/api/b", candidates=["app.acme.example", "cdn.acme.test"]),
        ]
        result = _counts(
            [_target(1, prefix="/api", status="proposed")],
            rows,
            discards=[
                _discard(1, prefix="/api", status="proposed"),
                _discard(2, host="cdn.acme.test", prefix="", status="active"),
            ],
        )
        assert result == {
            1: DiscardCounts(
                endpoint_count=1,
                shared_count=0,
                risk_counts={"high": 0, "medium": 1, "low": 0},
                new_since_count=None,
                node="in_scope|app.acme.example|/api",
            )
        }

    def test_node_uses_the_category_of_the_row_at_the_key_host(self):
        row = _record(
            1,
            host="app.acme.example",
            path="/api/x",
            category="related",
            candidates=["app.acme.example", "cdn.acme.test"],
            alternatives=(
                ("app.acme.example", "page", "related", ""),
                ("cdn.acme.test", "asset", "in_scope", ""),
            ),
        )
        result = _counts([_target(1, host="cdn.acme.test", prefix="/api")], [row])
        assert result == {
            1: DiscardCounts(
                endpoint_count=0,
                shared_count=1,
                risk_counts=dict(_ZERO_RISK),
                new_since_count=None,
                node="in_scope|cdn.acme.test|/api",
            )
        }

    def test_node_is_the_category_with_most_rows_and_ties_go_by_category_rank(self):
        rows = [
            _record(1, path="/a/1", category="related"),
            _record(2, path="/a/2", category="related"),
            _record(3, path="/a/3", category="in_scope"),
        ]
        assert _counts([_target(1, prefix="/a")], rows)[1].node == (
            "related|app.acme.example|/a"
        )
        tie_rows = [
            _record(1, path="/a/1", category="related"),
            _record(2, path="/a/2", category="in_scope"),
        ]
        assert _counts([_target(1, prefix="/a")], tie_rows)[1].node == (
            "in_scope|app.acme.example|/a"
        )

    def test_no_covering_row_has_no_node(self):
        rows = [_record(1, path="/a/x")]
        result = _counts([_target(1, prefix="/nope")], rows)
        assert result == {
            1: DiscardCounts(
                endpoint_count=0,
                shared_count=0,
                risk_counts=dict(_ZERO_RISK),
                new_since_count=None,
                node=None,
            )
        }

    def test_active_new_since_count_only_counts_hidden_rows_after_the_decided_run(self):
        rows = [
            _record(1, path="/api/old", first_run_ordinal=0),
            _record(2, path="/api/mid", first_run_ordinal=1),
            _record(3, path="/api/new", first_run_ordinal=2),
            _record(
                4,
                path="/api/shared",
                first_run_ordinal=2,
                candidates=["app.acme.example", "cdn.acme.test"],
            ),
        ]
        ordinals = {"run-1": 0, "run-2": 1, "run-3": 2}
        result = _counts(
            [_target(1, prefix="/api", status="active", decided_run_id="run-2")],
            rows,
            discards=[_discard(1, prefix="/api", decided_run_id="run-2")],
            ordinals=ordinals,
        )
        assert result == {
            1: DiscardCounts(
                endpoint_count=3,
                shared_count=1,
                risk_counts={"high": 0, "medium": 3, "low": 0},
                new_since_count=1,
                node="in_scope|app.acme.example|/api",
            )
        }

    def test_proposed_target_has_no_new_since_count(self):
        rows = [_record(1, path="/api/x", first_run_ordinal=2)]
        result = _counts(
            [_target(1, prefix="/api", status="proposed")],
            rows,
            ordinals={"run-1": 0, "run-2": 1, "run-3": 2},
        )
        assert result[1].endpoint_count == 1
        assert result[1].new_since_count is None

    def test_active_with_unknown_decided_run_reports_null_not_zero(self):
        rows = [_record(1, path="/api/x", first_run_ordinal=2)]
        unknown_run = _counts(
            [_target(1, prefix="/api", status="active", decided_run_id="run-gone")],
            rows,
            ordinals={"run-1": 0},
        )
        no_ordinals = _counts(
            [_target(1, prefix="/api", status="active", decided_run_id="run-1")],
            rows,
            ordinals=None,
        )
        no_decided_run = _counts(
            [_target(1, prefix="/api", status="active", decided_run_id=None)],
            rows,
            ordinals={"run-1": 0},
        )
        assert unknown_run[1].endpoint_count == 1
        assert unknown_run[1].new_since_count is None
        assert no_ordinals[1].new_since_count is None
        assert no_decided_run[1].new_since_count is None

    def test_active_with_nothing_hidden_is_zero_even_without_the_run(self):
        rows = [_record(1, path="/other/x")]
        result = _counts(
            [_target(1, prefix="/api", status="active", decided_run_id="run-gone")],
            rows,
        )
        assert result == {
            1: DiscardCounts(
                endpoint_count=0,
                shared_count=0,
                risk_counts=dict(_ZERO_RISK),
                new_since_count=0,
                node=None,
            )
        }

    def test_two_targets_sharing_a_key_are_each_counted_once(self):
        rows = [
            _record(1, path="/api/a", risk="high"),
            _record(2, path="/api/b", risk="low"),
        ]
        targets = [
            _target(1, prefix="/api", status="revoked"),
            _target(2, prefix="/api", status="active", decided_run_id="run-1"),
        ]
        result = _counts(
            targets,
            rows,
            discards=[_discard(2, prefix="/api", decided_run_id="run-1")],
            ordinals={"run-1": 0},
        )
        assert result == {
            1: DiscardCounts(
                endpoint_count=2,
                shared_count=0,
                risk_counts={"high": 1, "medium": 0, "low": 1},
                new_since_count=None,
                node="in_scope|app.acme.example|/api",
            ),
            2: DiscardCounts(
                endpoint_count=2,
                shared_count=0,
                risk_counts={"high": 1, "medium": 0, "low": 1},
                new_since_count=0,
                node="in_scope|app.acme.example|/api",
            ),
        }

    def test_nested_targets_each_count_the_row_once(self):
        rows = [_record(1, path="/api/users/x", risk="low")]
        targets = [
            _target(1, prefix="/api"),
            _target(2, prefix="/api/users"),
        ]
        result = _counts(targets, rows)
        assert result == {
            1: DiscardCounts(
                endpoint_count=1,
                shared_count=0,
                risk_counts={"high": 0, "medium": 0, "low": 1},
                new_since_count=None,
                node="in_scope|app.acme.example|/api",
            ),
            2: DiscardCounts(
                endpoint_count=1,
                shared_count=0,
                risk_counts={"high": 0, "medium": 0, "low": 1},
                new_since_count=None,
                node="in_scope|app.acme.example|/api/users",
            ),
        }

    def test_hostless_path_key_counts_rows_without_a_host(self):
        rows = [_record(1, host="", path="/vendor/x", category="unknown", candidates=[])]
        result = _counts([_target(1, host="", prefix="/vendor")], rows)
        assert result == {
            1: DiscardCounts(
                endpoint_count=1,
                shared_count=0,
                risk_counts={"high": 0, "medium": 1, "low": 0},
                new_since_count=None,
                node="unknown||/vendor",
            )
        }


# ── D20 amendment of D19: ``unconfirmed`` rows of a discard ─────────────────


class TestUnconfirmedDiscardCounts:
    """A view-only ``unconfirmed`` row still counts in endpoint/shared/risk;
    it never counts as new and never picks the item's ``node`` unless EVERY
    covering row is ``unconfirmed``."""

    def test_all_unconfirmed_rows_count_but_new_since_is_zero_without_the_run(self):
        rows = [
            _record(1, path="/old/x", category="unconfirmed", risk="low"),
            _record(2, path="/old/y", category="unconfirmed", risk="low", first_run_ordinal=2),
        ]
        result = _counts(
            [_target(1, prefix="/old", status="active", decided_run_id="run-gone")],
            rows,
        )
        assert result == {
            1: DiscardCounts(
                endpoint_count=2,
                shared_count=0,
                risk_counts={"high": 0, "medium": 0, "low": 2},
                # No real (non-unconfirmed) row is left: 0, never null, even
                # though the decision run is unknown.
                new_since_count=0,
                node="unconfirmed|app.acme.example|/old",
            )
        }

    def test_node_ignores_unconfirmed_rows_unless_every_row_is_one(self):
        rows = [
            _record(1, path="/api/a", category="unconfirmed", risk="low"),
            _record(2, path="/api/b", category="unconfirmed", risk="low"),
            _record(3, path="/api/c", category="related", risk="medium"),
        ]
        result = _counts(
            [_target(1, prefix="/api")],
            rows,
        )
        assert result == {
            1: DiscardCounts(
                endpoint_count=3,
                shared_count=0,
                risk_counts={"high": 0, "medium": 1, "low": 2},
                new_since_count=None,
                # 2 unconfirmed rows do not beat the single real category.
                node="related|app.acme.example|/api",
            )
        }

    def test_shared_unconfirmed_row_counts_as_shared_not_as_a_hidden_new_row(self):
        rows = [
            _record(1, path="/api/a", category="in_scope", risk="medium"),
            _record(
                2,
                path="/api/b",
                category="unconfirmed",
                risk="low",
                first_run_ordinal=2,
                candidates=["app.acme.example", "cdn.acme.test"],
            ),
        ]
        result = _counts(
            [_target(1, prefix="/api", status="active", decided_run_id="run-2")],
            rows,
            discards=[_discard(1, prefix="/api", decided_run_id="run-2")],
            ordinals={"run-1": 0, "run-2": 1, "run-3": 2},
        )
        assert result == {
            1: DiscardCounts(
                endpoint_count=1,
                shared_count=1,
                risk_counts={"high": 0, "medium": 1, "low": 0},
                new_since_count=0,
                node="in_scope|app.acme.example|/api",
            )
        }

    def test_unconfirmed_new_rows_do_not_make_a_real_old_row_new(self):
        rows = [
            _record(1, path="/api/old", category="in_scope", first_run_ordinal=0),
            _record(2, path="/api/new", category="unconfirmed", risk="low", first_run_ordinal=2),
        ]
        result = _counts(
            [_target(1, prefix="/api", status="active", decided_run_id="run-2")],
            rows,
            discards=[_discard(1, prefix="/api", decided_run_id="run-2")],
            ordinals={"run-1": 0, "run-2": 1, "run-3": 2},
        )
        assert result[1].new_since_count == 0
        assert result[1].endpoint_count == 2
        assert result[1].node == "in_scope|app.acme.example|/api"

    def test_real_new_rows_still_count_next_to_unconfirmed_rows(self):
        rows = [
            _record(1, path="/api/unconfirmed-new", category="unconfirmed", risk="low", first_run_ordinal=2),
            _record(2, path="/api/real-new", category="in_scope", first_run_ordinal=2),
        ]
        result = _counts(
            [_target(1, prefix="/api", status="active", decided_run_id="run-2")],
            rows,
            discards=[_discard(1, prefix="/api", decided_run_id="run-2")],
            ordinals={"run-1": 0, "run-2": 1, "run-3": 2},
        )
        assert result[1].new_since_count == 1


class TestNewDiscardedIgnoresUnconfirmedRows:
    def test_only_unconfirmed_rows_is_zero_even_with_unknown_run_or_explicit_read(self):
        rows = [
            _record(1, category="unconfirmed", first_run_ordinal=2),
            _record(2, path="/api/v2/x", category="unconfirmed", first_run_ordinal=2),
        ]
        segments = _segments(*rows)
        for explicit_read in (False, True):
            assert (
                count_new_discarded(
                    rows,
                    discards=DiscardSet([_discard(1, decided_run_id="gone-run")]),
                    segments=segments,
                    ordinals={"run-1": 0},
                    explicit_read=explicit_read,
                )
                == 0
            )

    def test_real_row_next_to_unconfirmed_rows_keeps_its_own_answer(self):
        unconfirmed = _record(1, category="unconfirmed", first_run_ordinal=2)
        real = _record(2, path="/api/v2/y", category="in_scope", first_run_ordinal=2)
        segments = _segments(unconfirmed, real)
        discards = DiscardSet([_discard(1, decided_run_id="run-2")])
        assert (
            count_new_discarded(
                [unconfirmed, real],
                discards=discards,
                segments=segments,
                ordinals={"run-1": 0, "run-2": 1, "run-3": 2},
                explicit_read=False,
            )
            == 1
        )
        unknown = DiscardSet([_discard(1, decided_run_id="gone-run")])
        assert (
            count_new_discarded(
                [unconfirmed, real],
                discards=unknown,
                segments=segments,
                ordinals={"run-1": 0, "run-2": 1},
                explicit_read=False,
            )
            is None
        )
