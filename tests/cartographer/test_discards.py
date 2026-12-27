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

from pwnproxy.services.cartographer.discards import (
    DiscardSet,
    LiveDiscard,
    count_new_discarded,
    place_rows,
    prefix_segments,
)
from pwnproxy.services.cartographer.merge import MergeRecord
from pwnproxy.services.cartographer.merge_sections import endpoint_sort_key
from pwnproxy.services.cartographer.tree import canonical_segments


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
) -> MergeRecord:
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
