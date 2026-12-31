"""Endpoint fusion rules of the cartographer signal map (task F1, D9 + D12).

Covers the endpoint side of :mod:`pwnproxy.services.cartographer.merge` and
:mod:`...merge_sections`:

- the D12 order tuple — risk -> signal rarity -> category -> observed before
  mentioned -> hit_count -> row_id (the retired risk -> blocked -> hits tuple
  is gone);
- the endpoint key ``(method, host, operation_key, path_template)``: two
  paths sharing one ``operation_key`` stay two rows (the old
  ``operation_key or path_template`` key swallowed them);
- ``host_source`` merging by PRECEDENCE (``literal`` > ``config`` > ``page`` >
  ``asset`` > ``""``), never newest-wins; ``bundle_offset`` keeps a known
  position over ``-1``;
- legacy runs: a finding present only in an old run stays visible after a
  current run, its old LLM notes do not reach the merged view and its risk
  falls back to the deterministic base (``blocked`` high on 401/403, medium
  otherwise; ``shadow`` medium); without any current run the stored notes and
  risk are kept;
- ``group_inferred_hosts``: inferred-host duplicates of one endpoint collapse
  into one row with the best candidate, max risk, unions and ordered
  ``candidate_hosts``; negatives: ``literal``/``config``, ``blocked``, rows
  with a host and no known source, shadow rows with hits, hidden rows never
  leaking into a visible group, and the mentioned-only hostless endpoint
  staying visible.

Synthetic fixtures only (``*.acme.example`` and the other hosts from the
change header); never real hosts or program names.
"""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.cartographer.merge import (
    MergeRecord,
    group_inferred_hosts,
    is_current_analysis_rules,
    is_legacy_rules,
    is_older_rules,
    merge_endpoints,
    sort_endpoints,
)
from pwnproxy.services.cartographer.merge_sections import (
    endpoint_sort_key,
    is_visible_category,
    row_signals,
    signal_frequencies,
)
from pwnproxy.services.cartographer.schemas import (
    CART_RULES_VERSION,
    CartographerRunSummary,
    EndpointEntry,
)
from pwnproxy.services.cartographer.storage import CartographerStorage

LEGACY_RULES = ""


def _endpoint(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "kind": "shadow",
        "method": "GET",
        "host": "app.acme.example",
        "path_template": "/api/items",
        "operation_key": "",
        "source_asset": "https://app.acme.example/static/app.js",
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
    data.update(overrides)
    return data


def _record(
    row_id: int,
    *,
    run_ordinal: int = 0,
    rules_version: str = CART_RULES_VERSION,
    first_run_ordinal: int | None = None,
    **overrides: Any,
) -> MergeRecord:
    return MergeRecord(
        data=_endpoint(**overrides),
        row_id=row_id,
        run_ordinal=run_ordinal,
        run_rules_version=rules_version,
        first_run_ordinal=run_ordinal if first_run_ordinal is None else first_run_ordinal,
    )


def _paths(records: list[MergeRecord]) -> list[str]:
    return [record.data["path_template"] for record in records]


# ── D12 ordering ──────────────────────────────────────────────────────────────


class TestSignalRarityOrder:
    def test_rare_signal_outranks_common_and_signal_less_rows(self):
        # Equal risk, category, kind and hit_count: only signal rarity differs.
        records = [
            _record(1, path_template="/api/admin/users", category="in_scope"),  # admin x3
            _record(2, path_template="/api/admin/roles", category="in_scope"),  # admin x3
            _record(3, path_template="/api/admin/keys", category="in_scope"),  # admin x3
            _record(4, path_template="/api/sandbox/run", category="in_scope"),  # sandbox x1
            _record(5, path_template="/api/plain", category="in_scope"),  # no signal -> inf
        ]
        ordered = merge_endpoints(records)
        assert _paths(ordered) == [
            "/api/sandbox/run",
            "/api/admin/users",
            "/api/admin/roles",
            "/api/admin/keys",
            "/api/plain",
        ]

    def test_sink_tags_are_rarity_signals_too(self):
        # Tags join the signal vocabulary as exact tokens (a tag containing
        # "webhook" is still its own signal, not an interest-word substring).
        records = [
            _record(1, path_template="/api/a", sink_tags=["admin_mutation"]),
            _record(2, path_template="/api/b", sink_tags=["admin_mutation"]),
            _record(3, path_template="/api/c", sink_tags=["ssrf_webhook_candidate"]),
        ]
        ordered = merge_endpoints(records)
        assert _paths(ordered) == ["/api/c", "/api/a", "/api/b"]

    def test_frequencies_argument_drives_rarity(self):
        records = [
            _record(1, path_template="/api/admin/x", category="in_scope"),
            _record(2, path_template="/api/mcp/y", category="in_scope"),
        ]
        # Computed population: both signals appear once -> tie -> row_id keeps
        # row 1 first. Explicit frequencies (admin common, mcp rare) flip it.
        assert (
            _paths(sort_endpoints(records)),
            _paths(sort_endpoints(records, {"admin": 40, "mcp": 2})),
        ) == (
            ["/api/admin/x", "/api/mcp/y"],
            ["/api/mcp/y", "/api/admin/x"],
        )


class TestLeadOnlyRarityPopulation:
    def test_six_hundred_normal_routes_never_steal_the_leads_rarity(self):
        # One lead carries "token"; 600 normal observed routes carry it too.
        # The population counts VISIBLE LEADS only, so the lead keeps the
        # rarity 1 instead of being diluted to 601 (which would drop it below
        # the sandbox lead and bury it under the herd).
        lead = _record(1, path_template="/api/token/vault", category="in_scope")
        sandbox_lead = _record(2, path_template="/api/sandbox/run", category="in_scope")
        normals = [
            _record(
                i + 3,
                kind="observed",
                observed_statuses=[200],
                path_template=f"/api/token/page{i}",
                category="in_scope",
            )
            for i in range(600)
        ]
        records = [lead, sandbox_lead, *normals]
        assert signal_frequencies([record.data for record in records]) == {"token": 1, "sandbox": 1}
        ordered = merge_endpoints(records)
        assert len(ordered) == 602
        assert _paths(ordered)[0] == "/api/token/vault"

    def test_hidden_and_normal_rows_stay_out_of_the_counts(self):
        records = [
            _record(1, path_template="/api/token/lead", category="in_scope"),
            _record(2, kind="observed", observed_statuses=[200], path_template="/api/token/normal"),
            _record(3, path_template="/api/token/hidden", category="static"),
        ]
        # Only the visible lead counts: the normal carrier and the hidden
        # shadow both stay out of the population.
        assert signal_frequencies([record.data for record in records]) == {"token": 1}

    def test_callers_pass_every_row_and_stop_filtering(self):
        # sort_endpoints computes the population itself over ALL rows it gets
        # (visible leads decide the counts); passing hidden rows changes
        # nothing because the function filters internally.
        visible = _record(1, path_template="/api/admin/users", category="in_scope")
        hidden = _record(2, path_template="/api/admin/hidden", category="third_party")
        alone = sort_endpoints([visible])
        together = sort_endpoints([visible, hidden])
        assert _paths(together)[:1] == _paths(alone)[:1]
        assert signal_frequencies([visible.data, hidden.data]) == {"admin": 1}


class TestCategoryAndObservedOrder:
    def test_visibility_category_breaks_ties_in_scope_related_unknown(self):
        records = [
            _record(1, host="", path_template="/api/c", category="unknown"),
            _record(
                2,
                host="acme.saashost.test",
                host_source="page",
                path_template="/api/b",
                category="related",
            ),
            _record(
                3,
                host="app.acme.example",
                host_source="literal",
                path_template="/api/a",
                category="in_scope",
            ),
        ]
        ordered = merge_endpoints(records)
        assert _paths(ordered) == ["/api/a", "/api/b", "/api/c"]

    def test_hidden_category_sorts_after_unknown_at_equal_rarity(self):
        records = [
            _record(
                1,
                host="cdn.globex.test",
                host_source="literal",
                path_template="/api/third",
                category="third_party",
            ),
            _record(2, path_template="/api/unknown", category="unknown"),
            _record(3, path_template="/api/related", category="related"),
        ]
        ordered = merge_endpoints(records)
        assert _paths(ordered) == ["/api/related", "/api/unknown", "/api/third"]

    def test_observed_before_mentioned_then_hits_then_row_id(self):
        records = [
            _record(1, kind="shadow", hit_count=0, path_template="/api/none", category="in_scope"),
            _record(2, kind="shadow", hit_count=2, path_template="/api/two", category="in_scope"),
            _record(
                3,
                kind="blocked",
                hit_count=0,
                host="other.saashost.test",
                path_template="/api/blocked",
                category="in_scope",
            ),
            _record(4, kind="shadow", hit_count=2, path_template="/api/two-b", category="in_scope"),
            _record(
                5,
                kind="blocked",
                hit_count=0,
                host="acme.saashost.test",
                path_template="/api/blocked-a",
                category="in_scope",
            ),
        ]
        ordered = merge_endpoints(records)
        assert _paths(ordered) == [
            "/api/two",
            "/api/two-b",
            "/api/blocked",
            "/api/blocked-a",
            "/api/none",
        ]

    def test_sort_key_is_a_plain_d12_tuple(self):
        record = _record(
            9,
            kind="blocked",
            risk="high",
            hit_count=3,
            category="in_scope",
            path_template="/api/sandbox/run",
        )
        # risk high -> 0, rarity 1 (only sandbox row), in_scope -> 0,
        # observed (blocked) -> 0, hit_count 3 -> -3, row_id 9.
        assert endpoint_sort_key(record, {"sandbox": 1}) == (0, 1.0, 0, 0, -3, 9)


# ── Endpoint key and field policies ──────────────────────────────────────────


class TestEndpointKey:
    def test_same_operation_key_on_two_paths_stays_two_rows(self):
        records = [
            _record(
                1,
                method="POST",
                operation_key="createUser",
                path_template="/api/v1/users",
                category="in_scope",
            ),
            _record(
                2,
                method="POST",
                operation_key="createUser",
                path_template="/api/v2/users",
                category="in_scope",
            ),
        ]
        merged = merge_endpoints(records)
        assert [(r.data["operation_key"], r.data["path_template"]) for r in merged] == [
            ("createUser", "/api/v1/users"),
            ("createUser", "/api/v2/users"),
        ]

    def test_identical_key_across_runs_folds_into_one_row(self):
        records = [
            _record(
                1,
                run_ordinal=0,
                operation_key="createUser",
                path_template="/api/v1/users",
                hit_count=1,
                category="in_scope",
            ),
            _record(
                2,
                run_ordinal=1,
                operation_key="createUser",
                path_template="/api/v1/users",
                hit_count=3,
                category="in_scope",
            ),
        ]
        merged = merge_endpoints(records)
        assert [
            (r.data["operation_key"], r.data["path_template"], r.data["hit_count"]) for r in merged
        ] == [("createUser", "/api/v1/users", 3)]


class TestHostSourceAndOffsetPolicies:
    def test_stronger_host_source_is_never_degraded_by_a_later_run(self):
        cases = [
            ("literal", "page", "literal"),  # the negative of precedence
            ("page", "literal", "literal"),
            ("config", "page", "config"),
            ("asset", "", "asset"),
            ("", "asset", "asset"),
            ("page", "asset", "page"),
            ("asset", "config", "config"),
        ]
        records: list[MergeRecord] = []
        row_id = 0
        for index, (older, newer, _expected) in enumerate(cases):
            path = f"/api/items/{index}"
            row_id += 1
            records.append(
                _record(
                    row_id,
                    run_ordinal=0,
                    host_source=older,
                    path_template=path,
                    category="in_scope",
                )
            )
            row_id += 1
            records.append(
                _record(
                    row_id,
                    run_ordinal=1,
                    host_source=newer,
                    path_template=path,
                    category="in_scope",
                )
            )
        merged = merge_endpoints(records)
        assert (
            len(merged),
            {r.data["path_template"]: r.data["host_source"] for r in merged},
        ) == (
            len(cases),
            {f"/api/items/{index}": expected for index, (*_, expected) in enumerate(cases)},
        )

    def test_known_bundle_offset_survives_an_unknown_one(self):
        cases = [
            ((120, -1), 120),
            ((-1, 300), 300),
            ((-1, -1), -1),
            ((300, 400), 400),
        ]
        records: list[MergeRecord] = []
        row_id = 0
        for index, ((older, newer), _expected) in enumerate(cases):
            path = f"/api/items/{index}"
            row_id += 1
            records.append(
                _record(
                    row_id,
                    run_ordinal=0,
                    bundle_offset=older,
                    path_template=path,
                    category="in_scope",
                )
            )
            row_id += 1
            records.append(
                _record(
                    row_id,
                    run_ordinal=1,
                    bundle_offset=newer,
                    path_template=path,
                    category="in_scope",
                )
            )
        merged = merge_endpoints(records)
        assert (
            len(merged),
            {r.data["path_template"]: r.data["bundle_offset"] for r in merged},
        ) == (
            len(cases),
            {f"/api/items/{index}": expected for index, (_, expected) in enumerate(cases)},
        )


# ── Legacy runs in the merged view (D9) ──────────────────────────────────────


class TestLegacyRunsInMergedView:
    def test_old_finding_stays_visible_with_base_risk_and_no_old_notes(self):
        records = [
            _record(
                1,
                run_ordinal=0,
                rules_version=LEGACY_RULES,
                kind="blocked",
                path_template="/api/legacy-blocked",
                risk="high",
                observed_statuses=[401],
                semantic_notes="old llm note",
                required_gates=["admin"],
                category="in_scope",
            ),
            _record(
                2,
                run_ordinal=0,
                rules_version=LEGACY_RULES,
                path_template="/api/legacy-shadow",
                risk="high",  # LLM upgrade from the old run: falls back to medium
                semantic_notes="old llm note 2",
                category="in_scope",
                sink_tags=["token_mint"],
            ),
            _record(
                3,
                run_ordinal=0,
                rules_version=LEGACY_RULES,
                kind="blocked",
                path_template="/api/legacy-404",
                risk="high",  # only a 404 was seen: deterministic base is medium
                observed_statuses=[404],
                semantic_notes="old llm note 3",
                category="in_scope",
            ),
            _record(
                4,
                run_ordinal=1,
                rules_version=CART_RULES_VERSION,
                path_template="/api/new-run",
                risk="medium",
                semantic_notes="front note",
                category="in_scope",
            ),
        ]
        merged = merge_endpoints(records)
        summary = [
            (
                r.data["path_template"],
                r.data["kind"],
                r.data["risk"],
                r.data["semantic_notes"],
                r.data["required_gates"],
            )
            for r in merged
        ]
        # Order: the 401-blocked legacy row stays high; once its LLM upgrade is
        # dropped the legacy shadow row is medium with the rare sink tag
        # (frequency 1) ahead of the two signal-less rows, and within those
        # the blocked one is observed before the shadow without hits.
        assert summary == [
            ("/api/legacy-blocked", "blocked", "high", "", ["admin"]),
            ("/api/legacy-shadow", "shadow", "medium", "", []),
            ("/api/legacy-404", "blocked", "medium", "", []),
            ("/api/new-run", "shadow", "medium", "front note", []),
        ]

    def test_without_a_current_run_legacy_notes_and_risk_are_kept(self):
        records = [
            _record(
                1,
                run_ordinal=0,
                rules_version=LEGACY_RULES,
                path_template="/api/legacy-shadow",
                risk="high",
                semantic_notes="old llm note",
                category="in_scope",
            ),
        ]
        merged = merge_endpoints(records)
        assert [(r.data["risk"], r.data["semantic_notes"]) for r in merged] == [
            ("high", "old llm note"),
        ]

    def test_rules_2_0_run_keeps_its_notes_and_risk_next_to_a_2_1_run(self):
        """C.3: a rules bump (2.0 -> 2.1) must not turn a 2.0 run legacy."""
        records = [
            _record(
                1,
                run_ordinal=0,
                rules_version="2.0",
                path_template="/api/kept-notes",
                risk="high",
                semantic_notes="note from 2.0",
                category="in_scope",
            ),
            _record(
                2,
                run_ordinal=1,
                rules_version=CART_RULES_VERSION,
                path_template="/api/front-run",
                risk="medium",
                semantic_notes="front note",
                category="in_scope",
            ),
        ]
        merged = merge_endpoints(records)
        assert [
            (r.data["path_template"], r.data["risk"], r.data["semantic_notes"])
            for r in merged
        ] == [
            ("/api/kept-notes", "high", "note from 2.0"),
            ("/api/front-run", "medium", "front note"),
        ]


# ── D9 grouping of inferred hosts ────────────────────────────────────────────


class TestCandidateOrderD19:
    def test_host_candidate_beats_hostless_even_if_hostless_is_more_recent(self):
        records = [
            _record(1, host="", host_source="", category="unknown", operation_key="listItems"),
            _record(
                2,
                run_ordinal=1,
                host="app.acme.example",
                host_source="page",
                category="unknown",
                operation_key="listItems",
            ),
        ]
        grouped = group_inferred_hosts(records)
        assert [
            (r.data["host"], r.data["category"], r.data["candidate_hosts"])
            for r in grouped
        ] == [("app.acme.example", "unknown", ["app.acme.example"])]

    def test_category_breaks_ties_before_targetability(self):
        records = [
            _record(
                1,
                host="acme.saashost.test",
                host_source="asset",
                category="related",
                operation_key="listItems",
            ),
            _record(
                2,
                host="www.{param}.acme.example",
                host_source="page",
                category="in_scope",
                operation_key="listItems",
            ),
        ]
        grouped = group_inferred_hosts(records)
        assert [
            (r.data["host"], r.data["category"], r.data["candidate_hosts"])
            for r in grouped
        ] == [
            (
                "www.{param}.acme.example",
                "in_scope",
                ["www.{param}.acme.example", "acme.saashost.test"],
            )
        ]

    def test_targetable_host_beats_placeholder_at_equal_category(self):
        records = [
            _record(
                1,
                run_ordinal=0,
                host="app.acme.example",
                host_source="page",
                category="related",
                operation_key="listItems",
            ),
            _record(
                2,
                run_ordinal=1,
                host="api.{param}.acme.example",
                host_source="page",
                category="related",
                operation_key="listItems",
            ),
        ]
        grouped = group_inferred_hosts(records)
        assert [(r.data["host"], r.data["candidate_hosts"]) for r in grouped] == [
            ("app.acme.example", ["app.acme.example", "api.{param}.acme.example"])
        ]

    def test_group_publishes_first_run_ordinal_and_aligned_alternatives(self):
        records = [
            _record(
                1,
                run_ordinal=1,
                first_run_ordinal=0,
                host="acme.saashost.test",
                host_source="asset",
                category="related",
                source_asset="https://acme.saashost.test/app.js",
                operation_key="listItems",
            ),
            _record(
                2,
                run_ordinal=5,
                first_run_ordinal=3,
                host="app.acme.example",
                host_source="page",
                category="in_scope",
                source_asset="https://app.acme.example/app.js",
                operation_key="listItems",
            ),
        ]
        grouped = group_inferred_hosts(records)
        assert len(grouped) == 1
        record = grouped[0]
        assert (
            record.data["host"],
            record.data["host_source"],
            record.data["category"],
            record.run_ordinal,
            record.first_run_ordinal,
            record.row_id,
        ) == ("app.acme.example", "page", "in_scope", 5, 0, 2)
        assert record.data["candidate_hosts"] == [
            "app.acme.example",
            "acme.saashost.test",
        ]
        assert record.alternatives == (
            ("app.acme.example", "page", "in_scope", "https://app.acme.example/app.js"),
            ("acme.saashost.test", "asset", "related", "https://acme.saashost.test/app.js"),
        )

    def test_ungrouped_row_publishes_its_aligned_alternative(self):
        records = [
            _record(
                1,
                host="app.acme.example",
                host_source="literal",
                category="in_scope",
                operation_key="listItems",
            )
        ]
        grouped = group_inferred_hosts(records)
        assert [
            (r.data["candidate_hosts"], r.alternatives) for r in grouped
        ] == [
            (
                ["app.acme.example"],
                (
                    (
                        "app.acme.example",
                        "literal",
                        "in_scope",
                        "https://app.acme.example/static/app.js",
                    ),
                ),
            )
        ]

    def test_merge_section_keeps_first_run_ordinal_and_alternatives(self):
        record = MergeRecord(
            data=_endpoint(
                host="app.acme.example",
                host_source="literal",
                category="in_scope",
                candidate_hosts=["app.acme.example"],
            ),
            row_id=1,
            run_ordinal=5,
            run_rules_version=CART_RULES_VERSION,
            first_run_ordinal=2,
            alternatives=(
                (
                    "app.acme.example",
                    "literal",
                    "in_scope",
                    "https://app.acme.example/app.js",
                ),
            ),
        )
        merged = merge_endpoints([record])
        assert [
            (r.run_ordinal, r.first_run_ordinal, r.alternatives) for r in merged
        ] == [
            (
                5,
                2,
                (
                    (
                        "app.acme.example",
                        "literal",
                        "in_scope",
                        "https://app.acme.example/app.js",
                    ),
                ),
            )
        ]


class TestGroupInferredHosts:
    def test_inferred_hosts_of_one_endpoint_collapse_into_one_row(self):
        records = [
            _record(
                1,
                host="app.acme.example",
                host_source="page",
                category="in_scope",
                risk="medium",
                sink_tags=["token_mint"],
                required_gates=["admin"],
                semantic_notes="note a",
                operation_key="listItems",
            ),
            _record(
                2,
                host="acme.saashost.test",
                host_source="asset",
                category="related",
                risk="high",
                sink_tags=["ssrf_webhook_candidate"],
                required_gates=["staff"],
                semantic_notes="note b",
                operation_key="listItems",
            ),
            _record(
                3,
                host="",
                host_source="",
                category="unknown",
                risk="low",
                operation_key="listItems",
            ),
        ]
        grouped = group_inferred_hosts(records)
        summary = [
            (
                r.data["host"],
                r.data["host_source"],
                r.data["category"],
                r.data["risk"],
                r.data["sink_tags"],
                r.data["required_gates"],
                r.data["semantic_notes"],
                r.data["candidate_hosts"],
                r.data["method"],
                r.data["operation_key"],
                r.data["path_template"],
                r.data["hit_count"],
            )
            for r in grouped
        ]
        assert summary == [
            (
                "app.acme.example",
                "page",
                "in_scope",
                "high",
                ["token_mint", "ssrf_webhook_candidate"],
                ["admin", "staff"],
                "note a\nnote b",
                ["app.acme.example", "acme.saashost.test"],
                "GET",
                "listItems",
                "/api/items",
                0,
            ),
        ]

    def test_best_candidate_tie_breaks_by_recent_run_then_row_id(self):
        records = [
            _record(
                1,
                run_ordinal=0,
                host="acme.saashost.test",
                host_source="asset",
                category="related",
                operation_key="listItems",
            ),
            _record(
                2,
                run_ordinal=1,
                host="tenant.herokuapp.com",
                host_source="page",
                category="related",
                operation_key="listItems",
            ),
            _record(
                3,
                run_ordinal=1,
                host="acme-staging.test",
                host_source="page",
                category="related",
                operation_key="listItems",
            ),
        ]
        grouped = group_inferred_hosts(records)
        assert [(r.data["host"], r.data["candidate_hosts"]) for r in grouped] == [
            (
                "tenant.herokuapp.com",
                ["tenant.herokuapp.com", "acme-staging.test", "acme.saashost.test"],
            ),
        ]

    def test_group_key_keeps_distinct_paths_apart(self):
        records = [
            _record(
                1,
                host="app.acme.example",
                host_source="page",
                category="in_scope",
                path_template="/api/v1/items",
                operation_key="string",
            ),
            _record(
                2,
                host="acme.saashost.test",
                host_source="page",
                category="in_scope",
                path_template="/api/v2/items",
                operation_key="string",
            ),
        ]
        grouped = group_inferred_hosts(records)
        assert sorted((r.data["path_template"], r.data["candidate_hosts"]) for r in grouped) == [
            ("/api/v1/items", ["app.acme.example"]),
            ("/api/v2/items", ["acme.saashost.test"]),
        ]

    def test_literal_row_of_the_same_route_is_never_grouped(self):
        records = [
            _record(
                1,
                host="app.acme.example",
                host_source="page",
                category="in_scope",
                operation_key="listItems",
            ),
            _record(
                2,
                host="app.acme.example",
                host_source="literal",
                category="in_scope",
                operation_key="listItems",
            ),
        ]
        grouped = group_inferred_hosts(records)
        assert sorted(
            (r.data["host_source"], r.data["candidate_hosts"]) for r in grouped
        ) == [
            ("literal", ["app.acme.example"]),
            ("page", ["app.acme.example"]),
        ]

    def test_blocked_row_is_never_grouped(self):
        records = [
            _record(
                1,
                host="app.acme.example",
                host_source="page",
                category="in_scope",
                operation_key="listItems",
            ),
            _record(
                2,
                kind="blocked",
                host="app.acme.example",
                host_source="page",
                category="in_scope",
                operation_key="listItems",
                observed_statuses=[404],
            ),
            _record(
                3,
                kind="blocked",
                host="acme.saashost.test",
                host_source="page",
                category="related",
                operation_key="listItems",
            ),
        ]
        grouped = group_inferred_hosts(records)
        assert sorted(
            (r.data["kind"], r.data["host"], r.data["candidate_hosts"]) for r in grouped
        ) == [
            ("blocked", "acme.saashost.test", ["acme.saashost.test"]),
            ("blocked", "app.acme.example", ["app.acme.example"]),
            ("shadow", "app.acme.example", ["app.acme.example"]),
        ]

    def test_shadow_rows_with_hits_are_never_grouped(self):
        records = [
            _record(
                1,
                host="app.acme.example",
                host_source="page",
                category="in_scope",
                operation_key="listItems",
                hit_count=3,
            ),
            _record(
                2,
                host="acme.saashost.test",
                host_source="asset",
                category="related",
                operation_key="listItems",
            ),
        ]
        grouped = group_inferred_hosts(records)
        assert sorted((r.data["host"], r.data["hit_count"]) for r in grouped) == [
            ("acme.saashost.test", 0),
            ("app.acme.example", 3),
        ]

    def test_host_without_a_known_source_is_never_grouped(self):
        records = [
            _record(
                1,
                host="app.acme.example",
                host_source="page",
                category="in_scope",
                operation_key="listItems",
            ),
            _record(
                2,
                host="app.acme.example",
                host_source="",
                category="in_scope",
                operation_key="listItems",
            ),
        ]
        grouped = group_inferred_hosts(records)
        assert sorted(
            (r.data["host_source"], r.data["candidate_hosts"]) for r in grouped
        ) == [
            ("", ["app.acme.example"]),
            ("page", ["app.acme.example"]),
        ]

    def test_visible_group_never_takes_candidates_from_hidden_rows(self):
        records = [
            _record(
                1,
                host="app.acme.example",
                host_source="page",
                category="in_scope",
                operation_key="listItems",
            ),
            _record(
                2,
                host="acme.saashost.test",
                host_source="asset",
                category="related",
                operation_key="listItems",
            ),
            _record(
                3,
                host="cdn.globex.test",
                host_source="page",
                category="third_party",
                operation_key="listItems",
            ),
            _record(
                4,
                host="",
                host_source="",
                category="noise",
                operation_key="listItems",
            ),
        ]
        grouped = group_inferred_hosts(records)
        visible = [r for r in grouped if is_visible_category(r.data["category"])]
        hidden = sorted(
            (r.data["category"], r.data["host"], r.data["candidate_hosts"])
            for r in grouped
            if not is_visible_category(r.data["category"])
        )
        assert (
            len(grouped),
            [(r.data["host"], r.data["candidate_hosts"]) for r in visible],
            hidden,
        ) == (
            2,
            [("app.acme.example", ["app.acme.example", "acme.saashost.test"])],
            [("third_party", "cdn.globex.test", ["cdn.globex.test"])],
        )

    def test_endpoint_only_mentioned_and_hostless_stays_visible(self):
        records = [
            _record(
                1,
                host="",
                host_source="",
                category="unknown",
                path_template="/internal/mcp-call",
                operation_key="mcpCall",
            ),
        ]
        grouped = group_inferred_hosts(merge_endpoints(records))
        assert [
            (
                r.data["host"],
                r.data["category"],
                is_visible_category(r.data["category"]),
                r.data["candidate_hosts"],
                sorted(row_signals(r.data)),
            )
            for r in grouped
        ] == [("", "unknown", True, [], ["internal", "mcp"])]


class TestMergedViewPipeline:
    def test_merge_then_group_then_sort_keeps_literal_and_grouped_rows(self):
        records = [
            _record(
                1,
                run_ordinal=0,
                host="app.acme.example",
                host_source="page",
                category="in_scope",
                operation_key="listItems",
            ),
            _record(
                2,
                run_ordinal=0,
                host="app.acme.example",
                host_source="literal",
                category="in_scope",
                operation_key="listItems",
                hit_count=2,
            ),
            _record(
                3,
                run_ordinal=0,
                host="acme.saashost.test",
                host_source="asset",
                category="related",
                risk="high",
                operation_key="listItems",
            ),
        ]
        merged = merge_endpoints(records)
        assert len(merged) == 2  # same key (host app.acme.example): page + literal fold

        ordered = sort_endpoints(group_inferred_hosts(merged))
        assert [
            (
                r.data["host"],
                r.data["host_source"],
                r.data["category"],
                r.data["risk"],
                r.data["hit_count"],
                r.data["candidate_hosts"],
            )
            for r in ordered
        ] == [
            ("acme.saashost.test", "asset", "related", "high", 0, ["acme.saashost.test"]),
            ("app.acme.example", "literal", "in_scope", "medium", 2, ["app.acme.example"]),
        ]


# ── Storage view: the measured key bug ───────────────────────────────────────


class TestStorageViewKeepsDistinctPaths:
    @pytest.mark.asyncio
    async def test_view_keeps_two_paths_sharing_a_bogus_operation_key(self, tmp_path):
        # Old key: (method, host, operation_key or path_template) -> both rows
        # shared ("GET", "app.acme.example", "string") and one path vanished.
        engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'cartographer.db').as_posix()}")
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            CartographerRunSummary(
                run_id="run-1",
                session_id="sess-a",
                status="completed",
                started_at="2026-12-27T10:00:00+00:00",
                finished_at="2026-12-27T10:05:00+00:00",
            ),
            endpoints=[
                EndpointEntry(
                    kind="shadow",
                    method="GET",
                    host="app.acme.example",
                    path_template="/api/items",
                    operation_key="string",
                ),
                EndpointEntry(
                    kind="shadow",
                    method="GET",
                    host="app.acme.example",
                    path_template="/api/exports",
                    operation_key="string",
                ),
            ],
        )
        result = await storage.get_map(session_id="sess-a")
        # "exports" carries the interest word "export" (rarity 1) over
        # "/api/items" (no signal, infinity).
        assert [entry["path_template"] for entry in result["endpoints"]] == [
            "/api/exports",
            "/api/items",
        ]
        await engine.dispose()


class TestRulesVersionPredicates:
    """The two thresholds are FLOORS, independent of the current version.

    - legacy (LLM suppression) is below 2.0; a rules bump does not turn a 2.x
      run into a legacy one;
    - older (JS-only shadow retirement) is below 2.1; a later bump does not
      make a 2.1 analysis stale.
    """

    def test_legacy_floor(self):
        versions = ("", "1.9", "2.0", "2.0.1", "2.1", "3.0", "x")
        assert [is_legacy_rules(v) for v in versions] == [
            True,
            True,
            False,
            False,
            False,
            False,
            True,
        ]

    def test_older_and_current_analysis_floor(self):
        versions = ("", "2.0", "2.0.9", "2.1", "2.1.1", "2.2", "3.0", "x")
        assert [is_older_rules(v) for v in versions] == [
            True,
            True,
            True,
            False,
            False,
            False,
            False,
            True,
        ]
        assert [is_current_analysis_rules(v) for v in versions] == [
            False,
            False,
            False,
            True,
            True,
            True,
            True,
            False,
        ]