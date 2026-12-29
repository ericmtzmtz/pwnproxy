"""Pure contract tests for the read-side tree (:mod:`...cartographer.tree`).

The expected values come from D17 of ``openspec/changes/cartographer-signal-map``:
one level per call (root -> categories -> hosts -> path trie), whole-segment
branching, chain compression, single-row branches exposed in the ancestor's
``endpoints``, canonical segments (``{id}``) used only to branch, 404-only
ordering, opaque node ids and the connections evidence rules.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from pwnproxy.services.cartographer.discards import DiscardSet, LiveDiscard
from pwnproxy.services.cartographer.merge import (
    MergeRecord,
    merge_chunks,
    merge_ghost_fields,
)
from pwnproxy.services.cartographer.schemas import ChunkManifestEntry, GhostFieldEntry
from pwnproxy.services.cartographer.tree import (
    InvalidNodeId,
    NodeNotFound,
    build_tree_level,
    canonical_segment,
    chunk_loaded_from_map,
    empty_node_level,
    empty_tree_envelope,
    encode_node_id,
    filter_rows_for_node,
    is_identifier_key,
    is_not_found_only,
    parse_node_id,
)

ZERO_COUNTS = {
    "in_scope": 0,
    "related": 0,
    "unknown": 0,
    "third_party": 0,
    "static": 0,
    "noise": 0,
    "out_of_scope": 0,
    "unconfirmed": 0,
}


def _row(
    *,
    row_id: int,
    kind: str = "shadow",
    method: str = "GET",
    host: str = "app.acme.example",
    path: str = "/api/v1/users",
    category: str = "in_scope",
    risk: str = "medium",
    operation_key: str = "",
    statuses: list[int] | None = None,
    hit_count: int = 0,
    body_keys: list[str] | None = None,
    query_keys: list[str] | None = None,
    source_asset: str = "",
    can_target: bool = True,
) -> MergeRecord:
    data: dict[str, Any] = {
        "kind": kind,
        "method": method,
        "host": host,
        "path_template": path,
        "operation_key": operation_key,
        "source_asset": source_asset,
        "risk": risk,
        "body_keys": list(body_keys or []),
        "query_keys": list(query_keys or []),
        "required_gates": [],
        "sink_tags": [],
        "observed_statuses": list(statuses or []),
        "hit_count": hit_count,
        "slice_snippet": "",
        "semantic_notes": "",
        "category": category,
        "host_source": "literal",
        "bundle_offset": 0,
        "candidate_hosts": [host] if host else [],
        "can_target": can_target,
    }
    return MergeRecord(data=data, row_id=row_id, run_ordinal=0, run_rules_version="2.0")


def _ghost_record(row_id: int, **kwargs) -> MergeRecord:
    entry = GhostFieldEntry(
        direction=kwargs.get("direction", "unsent_entity_field"),
        entity_family=kwargs.get("entity_family", "user"),
        write_method=kwargs.get("write_method", "PUT"),
        write_host=kwargs.get("write_host", "app.acme.example"),
        write_path_template=kwargs.get("write_path_template", "/api/v1/users/{id}"),
        read_host=kwargs.get("read_host", "app.acme.example"),
        read_path_template=kwargs.get("read_path_template", "/api/v1/me"),
        field_key=kwargs.get("field_key", "approval_state"),
        classification=kwargs.get("classification", "high"),
    )
    return MergeRecord(data=entry.to_dict(), row_id=row_id, run_ordinal=0)


def _chunk_record(row_id: int, chunk_url: str, from_asset: str | None) -> MergeRecord:
    entry = ChunkManifestEntry(
        chunk_url=chunk_url,
        from_asset=from_asset,
        chunk_label="",
        priority_score=0,
    )
    return MergeRecord(data=entry.to_dict(), row_id=row_id, run_ordinal=0)


def _level(
    rows,
    *,
    node: str | None = None,
    ghost_records=(),
    chunk_records=(),
    **kwargs,
) -> dict[str, Any]:
    ref = parse_node_id(node) if node is not None else None
    level = build_tree_level(
        rows,
        node=ref,
        ghost_fields=[record.data for record in merge_ghost_fields(ghost_records)],
        chunk_loaded_from=chunk_loaded_from_map(
            record.data for record in merge_chunks(chunk_records)
        ),
        **kwargs,
    )
    # The page's records are a private side-channel for the caller's snippet
    # resolution (storage pops them); the response contract is what stays.
    level.pop("_page_records", None)
    return level


def _node(rows, node: str, **kwargs) -> dict[str, Any]:
    return _level(rows, node=node, **kwargs)["node"]


# ── Root and category levels ─────────────────────────────────────────────────


class TestRootAndCategoryLevels:
    def test_root_lists_categories_with_the_full_node_shape(self):
        rows = [
            _row(row_id=1),
            _row(row_id=2, path="/api/v1/orders"),
            _row(row_id=3, host="api.acme.example", path="/health", kind="blocked", statuses=[404]),
        ]

        level = _level(rows)

        assert level == {
            "node": None,
            "children": [
                {
                    "id": "in_scope",
                    "level": "category",
                    "label": "in_scope",
                    "llm_label": None,
                    "category": "in_scope",
                    "host": "",
                    "path_prefix": "",
                    "endpoint_count": 3,
                    "tested_count": 0,
                    "not_found_only_count": 1,
                    "kind_counts": {"shadow": 2, "blocked": 1, "observed": 0},
                    "risk_counts": {"high": 0, "medium": 3, "low": 0},
                    "expandable": True,
                    "discard": None,
                }
            ],
            "total_children": 1,
            "endpoints": [],
            "total_endpoints": 0,
            "connections": {
                "source_assets": [],
                "entities": [],
                "shared_id_keys": [],
                "totals": {"source_assets": 0, "entities": 0, "shared_id_keys": 0},
            },
            "trail": [],
        }

    def test_category_children_order_from_d12_then_non_404_first(self):
        rows = [
            _row(row_id=1, category="unknown", risk="low"),
            _row(row_id=2, category="in_scope", risk="high"),
            # 404-only categories rank last regardless of risk/category rank.
            _row(row_id=3, category="related", kind="blocked", statuses=[404], risk="high"),
        ]

        children = _level(rows)["children"]

        assert [child["id"] for child in children] == ["in_scope", "unknown", "related"]
        assert children[2]["not_found_only_count"] == 1

    def test_category_level_lists_hosts_with_empty_host_label(self):
        rows = [
            _row(row_id=1, host="app.acme.example"),
            _row(row_id=2, host="app.acme.example", path="/api/v1/orders"),
            _row(row_id=3, host="", path="/bare"),
        ]

        level = _level(rows, node="in_scope")

        assert level["node"] == {
            "id": "in_scope",
            "level": "category",
            "label": "in_scope",
            "llm_label": None,
            "category": "in_scope",
            "host": "",
            "path_prefix": "",
            "endpoint_count": 3,
            "tested_count": 0,
            "not_found_only_count": 0,
            "kind_counts": {"shadow": 3, "blocked": 0, "observed": 0},
            "risk_counts": {"high": 0, "medium": 3, "low": 0},
            "expandable": True,
            "discard": None,
        }
        assert [child["label"] for child in level["children"]] == [
            "app.acme.example",
            "(no host)",
        ]
        assert level["children"][1]["id"] == "in_scope|"
        assert level["children"][1]["host"] == ""
        assert level["total_children"] == 2

    def test_category_node_without_rows_is_not_found(self):
        rows = [_row(row_id=1, category="in_scope")]
        with pytest.raises(NodeNotFound):
            _level(rows, node="related")


# ── Host and path trie ───────────────────────────────────────────────────────


class TestPathTrie:
    def test_chain_with_single_child_is_compressed_into_one_node(self):
        rows = [
            _row(row_id=1, path="/api/v1/users"),
            _row(row_id=2, path="/api/v1/orders"),
            _row(row_id=3, path="/api/v1/orders/{id}"),
        ]

        host_level = _level(rows, node="in_scope|app.acme.example")

        assert [child["id"] for child in host_level["children"]] == [
            "in_scope|app.acme.example|/api/v1"
        ]
        node = host_level["children"][0]
        assert node == {
            "id": "in_scope|app.acme.example|/api/v1",
            "level": "path",
            "label": "/api/v1",
            "llm_label": None,
            "category": "in_scope",
            "host": "app.acme.example",
            "path_prefix": "/api/v1",
            "endpoint_count": 3,
            "tested_count": 0,
            "not_found_only_count": 0,
            "kind_counts": {"shadow": 3, "blocked": 0, "observed": 0},
            "risk_counts": {"high": 0, "medium": 3, "low": 0},
            "expandable": True,
            "discard": None,
        }
        # Single-row branches below /api/v1 are rows, not nodes.
        assert host_level["endpoints"] == []
        assert host_level["total_endpoints"] == 0

        v1 = _level(rows, node="in_scope|app.acme.example|/api/v1")
        assert [child["id"] for child in v1["children"]] == [
            "in_scope|app.acme.example|/api/v1/orders"
        ]
        assert [ep["path_template"] for ep in v1["endpoints"]] == ["/api/v1/users"]
        assert v1["total_endpoints"] == 1
        assert v1["total_children"] == 1

        orders = _level(rows, node="in_scope|app.acme.example|/api/v1/orders")
        assert orders["children"] == []
        assert orders["total_children"] == 0
        assert orders["node"]["expandable"] is False
        # The branch's own row surfaces with the pruned child's row.
        assert sorted(ep["path_template"] for ep in orders["endpoints"]) == [
            "/api/v1/orders",
            "/api/v1/orders/{id}",
        ]
        assert orders["total_endpoints"] == 2

    def test_single_row_branch_is_exposed_in_the_host_endpoints(self):
        rows = [_row(row_id=1, host="solo.acme.example", path="/one/two/three")]

        level = _level(rows, node="in_scope|solo.acme.example")

        assert level["children"] == []
        assert level["total_children"] == 0
        assert level["node"]["expandable"] is False
        assert level["total_endpoints"] == 1
        assert [ep["path_template"] for ep in level["endpoints"]] == ["/one/two/three"]

    def test_prefix_matches_whole_segments_only(self):
        rows = [
            _row(row_id=1, path="/api/x"),
            _row(row_id=2, path="/apiary/y"),
        ]

        api_rows = filter_rows_for_node(rows, parse_node_id("in_scope|app.acme.example|/api"))
        assert [record.row_id for record in api_rows] == [1]

        # Both single-row branches surface at the host; neither hides the other.
        host_level = _level(rows, node="in_scope|app.acme.example")
        assert host_level["children"] == []
        assert sorted(ep["path_template"] for ep in host_level["endpoints"]) == [
            "/api/x",
            "/apiary/y",
        ]

        api_level = _level(rows, node="in_scope|app.acme.example|/api")
        assert [ep["path_template"] for ep in api_level["endpoints"]] == ["/api/x"]

    def test_canonical_segments_branch_together_and_rows_keep_their_paths(self):
        paths = [
            "/api/orders/12345",
            "/api/orders/550e8400-e29b-41d4-a716-446655440000",
            "/api/orders/crt_aaaaaaaaaaaa",
            "/api/orders/crt_bbbbbbbbbbbb",
            "/api/orders/abcdefabcdef",
        ]
        rows = [_row(row_id=index + 1, path=path) for index, path in enumerate(paths)]

        host_level = _level(rows, node="in_scope|app.acme.example")

        assert [child["label"] for child in host_level["children"]] == [
            "/api/orders/{id}"
        ]
        assert host_level["children"][0]["endpoint_count"] == 5
        assert host_level["children"][0]["expandable"] is False

        branch = _level(rows, node=host_level["children"][0]["id"])
        assert branch["node"]["id"] == host_level["children"][0]["id"]
        # Both distinct crt_ ids live in the same branch and keep their rows.
        assert branch["total_endpoints"] == 5
        assert sorted(ep["path_template"] for ep in branch["endpoints"]) == sorted(paths)
        assert {ep["path_template"] for ep in branch["endpoints"]} >= {
            "/api/orders/crt_aaaaaaaaaaaa",
            "/api/orders/crt_bbbbbbbbbbbb",
        }

    def test_node_id_stays_resolvable_when_compression_changes(self):
        rows = [
            _row(row_id=1, path="/api/v1/users"),
            _row(row_id=2, path="/api/v1/orders"),
        ]
        before = _level(rows, node="in_scope|app.acme.example")
        assert [child["label"] for child in before["children"]] == ["/api/v1"]
        v1_id = before["children"][0]["id"]

        # A new sibling under /api splits the compressed chain: /api now
        # branches, and /api/v1 is still the same branch of two rows.
        rows.append(_row(row_id=3, path="/api/v2/health"))
        after = _level(rows, node="in_scope|app.acme.example")
        assert [child["label"] for child in after["children"]] == ["/api"]

        still_v1 = _level(rows, node=v1_id)
        assert still_v1["node"]["path_prefix"] == "/api/v1"
        assert still_v1["node"]["endpoint_count"] == 2
        assert sorted(ep["path_template"] for ep in still_v1["endpoints"]) == [
            "/api/v1/orders",
            "/api/v1/users",
        ]

        # /api now branches: /api/v1 is a node (2 rows) and the single-row
        # /api/v2 branch surfaces as a row of /api's endpoints.
        api = _level(rows, node="in_scope|app.acme.example|/api")
        assert [child["label"] for child in api["children"]] == ["/api/v1"]
        assert [ep["path_template"] for ep in api["endpoints"]] == ["/api/v2/health"]

    def test_unknown_host_path_or_missing_branch_is_not_found(self):
        rows = [_row(row_id=1)]
        with pytest.raises(NodeNotFound):
            _level(rows, node="in_scope|other.acme.example")
        with pytest.raises(NodeNotFound):
            _level(rows, node="in_scope|app.acme.example|/nope/here")
        with pytest.raises(NodeNotFound):
            _level(rows, node="related|app.acme.example")


class TestOrdering:
    def test_children_with_non_404_rows_come_before_404_only(self):
        rows = [
            # 404-only host with a better D12 risk tier (high) than the other.
            _row(
                row_id=1,
                host="notfound.acme.example",
                path="/api/x",
                kind="blocked",
                statuses=[404],
                risk="high",
            ),
            _row(row_id=2, host="live.acme.example", path="/api/y", risk="low"),
        ]

        children = _level(rows, node="in_scope")["children"]

        assert [child["label"] for child in children] == [
            "live.acme.example",
            "notfound.acme.example",
        ]
        assert children[1]["not_found_only_count"] == 1

    def test_children_are_ordered_by_best_row_then_count_then_label(self):
        rows = [
            _row(row_id=1, host="low.acme.example", risk="low"),
            _row(row_id=2, host="high.acme.example", risk="high"),
            _row(row_id=3, host="high.acme.example", path="/api/v1/orders", risk="medium"),
        ]

        children = _level(rows, node="in_scope")["children"]

        assert [child["label"] for child in children] == [
            "high.acme.example",
            "low.acme.example",
        ]
        assert children[0]["endpoint_count"] == 2

    def test_endpoints_put_404_only_last_then_follow_d12(self):
        rows = [
            _row(row_id=1, path="/b", kind="blocked", statuses=[404], risk="high"),
            _row(row_id=2, path="/a", risk="low"),
            _row(row_id=3, path="/c", risk="high", hit_count=5),
            _row(row_id=4, path="/d", risk="high", hit_count=1),
        ]

        endpoints = _level(rows, node="in_scope|app.acme.example")["endpoints"]

        assert [ep["path_template"] for ep in endpoints] == ["/c", "/d", "/a", "/b"]

    def test_not_found_only_is_evidence_not_found(self):
        # D20: ``is_not_found_only`` is ``evidence == "not_found"``; the kind
        # no longer decides (a shadow row whose only status is 404 counts too).
        assert is_not_found_only(_row(row_id=1, kind="blocked", statuses=[404]).data)
        assert not is_not_found_only(_row(row_id=1, kind="blocked", statuses=[404, 403]).data)
        assert not is_not_found_only(_row(row_id=1, kind="blocked", statuses=[]).data)
        assert is_not_found_only(_row(row_id=1, kind="shadow", statuses=[404]).data)
        assert is_not_found_only(_row(row_id=1, kind="blocked", statuses=[410]).data)
        assert is_not_found_only(_row(row_id=1, kind="blocked", statuses=[404, 503]).data)
        assert not is_not_found_only(_row(row_id=1, kind="blocked", statuses=[503]).data)
        # The stored evidence wins over the statuses (single definition rule).
        stored = _row(row_id=1, kind="blocked", statuses=[200]).data
        stored["evidence"] = "not_found"
        assert is_not_found_only(stored)


class TestPagination:
    def test_limit_and_offset_apply_to_children_and_endpoints_separately(self):
        rows = [
            _row(row_id=index, host=f"h{index}.acme.example", path="/solo")
            for index in range(1, 4)
        ] + [
            _row(row_id=10 + index, host="many.acme.example", path=f"/p{index}")
            for index in range(1, 4)
        ]

        full_hosts = _level(rows, node="in_scope")["children"]
        assert len(full_hosts) == 4
        host_children = _level(rows, node="in_scope", limit=1)["children"]
        assert host_children == full_hosts[:1]
        assert host_children[0]["label"] == "h1.acme.example"

        second_page = _level(rows, node="in_scope", limit=1, offset=1)
        assert second_page["children"] == full_hosts[1:2]
        assert second_page["total_children"] == 4

        endpoints_page = _level(
            rows, node="in_scope|many.acme.example", limit=1, offset=1
        )
        assert endpoints_page["total_endpoints"] == 3
        assert len(endpoints_page["endpoints"]) == 1

        past_end = _level(rows, node="in_scope|many.acme.example", offset=5)
        assert past_end["endpoints"] == []
        assert past_end["total_endpoints"] == 3


# ── Node ids ─────────────────────────────────────────────────────────────────


class TestNodeIds:
    def test_encode_and_parse_round_trip(self):
        cases = [
            ("in_scope", None, None, "in_scope"),
            ("in_scope", "app.acme.example", None, "in_scope|app.acme.example"),
            ("in_scope", "app.acme.example", "/api/v1", "in_scope|app.acme.example|/api/v1"),
            ("in_scope", "", "/api", "in_scope||/api"),
        ]
        for category, host, prefix, expected in cases:
            node_id = encode_node_id(category, host, prefix)
            assert node_id == expected
            ref = parse_node_id(node_id)
            assert (ref.category, ref.host, ref.path_prefix) == (
                category,
                host or "",
                prefix or "",
            )

    def test_components_with_pipes_braces_and_empty_host_round_trip(self):
        node_id = encode_node_id("in_scope", "a|b.acme.example")
        assert node_id == "in_scope|a%7Cb.acme.example"
        assert parse_node_id(node_id).host == "a|b.acme.example"

        param_id = encode_node_id("in_scope", "www.{param}.acme.example", "/api/{id}")
        assert parse_node_id(param_id).host == "www.{param}.acme.example"
        assert parse_node_id(param_id).path_prefix == "/api/{id}"

        empty_host = encode_node_id("in_scope", "")
        assert empty_host == "in_scope|"
        assert parse_node_id(empty_host).host == ""

    @pytest.mark.parametrize(
        "value",
        [
            "",
            "in_scope|app.acme.example|/api|extra",
            "banana",
            "in_scope|app.acme.example|api",
            "in_scope|app.acme.example|/",
            "in_scope|app.acme.example|/api/",
            "in_scope|app.acme.example|/api//x",
            "|app.acme.example",
            None,
            123,
        ],
    )
    def test_malformed_ids_raise_value_error_not_a_crash(self, value):
        # InvalidNodeId is the ValueError subclass the REST layer turns into
        # 400; the message is fixed text, never the input echoed back.
        with pytest.raises(InvalidNodeId) as excinfo:
            parse_node_id(value)  # type: ignore[arg-type]
        assert isinstance(excinfo.value, ValueError)
        assert str(excinfo.value) in {
            "node must be a tree node id",
            "node category is unknown",
            "node path prefix is invalid",
        }
        if isinstance(value, str) and value:
            assert value not in str(excinfo.value)

    @pytest.mark.parametrize(
        ("segment", "expected"),
        [
            ("12345", "{id}"),
            ("550e8400-e29b-41d4-a716-446655440000", "{id}"),
            ("550E8400-E29B-41D4-A716-446655440000", "{id}"),
            ("abcdefabcdef", "{id}"),
            ("crt_abcdef0123456789", "{id}"),
            ("crt_abcdef01234", "crt_abcdef01234"),
            ("users", "users"),
            ("{id}", "{id}"),
            ("", ""),
        ],
    )
    def test_canonical_segment(self, segment, expected):
        assert canonical_segment(segment) == expected

    def test_empty_tree_envelope(self):
        assert empty_tree_envelope() == {
            "has_run": False,
            "run_id": None,
            "category_counts": ZERO_COUNTS,
            "kind_counts": {"shadow": 0, "blocked": 0, "observed": 0},
            "node": None,
            "children": [],
            "total_children": 0,
            "endpoints": [],
            "total_endpoints": 0,
            "connections": {
                "source_assets": [],
                "entities": [],
                "shared_id_keys": [],
                "totals": {"source_assets": 0, "entities": 0, "shared_id_keys": 0},
            },
            "trail": [],
            "discarded_count": 0,
            "discarded_new_count": 0,
            # No run -> the tested trio is null (no data), never a false zero.
            "tested_count": None,
            "tested_since": None,
            "tested_truncated": None,
        }


# ── Compact endpoints ────────────────────────────────────────────────────────


class TestCompactEndpoints:
    def test_exact_endpoint_shape(self):
        rows = [
            _row(
                row_id=1,
                path="/api/v1/users",
                operation_key="listUsers",
                statuses=[200, 403],
                hit_count=4,
                source_asset="https://app.acme.example/main.js",
                can_target=False,
            )
        ]

        endpoints = _level(rows, node="in_scope|app.acme.example")["endpoints"]

        assert endpoints == [
            {
                "kind": "shadow",
                "risk": "medium",
                "category": "in_scope",
                "evidence": "confirmed",
                "in_js": True,
                "method": "GET",
                "host": "app.acme.example",
                "path_template": "/api/v1/users",
                "operation_key": "listUsers",
                "observed_statuses": [200, 403],
                "hit_count": 4,
                "can_target": False,
                "access_varies": False,
                "source_asset": "https://app.acme.example/main.js",
                "candidate_hosts": ["app.acme.example"],
                "discarded": False,
                "discard": None,
                "node": "in_scope|app.acme.example|/api/v1/users",
            }
        ]


# ── Connections ──────────────────────────────────────────────────────────────


class TestConnections:
    def test_root_and_category_nodes_have_no_connections(self):
        rows = [_row(row_id=1, source_asset="https://app.acme.example/main.js")]
        empty = {
            "source_assets": [],
            "entities": [],
            "shared_id_keys": [],
            "totals": {"source_assets": 0, "entities": 0, "shared_id_keys": 0},
        }
        assert _level(rows)["connections"] == empty
        assert _level(rows, node="in_scope")["connections"] == empty

    def test_source_assets_take_loaded_from_from_the_chunk_manifest(self):
        rows = [
            _row(row_id=1, source_asset="https://app.acme.example/main.js"),
            _row(row_id=2, path="/api/v1/orders", source_asset="https://app.acme.example/main.js"),
            _row(row_id=3, path="/api/v1/health", source_asset="https://app.acme.example/lazy.js"),
        ]
        chunks = [
            _chunk_record(1, "https://app.acme.example/lazy.js", "https://app.acme.example/main.js"),
            _chunk_record(2, "https://app.acme.example/main.js", None),
        ]

        connections = _level(
            rows, node="in_scope|app.acme.example|/api/v1", chunk_records=chunks
        )["connections"]

        assert connections["source_assets"] == [
            {
                "asset": "https://app.acme.example/main.js",
                "loaded_from": None,
                "endpoint_count": 2,
            },
            {
                "asset": "https://app.acme.example/lazy.js",
                "loaded_from": "https://app.acme.example/main.js",
                "endpoint_count": 1,
            },
        ]
        assert connections["totals"]["source_assets"] == 2

    def test_source_assets_are_capped_at_20_with_their_total(self):
        rows = [
            _row(row_id=index, path=f"/api/v1/r{index}", source_asset=f"https://cdn.acme.example/a{index}.js")
            for index in range(1, 26)
        ]

        connections = _level(rows, node="in_scope|app.acme.example|/api/v1")["connections"]

        assert len(connections["source_assets"]) == 20
        assert connections["totals"]["source_assets"] == 25

    def test_entities_include_ghosts_writing_or_reading_inside_the_node(self):
        rows = [_row(row_id=1, path="/api/v1/users/{id}")]
        ghosts = [
            # Write side inside, read outside.
            _ghost_record(
                1,
                field_key="approval_state",
                write_path_template="/api/v1/users/{id}",
                read_host="other.acme.example",
                read_path_template="/me",
            ),
            # Read side inside, write outside.
            _ghost_record(
                2,
                entity_family="org",
                field_key="plan_tier",
                direction="blind_write_field",
                write_method="POST",
                write_host="other.acme.example",
                write_path_template="/orgs/settings",
                read_path_template="/api/v1/users/{id}",
            ),
            # Both sides outside.
            _ghost_record(
                3,
                field_key="untouched",
                write_host="other.acme.example",
                write_path_template="/x",
                read_host="other.acme.example",
                read_path_template="/y",
            ),
        ]

        connections = _level(
            rows, node="in_scope|app.acme.example|/api/v1", ghost_records=ghosts
        )["connections"]

        assert connections["totals"]["entities"] == 2
        inside_trail = [
            "in_scope",
            "in_scope|app.acme.example",
            encode_node_id("in_scope", "app.acme.example", "/api/v1/users/{id}"),
        ]
        assert connections["entities"] == [
            {
                "entity_family": "org",
                "field_key": "plan_tier",
                "direction": "blind_write_field",
                "write": {
                    "method": "POST",
                    "host": "other.acme.example",
                    "path_template": "/orgs/settings",
                    # No row for the write side: not in the view.
                    "trail": None,
                },
                "read": {
                    "host": "app.acme.example",
                    "path_template": "/api/v1/users/{id}",
                    "trail": inside_trail,
                },
            },
            {
                "entity_family": "user",
                "field_key": "approval_state",
                "direction": "unsent_entity_field",
                "write": {
                    "method": "PUT",
                    "host": "app.acme.example",
                    "path_template": "/api/v1/users/{id}",
                    "trail": inside_trail,
                },
                "read": {
                    "host": "other.acme.example",
                    "path_template": "/me",
                    "trail": None,
                },
            },
        ]

    def test_entities_are_capped_at_20_with_their_total(self):
        rows = [_row(row_id=1, path="/api/v1/users")]
        ghosts = [
            _ghost_record(index, field_key=f"field_{index:02d}", write_path_template="/api/v1/users")
            for index in range(1, 26)
        ]

        connections = _level(
            rows, node="in_scope|app.acme.example|/api/v1", ghost_records=ghosts
        )["connections"]

        assert len(connections["entities"]) == 20
        assert connections["totals"]["entities"] == 25

    def test_shared_id_keys_by_name_inside_and_one_to_five_routes_outside(self):
        rows = [
            _row(
                row_id=1,
                path="/api/v1/users",
                body_keys=["user_id", "account_uuid", "id", "name", "single_run", "generic_key"],
                query_keys=["tenantId", "data.org_id"],
            ),
            # Second inside route carries the same key name (inside_count 2).
            _row(row_id=2, path="/api/v1/users/me", query_keys=["user_id"]),
            # Outside routes for user_id (2 of them) plus a bare ``id``.
            _row(
                row_id=3,
                host="other.acme.example",
                path="/v1/profile",
                query_keys=["user_id"],
                body_keys=["id"],
            ),
            _row(row_id=4, path="/admin/users", body_keys=["user_id", "id"]),
            # account_uuid: 1 outside route.
            _row(row_id=5, path="/ext/a", body_keys=["account_uuid"]),
            # generic_key: 6 outside routes (> 5 = generic, omitted).
            *[
                _row(row_id=10 + index, host=f"x{index}.acme.example", path="/g", body_keys=["generic_key"])
                for index in range(6)
            ],
        ]

        connections = _level(rows, node="in_scope|app.acme.example|/api/v1")["connections"]

        # ``id`` alone, ``name``, inside-only keys and ``generic_key`` (too
        # many outside routes) are not shared identifier keys. Each outside
        # route carries the trail of the deepest node holding it.
        assert connections["shared_id_keys"] == [
            {
                "key": "user_id",
                "inside_count": 2,
                "outside": [
                    {
                        "host": "app.acme.example",
                        "path_template": "/admin/users",
                        "trail": [
                            "in_scope",
                            "in_scope|app.acme.example",
                            "in_scope|app.acme.example|/admin/users",
                        ],
                    },
                    {
                        "host": "other.acme.example",
                        "path_template": "/v1/profile",
                        "trail": [
                            "in_scope",
                            "in_scope|other.acme.example",
                            "in_scope|other.acme.example|/v1/profile",
                        ],
                    },
                ],
            },
            {
                "key": "account_uuid",
                "inside_count": 1,
                "outside": [
                    {
                        "host": "app.acme.example",
                        "path_template": "/ext/a",
                        "trail": [
                            "in_scope",
                            "in_scope|app.acme.example",
                            "in_scope|app.acme.example|/ext/a",
                        ],
                    }
                ],
            },
        ]
        assert connections["totals"]["shared_id_keys"] == 2

    def test_shared_id_keys_allow_at_most_five_outside_routes(self):
        rows = [
            _row(row_id=1, path="/api/v1/users", body_keys=["five_id", "six_id"]),
            *[
                _row(
                    row_id=10 + index,
                    host=f"h{index}.acme.example",
                    path=f"/r{index}",
                    body_keys=["five_id"],
                )
                for index in range(5)
            ],
            *[
                _row(
                    row_id=30 + index,
                    host=f"g{index}.acme.example",
                    path=f"/s{index}",
                    body_keys=["six_id"],
                )
                for index in range(6)
            ],
        ]

        connections = _level(rows, node="in_scope|app.acme.example|/api/v1")["connections"]

        assert connections["shared_id_keys"] == [
            {
                "key": "five_id",
                "inside_count": 1,
                "outside": [
                    {
                        "host": f"h{index}.acme.example",
                        "path_template": f"/r{index}",
                        "trail": [
                            "in_scope",
                            f"in_scope|h{index}.acme.example",
                            encode_node_id("in_scope", f"h{index}.acme.example", f"/r{index}"),
                        ],
                    }
                    for index in range(5)
                ],
            }
        ]
        assert connections["totals"]["shared_id_keys"] == 1

    def test_shared_id_keys_cap_and_totals(self):
        keys = [f"field_{index:02d}_id" for index in range(1, 26)]
        rows = [
            _row(row_id=1, path="/api/v1/users", body_keys=keys),
            *[
                _row(row_id=100 + index, path=f"/outside/{index}", body_keys=[key])
                for index, key in enumerate(keys, start=1)
            ],
        ]

        connections = _level(rows, node="in_scope|app.acme.example|/api/v1")["connections"]

        assert len(connections["shared_id_keys"]) == 20
        assert connections["totals"]["shared_id_keys"] == 25
        assert [item["key"] for item in connections["shared_id_keys"]] == keys[:20]

    def test_shared_id_keys_never_carry_values(self):
        rows = [
            _row(
                row_id=1,
                path="/api/v1/users",
                body_keys=["user_id"],
                query_keys=["account_uuid"],
            ),
            _row(row_id=2, path="/v1/profile", body_keys=["user_id"]),
            _row(row_id=3, path="/v1/other", query_keys=["account_uuid"]),
        ]

        connections = _level(rows, node="in_scope|app.acme.example|/api/v1")["connections"]

        assert connections["shared_id_keys"] == [
            {
                "key": "account_uuid",
                "inside_count": 1,
                "outside": [
                    {
                        "host": "app.acme.example",
                        "path_template": "/v1/other",
                        # /v1 materializes (two rows under it), /v1/other is a
                        # single-row branch: the trail ends at its row-level node.
                        "trail": [
                            "in_scope",
                            "in_scope|app.acme.example",
                            "in_scope|app.acme.example|/v1",
                            "in_scope|app.acme.example|/v1/other",
                        ],
                    }
                ],
            },
            {
                "key": "user_id",
                "inside_count": 1,
                "outside": [
                    {
                        "host": "app.acme.example",
                        "path_template": "/v1/profile",
                        "trail": [
                            "in_scope",
                            "in_scope|app.acme.example",
                            "in_scope|app.acme.example|/v1",
                            "in_scope|app.acme.example|/v1/profile",
                        ],
                    }
                ],
            },
        ]
        assert json.loads(json.dumps(connections)) == connections

    @pytest.mark.parametrize(
        ("key", "expected"),
        [
            ("user_id", True),
            ("userId", True),
            ("USER_ID", True),
            ("data.user_id", True),
            ("account_uuid", True),
            ("uuid", True),
            ("id", False),
            ("user", False),
            ("identity", False),
            ("id_card", False),
            ("", False),
            (None, False),
        ],
    )
    def test_identifier_key_names(self, key, expected):
        assert is_identifier_key(key) is expected


# ── D17.1: depth cap of the branching segments ───────────────────────────────


def _deep_segments(count: int) -> list[str]:
    return [f"s{index}" for index in range(1, count + 1)]


def _deep_path(segments: list[str]) -> str:
    return "/" + "/".join(segments)


class TestDepthCap:
    def test_max_branch_segments_is_32(self):
        from pwnproxy.services.cartographer import tree as tree_module

        assert tree_module.MAX_BRANCH_SEGMENTS == 32

    def test_parse_node_id_accepts_32_segments_and_rejects_33(self):
        prefix32 = _deep_path(_deep_segments(32))
        prefix33 = _deep_path(_deep_segments(33))

        parsed = parse_node_id(f"in_scope|app.acme.example|{prefix32}")
        assert (parsed.level, parsed.path_prefix) == ("path", prefix32)

        with pytest.raises(InvalidNodeId) as excinfo:
            parse_node_id(f"in_scope|app.acme.example|{prefix33}")
        assert str(excinfo.value) == "node path prefix is invalid"
        with pytest.raises(InvalidNodeId):
            parse_node_id(encode_node_id("in_scope", "app.acme.example", prefix33))

    def test_two_rows_1200_segments_deep_cut_at_32_and_surface_there(self):
        shared = _deep_segments(1199)
        rows = [
            _row(row_id=1, path=_deep_path(shared + ["tail_a"])),
            _row(row_id=2, path=_deep_path(shared + ["tail_b"])),
        ]
        cap_prefix = _deep_path(shared[:32])

        host = _level(rows, node="in_scope|app.acme.example")

        assert host["node"]["endpoint_count"] == 2
        assert host["total_endpoints"] == 0
        assert [child["path_prefix"] for child in host["children"]] == [cap_prefix]
        child = host["children"][0]
        assert (child["level"], child["endpoint_count"], child["expandable"]) == (
            "path",
            2,
            False,
        )

        opened = _level(rows, node=child["id"])
        assert opened["node"]["path_prefix"] == cap_prefix
        assert opened["children"] == []
        assert opened["total_endpoints"] == 2
        assert [ep["path_template"] for ep in opened["endpoints"]] == [
            _deep_path(shared + ["tail_a"]),
            _deep_path(shared + ["tail_b"]),
        ]

    def test_single_row_1200_segments_deep_surfaces_at_the_host(self):
        path = _deep_path(_deep_segments(1200))
        rows = [_row(row_id=1, path=path)]

        host = _level(rows, node="in_scope|app.acme.example")

        assert host["children"] == []
        assert host["total_endpoints"] == 1
        assert [ep["path_template"] for ep in host["endpoints"]] == [path]

    def test_branch_beyond_the_cap_is_cut_at_the_32nd_segment(self):
        shared = _deep_segments(39)
        rows = [
            _row(row_id=1, path=_deep_path(shared + ["alpha"])),
            _row(row_id=2, path=_deep_path(shared + ["beta"])),
        ]

        host = _level(rows, node="in_scope|app.acme.example")

        assert [child["path_prefix"] for child in host["children"]] == [
            _deep_path(shared[:32])
        ]

    def test_rows_with_exactly_32_segments_land_in_the_level_32_node(self):
        prefix32 = _deep_path(_deep_segments(32))
        rows = [
            _row(row_id=1, method="GET", path=prefix32),
            _row(row_id=2, method="POST", path=prefix32),
        ]

        host = _level(rows, node="in_scope|app.acme.example")

        assert [child["path_prefix"] for child in host["children"]] == [prefix32]
        opened = _level(rows, node=host["children"][0]["id"])
        assert [(ep["method"], ep["path_template"]) for ep in opened["endpoints"]] == [
            ("GET", prefix32),
            ("POST", prefix32),
        ]

# ── Discard annotations (D19) ────────────────────────────────────────────────


def _discard(
    discard_id: int = 7,
    *,
    host: str = "app.acme.example",
    prefix: str = "",
    status: str = "active",
    reason: str = "static_content",
) -> DiscardSet:
    return DiscardSet(
        [
            LiveDiscard(
                id=discard_id,
                host=host,
                path_prefix=prefix,
                status=status,
                reason=reason,
                decided_run_id="run-1",
            )
        ]
    )


class TestDiscardAnnotations:
    def test_root_and_category_carry_no_discard_while_the_host_node_does(self):
        rows = [_row(row_id=1, path="/api/v1/users")]
        discards = _discard(prefix="")

        root = _level(rows, discards=discards)
        assert root["children"][0]["discard"] is None
        category = _level(rows, node="in_scope", discards=discards)
        assert category["node"]["discard"] is None
        host_child = category["children"][0]
        assert host_child["discard"] == {
            "id": 7,
            "status": "active",
            "reason": "static_content",
            "node": "in_scope|app.acme.example",
        }

    def test_a_deeper_discard_only_annotates_the_branch_it_covers(self):
        rows = [
            _row(row_id=1, path="/api/v1/me"),
            _row(row_id=2, path="/api/v1/secret"),
        ]
        discards = _discard(9, prefix="/api/v1/users")

        node = _node(rows, "in_scope|app.acme.example|/api/v1", discards=discards)
        assert node["discard"] is None
        level = _level(rows, node="in_scope|app.acme.example|/api/v1", discards=discards)
        assert [ep["discard"] for ep in level["endpoints"]] == [None, None]
        assert [ep["discarded"] for ep in level["endpoints"]] == [False, False]
        assert [ep["node"] for ep in level["endpoints"]] == [
            "in_scope|app.acme.example|/api/v1/me",
            "in_scope|app.acme.example|/api/v1/secret",
        ]

    def test_covering_discard_annotates_the_node_and_exposed_rows(self):
        rows = [
            _row(row_id=1, path="/api/v1/me"),
            _row(row_id=2, path="/api/v1/secret"),
        ]
        discards = _discard(9, prefix="/api/v1")
        annotation = {
            "id": 9,
            "status": "active",
            "reason": "static_content",
            "node": "in_scope|app.acme.example|/api/v1",
        }
        discarded_ids = frozenset({id(rows[0])})

        level = _level(
            rows,
            node="in_scope|app.acme.example|/api/v1",
            discards=discards,
            discarded_ids=discarded_ids,
        )

        assert level["node"]["discard"] == annotation
        assert [ep["discard"] for ep in level["endpoints"]] == [annotation, annotation]
        assert [ep["discarded"] for ep in level["endpoints"]] == [True, False]
        assert [ep["node"] for ep in level["endpoints"]] == [
            "in_scope|app.acme.example|/api/v1/me",
            "in_scope|app.acme.example|/api/v1/secret",
        ]

    def test_own_rows_and_pathless_rows_publish_no_row_node(self):
        rows = [
            _row(row_id=1, path="/"),
            _row(row_id=2, path="/api/v1/me"),
        ]
        level = _level(rows, node="in_scope|app.acme.example", discards=DiscardSet())
        by_path = {ep["path_template"]: ep for ep in level["endpoints"]}
        # The pathless row is an own row of the host node; both cases are null.
        assert by_path["/"]["node"] is None
        assert by_path["/api/v1/me"]["node"] == "in_scope|app.acme.example|/api/v1/me"
        assert by_path["/"]["discard"] is None
        assert by_path["/"]["discarded"] is False

    def test_empty_node_level_zeroes_lists_and_keeps_its_discard(self):
        discards = _discard(4, prefix="/api")
        level = empty_node_level(parse_node_id("in_scope|app.acme.example|/api"), discards=discards)
        assert level == {
            "node": {
                "id": "in_scope|app.acme.example|/api",
                "level": "path",
                "label": "/api",
                "llm_label": None,
                "category": "in_scope",
                "host": "app.acme.example",
                "path_prefix": "/api",
                "endpoint_count": 0,
                "tested_count": 0,
                "not_found_only_count": 0,
                "kind_counts": {"shadow": 0, "blocked": 0, "observed": 0},
                "risk_counts": {"high": 0, "medium": 0, "low": 0},
                "expandable": False,
                "discard": {
                    "id": 4,
                    "status": "active",
                    "reason": "static_content",
                    "node": "in_scope|app.acme.example|/api",
                },
            },
            "children": [],
            "total_children": 0,
            "endpoints": [],
            "total_endpoints": 0,
            "connections": {
                "source_assets": [],
                "entities": [],
                "shared_id_keys": [],
                "totals": {"source_assets": 0, "entities": 0, "shared_id_keys": 0},
            },
            "trail": [],
        }

    def test_empty_node_level_carries_the_trail_the_caller_computed(self):
        trail = ["in_scope", "in_scope|app.acme.example"]
        level = empty_node_level(
            parse_node_id("in_scope|app.acme.example"),
            trail=trail,
        )
        assert level["trail"] == trail
        # The trail is a copy: mutating the response cannot poison the caller.
        level["trail"].append("extra")
        assert trail == ["in_scope", "in_scope|app.acme.example"]


# ── Trails ─────────────────────────────────────────────────────────────────────


class TestTrails:
    """``trail``: the ordered node ids a level was opened through.

    The central property: opening the trail one id at a time from the root,
    every id appears in the ``children`` of the previous level (paginating
    when needed) and each opened level carries its own prefix as its trail —
    the trail IS the path ``children`` returns, compressed branches included.
    """

    @staticmethod
    def _scenario_rows() -> list[MergeRecord]:
        return [
            _row(row_id=1, path="/api/v1/users"),
            _row(row_id=2, path="/api/v1/users/123"),
            _row(row_id=3, path="/api/v1/orders"),
            _row(row_id=4, path="/api/v1/orders/456"),
            _row(row_id=5, path="/deep/x/y/leaf1"),
            _row(row_id=6, path="/deep/x/y/leaf2"),
        ]

    @staticmethod
    def _all_child_ids(rows, node: str | None, *, limit: int = 1) -> list[str]:
        """Collect every children page of one level (``limit`` forces pages)."""
        ids: list[str] = []
        offset = 0
        while True:
            level = _level(rows, node=node, limit=limit, offset=offset)
            ids.extend(child["id"] for child in level["children"])
            offset += len(level["children"])
            if not level["children"] or offset >= level["total_children"]:
                return ids

    def test_every_trail_id_is_a_child_of_the_level_before_it(self):
        rows = self._scenario_rows()
        targets = {
            # Group (category).
            "in_scope": ["in_scope"],
            # Host.
            "in_scope|app.acme.example": [
                "in_scope",
                "in_scope|app.acme.example",
            ],
            # Compressed branch: /api compresses into /api/v1 (single-child
            # chain), so the trail carries only the materialized id.
            "in_scope|app.acme.example|/api/v1": [
                "in_scope",
                "in_scope|app.acme.example",
                "in_scope|app.acme.example|/api/v1",
            ],
            # Deep compressed branch: /deep/x/y materializes in one node.
            "in_scope|app.acme.example|/deep/x/y": [
                "in_scope",
                "in_scope|app.acme.example",
                "in_scope|app.acme.example|/deep/x/y",
            ],
        }
        for node, trail in targets.items():
            for depth in range(len(trail)):
                parent = trail[depth - 1] if depth else None
                assert trail[depth] in self._all_child_ids(rows, parent)
                assert _level(rows, node=parent)["trail"] == trail[:depth]
            level = _level(rows, node=node)
            assert level["trail"] == trail
            assert level["node"]["id"] == node

    def test_root_trail_is_empty_and_category_trail_is_its_own_id(self):
        rows = self._scenario_rows()
        assert _level(rows)["trail"] == []
        category = _level(rows, node="in_scope")
        assert category["trail"] == ["in_scope"]

    def test_row_level_node_trail_ends_at_the_ancestors_endpoint_row(self):
        rows = self._scenario_rows()
        node = "in_scope|app.acme.example|/api/v1/users/%7Bid%7D"
        trail = [
            "in_scope",
            "in_scope|app.acme.example",
            "in_scope|app.acme.example|/api/v1",
            "in_scope|app.acme.example|/api/v1/users",
            node,
        ]
        level = _level(rows, node=node)
        assert level["trail"] == trail
        # The single-row branch never appears in children: the ancestor's
        # endpoints publish this very node id on the row.
        users = _level(rows, node="in_scope|app.acme.example|/api/v1/users")
        assert users["trail"] == trail[:4]
        assert users["children"] == []
        published = {ep["node"] for ep in users["endpoints"]}
        assert node in published

    def test_trail_reflects_only_the_rows_it_received(self):
        # A filtered request hands build_tree_level fewer rows: the walk runs
        # over exactly those (the kind/discarded filters drop rows upstream).
        rows = self._scenario_rows()
        shadow_only = [record for record in rows if record.row_id <= 4]
        trail = _level(shadow_only, node="in_scope|app.acme.example|/api/v1")[
            "trail"
        ]
        assert trail == [
            "in_scope",
            "in_scope|app.acme.example",
            "in_scope|app.acme.example|/api/v1",
        ]
        # With the deep rows gone the write side of a ghost is not in the
        # view any more: null, while the inside side still walks.
        connections = _level(
            shadow_only,
            node="in_scope|app.acme.example",
            ghost_records=[
                _ghost_record(
                    1,
                    field_key="state",
                    write_host="app.acme.example",
                    write_path_template="/deep/x/y/leaf1",
                    read_host="app.acme.example",
                    read_path_template="/api/v1/users",
                )
            ],
        )["connections"]
        entity = connections["entities"][0]
        assert entity["write"]["trail"] is None
        assert entity["read"]["trail"] == [
            "in_scope",
            "in_scope|app.acme.example",
            "in_scope|app.acme.example|/api/v1",
            "in_scope|app.acme.example|/api/v1/users",
        ]


class TestTrailConnections:
    """Connection trails: entities sides and shared outside routes."""

    def test_entity_trails_reach_another_host_and_the_open_node(self):
        rows = [
            _row(row_id=1, path="/api/v1/users"),
            _row(row_id=2, path="/api/v1/users/123"),
            # A second branch under /api/v1 keeps it a real node (otherwise
            # the single-child chains compress /api and /api/v1 away).
            _row(row_id=3, path="/api/v1/orders"),
            _row(row_id=4, path="/api/v1/orders/456"),
            _row(row_id=5, host="api.acme.example", path="/v2/profile"),
        ]
        ghosts = [
            _ghost_record(
                1,
                field_key="state",
                write_host="api.acme.example",
                write_path_template="/v2/profile",
                read_host="app.acme.example",
                read_path_template="/api/v1/users",
            ),
        ]

        connections = _level(
            rows,
            node="in_scope|app.acme.example|/api/v1/users",
            ghost_records=ghosts,
        )["connections"]

        assert connections["entities"] == [
            {
                "entity_family": "user",
                "field_key": "state",
                "direction": "unsent_entity_field",
                "write": {
                    "method": "PUT",
                    "host": "api.acme.example",
                    "path_template": "/v2/profile",
                    # Single row on the other host: row-level node.
                    "trail": [
                        "in_scope",
                        "in_scope|api.acme.example",
                        "in_scope|api.acme.example|/v2/profile",
                    ],
                },
                "read": {
                    "host": "app.acme.example",
                    "path_template": "/api/v1/users",
                    # The opened node itself (materialized above it).
                    "trail": [
                        "in_scope",
                        "in_scope|app.acme.example",
                        "in_scope|app.acme.example|/api/v1",
                        "in_scope|app.acme.example|/api/v1/users",
                    ],
                },
            }
        ]

    def test_pathless_route_sits_at_the_host_node(self):
        rows = [_row(row_id=1, path="/")]
        ghosts = [
            _ghost_record(
                1,
                field_key="state",
                write_host="app.acme.example",
                write_path_template="/",
                read_host="app.acme.example",
                read_path_template="/api/v1/users",
            ),
        ]
        # The write route "/" is an own row of the host node: its deepest node
        # IS the host. The read side has no row here: null.
        connections = _level(
            rows,
            node="in_scope|app.acme.example",
            ghost_records=ghosts,
        )["connections"]
        entity = connections["entities"][0]
        assert entity["write"]["trail"] == [
            "in_scope",
            "in_scope|app.acme.example",
        ]
        assert entity["read"]["trail"] is None


# ── Tested counts per node (unambiguous keys) ────────────────────────────────


class TestTestedCountKeys:
    """Every node asks ITS OWN unambiguous total of the request's tested
    rows: category nodes count their whole category; a host node counts its
    EXACT host — the ``(no host)`` node counts ONLY the rows whose host is
    empty, never every host of the category; path nodes count by prefix
    containment over the segments the tree already computed."""

    @staticmethod
    def _scenario() -> tuple[list[MergeRecord], list[MergeRecord]]:
        """One JS-only row WITHOUT host (untested) + five probed rows on
        two hosts under different first segments."""
        lonely = _row(row_id=1, host="", path="/bundle/app.js", kind="shadow")
        probed = [
            _row(row_id=2, host="api.test", path="/admin/users", statuses=[200]),
            _row(row_id=3, host="api.test", path="/admin/orders", statuses=[200]),
            _row(row_id=4, host="api.test", path="/public/health", statuses=[200]),
            _row(row_id=5, host="api.test", path="/public/version", statuses=[200]),
            _row(row_id=6, host="other.test", path="/anything", statuses=[200]),
        ]
        return [lonely, *probed], probed

    def test_empty_host_node_counts_only_its_own_rows(self):
        rows, probed = self._scenario()
        root = _level(rows, tested_records=probed)
        category = next(
            child for child in root["children"] if child["label"] == "in_scope"
        )
        # The category node counts its WHOLE category (every host included).
        assert category["tested_count"] == 5
        opened = _level(rows, node=category["id"], tested_records=probed)
        hosts = {child["label"]: child for child in opened["children"]}
        # Measured defect: the "(no host)" node used to publish the whole
        # category (endpoint_count 1, tested_count 5); it holds ONE row that
        # nothing probed and no other host's row may count in it.
        assert hosts["(no host)"]["endpoint_count"] == 1
        assert hosts["(no host)"]["tested_count"] == 0
        assert hosts["api.test"]["tested_count"] == 4
        assert hosts["other.test"]["tested_count"] == 1

    def test_path_nodes_count_by_prefix_containment(self):
        rows, probed = self._scenario()
        opened = _level(rows, node="in_scope|api.test", tested_records=probed)
        children = {child["label"]: child for child in opened["children"]}
        assert children["/admin"]["tested_count"] == 2
        assert children["/public"]["tested_count"] == 2
        admin_opened = _level(
            rows, node="in_scope|api.test|/admin", tested_records=probed
        )
        assert admin_opened["node"]["tested_count"] == 2
        # A deeper branch counts its own rows only; siblings never leak in.
        users = _level(
            rows, node="in_scope|api.test|/admin/users", tested_records=probed
        )
        assert users["node"]["tested_count"] == 1
        health = _level(
            rows, node="in_scope|api.test|/public/health", tested_records=probed
        )
        assert health["node"]["tested_count"] == 1

    def test_no_tested_records_leaves_every_counter_at_zero(self):
        rows, _ = self._scenario()
        opened = _level(rows, node="in_scope|api.test")
        assert opened["node"]["tested_count"] == 0
        for child in opened["children"]:
            assert child["tested_count"] == 0
