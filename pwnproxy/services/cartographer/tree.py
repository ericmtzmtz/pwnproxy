"""Read-side tree view of the cartographer endpoints (D17, J1).

Pure functions over the rows that :mod:`pwnproxy.services.cartographer.storage`
already merged, grouped and filtered (no SQL and no engine here):
``storage.get_tree`` reads the persisted rows and delegates the CPU work to
this module inside ``asyncio.to_thread``.

Contract (D17 of ``openspec/changes/cartographer-signal-map``):

- one level per call: root -> categories -> hosts -> path trie;
- under a host the trie splits by COMPLETE segments; a chain with a single
  child and no own rows is compressed into one node (``/api/v1``); a branch
  holding a single row is not a node — the row is exposed in the ancestor's
  ``endpoints``;
- node ids are stateless: percent-encoded components joined by ``|``
  (``in_scope|app.acme.example|/api/v1``), resolved by segment prefix so they
  stay valid when compression changes;
- only the first ``MAX_BRANCH_SEGMENTS`` (32) canonical segments branch: a
  deeper row is exposed in ``endpoints`` of the level-32 node and an id with
  more than 32 segments is malformed (path segments are controlled by the
  audited site, so depth is capped to keep the trie linear);
- children order: branches with a row whose ``evidence`` is not
  ``not_found`` first, then the best row per D12, then ``endpoint_count``
  descending, then ``label``; endpoints: ``not_found`` rows last, then D12;
- connections exist only with persisted evidence, only on ``host``/``path``
  nodes (``source_assets``, ghost-field ``entities``, ``shared_id_keys`` by
  key NAME — never values), each list capped at 20 with its total in
  ``connections.totals``;
- every node payload also carries ``llm_label``: the cached LLM name of the
  branch, looked up by exact ``(host, path_prefix)``, or ``None`` until a run
  labels it — additive, ``label`` is never replaced, and reads never make a
  live LLM call;
- the envelope carries ``trail``: the ordered node ids from the category down
  to the requested node (this one included, ``[]`` at the root) — exactly the
  ids ``children`` returns when the level is opened one step at a time with
  the same request filters, compressed branches included; every side of
  ``entities`` and every ``shared_id_keys`` outside route carries the trail of
  the deepest node holding that route in the filtered view, or ``null`` when
  the route is not in the view;
- ``full=true`` exposes the endpoint rows of the page complete (the ``/map``
  row shape plus the tree's own ``discard``/``node`` annotations) instead of
  the compact shape; the page snippet is resolved by the caller for the page
  only, never for the whole view.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from typing import Any, get_args
from urllib.parse import quote, unquote

from pwnproxy.services.cartographer.merge import MergeRecord
from pwnproxy.services.cartographer.merge_sections import endpoint_sort_key
from pwnproxy.services.cartographer.route_evidence import (
    evidence_from_statuses,
    in_js_from_data,
)
from pwnproxy.services.cartographer.schemas import EndpointCategory, EndpointKind

SortKey = tuple

#: The eight view categories (single vocabulary in ``schemas``).
_CATEGORIES: tuple[str, ...] = tuple(get_args(EndpointCategory))

#: The view kinds (single vocabulary in ``schemas``; a new kind adds itself).
_KINDS: tuple[str, ...] = tuple(get_args(EndpointKind))

#: Levels of a tree node.
LEVEL_CATEGORY = "category"
LEVEL_HOST = "host"
LEVEL_PATH = "path"

#: Canonical segments that can branch: deeper rows stop here (``endpoints`` of
#: the level-32 node) and a longer node id is rejected as malformed.
MAX_BRANCH_SEGMENTS = 32

#: Label of the host node that groups rows with an empty host.
EMPTY_HOST_LABEL = "(no host)"

#: Cap of every connection list (its pre-cap total travels in ``totals``).
MAX_CONNECTION_ITEMS = 20

#: ``shared_id_keys`` outside routes: more than this many = generic key.
MAX_OUTSIDE_ROUTES = 5

#: Canonical segment rules (branching only; rows keep their path_template).
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_PREFIXED_ID_RE = re.compile(r"^[a-z]{2,8}_[0-9a-f]{12,}$")
_LONG_HEX_RE = re.compile(r"^[0-9a-f]{12,}$", re.IGNORECASE)


class NodeNotFound(LookupError):
    """A well-formed node id that has no rows under the request filters."""


class InvalidNodeId(ValueError):
    """A client-supplied node id that is not a tree node id.

    A ``ValueError`` subclass so callers that only validate ids can tell a
    client error (``400``) from an internal one. Its messages are fixed text
    and never echo the input.
    """


@dataclass(frozen=True)
class NodeRef:
    """Parsed node id: level plus its components (``host``/``path_prefix``)."""

    level: str
    category: str
    host: str = ""
    path_prefix: str = ""


# ── Node ids ──────────────────────────────────────────────────────────────────


def encode_node_id(
    category: str,
    host: str | None = None,
    path_prefix: str | None = None,
) -> str:
    """Encode a node id: percent-encoded components joined by ``|``.

    ``/`` stays readable (``in_scope|app.acme.example|/api/v1``); ``|`` and
    ``%`` inside a component are encoded, so splitting on ``|`` is exact.
    """
    parts = [quote(category, safe="/")]
    if host is not None:
        parts.append(quote(host, safe="/"))
    if path_prefix is not None:
        parts.append(quote(path_prefix, safe="/"))
    return "|".join(parts)


def parse_node_id(node: str) -> NodeRef:
    """Parse a node id returned by this endpoint.

    Raises:
        InvalidNodeId: malformed id (empty, wrong number of components,
            unknown category, an invalid path prefix or a prefix deeper than
            :data:`MAX_BRANCH_SEGMENTS`). ``InvalidNodeId`` is a ``ValueError``
            subclass.
    """
    if not isinstance(node, str) or not node:
        raise InvalidNodeId("node must be a tree node id")
    parts = node.split("|")
    if len(parts) not in (1, 2, 3):
        raise InvalidNodeId("node must be a tree node id")
    category = unquote(parts[0])
    if category not in _CATEGORIES:
        raise InvalidNodeId("node category is unknown")
    if len(parts) == 1:
        return NodeRef(level=LEVEL_CATEGORY, category=category)
    host = unquote(parts[1])
    if len(parts) == 2:
        return NodeRef(level=LEVEL_HOST, category=category, host=host)
    prefix = unquote(parts[2])
    if (
        not prefix.startswith("/")
        or prefix == "/"
        or "//" in prefix
        or prefix.endswith("/")
        or len(path_segments(prefix)) > MAX_BRANCH_SEGMENTS
    ):
        raise InvalidNodeId("node path prefix is invalid")
    return NodeRef(level=LEVEL_PATH, category=category, host=host, path_prefix=prefix)


# ── Segments and row predicates ──────────────────────────────────────────────


def canonical_segment(segment: str) -> str:
    """Canonical segment used ONLY to branch (a row keeps its own path).

    Cheap character tests gate every regex: most segments are plain words
    like ``api`` or ``v1`` and never touch one.
    """
    if not segment:
        return segment
    if segment.isascii() and segment.isdigit():
        return "{id}"
    length = len(segment)
    if length == 36 and _UUID_RE.match(segment):
        return "{id}"
    if length >= 15 and "_" in segment and _PREFIXED_ID_RE.match(segment):
        return "{id}"
    if length >= 12 and _LONG_HEX_RE.match(segment):
        return "{id}"
    return segment


def path_segments(path_template: str) -> tuple[str, ...]:
    """Path split on ``/``, empty segments dropped (``""``/``"/"`` -> ``()``)."""
    return tuple(segment for segment in (path_template or "").split("/") if segment)


def canonical_segments(path_template: str) -> tuple[str, ...]:
    """Canonical segment tuple a path can branch on.

    Only the first :data:`MAX_BRANCH_SEGMENTS` segments are kept: rows deeper
    than the cap share the level-32 tuple and surface in that node's
    ``endpoints``, so the trie depth (and its memory) stays bounded no matter
    how deep a path the audited site sends.
    """
    segments = path_segments(path_template)
    return tuple(
        canonical_segment(segment)
        for segment in segments[:MAX_BRANCH_SEGMENTS]
    )


def prefix_from_segments(segments: Sequence[str]) -> str:
    """Displayed/encoded path prefix of a canonical segment tuple."""
    return "/" + "/".join(segments)


def _statuses(data: Mapping[str, Any]) -> list[int]:
    codes: list[int] = []
    for value in data.get("observed_statuses") or ():
        if isinstance(value, bool):
            continue
        try:
            codes.append(int(value))
        except (TypeError, ValueError):
            continue
    return codes


def is_not_found_only(data: Mapping[str, Any]) -> bool:
    """A row whose ``evidence`` is ``not_found`` (D20).

    The evidence comes from :func:`compact_evidence`: the value the view rule
    stored, or the single definition of
    :mod:`pwnproxy.services.cartographer.route_evidence`. The tree never looks
    at statuses on its own.
    """
    return compact_evidence(data) == "not_found"


def is_identifier_key(key: str) -> bool:
    """Whether a body/query key NAME looks like an identifier (never a value).

    The last dot-separated part must end in ``_id``, ``Id``, ``ID`` or
    ``uuid``; bare ``id`` does not qualify.
    """
    if not isinstance(key, str) or not key:
        return False
    leaf = key.rsplit(".", 1)[-1]
    return leaf.endswith(("_id", "Id", "ID", "uuid"))


def _category_of(data: Mapping[str, Any]) -> str:
    value = data.get("category")
    if isinstance(value, str) and value in _CATEGORIES:
        return value
    return "unknown"


def _host_of(data: Mapping[str, Any]) -> str:
    value = data.get("host")
    return value if isinstance(value, str) else ""


def filter_rows_for_node(
    records: Iterable[MergeRecord],
    node: NodeRef,
    segments_of: Mapping[int, tuple[str, ...]] | None = None,
) -> list[MergeRecord]:
    """Rows (already request-filtered) whose endpoint lives inside *node*.

    Category node: every row of that category. Host node: category + exact
    host. Path node: category + host + canonical segment prefix (whole
    segments, so ``/api`` never includes ``/apiary``). ``segments_of`` is an
    optional ``id(record) -> canonical segments`` cache for callers that
    already computed it.
    """
    prefix = canonical_segments(node.path_prefix) if node.level == LEVEL_PATH else ()
    output: list[MergeRecord] = []
    for record in records:
        data = record.data
        if _category_of(data) != node.category:
            continue
        if node.level != LEVEL_CATEGORY and _host_of(data) != node.host:
            continue
        if prefix:
            if segments_of is not None and id(record) in segments_of:
                segments = segments_of[id(record)]
            else:
                segments = canonical_segments(str(data.get("path_template") or ""))
            if segments[: len(prefix)] != prefix:
                continue
        output.append(record)
    return output


# ── Aggregates ────────────────────────────────────────────────────────────────


def _empty_aggregate() -> dict[str, Any]:
    return {
        "endpoint_count": 0,
        "not_found_only_count": 0,
        "kind_counts": {name: 0 for name in _KINDS},
        "risk_counts": {"high": 0, "medium": 0, "low": 0},
        "best_key": None,
        "has_non_404": False,
    }


def _category_totals(
    tested_records: Sequence[MergeRecord] | None,
) -> dict[str, int]:
    """Tested rows per CATEGORY (what the root level publishes).

    One cheap pass; path segments are NEVER touched — the root only counts
    categories.
    """
    counts: dict[str, int] = {}
    for record in tested_records or ():
        category = _category_of(record.data)
        counts[category] = counts.get(category, 0) + 1
    return counts


def _host_totals(
    tested_records: Sequence[MergeRecord] | None, category: str
) -> dict[str, int]:
    """Tested rows per EXACT host WITHIN one category (the category level).

    Only that category's rows are counted and no segments are touched: the
    empty host counts ONLY the rows whose host is empty (``host == ""`` at
    the category level means "any host", so the two keys never share a
    counter). The opened category node itself publishes the sum.
    """
    counts: dict[str, int] = {}
    for record in tested_records or ():
        data = record.data
        if _category_of(data) != category:
            continue
        host = _host_of(data)
        counts[host] = counts.get(host, 0) + 1
    return counts


def _prefix_totals(
    tested_records: Sequence[MergeRecord] | None,
    node: NodeRef,
    segments_of: Mapping[int, tuple[str, ...]] | None = None,
) -> dict[tuple[str, ...], int]:
    """Tested rows INSIDE the opened *node*, tallied by path prefix.

    ``filter_rows_for_node`` does the cut (category + exact host + canonical
    prefix; it distinguishes the empty host correctly), so only the rows the
    open branch can publish are ever counted — never every host of the
    session. A cheap category+host pre-filter runs FIRST, so segments are
    computed only for rows that can possibly be inside; *segments_of* (the
    request's own cache, when the caller has one) is reused for every record
    it already covers instead of recomputing. Each kept row posts its count
    at EVERY prefix depth, so the node's own count (depth = its prefix
    length) and every descendant are direct lookups. A pathless route posts
    at depth 0 only: it counts in its host, never inside a path branch.
    """
    if not tested_records:
        return {}
    if segments_of is not None and all(
        id(record) in segments_of for record in tested_records
    ):
        # The caller's cache already covers EVERY tested record: use it as-is
        # (one membership sweep, zero extra structures) and let the filter do
        # its own category + host + prefix cut.
        source: Mapping[int, tuple[str, ...]] = segments_of
        inside = filter_rows_for_node(tested_records, node, source)
    else:
        # Cheap category+host pre-filter FIRST: canonical segments are then
        # computed only for rows that can possibly be inside the node.
        category = node.category
        candidates = [
            record
            for record in tested_records
            if _category_of(record.data) == category
            and (node.level == LEVEL_CATEGORY or _host_of(record.data) == node.host)
        ]
        if not candidates:
            return {}
        computed: dict[int, tuple[str, ...]] = {}
        cache_get = segments_of.get if segments_of is not None else None
        canonical = canonical_segments
        for record in candidates:
            cached = cache_get(id(record)) if cache_get is not None else None
            computed[id(record)] = (
                cached
                if cached is not None
                else canonical(str(record.data.get("path_template") or ""))
            )
        source = computed
        inside = filter_rows_for_node(candidates, node, source)
    counts: dict[tuple[str, ...], int] = {}
    for record in inside:
        segments = source[id(record)]
        for depth in range(len(segments) + 1):
            key = segments[:depth]
            counts[key] = counts.get(key, 0) + 1
    return counts


def _aggregate(
    records: Iterable[MergeRecord], keys: Mapping[int, tuple]
) -> dict[str, Any]:
    agg = _empty_aggregate()
    for record in records:
        data = record.data
        agg["endpoint_count"] += 1
        if is_not_found_only(data):
            agg["not_found_only_count"] += 1
        else:
            agg["has_non_404"] = True
        kind = data.get("kind")
        if isinstance(kind, str) and kind in agg["kind_counts"]:
            agg["kind_counts"][kind] += 1
        risk = data.get("risk")
        if risk == "high":
            agg["risk_counts"]["high"] += 1
        elif risk == "medium":
            agg["risk_counts"]["medium"] += 1
        elif risk == "low":
            agg["risk_counts"]["low"] += 1
        key = keys[id(record)]
        if agg["best_key"] is None or key < agg["best_key"]:
            agg["best_key"] = key
    return agg


def _combine(target: dict[str, Any], other: dict[str, Any]) -> None:
    target["endpoint_count"] += other["endpoint_count"]
    target["not_found_only_count"] += other["not_found_only_count"]
    for name in _KINDS:
        target["kind_counts"][name] += other["kind_counts"][name]
    for name in ("high", "medium", "low"):
        target["risk_counts"][name] += other["risk_counts"][name]
    target["has_non_404"] = target["has_non_404"] or other["has_non_404"]
    other_best = other["best_key"]
    if other_best is not None and (
        target["best_key"] is None or other_best < target["best_key"]
    ):
        target["best_key"] = other_best


# ── Path trie ─────────────────────────────────────────────────────────────────


@dataclass
class _TrieNode:
    prefix: tuple[str, ...]
    own: list[MergeRecord] = field(default_factory=list)
    children: dict[str, _TrieNode] = field(default_factory=dict)
    stats: dict[str, Any] = field(default_factory=dict)

    def insert(self, segments: tuple[str, ...], record: MergeRecord) -> None:
        node = self
        for segment in segments:
            child = node.children.get(segment)
            if child is None:
                child = _TrieNode(prefix=(*node.prefix, segment))
                node.children[segment] = child
            node = child
        node.own.append(record)


def _compute_stats(node: _TrieNode, keys: Mapping[int, tuple]) -> dict[str, Any]:
    stats = _aggregate(node.own, keys)
    for child in node.children.values():
        _combine(stats, _compute_stats(child, keys))
    node.stats = stats
    return stats


def _single_record(node: _TrieNode) -> MergeRecord:
    """The only record under a branch whose ``endpoint_count`` is 1."""
    if node.own:
        return node.own[0]
    for child in node.children.values():
        return _single_record(child)
    raise LookupError("empty trie node")  # pragma: no cover - invariant


def _compressed_child(node: _TrieNode) -> _TrieNode:
    """Descend a chain with a single child and no own rows (D17 compression)."""
    current = node
    while not current.own and len(current.children) == 1:
        current = next(iter(current.children.values()))
    return current


def _has_materialized_children(node: _TrieNode) -> bool:
    """Whether *node* exposes children (branches with >1 row are nodes)."""
    return any(child.stats["endpoint_count"] > 1 for child in node.children.values())


# ── Trails ────────────────────────────────────────────────────────────────────


class _BranchNode:
    """Count-only mirror of a path trie, used ONLY by the trail walks.

    ``own`` counts the rows exactly at this prefix and ``count`` the rows at
    or below it; ``children`` is keyed by the next canonical segment. The
    materialization rules the trail walk applies to it are the SAME ones
    ``_trie_level`` applies to the ``_TrieNode`` behind ``children`` (a child
    with a single row is a row of its ancestor, never a node; a chain with a
    single child and no own rows compresses into one node) over the same
    request-filtered rows; the property test that walks a ``trail`` through
    the real ``children`` of every level keeps the two constructions from
    drifting apart.
    """

    __slots__ = ("own", "count", "children")

    def __init__(self) -> None:
        self.own = 0
        self.count = 0
        self.children: dict[str, _BranchNode] = {}


class _TrailIndex:
    """Trail computation over the request-filtered rows of ONE request.

    Lazy: the root/category/host trails need no data (they are the node's own
    ids); the first path trail or connection trail runs ONE pass over the rows
    (a ``(category, host) -> rows`` partition plus a route index keyed by
    ``(host, canonical segments)``) and builds one count trie per
    ``(category, host)`` a trail touches, memoized for the request. Nothing
    is shared between requests and no cached view row is ever mutated.
    """

    __slots__ = ("_rows", "_segments_of", "_partition", "_routes", "_tries")

    def __init__(
        self,
        rows: Sequence[MergeRecord],
        segments_of: Mapping[int, tuple[str, ...]],
    ) -> None:
        self._rows = rows
        self._segments_of = segments_of
        self._partition: dict[
            tuple[str, str], list[tuple[MergeRecord, tuple[str, ...]]]
        ] | None = None
        self._routes: dict[tuple[str, tuple[str, ...]], str] | None = None
        self._tries: dict[tuple[str, str], _BranchNode] = {}

    # -- public ---------------------------------------------------------------

    def trail_for_node(self, node: NodeRef) -> list[str]:
        """Node ids from the category down to *node*, this one included.

        The ids are exactly what ``children`` returns when the tree is opened
        one level at a time with the request filters: intermediate branches
        come out compressed (one id per materialized node), and a node whose
        branch holds a single row ends the trail as the row-level node the
        ancestor's ``endpoints`` publish.
        """
        category_id = encode_node_id(node.category)
        if node.level == LEVEL_CATEGORY:
            return [category_id]
        host_id = encode_node_id(node.category, node.host)
        if node.level == LEVEL_HOST:
            return [category_id, host_id]
        segments = canonical_segments(node.path_prefix)
        node_id = encode_node_id(
            node.category, node.host, prefix_from_segments(segments)
        )
        chain = self._materialized_chain(node.category, node.host, segments)
        if not chain or chain[-1] != node_id:
            chain.append(node_id)
        return [category_id, host_id, *chain]

    def trail_for_route(self, host: str, path_template: str) -> list[str] | None:
        """Trail of the deepest node holding this route, or ``None``.

        The route is in the view when a request-filtered row sits at its own
        canonical position (a hidden category, a discarded row or a row the
        ``kind``/``risk``/``host`` filter dropped is NOT in the view:
        ``None``). The trail ends at the node of the route's exact position —
        the deepest node that contains it — through the same walk the
        envelope trail uses; a pathless route sits at the host node itself.
        """
        segments = canonical_segments(path_template)
        category = self._routes_index().get((host, segments))
        if category is None:
            return None
        if not segments:
            return [encode_node_id(category), encode_node_id(category, host)]
        return self.trail_for_node(
            NodeRef(
                level=LEVEL_PATH,
                category=category,
                host=host,
                path_prefix=path_template,
            )
        )

    # -- lazy construction ------------------------------------------------------

    def _ensure_indexes(self, *, want_routes: bool) -> None:
        """One pass over the rows fills the ``(category, host)`` partition
        and — when *want_routes* — the ``(host, segments)`` route index.

        The two live apart so a read that only walks the envelope trail never
        pays for the route index; when both are needed (connection trails) a
        single pass fills both. Each structure is filled at most once.
        """
        fill_partition = self._partition is None
        need_routes = want_routes and self._routes is None
        if not fill_partition and not need_routes:
            return
        partition = self._partition if self._partition is not None else {}
        routes = self._routes if self._routes is not None else None
        if need_routes:
            routes = {}
        segments_of_get = self._segments_of.get
        canonical = canonical_segments
        categories = _CATEGORIES
        for record in self._rows:
            data = record.data
            category = data.get("category")
            if not isinstance(category, str) or category not in categories:
                category = "unknown"
            host = data.get("host")
            if not isinstance(host, str):
                host = ""
            segments = segments_of_get(id(record))
            if segments is None:
                segments = canonical(str(data.get("path_template") or ""))
            if fill_partition:
                key = (category, host)
                bucket = partition.get(key)
                if bucket is None:
                    bucket = partition[key] = []
                bucket.append((record, segments))
            if routes is not None:
                # First row in view order wins the category of a route shared
                # by several categories (deterministic: D12 view order).
                routes.setdefault((host, segments), category)
        self._partition = partition
        if routes is not None:
            self._routes = routes

    def _ensure_partition(self) -> Mapping[tuple[str, str], list[tuple[MergeRecord, tuple[str, ...]]]]:
        """The ``(category, host)`` partition, built on first use."""
        self._ensure_indexes(want_routes=False)
        assert self._partition is not None
        return self._partition

    def _ensure_routes(self) -> Mapping[tuple[str, tuple[str, ...]], str]:
        """Route index ``(host, canonical segments)`` -> category (first wins)."""
        self._ensure_indexes(want_routes=True)
        assert self._routes is not None
        return self._routes

    def _routes_index(self) -> Mapping[tuple[str, tuple[str, ...]], str]:
        return self._ensure_routes()

    def _branch_trie(self, category: str, host: str) -> _BranchNode:
        key = (category, host)
        trie = self._tries.get(key)
        if trie is None:
            partition = self._ensure_partition()
            trie = _BranchNode()
            entries = partition.get(key, ())
            for _record, segments in entries:
                cursor = trie
                for segment in segments:
                    children = cursor.children
                    child = children.get(segment)
                    if child is None:
                        child = _BranchNode()
                        children[segment] = child
                    child.count += 1
                    cursor = child
                cursor.own += 1
            self._tries[key] = trie
        return trie

    def _materialized_chain(
        self, category: str, host: str, segments: tuple[str, ...]
    ) -> list[str]:
        """Materialized node ids strictly between the host node and *segments*.

        Mirrors ``_trie_level``/``_compressed_child``: a level's children are
        the first-segment branches with more than one row, compressed through
        chains with a single child and no own rows. The walk stops where the
        region holds a single row (the node is then a row-level node) or where
        compression would dive deeper than the node (the node ends the trail).
        """
        cursor = self._branch_trie(category, host)
        ids: list[str] = []
        position = 0
        while position < len(segments):
            child = cursor.children.get(segments[position])
            if child is None or child.count == 1:
                break
            depth = position + 1
            while child.own == 0 and len(child.children) == 1:
                child = next(iter(child.children.values()))
                depth += 1
            if depth > len(segments):
                break
            ids.append(
                encode_node_id(category, host, prefix_from_segments(segments[:depth]))
            )
            cursor = child
            position = depth
        return ids


def node_trail(
    rows: Sequence[MergeRecord],
    segments_of: Mapping[int, tuple[str, ...]],
    node: NodeRef,
) -> list[str]:
    """Trail of *node* over request-filtered rows (for nodes without rows here).

    Same construction as the envelope ``trail`` of a ``node=`` read; exposed
    for callers that answer a node which exists but holds no rows in this
    placement (D19: a node covered by discards still has its chain to open).
    """
    return _TrailIndex(rows, segments_of).trail_for_node(node)


def _child_sort_key(entry: tuple[dict[str, Any], dict[str, Any], str]) -> tuple:
    payload, stats, label = entry
    return (
        0 if stats["has_non_404"] else 1,
        stats["best_key"],
        -stats["endpoint_count"],
        label,
    )


def _llm_label_for(
    node_labels: Mapping[str, Mapping[str, str]] | None, host: str, path_prefix: str
) -> str | None:
    """Cached LLM label of one branch, or ``None`` when none exists yet.

    Exact-key lookup — ``(host, path_prefix)`` with the byte-for-byte prefix
    the tree publishes — over the per-host cache the caller read ONCE for the
    whole request. Reads never make a live LLM call; until a run labels the
    branch this is simply ``None`` and the payload paints unchanged.
    """
    if not node_labels:
        return None
    return node_labels.get(host, {}).get(path_prefix) or None


def _node_payload(
    *,
    node_id: str,
    level: str,
    label: str,
    category: str,
    host: str,
    path_prefix: str,
    stats: dict[str, Any],
    tested_count: int,
    expandable: bool,
    discard: dict[str, Any] | None = None,
    llm_label: str | None = None,
) -> dict[str, Any]:
    return {
        "id": node_id,
        "level": level,
        "label": label,
        # Additive LLM name of the branch, next to the syntactic ``label``
        # (which is never replaced). ``None`` until a run labels it.
        "llm_label": llm_label,
        "category": category,
        "host": host,
        "path_prefix": path_prefix,
        "endpoint_count": stats["endpoint_count"],
        "tested_count": tested_count,
        "not_found_only_count": stats["not_found_only_count"],
        "kind_counts": dict(stats["kind_counts"]),
        "risk_counts": dict(stats["risk_counts"]),
        "expandable": expandable,
        "discard": discard,
    }


def _paginate(items: Sequence[Any], limit: int, offset: int) -> list[Any]:
    return list(items[offset : offset + limit])


def _endpoint_sort_key(
    record: MergeRecord, keys: Mapping[int, tuple]
) -> tuple:
    return (1 if is_not_found_only(record.data) else 0, keys[id(record)])


def compact_evidence(data: Mapping[str, Any]) -> str:
    """``evidence`` of a row: the value the view rule stored, or the single definition."""
    evidence = data.get("evidence")
    if isinstance(evidence, str) and evidence:
        return evidence
    return evidence_from_statuses(data.get("observed_statuses") or ())


def compact_in_js(data: Mapping[str, Any]) -> bool:
    """``in_js`` of a row: the value the view rule stored, or the single definition."""
    value = data.get("in_js")
    if isinstance(value, bool):
        return value
    return in_js_from_data(data)


def _compact_endpoint(
    data: Mapping[str, Any],
    *,
    discarded: bool = False,
    discard: dict[str, Any] | None = None,
    node: str | None = None,
) -> dict[str, Any]:
    candidates = data.get("candidate_hosts")
    return {
        "kind": data.get("kind") or "",
        "risk": data.get("risk") or "",
        "category": _category_of(data),
        "evidence": compact_evidence(data),
        "in_js": compact_in_js(data),
        # D20 published flag: the view build stores it on every row (both
        # paths); an ``observed`` route that sometimes answers 401/403 and
        # sometimes succeeds.
        "access_varies": bool(data.get("access_varies")),
        "method": data.get("method") or "",
        "host": _host_of(data),
        "path_template": data.get("path_template") or "",
        "operation_key": data.get("operation_key") or "",
        "observed_statuses": _statuses(data),
        "hit_count": data.get("hit_count") if isinstance(data.get("hit_count"), int) else 0,
        "can_target": bool(data.get("can_target")),
        "source_asset": data.get("source_asset") or "",
        "candidate_hosts": list(candidates) if isinstance(candidates, list) else [],
        "discarded": discarded,
        "discard": discard,
        "node": node,
    }


def _full_endpoint(
    data: Mapping[str, Any],
    *,
    discarded: bool,
    discard: dict[str, Any] | None,
    node: str | None,
) -> dict[str, Any]:
    """Full endpoint row (``full=true``): the ``/map`` row plus the tree fields.

    Same shape as the endpoint rows of ``/map`` (every view field, ``bundle_offset``
    dropped, ``discarded`` appended; the caller fills ``slice_snippet`` with the
    page's resolved snippet) plus the tree's own ``discard`` and ``node``
    annotations. The copy is caller-owned (list fields copied): a cached view
    row is never mutated.
    """
    row = {
        name: list(value) if isinstance(value, list) else value
        for name, value in data.items()
    }
    row.pop("bundle_offset", None)
    row["discarded"] = discarded
    row["discard"] = discard
    row["node"] = node
    return row


def _row_node_id(
    data: Mapping[str, Any],
    segments: tuple[str, ...],
    node_prefix: tuple[str, ...],
) -> str | None:
    """Node id that a single-row branch publishes (D19).

    ``None`` for rows without path segments (their branch would be the whole
    host) and for the rows owned by the opened node (the node itself is the
    discard target there).
    """
    if not segments or segments == node_prefix:
        return None
    return encode_node_id(
        _category_of(data), _host_of(data), prefix_from_segments(segments)
    )


# ── Connections ───────────────────────────────────────────────────────────────


def _empty_connections() -> dict[str, Any]:
    return {
        "source_assets": [],
        "entities": [],
        "shared_id_keys": [],
        "totals": {"source_assets": 0, "entities": 0, "shared_id_keys": 0},
    }


def chunk_loaded_from_map(
    chunk_dicts: Iterable[Mapping[str, Any]],
) -> dict[str, str | None]:
    """``chunk_url`` -> ``from_asset`` of merged chunk entries (first wins).

    Built once per cached view (D17.5) so opening a node never reads the chunk
    table again.
    """
    loaded_from: dict[str, str | None] = {}
    for chunk in chunk_dicts:
        url = chunk.get("chunk_url")
        if not isinstance(url, str) or not url or url in loaded_from:
            continue
        parent = chunk.get("from_asset")
        loaded_from[url] = parent if isinstance(parent, str) and parent else None
    return loaded_from


def _build_connections(
    *,
    node: NodeRef,
    subtree_rows: Sequence[MergeRecord],
    all_rows: Sequence[MergeRecord],
    ghost_fields: Sequence[Mapping[str, Any]],
    chunk_loaded_from: Mapping[str, str | None],
    trail_index: _TrailIndex,
) -> dict[str, Any]:
    connections = _empty_connections()

    # -- source_assets: which UTF-8 JS assets expose endpoints of the node,
    #    and (when the chunk manifest recorded it) which asset loaded them.
    asset_counts: dict[str, int] = {}
    for record in subtree_rows:
        asset = record.data.get("source_asset")
        if isinstance(asset, str) and asset:
            asset_counts[asset] = asset_counts.get(asset, 0) + 1
    loaded_from = chunk_loaded_from
    ordered_assets = sorted(asset_counts.items(), key=lambda item: (-item[1], item[0]))
    connections["source_assets"] = [
        {
            "asset": asset,
            "loaded_from": loaded_from.get(asset),
            "endpoint_count": count,
        }
        for asset, count in ordered_assets[:MAX_CONNECTION_ITEMS]
    ]
    connections["totals"]["source_assets"] = len(ordered_assets)

    # -- entities: ghost fields whose write or read side falls in the node.
    prefix = canonical_segments(node.path_prefix) if node.level == LEVEL_PATH else ()

    def falls_in(host: str, path: str) -> bool:
        if host != node.host:
            return False
        if node.level == LEVEL_HOST:
            return True
        segments = canonical_segments(path)
        return segments[: len(prefix)] == prefix

    entities: list[dict[str, Any]] = []
    for ghost in ghost_fields:
        write_host = str(ghost.get("write_host") or "")
        read_host = str(ghost.get("read_host") or "")
        write_path = str(ghost.get("write_path_template") or "")
        read_path = str(ghost.get("read_path_template") or "")
        if not (falls_in(write_host, write_path) or falls_in(read_host, read_path)):
            continue
        entities.append(
            {
                "entity_family": str(ghost.get("entity_family") or ""),
                "field_key": str(ghost.get("field_key") or ""),
                "direction": str(ghost.get("direction") or ""),
                "write": {
                    "method": str(ghost.get("write_method") or ""),
                    "host": write_host,
                    "path_template": write_path,
                    "trail": trail_index.trail_for_route(write_host, write_path),
                },
                "read": {
                    "host": read_host,
                    "path_template": read_path,
                    "trail": trail_index.trail_for_route(read_host, read_path),
                },
            }
        )
    entities.sort(
        key=lambda item: (
            item["entity_family"],
            item["field_key"],
            item["direction"],
            item["write"]["host"],
            item["write"]["path_template"],
            item["read"]["host"],
            item["read"]["path_template"],
        )
    )
    connections["totals"]["entities"] = len(entities)
    connections["entities"] = entities[:MAX_CONNECTION_ITEMS]

    # -- shared_id_keys: identifier key NAMES (never values) present inside
    #    the node and in 1..5 routes outside it.
    inside_ids = {id(record) for record in subtree_rows}
    inside_routes: dict[str, set[tuple[str, str]]] = defaultdict(set)
    outside_routes: dict[str, set[tuple[str, str]]] = defaultdict(set)
    for record in all_rows:
        data = record.data
        names: set[str] = set()
        for field_name in ("body_keys", "query_keys"):
            values = data.get(field_name)
            if isinstance(values, (list, tuple)):
                for name in values:
                    if isinstance(name, str) and is_identifier_key(name):
                        names.add(name)
        if not names:
            continue
        route = (_host_of(data), str(data.get("path_template") or ""))
        bucket = inside_routes if id(record) in inside_ids else outside_routes
        for name in names:
            bucket[name].add(route)
    shared: list[dict[str, Any]] = []
    for name, routes_inside in inside_routes.items():
        outside = outside_routes.get(name, set()) - routes_inside
        if not outside or len(outside) > MAX_OUTSIDE_ROUTES:
            continue
        shared.append(
            {
                "key": name,
                "inside_count": len(routes_inside),
                "outside": [
                    {
                        "host": host,
                        "path_template": path,
                        "trail": trail_index.trail_for_route(host, path),
                    }
                    for host, path in sorted(outside)
                ],
            }
        )
    shared.sort(key=lambda item: (-item["inside_count"], item["key"]))
    connections["totals"]["shared_id_keys"] = len(shared)
    connections["shared_id_keys"] = shared[:MAX_CONNECTION_ITEMS]
    return connections


# ── Level builders ────────────────────────────────────────────────────────────


def _host_has_path_children(
    records: Sequence[MergeRecord], segments_by_id: Mapping[int, tuple[str, ...]]
) -> bool:
    """Whether a host's path trie materializes at least one child node.

    A child node of the host trie is a first-segment branch with more than
    one row (single-row branches surface as rows), so counting first
    segments is enough — no trie is built to answer this.
    """
    counts: dict[str, int] = {}
    for record in records:
        segments = segments_by_id.get(id(record))
        if segments is None:
            segments = canonical_segments(str(record.data.get("path_template") or ""))
        if not segments:
            continue
        first = segments[0]
        counts[first] = counts.get(first, 0) + 1
        if counts[first] > 1:
            return True
    return False


def _category_children(
    records: Sequence[MergeRecord],
    keys: Mapping[int, tuple],
    segments_by_id: Mapping[int, tuple[str, ...]],
    discards: Any = None,
    *,
    host_counts: Mapping[str, int],
    node_labels: Mapping[str, Mapping[str, str]] | None = None,
) -> list[tuple[dict[str, Any], dict[str, Any], str]]:
    by_host: dict[str, list[MergeRecord]] = defaultdict(list)
    for record in records:
        by_host[_host_of(record.data)].append(record)
    entries: list[tuple[dict[str, Any], dict[str, Any], str]] = []
    for host, host_rows in by_host.items():
        stats = _aggregate(host_rows, keys)
        label = host or EMPTY_HOST_LABEL
        category = _category_of(host_rows[0].data)
        payload = _node_payload(
            node_id=encode_node_id(category, host),
            level=LEVEL_HOST,
            label=label,
            category=category,
            host=host,
            path_prefix="",
            stats=stats,
            tested_count=host_counts.get(host, 0),
            expandable=_host_has_path_children(host_rows, segments_by_id),
            discard=discards.discard_at(host, (), category) if discards is not None else None,
            llm_label=_llm_label_for(node_labels, host, ""),
        )
        entries.append((payload, stats, label))
    return entries


def _root_level(
    rows: Sequence[MergeRecord],
    keys: Mapping[int, tuple],
    *,
    limit: int,
    offset: int,
    category_counts: Mapping[str, int],
) -> dict[str, Any]:
    by_category: dict[str, list[MergeRecord]] = defaultdict(list)
    for record in rows:
        by_category[_category_of(record.data)].append(record)
    entries: list[tuple[dict[str, Any], dict[str, Any], str]] = []
    for category, category_rows in by_category.items():
        stats = _aggregate(category_rows, keys)
        payload = _node_payload(
            node_id=encode_node_id(category),
            level=LEVEL_CATEGORY,
            label=category,
            category=category,
            host="",
            path_prefix="",
            stats=stats,
            tested_count=category_counts.get(category, 0),
            expandable=bool(category_rows),
        )
        entries.append((payload, stats, category))
    entries.sort(key=_child_sort_key)
    children = _paginate(entries, limit, offset)
    return {
        "node": None,
        "children": [entry[0] for entry in children],
        "total_children": len(entries),
        "endpoints": [],
        "total_endpoints": 0,
        "connections": _empty_connections(),
    }


def _category_level(
    node: NodeRef,
    rows: Sequence[MergeRecord],
    keys: Mapping[int, tuple],
    segments_of: Mapping[int, tuple[str, ...]],
    *,
    limit: int,
    offset: int,
    discards: Any = None,
    host_counts: Mapping[str, int],
    node_labels: Mapping[str, Mapping[str, str]] | None = None,
) -> dict[str, Any]:
    stats = _aggregate(rows, keys)
    entries = _category_children(
        rows, keys, segments_of, discards, host_counts=host_counts, node_labels=node_labels
    )
    entries.sort(key=_child_sort_key)
    children = _paginate(entries, limit, offset)
    payload = _node_payload(
        node_id=encode_node_id(node.category),
        level=LEVEL_CATEGORY,
        label=node.category,
        category=node.category,
        host="",
        path_prefix="",
        stats=stats,
        tested_count=sum(host_counts.values()),
        expandable=bool(entries),
    )
    return {
        "node": payload,
        "children": [entry[0] for entry in children],
        "total_children": len(entries),
        "endpoints": [],
        "total_endpoints": 0,
        "connections": _empty_connections(),
    }


def _trie_level(
    *,
    node_payload: dict[str, Any],
    own_rows: Sequence[MergeRecord],
    trie_root: _TrieNode,
    prefix_counts: Mapping[tuple[str, ...], int],
    discards: Any = None,
    node_labels: Mapping[str, Mapping[str, str]] | None = None,
) -> tuple[list[tuple[dict[str, Any], dict[str, Any], str]], list[MergeRecord]]:
    """Materialize the children of a host/path node from its path trie.

    ``trie_root`` holds the rows below the node (its children map is the
    branching frontier; ``trie_root.stats`` must already be computed).
    Returns the sorted child entries and the rows exposed in this node's
    ``endpoints`` (own rows plus rows of pruned single-row branches).
    """
    entries: list[tuple[dict[str, Any], dict[str, Any], str]] = []
    exposed: list[MergeRecord] = list(own_rows)
    category = node_payload["category"]
    host = node_payload["host"]
    for child in trie_root.children.values():
        if child.stats["endpoint_count"] == 1:
            exposed.append(_single_record(child))
            continue
        target = _compressed_child(child)
        prefix = prefix_from_segments(target.prefix)
        payload = _node_payload(
            node_id=encode_node_id(category, host, prefix),
            level=LEVEL_PATH,
            label=prefix,
            category=category,
            host=host,
            path_prefix=prefix,
            stats=target.stats,
            tested_count=prefix_counts.get(target.prefix, 0),
            expandable=_has_materialized_children(target),
            discard=(
                discards.discard_at(host, target.prefix, category)
                if discards is not None
                else None
            ),
            llm_label=_llm_label_for(node_labels, host, prefix),
        )
        entries.append((payload, target.stats, prefix))
    entries.sort(key=_child_sort_key)
    return entries, exposed


def _host_or_path_level(
    *,
    node: NodeRef,
    rows: Sequence[MergeRecord],
    keys: Mapping[int, tuple],
    segments_of: Mapping[int, tuple[str, ...]],
    all_rows: Sequence[MergeRecord],
    ghost_fields: Sequence[Mapping[str, Any]],
    chunk_loaded_from: Mapping[str, str | None],
    limit: int,
    offset: int,
    discards: Any = None,
    discarded_ids: AbstractSet[int] = frozenset(),
    trail_index: _TrailIndex | None = None,
    full: bool = False,
    prefix_counts: Mapping[tuple[str, ...], int],
    node_labels: Mapping[str, Mapping[str, str]] | None = None,
) -> dict[str, Any]:
    if node.level == LEVEL_HOST:
        prefix_segments: tuple[str, ...] = ()
        canonical_prefix = ""
    else:
        prefix_segments = canonical_segments(node.path_prefix)
        canonical_prefix = prefix_from_segments(prefix_segments)

    own_rows: list[MergeRecord] = []
    trie_root = _TrieNode(prefix=prefix_segments)
    for record in rows:
        segments = segments_of.get(id(record))
        if segments is None:
            segments = canonical_segments(str(record.data.get("path_template") or ""))
        if segments == prefix_segments:
            own_rows.append(record)
        elif len(segments) > len(prefix_segments):
            trie_root.insert(segments[len(prefix_segments) :], record)
    trie_root.stats = _aggregate(rows, keys)
    # The trie's own children carry their own stats (needed for pruning and
    # compression); the root itself already has the aggregate of all rows.
    for child in trie_root.children.values():
        _compute_stats(child, keys)

    stats = trie_root.stats
    if node.level == LEVEL_HOST:
        node_id = encode_node_id(node.category, node.host)
        label = node.host or EMPTY_HOST_LABEL
    else:
        node_id = encode_node_id(node.category, node.host, canonical_prefix)
        label = canonical_prefix
    # The tested rows INSIDE this node were pre-tallied by prefix depth; the
    # node's own count is its prefix key (the host level uses the empty one).
    node_count = prefix_counts.get(prefix_segments, 0)
    payload = _node_payload(
        node_id=node_id,
        level=node.level,
        label=label,
        category=node.category,
        host=node.host,
        path_prefix=canonical_prefix,
        stats=stats,
        tested_count=node_count,
        expandable=_has_materialized_children(trie_root),
        discard=(
            discards.discard_at(node.host, prefix_segments, node.category)
            if discards is not None
            else None
        ),
        llm_label=_llm_label_for(node_labels, node.host, canonical_prefix),
    )
    entries, exposed = _trie_level(
        node_payload=payload,
        own_rows=own_rows,
        trie_root=trie_root,
        prefix_counts=prefix_counts,
        discards=discards,
        node_labels=node_labels,
    )
    children = _paginate(entries, limit, offset)
    exposed.sort(key=lambda record: _endpoint_sort_key(record, keys))
    endpoint_page = exposed[offset : offset + limit]

    connections = _build_connections(
        node=node,
        subtree_rows=rows,
        all_rows=all_rows,
        ghost_fields=ghost_fields,
        chunk_loaded_from=chunk_loaded_from,
        trail_index=trail_index or _TrailIndex(all_rows, segments_of),
    )
    endpoints: list[dict[str, Any]] = []
    for record in endpoint_page:
        data = record.data
        row_segments = segments_of.get(id(record))
        if row_segments is None:
            row_segments = canonical_segments(str(data.get("path_template") or ""))
        category = _category_of(data)
        host = _host_of(data)
        discarded = id(record) in discarded_ids
        discard = (
            discards.discard_at(host, row_segments, category)
            if discards is not None
            else None
        )
        row_node = _row_node_id(data, row_segments, prefix_segments)
        if full:
            endpoints.append(
                _full_endpoint(
                    data, discarded=discarded, discard=discard, node=row_node
                )
            )
        else:
            endpoints.append(
                _compact_endpoint(
                    data,
                    discarded=discarded,
                    discard=discard,
                    node=row_node,
                )
            )
    return {
        "node": payload,
        "children": [entry[0] for entry in children],
        "total_children": len(entries),
        "endpoints": endpoints,
        "total_endpoints": len(exposed),
        "connections": connections,
        # The page's records, for the caller to resolve the snippets of the
        # ``full=true`` rows (same order as ``endpoints``); popped before the
        # response leaves the storage layer.
        "_page_records": list(endpoint_page),
    }


# ── Public entry point ────────────────────────────────────────────────────────


def build_tree_level(
    all_rows: Sequence[MergeRecord],
    *,
    node: NodeRef | None,
    sort_keys: Mapping[int, SortKey] | None = None,
    frequencies: Mapping[str, int] | None = None,
    segments: Mapping[int, tuple[str, ...]] | None = None,
    ghost_fields: Sequence[Mapping[str, Any]] = (),
    chunk_loaded_from: Mapping[str, str | None] | None = None,
    limit: int = 100,
    offset: int = 0,
    discards: Any = None,
    discarded_ids: AbstractSet[int] = frozenset(),
    full: bool = False,
    tested_records: Sequence[MergeRecord] | None = None,
    node_labels: Mapping[str, Mapping[str, str]] | None = None,
) -> dict[str, Any]:
    """Build ONE tree level from the already request-filtered endpoint rows.

    Args:
        all_rows: endpoint rows after the request filters (risk, host,
            category/include_hidden), from the shared merged pipeline.
        node: parsed node id, or ``None`` for the root.
        sort_keys: ``id(record)`` -> D12 sort tuple of the cached view; when
            omitted (unit tests), it is computed from *frequencies*.
        frequencies: D12 signal frequencies of the visible grouped view
            (only used when *sort_keys* is omitted).
        segments: ``id(record)`` -> canonical path segments of the cached
            view; when omitted it is computed for *all_rows* once.
        ghost_fields: merged ghost-field dicts of the same run set (cached
            view evidence, only used for host/path node connections).
        chunk_loaded_from: ``chunk_url`` -> ``from_asset`` of the same run set
            (cached view evidence).
        limit/offset: pagination applied separately to ``children`` and
            ``endpoints``; totals are pre-pagination.
        discards: discard index (D19) that annotates every node and row with
            its ``discard``; ``None`` (unit tests) means no annotation.
        discarded_ids: ``id(record)`` of the rows marked as discarded.
        full: expose the endpoint rows of the page complete (the ``/map`` row
            shape plus ``discard``/``node``) instead of the compact shape;
            ``slice_snippet`` stays ``""`` until the caller resolves it for
            the page.
        tested_records: the TESTED rows of the request WITHOUT the ``tested``
            filter (placement and kind/category/risk/host/hidden/discarded
            already applied by the caller): each level tallies ONLY what it
            publishes — categories at the root, exact hosts within a category,
            prefixes INSIDE the opened node below it — so the counter ignores
            the ``tested`` filter itself and a wholly tested branch that
            vanished counts in its mother node, never in a sibling. ``None``
            (unit tests, session databases without route testing) leaves every
            counter at zero. The row-level ``tested`` field is filled by the
            caller over the page rows (it knows the placements).
        node_labels: ``host`` -> ``path_prefix`` -> LLM label, read ONCE per
            host by the caller for the whole request; every payload takes its
            ``llm_label`` from it by exact key (``None`` when absent).
            Category nodes never carry one. ``None`` (unit tests) leaves every
            ``llm_label`` at ``None``.

    Returns:
        The level payload (``node``, ``children``, ``total_children``,
        ``endpoints``, ``total_endpoints``, ``connections``, ``trail``, and
        ``_page_records`` — the page's records for the caller's snippet
        resolution, popped before the response leaves the storage layer).

    Raises:
        NodeNotFound: *node* is well formed but no row falls inside it.
    """
    keys: Mapping[int, tuple] = (
        sort_keys
        if sort_keys is not None
        else {
            id(record): endpoint_sort_key(record, frequencies or {})
            for record in all_rows
        }
    )
    if node is None:
        level = _root_level(
            all_rows,
            keys,
            limit=limit,
            offset=offset,
            category_counts=_category_totals(tested_records),
        )
        level["trail"] = []
        return level
    segments_of: Mapping[int, tuple[str, ...]] = (
        segments
        if segments is not None
        else {
            id(record): canonical_segments(str(record.data.get("path_template") or ""))
            for record in all_rows
        }
    )
    rows = filter_rows_for_node(all_rows, node, segments_of)
    if not rows:
        raise NodeNotFound(node)
    if node.level == LEVEL_CATEGORY:
        level = _category_level(
            node,
            rows,
            keys,
            segments_of,
            limit=limit,
            offset=offset,
            discards=discards,
            host_counts=_host_totals(tested_records, node.category),
            node_labels=node_labels,
        )
        level["trail"] = [encode_node_id(node.category)]
        return level
    trail_index = _TrailIndex(all_rows, segments_of)
    level = _host_or_path_level(
        node=node,
        rows=rows,
        keys=keys,
        segments_of=segments_of,
        all_rows=all_rows,
        ghost_fields=ghost_fields,
        chunk_loaded_from=chunk_loaded_from or {},
        limit=limit,
        offset=offset,
        discards=discards,
        discarded_ids=discarded_ids,
        trail_index=trail_index,
        full=full,
        prefix_counts=_prefix_totals(tested_records, node, segments_of),
        node_labels=node_labels,
    )
    level["trail"] = trail_index.trail_for_node(node)
    return level


def empty_node_level(
    node: NodeRef,
    *,
    discards: Any = None,
    trail: Sequence[str] = (),
    tested_records: Sequence[MergeRecord] | None = None,
    segments: Mapping[int, tuple[str, ...]] | None = None,
    node_labels: Mapping[str, Mapping[str, str]] | None = None,
) -> dict[str, Any]:
    """Level payload for a node that exists but has no rows in this placement (D19).

    It answered ``200`` because the discard-free view still had rows inside the
    node: lists empty, counters at zero, ``expandable: false`` and the node's
    own ``discard`` annotation. ``tested_count`` still counts the request's
    tested rows inside the node (the counter ignores the ``tested`` filter
    and the placement's missing rows alike), by its OWN unambiguous key:
    category / exact host / prefix.

    Args:
        node: the parsed node id.
        discards: discard index for the node's own ``discard`` annotation.
        trail: the node's trail (the caller computes it over the discard-free
            view, since the filtered placement has no rows here).
        tested_records: the tested rows of the request WITHOUT the ``tested``
            filter (same contract as :func:`build_tree_level`).
        segments: ``id(record)`` -> canonical path segments already computed
            by the caller (the cached view's); when omitted they are computed
            from each tested row once.
    """
    stats = _empty_aggregate()
    # The count of ONE node is exactly the tested rows that fall INSIDE it:
    # ``filter_rows_for_node`` already cuts by category + exact host + prefix
    # (and distinguishes the empty host correctly), over the caller's segment
    # cache when it has one.
    tested_count = len(
        filter_rows_for_node(tested_records or (), node, segments)
    )
    if node.level == LEVEL_CATEGORY:
        node_id = encode_node_id(node.category)
        label = node.category
        host = ""
        path_prefix = ""
        discard = None
    elif node.level == LEVEL_HOST:
        node_id = encode_node_id(node.category, node.host)
        label = node.host or EMPTY_HOST_LABEL
        host = node.host
        path_prefix = ""
        discard = (
            discards.discard_at(node.host, (), node.category)
            if discards is not None
            else None
        )
    else:
        prefix = canonical_segments(node.path_prefix)
        canonical_prefix = prefix_from_segments(prefix)
        node_id = encode_node_id(node.category, node.host, canonical_prefix)
        label = canonical_prefix
        host = node.host
        path_prefix = canonical_prefix
        discard = (
            discards.discard_at(node.host, prefix, node.category)
            if discards is not None
            else None
        )
    payload = _node_payload(
        node_id=node_id,
        level=node.level,
        label=label,
        category=node.category,
        host=host,
        path_prefix=path_prefix,
        stats=stats,
        tested_count=tested_count,
        expandable=False,
        discard=discard,
        llm_label=(
            _llm_label_for(node_labels, host, path_prefix)
            if node.level != LEVEL_CATEGORY
            else None
        ),
    )
    return {
        "node": payload,
        "children": [],
        "total_children": 0,
        "endpoints": [],
        "total_endpoints": 0,
        "connections": _empty_connections(),
        "trail": list(trail),
    }


def empty_tree_envelope() -> dict[str, Any]:
    """Envelope when the requested run does not exist (never an error)."""
    return {
        "has_run": False,
        "run_id": None,
        "category_counts": {name: 0 for name in _CATEGORIES},
        "kind_counts": {name: 0 for name in _KINDS},
        "node": None,
        "children": [],
        "total_children": 0,
        "endpoints": [],
        "total_endpoints": 0,
        "connections": _empty_connections(),
        "trail": [],
        "discarded_count": 0,
        "discarded_new_count": 0,
        # No run -> nothing was ever read: the tested trio is ``null``
        # (no data), never a false zero.
        "tested_count": None,
        "tested_since": None,
        "tested_truncated": None,
    }
