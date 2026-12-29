"""Pure matching of JS mentions against concrete traffic routes (D20).

One function, :func:`match_routes`, is THE matcher of the product: the
cross-run fusion today, the view and the tree next all go through it, never
their own copy. A *pattern* (what a
JS bundle mentions) claims a *concrete route* (a traffic group) when:

- **Host**: ``literal``/``config`` (or a host with no known source) patterns
  claim only their own host, port included. ``page``/``asset``/empty patterns
  carry ``other_hosts=True``: their own hosts always, plus any OTHER host only
  where the route is ``confirmed`` (a 404 on a foreign host says nothing).
- **Path**: both sides go through ``normalize_path_template`` first. A marker
  is a whole segment between braces with nothing else inside (``{param}``,
  ``{id}``, ``{url}``, ``{key}``); ``x-{param}`` is a literal like any other.
  Segment counts must be equal and alignment is one-to-one: equal literals
  match; two markers match each other whatever their names; a JS literal NEVER
  matches a traffic marker. A JS marker against a traffic literal only counts
  when ALL hold: the concrete route is ``confirmed``, the marker is not the
  last non-empty segment (``/v1/user/{param}`` is not ``/v1/user/me``; that
  one only matches a dynamic id), at least 2 literal segments coincide (3 when
  the route sits on a host that is not the pattern's own), AND the route's
  FIRST non-empty segment is one of those coinciding literals on both sides —
  a marker at the front never licenses a later spend (D20, amended 27/12). A
  marker never matches an empty segment.
- **Operation**: compared by its last dotted part (``sessions.signIn`` ~
  ``signIn``); a mention WITHOUT operation matches any operation (``/graphql``).

And to WHICH ones it joins, in this order:

1. **The most specific keeps the route.** Among the patterns describing one
   concrete route (host, path and operation; the method does NOT count yet)
   only those spending the fewest markers against literals survive; ties keep
   all. If the JS mentions ``/users/me/settings``, its traffic does not
   confirm ``/users/{param}/settings``, which stays ``shadow``.
2. **Method**: the same method; if there is none, ``UNKNOWN`` and ``GET``
   match whatever exists. ``POST``/``PUT``/``PATCH``/``DELETE`` without
   traffic of that method stay ``shadow``. An ``OPTIONS`` concrete route
   matches NOTHING (this decides it here, D21 needs it too); ``HEAD`` gets no
   special treatment.
3. **Evidence**: the pattern joins all ``confirmed`` routes on its own hosts;
   if none, all ``confirmed`` on other hosts; if none, all that remain on its
   own hosts (unconfirmed, same route).

Complexity: no all-vs-all scan. Identical patterns are planned and computed
ONCE and the answer is shared; marker-free patterns use the exact normalized
path index; marker patterns intersect per-position literal postings (sets,
smallest first — empty segments post too, markers never do), so a candidate
only ever reaches the cheap per-marker feasibility scan. Hosts are compared
exactly (persisted form, port included): callers normalize both sides, this
module never does.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from pwnproxy.services.cartographer.traffic_diff import normalize_path_template

#: Whole segment between braces with nothing else inside -> marker.
_MARKER_SEGMENT_RE = re.compile(r"^\{[^{}]*\}$")

#: Method spellings with fallback semantics (D20 join rule 2).
_FALLBACK_METHODS = frozenset({"UNKNOWN", "GET"})

#: An OPTIONS concrete route matches nothing (D20, decided here).
_OPTIONS_METHOD = "OPTIONS"

#: Literal coincidences required for a JS marker against a traffic literal:
#: 2 on the pattern's own hosts, 3 on a foreign (confirmed-only) host.
_MIN_LITERALS_OWN_HOST = 2
_MIN_LITERALS_FOREIGN_HOST = 3

#: Shared empty set for missing postings (never mutated).
_EMPTY_INDEX: frozenset[int] = frozenset()


def _operation_tail(operation_key: str) -> str:
    """Comparison form of an ``operation_key`` for the matcher ONLY.

    The slicer publishes the full RPC suffix (``sessions.signIn``) while the
    traffic extractor keeps only the method after the last dot (``signIn``),
    so matching compares the trailing dotted segment of both sides. The
    normalized path is already part of the comparison, so two different
    routes never collide; a GraphQL operation name has no dot and compares
    unchanged. The published ``operation_key`` of either side is never
    rewritten.
    """
    return operation_key.rsplit(".", 1)[-1]


@dataclass(frozen=True)
class RoutePattern:
    """One JS mention reduced to what it claims (D20 matcher input).

    ``hosts`` are the pattern's possible hosts in persisted form (port
    included); ``other_hosts`` opens the foreign-host branch (``page``/
    ``asset``/empty mentions): a foreign route joins only when ``confirmed``.
    An empty ``method`` means ``UNKNOWN``.
    """

    path_template: str
    method: str = "UNKNOWN"
    operation_key: str = ""
    hosts: tuple[str, ...] = ()
    other_hosts: bool = False


@dataclass(frozen=True)
class ConcreteRoute:
    """One traffic group reduced to what it proves (D20 matcher input).

    ``confirmed`` is the evidence verdict the caller computed WITHOUT counting
    the JS (block responses set aside as usual); the matcher only reads it.
    """

    host: str
    path_template: str
    method: str
    operation_key: str = ""
    confirmed: bool = False


def mention_pattern(
    path_template: str,
    method: str,
    operation_key: str,
    host: str,
    host_source: str,
) -> RoutePattern:
    """One stored JS mention reduced to its matcher pattern (D20).

    The run and the view build patterns ONLY through this function, so both
    sides read the host branch the same way. With a host the pattern claims
    that host alone (port included) when the source is ``literal``/``config``
    or unknown; ``page``/``asset`` sources also open the foreign-host branch
    (a foreign route joins only when confirmed). Without a host there are no
    own hosts and the foreign branch is always open. An empty method means
    ``UNKNOWN``.
    """
    if host:
        hosts: tuple[str, ...] = (host,)
        # literal / config / host with no known source: strict, port
        # included; page/asset mentions also try confirmed foreign hosts.
        other_hosts = host_source in ("page", "asset")
    else:
        # Empty host: no own hosts, foreign ones only when confirmed.
        hosts = ()
        other_hosts = True
    return RoutePattern(
        path_template=path_template,
        method=(method or "").strip().upper() or "UNKNOWN",
        operation_key=operation_key,
        hosts=hosts,
        other_hosts=other_hosts,
    )


def _is_marker(segment: str) -> bool:
    """Whether a path segment is a placeholder marker (whole ``{...}``)."""
    return _MARKER_SEGMENT_RE.match(segment) is not None


#: Canonical stand-in for a marker segment: marker NAMES never affect matching
#: (two markers match whatever their names), so identical shapes share ONE
#: computation. A NUL character cannot survive URL normalization into a path.
_CANONICAL_MARKER = "\x00"


def _canonical_key(pattern: RoutePattern) -> tuple[object, ...]:
    """Hashable identity of everything the matcher actually reads.

    Marker names collapse to one token; the rest is the normalized path shape,
    the method spelling, the operation tail, the host set and the foreign-host
    branch. Two patterns with the same key ALWAYS produce the same answer.
    """
    normalized = normalize_path_template(pattern.path_template)
    shape = tuple(_CANONICAL_MARKER if _is_marker(segment) else segment for segment in normalized.split("/"))
    method = (pattern.method or "").strip().upper() or "UNKNOWN"
    op_tail = _operation_tail(pattern.operation_key) if pattern.operation_key else ""
    return (shape, method, op_tail, frozenset(pattern.hosts), pattern.other_hosts)


@dataclass(frozen=True)
class _RouteInfo:
    """Pre-digested route used by the indexes (immutable)."""

    index: int
    host: str
    segments: tuple[str, ...]
    markers: tuple[bool, ...]
    first_nonempty: int
    last_nonempty: int
    op_tail: str
    confirmed: bool
    method: str
    normalized: str


def _digest_route(index: int, route: ConcreteRoute) -> _RouteInfo | None:
    """Digest one route; ``None`` when it can never match (``OPTIONS``)."""
    method = (route.method or "").strip().upper()
    if method == _OPTIONS_METHOD:
        return None
    normalized = normalize_path_template(route.path_template)
    segments = tuple(normalized.split("/"))
    markers = tuple(_is_marker(segment) for segment in segments)
    first_nonempty = -1
    last_nonempty = -1
    for position, segment in enumerate(segments):
        if segment:
            if first_nonempty < 0:
                first_nonempty = position
            last_nonempty = position
    return _RouteInfo(
        index=index,
        host=route.host,
        segments=segments,
        markers=markers,
        first_nonempty=first_nonempty,
        last_nonempty=last_nonempty,
        op_tail=_operation_tail(route.operation_key) if route.operation_key else "",
        confirmed=route.confirmed,
        method=method,
        normalized=normalized,
    )


@dataclass(frozen=True)
class _PatternPlan:
    """What one UNIQUE pattern needs to know, precomputed once."""

    normalized: str
    segments: tuple[str, ...]
    marker_positions: tuple[int, ...]
    has_marker: bool
    #: Non-empty literal positions: their equality is GUARANTEED by the
    #: postings intersection, so the tally is a constant per plan.
    coincidences: int
    #: Every literal position (empty segments included) posted for lookup.
    literal_positions: tuple[tuple[int, str], ...]
    #: The same positions as a SET: "the route's first non-empty segment is
    #: one of the coinciding literals" is an O(1) membership test (D20 line
    #: 1128: the coincidences must include THE FIRST).
    literal_positions_set: frozenset[int]
    op_tail: str
    hosts: frozenset[str]
    other_hosts: bool
    method: str


def _make_plan(pattern: RoutePattern) -> _PatternPlan:
    """Precompute one pattern's matching plan (once per unique pattern)."""
    method = (pattern.method or "").strip().upper() or "UNKNOWN"
    normalized = normalize_path_template(pattern.path_template)
    segments = normalized.split("/")
    marker_positions: list[int] = []
    literal_positions: list[tuple[int, str]] = []
    coincidences = 0
    for position, segment in enumerate(segments):
        if _is_marker(segment):
            marker_positions.append(position)
        else:
            literal_positions.append((position, segment))
            if segment:
                coincidences += 1
    return _PatternPlan(
        normalized=normalized,
        segments=tuple(segments),
        marker_positions=tuple(marker_positions),
        has_marker=bool(marker_positions),
        coincidences=coincidences,
        literal_positions=tuple(literal_positions),
        literal_positions_set=frozenset(position for position, _ in literal_positions),
        op_tail=_operation_tail(pattern.operation_key) if pattern.operation_key else "",
        hosts=frozenset(pattern.hosts),
        other_hosts=pattern.other_hosts,
        method=method,
    )


def _feasible_cost(plan: _PatternPlan, info: _RouteInfo, host_is_own: bool) -> int | None:
    """Cheap feasibility scan; ``None`` when incompatible, else the marker cost.

    The postings intersection already guaranteed: equal segment counts are
    NOT yet guaranteed (a longer route can share every posted position), so
    the length is checked here; literal equality at literal positions IS
    guaranteed (empty segments post too, markers never do). What remains per
    candidate are the MARKER positions only.
    """
    if len(info.segments) != len(plan.segments):
        return None
    spent = 0
    for marker_position in plan.marker_positions:
        if info.markers[marker_position]:
            continue  # marker vs marker: matches whatever their names
        if not info.segments[marker_position]:
            return None  # a marker never matches an empty segment
        # Marker against a literal: confirmed route and not the last non-empty
        # segment; the literal tally settles below.
        if not info.confirmed or marker_position == info.last_nonempty:
            return None
        spent += 1
    if spent:
        required = _MIN_LITERALS_OWN_HOST if host_is_own else _MIN_LITERALS_FOREIGN_HOST
        if plan.coincidences < required:
            return None
        # The FIRST among the coinciding literals (D20, amended 27/12): the
        # route's FIRST non-empty segment must BE one of them — a literal
        # position of the plan (postings guarantee equality there). A MARKER
        # at the front does not qualify, whatever the marker it faces and
        # however many literals coincide behind it (/{param}/users/x/{param}/y
        # never claims /{id}/users/x/acme/y).
        first = info.first_nonempty
        if first >= 0 and first not in plan.literal_positions_set:
            return None
    return spent


def _plan_candidates(
    plan: _PatternPlan,
    digests: list[_RouteInfo | None],
    exact_index: dict[str, list[int]],
    exact_op_index: dict[tuple[str, str], frozenset[int]],
    op_index: dict[str, frozenset[int]],
    by_count: dict[int, set[int]],
    postings: dict[tuple[int, str], frozenset[int]],
) -> dict[int, int]:
    """Structurally compatible routes of one plan as ``{route: cost}``.

    Indexes, never an all-vs-all scan: exact normalized path for marker-free
    plans (plus the operation tail when the pattern has one, so distinct
    operations on one path never scan each other's routes); per-position
    literal postings (smallest set first, intersected — and pruned by the
    OPERATION-ONLY index for marker-bearing patterns, whose shape never
    equals any route's) otherwise; segment count for all-marker plans. The
    host rule prunes before the cheap marker scan runs.
    """
    if not plan.has_marker:
        if plan.op_tail:
            base: Sequence[int] | set[int] | frozenset[int] = exact_op_index.get((plan.normalized, plan.op_tail), ())
        else:
            base = exact_index.get(plan.normalized, ())
    else:
        posting_sets = [postings.get(position_pair, _EMPTY_INDEX) for position_pair in plan.literal_positions]
        # Every usable source goes into ONE pool and the SMALLEST seeds the
        # intersection: an operation bucket (usually a route or two) beats a
        # 10,000-route posting of a shared prefix every time. An empty member
        # (missing posting / missing bucket) empties the result at once.
        sources: list[set[int] | frozenset[int]] = []
        if plan.op_tail:
            sources.append(op_index.get(plan.op_tail, _EMPTY_INDEX))
        if not posting_sets:
            sources.append(by_count.get(len(plan.segments), _EMPTY_INDEX))
        elif any(not posting for posting in posting_sets):
            sources.append(_EMPTY_INDEX)
        else:
            sources.extend(posting_sets)
        smallest = min(sources, key=len)
        if not smallest:
            base = smallest
        else:
            common = set(smallest)
            for source in sources:
                if source is smallest:
                    continue
                common &= source
            base = common

    found: dict[int, int] = {}
    hosts = plan.hosts
    for route_index in base:
        info = digests[route_index]
        assert info is not None  # every indexed route was digested
        host_is_own = info.host in hosts
        if not host_is_own and not (plan.other_hosts and info.confirmed):
            continue  # foreign hosts only via page/asset AND confirmed
        if plan.op_tail and info.op_tail != plan.op_tail:
            continue
        cost = _feasible_cost(plan, info, host_is_own)
        if cost is not None:
            found[route_index] = cost
    return found


def match_routes(
    patterns: Sequence[RoutePattern],
    routes: Sequence[ConcreteRoute],
) -> list[tuple[int, ...]]:
    """For each pattern, the indices of the routes it joins, in order, or ``()``.

    Args:
        patterns: JS mentions as matcher inputs (:class:`RoutePattern`).
        routes: traffic groups as matcher inputs (:class:`ConcreteRoute`);
            ``OPTIONS`` routes never match anything.

    Returns:
        One tuple per pattern of route indices ascending, following the D20
        join order: most-specific-wins (ties keep all), then method, then
        the evidence tiers (confirmed own hosts, confirmed others, remaining
        own-host routes). Identical patterns share ONE computation and get
        the same answer.
    """
    results: list[tuple[int, ...]] = [()] * len(patterns)
    if not routes or not patterns:
        return results

    digests: list[_RouteInfo | None] = [_digest_route(i, route) for i, route in enumerate(routes)]
    exact_index: dict[str, list[int]] = {}
    by_count: dict[int, set[int]] = {}
    posting_lists: dict[tuple[int, str], list[int]] = {}
    for index, info in enumerate(digests):
        if info is None:
            continue
        exact_index.setdefault(info.normalized, []).append(index)
        by_count.setdefault(len(info.segments), set()).add(index)
        for position, segment in enumerate(info.segments):
            if not info.markers[position]:
                # Literals AND empty segments post; markers never do (a JS
                # literal must never meet a traffic marker through an index).
                posting_lists.setdefault((position, segment), []).append(index)
    postings: dict[tuple[int, str], frozenset[int]] = {key: frozenset(value) for key, value in posting_lists.items()}
    # Operation-only postings: marker-bearing patterns NEVER share the exact
    # path string with a route (their own normalized shape carries braces),
    # so their operation pruning goes through THIS index; marker-free ones
    # use the (path, tail) composite built alongside.
    op_only_lists: dict[str, list[int]] = {}
    exact_op_lists: dict[tuple[str, str], list[int]] = {}
    for index, info in enumerate(digests):
        if info is None or not info.op_tail:
            continue
        op_only_lists.setdefault(info.op_tail, []).append(index)
        exact_op_lists.setdefault((info.normalized, info.op_tail), []).append(index)
    op_index: dict[str, frozenset[int]] = {key: frozenset(value) for key, value in op_only_lists.items()}
    exact_op_index: dict[tuple[str, str], frozenset[int]] = {
        key: frozenset(value) for key, value in exact_op_lists.items()
    }

    # Canonical identities: identical shapes computed once, answer shared.
    # (Marker names never affect matching, so /u/{p} and /u/{q} are ONE plan.)
    members: dict[tuple[object, ...], list[int]] = {}
    plans: dict[tuple[object, ...], _PatternPlan] = {}
    for pattern_index, pattern in enumerate(patterns):
        key = _canonical_key(pattern)
        if key not in members:
            members[key] = []
            plans[key] = _make_plan(pattern)
        members[key].append(pattern_index)

    candidates: dict[tuple[object, ...], dict[int, int]] = {
        key: _plan_candidates(plan, digests, exact_index, exact_op_index, op_index, by_count, postings)
        for key, plan in plans.items()
    }

    # Join rule 1 — specificity: per route, only the plans spending the fewest
    # markers against literals survive; ties keep all. Method blind.
    cheapest: dict[int, int] = {}
    for candidate in candidates.values():
        for route_index, cost in candidate.items():
            current = cheapest.get(route_index)
            if current is None or cost < current:
                cheapest[route_index] = cost

    # Join rules 2 (method) and 3 (evidence tiers) per UNIQUE plan.
    for key, plan in plans.items():
        result: tuple[int, ...] = ()
        candidate = candidates[key]
        if candidate:
            hosts = plan.hosts
            winners = [
                info
                for route_index, cost in candidate.items()
                if cost <= cheapest[route_index]
                for info in (digests[route_index],)
                if info is not None
            ]
            same_method = [info for info in winners if info.method == plan.method]
            if same_method:
                chosen = same_method
            elif plan.method in _FALLBACK_METHODS:
                chosen = winners
            else:
                chosen = []
            if chosen:
                # Evidence tiers: confirmed own hosts; confirmed others;
                # remaining own-host routes.
                selected = [info for info in chosen if info.confirmed and info.host in hosts]
                if not selected:
                    selected = [info for info in chosen if info.confirmed and info.host not in hosts]
                if not selected:
                    selected = [info for info in chosen if info.host in hosts]
                result = tuple(sorted(info.index for info in selected))
        for pattern_index in members[key]:
            results[pattern_index] = result
    return results
