"""Contract tests for :func:`route_match.match_routes` (D20, J3b).

Covers, per rule and with its negative case: the host branch (own hosts exact
with port; foreign only when ``other_hosts`` AND ``confirmed``), the path
alignment (literals equal, markers match markers whatever their names, a JS
literal NEVER matches a traffic marker, a marker-vs-literal needs a confirmed
route + not the last non-empty segment + the literal tally 2 own / 3 foreign
WITH the route's first non-empty segment among them), the operation tail
comparison (marker-bearing patterns included), the method rules (same method; UNKNOWN/GET fall
back to whatever exists; OPTIONS routes match nothing), specificity
(most-specific-wins, ties keep all), the evidence tiers, and the output shape
(ascending indices, identical patterns computed once).

Synthetic hosts only: ``*.acme.example`` scope, ``cdn.globex.test`` third
party.
"""

from __future__ import annotations

from pwnproxy.services.cartographer.route_match import (
    ConcreteRoute,
    RoutePattern,
    match_routes,
    mention_pattern,
)

SCOPE = "app.acme.example"
OTHER = "cdn.globex.test"


def pattern(path: str, **kwargs: object) -> RoutePattern:
    return RoutePattern(path_template=path, **kwargs)  # type: ignore[arg-type]


def route(host: str, path: str, method: str = "GET", **kwargs: object) -> ConcreteRoute:
    return ConcreteRoute(host=host, path_template=path, method=method, **kwargs)  # type: ignore[arg-type]


class TestHostRule:
    def test_own_host_literal_joins(self):
        assert match_routes([pattern("/api/users", hosts=(SCOPE,))], [route(SCOPE, "/api/users", confirmed=True)]) == [
            (0,)
        ]

    def test_own_host_unconfirmed_literal_still_joins(self):
        # No confirmed sibling exists, so the unconfirmed own-host route is
        # the tier-3 fallback.
        assert match_routes([pattern("/api/users", hosts=(SCOPE,))], [route(SCOPE, "/api/users", confirmed=False)]) == [
            (0,)
        ]

    def test_port_is_part_of_the_host(self):
        patterns = [pattern("/api/x", hosts=("app.acme.example:8443",))]
        routes_list = [
            route("app.acme.example", "/api/x", confirmed=True),
            route("app.acme.example:8443", "/api/x", confirmed=True),
        ]
        assert match_routes(patterns, routes_list) == [(1,)]

    def test_strict_pattern_never_leaves_its_host(self):
        # other_hosts False (literal/config): a confirmed foreign route is NOT joined.
        result = match_routes(
            [pattern("/api/x", hosts=(SCOPE,), other_hosts=False)],
            [route(OTHER, "/api/x", confirmed=True)],
        )
        assert result == [()]

    def test_other_hosts_pattern_joins_confirmed_foreign_only(self):
        patterns = [pattern("/api/x", hosts=(SCOPE,), other_hosts=True)]
        routes_list = [
            route(OTHER, "/api/x", confirmed=False),
            route(OTHER, "/api/x", confirmed=True),
        ]
        assert match_routes(patterns, routes_list) == [(1,)]

    def test_empty_host_pattern_has_no_own_branch(self):
        patterns = [pattern("/api/x", hosts=(), other_hosts=True)]
        routes_list = [
            route(OTHER, "/api/x", confirmed=False),
            route(OTHER, "/api/x", confirmed=True),
        ]
        assert match_routes(patterns, routes_list) == [(1,)]


class TestPathAlignment:
    def test_equal_literals_join(self):
        assert match_routes([pattern("/api/users", hosts=(SCOPE,))], [route(SCOPE, "/api/users", confirmed=True)]) == [
            (0,)
        ]

    def test_different_literals_do_not_join(self):
        assert match_routes([pattern("/api/users", hosts=(SCOPE,))], [route(SCOPE, "/api/items", confirmed=True)]) == [
            ()
        ]

    def test_trailing_slash_is_another_route(self):
        # Segment counts differ -> no match; the trailing slash also does not
        # turn "me" into an intermediate segment for a marker pattern.
        routes_list = [route(SCOPE, "/users/me/", confirmed=True)]
        assert match_routes([pattern("/users/me", hosts=(SCOPE,))], routes_list) == [()]
        assert match_routes([pattern("/users/{param}/", hosts=(SCOPE,))], routes_list) == [()]

    def test_markers_match_markers_whatever_their_names(self):
        assert match_routes(
            [pattern("/v1/user/{param}", hosts=(SCOPE,))],
            [route(SCOPE, "/v1/user/{id}", confirmed=False)],
        ) == [(0,)]

    def test_js_literal_never_matches_a_traffic_marker(self):
        assert match_routes(
            [pattern("/v1/user/me", hosts=(SCOPE,))],
            [route(SCOPE, "/v1/user/{id}", confirmed=True)],
        ) == [()]

    def test_x_param_is_a_literal_not_a_marker(self):
        # "x-{param}" carries something else inside the braces: literal both ways.
        assert match_routes([pattern("/files/x-token", hosts=(SCOPE,))], [route(SCOPE, "/files/x-token")]) == [(0,)]
        assert match_routes([pattern("/files/x-token", hosts=(SCOPE,))], [route(SCOPE, "/files/{id}")]) == [()]

    def test_marker_never_matches_an_empty_segment(self):
        assert match_routes([pattern("/a/{param}/c", hosts=(SCOPE,))], [route(SCOPE, "/a//c", confirmed=True)]) == [()]

    def test_empty_segments_match_empty_segments(self):
        assert match_routes([pattern("/a//c", hosts=(SCOPE,))], [route(SCOPE, "/a//c", confirmed=True)]) == [(0,)]

    def test_marker_vs_literal_requires_confirmed_route(self):
        patterns = [pattern("/v1/user/{param}/profile", hosts=(SCOPE,))]
        unconfirmed = [route(SCOPE, "/v1/user/me/profile", confirmed=False)]
        confirmed = [route(SCOPE, "/v1/user/me/profile", confirmed=True)]
        assert match_routes(patterns, unconfirmed) == [()]
        assert match_routes(patterns, confirmed) == [(0,)]

    def test_marker_in_last_nonempty_segment_is_rejected(self):
        # /v1/user/{param} is NOT /v1/user/me: the marker sits on the last
        # non-empty segment of the traffic route.
        assert match_routes(
            [pattern("/v1/user/{param}", hosts=(SCOPE,))],
            [route(SCOPE, "/v1/user/me", confirmed=True)],
        ) == [()]
        # The SAME marker DOES join when it sits in the middle of the route.
        assert match_routes(
            [pattern("/v1/user/{param}/settings", hosts=(SCOPE,))],
            [route(SCOPE, "/v1/user/me/settings", confirmed=True)],
        ) == [(0,)]

    def test_two_literal_coincidences_required_on_own_host(self):
        # Markers in the middle spend against literals; the tally counts the
        # LITERAL segments that coincide: 1 here (< 2) -> no match.
        assert match_routes(
            [pattern("/{one}/{two}/x", hosts=(SCOPE,))],
            [route(SCOPE, "/a/b/x", confirmed=True)],
        ) == [()]
        # 2 coincidences BUT neither is the route's FIRST non-empty segment
        # (the route starts with "a" under a pattern marker): D20 line 1128
        # requires THE FIRST among them -> still no match.
        assert match_routes(
            [pattern("/{one}/{two}/x/y", hosts=(SCOPE,))],
            [route(SCOPE, "/a/b/x/y", confirmed=True)],
        ) == [()]
        # The FIRST segment IS a coinciding literal (/w on both sides) plus
        # one marker spend against a confirmed mid-route literal -> match.
        assert match_routes(
            [pattern("/w/{p}/y", hosts=(SCOPE,))],
            [route(SCOPE, "/w/a/y", confirmed=True)],
        ) == [(0,)]

    def test_first_segment_must_coincide_when_pattern_starts_with_a_marker(self):
        # D20 line 1128, explicit case: /{param}/users/settings/x NEVER
        # claims /acme/users/settings/x however many literals coincide behind
        # the foreign first segment (and on a foreign host it needs 3).
        patterns = [pattern("/{param}/users/settings/x", hosts=(SCOPE,), other_hosts=True)]
        assert match_routes(patterns, [route(OTHER, "/acme/users/settings/x", confirmed=True)]) == [()]
        # A marker in the FIRST segment of BOTH sides also does not allow
        # spending another marker against a literal further on (D20, amended
        # 27/12): the first non-empty segment must be an EQUAL literal.
        assert match_routes(
            [pattern("/{a}/users/{b}/end", hosts=(SCOPE,))],
            [route(SCOPE, "/{q}/users/z/end", confirmed=True)],
        ) == [()]

    def test_front_marker_never_licenses_a_later_spend(self):
        # D20 (amended 27/12): the route's FIRST non-empty segment must be an
        # EQUAL literal on both sides — a marker at the front never licenses
        # spending a marker against a literal further on. Measured: the
        # traffic route starts with a numeric id (normalized to {id}) under a
        # JS {param}, and one marker was spent against "acme" behind it.
        assert match_routes(
            [pattern("/{param}/users/x/{param}/y", hosts=(SCOPE,))],
            [route(SCOPE, "/{id}/users/x/acme/y", confirmed=True)],
        ) == [()]
        # With NO spend the rule does not bite: marker-on-both-sides shapes
        # keep matching (spent == 0 skips the tally block entirely).
        assert match_routes(
            [pattern("/{param}/users/x", hosts=(SCOPE,))],
            [route(SCOPE, "/{id}/users/x", confirmed=True)],
        ) == [(0,)]

    def test_three_literal_coincidences_required_on_foreign_host(self):
        patterns = [pattern("/users/{param}/posts", hosts=(SCOPE,), other_hosts=True)]
        assert match_routes(patterns, [route(OTHER, "/users/me/posts", confirmed=True)]) == [
            ()
        ]  # 2 coincidences < 3 on a foreign host
        assert match_routes(
            [pattern("/users/{param}/posts/tags", hosts=(SCOPE,), other_hosts=True)],
            [route(OTHER, "/users/me/posts/tags", confirmed=True)],
        ) == [(0,)]  # 3 coincidences


class TestOperationRule:
    def test_marker_pattern_still_prunes_by_operation(self):
        # Regression: the operation-only pruning once keyed marker-bearing
        # patterns by their EXACT normalized shape ("/v1/{param}/profile"),
        # which no route ever shares — every candidate vanished. A marker
        # pattern keeps the operation rule through the tail alone.
        patterns = [pattern("/v1/{param}/profile", method="GET", operation_key="svc.load", hosts=(SCOPE,))]
        routes = [
            route(SCOPE, "/v1/user/profile", confirmed=True, operation_key="svc.load"),
            route(SCOPE, "/v1/user/profile", confirmed=True, operation_key="svc.save"),
        ]
        assert match_routes(patterns, routes) == [(0,)]

    def test_operation_compares_by_tail(self):
        assert match_routes(
            [pattern("/graphql", method="POST", operation_key="sessions.signIn", hosts=(SCOPE,))],
            [route(SCOPE, "/graphql", method="POST", operation_key="signIn", confirmed=True)],
        ) == [(0,)]
        assert match_routes(
            [pattern("/graphql", method="POST", operation_key="app.sessions.signIn", hosts=(SCOPE,))],
            [route(SCOPE, "/graphql", method="POST", operation_key="signIn", confirmed=True)],
        ) == [(0,)]

    def test_blank_mention_operation_matches_any(self):
        assert match_routes(
            [pattern("/graphql", method="POST", hosts=(SCOPE,))],
            [route(SCOPE, "/graphql", method="POST", operation_key="GetViewer", confirmed=True)],
        ) == [(0,)]

    def test_differing_operations_do_not_join(self):
        assert match_routes(
            [pattern("/rpc", method="POST", operation_key="getUser", hosts=(SCOPE,))],
            [route(SCOPE, "/rpc", method="POST", operation_key="getSession", confirmed=True)],
        ) == [()]


class TestMethodRule:
    def test_same_method_preferred(self):
        routes_list = [
            route(SCOPE, "/api/x", method="GET", confirmed=True),
            route(SCOPE, "/api/x", method="POST", confirmed=True),
        ]
        assert match_routes([pattern("/api/x", method="GET", hosts=(SCOPE,))], routes_list) == [(0,)]
        assert match_routes([pattern("/api/x", method="POST", hosts=(SCOPE,))], routes_list) == [(1,)]

    def test_unknown_method_joins_every_method(self):
        routes_list = [
            route(SCOPE, "/api/x", method="GET", confirmed=True),
            route(SCOPE, "/api/x", method="POST", confirmed=True),
        ]
        assert match_routes([pattern("/api/x", method="", hosts=(SCOPE,))], routes_list) == [(0, 1)]

    def test_write_method_without_traffic_stays_shadow(self):
        # A POST mention with only GET traffic joins NOTHING (shadow downstream).
        assert match_routes(
            [pattern("/api/x", method="POST", hosts=(SCOPE,))],
            [route(SCOPE, "/api/x", method="GET", confirmed=True)],
        ) == [()]

    def test_get_falls_back_to_any_existing_method(self):
        # Documented reading of the D20 method clause: when the pattern's own
        # method has no traffic, UNKNOWN and GET match whatever methods exist.
        assert match_routes(
            [pattern("/api/x", method="GET", hosts=(SCOPE,))],
            [route(SCOPE, "/api/x", method="POST", confirmed=True)],
        ) == [(0,)]

    def test_head_gets_no_special_treatment(self):
        assert match_routes(
            [pattern("/api/x", method="HEAD", hosts=(SCOPE,))],
            [route(SCOPE, "/api/x", method="HEAD", confirmed=True)],
        ) == [(0,)]

    def test_options_route_matches_nothing(self):
        assert match_routes([pattern("/api/x", hosts=(SCOPE,))], [route(SCOPE, "/api/x", method="OPTIONS")]) == [()]


class TestSpecificity:
    def test_most_specific_pattern_keeps_the_route(self):
        # Both patterns describe the confirmed route /users/me/settings; the
        # marker one spends a marker against a literal and loses.
        patterns = [
            pattern("/users/{param}/settings", hosts=(SCOPE,)),
            pattern("/users/me/settings", hosts=(SCOPE,)),
        ]
        routes_list = [route(SCOPE, "/users/me/settings", confirmed=True)]
        assert match_routes(patterns, routes_list) == [(), (0,)]

    def test_ties_keep_all_patterns(self):
        patterns = [
            pattern("/users/{one}/settings", hosts=(SCOPE,)),
            pattern("/users/{two}/settings", hosts=(SCOPE,)),
        ]
        routes_list = [route(SCOPE, "/users/me/settings", confirmed=True)]
        assert match_routes(patterns, routes_list) == [(0,), (0,)]

    def test_specificity_is_method_blind(self):
        # The literal pattern wins even though the marker pattern's method
        # would have matched the route's method.
        patterns = [
            pattern("/users/{param}/settings", method="POST", hosts=(SCOPE,)),
            pattern("/users/me/settings", method="GET", hosts=(SCOPE,)),
        ]
        routes_list = [route(SCOPE, "/users/me/settings", method="POST", confirmed=True)]
        assert match_routes(patterns, routes_list) == [(), (0,)]


class TestEvidenceTiers:
    def test_confirmed_own_beats_confirmed_foreign(self):
        patterns = [pattern("/api/x", hosts=(SCOPE,), other_hosts=True)]
        routes_list = [
            route(OTHER, "/api/x", confirmed=True),
            route(SCOPE, "/api/x", confirmed=True),
        ]
        assert match_routes(patterns, routes_list) == [(1,)]

    def test_confirmed_foreign_when_no_confirmed_own(self):
        patterns = [pattern("/api/x", hosts=(SCOPE,), other_hosts=True)]
        routes_list = [
            route(SCOPE, "/api/x", confirmed=False),
            route(OTHER, "/api/x", confirmed=True),
        ]
        assert match_routes(patterns, routes_list) == [(1,)]

    def test_unconfirmed_falls_back_to_own_hosts(self):
        patterns = [pattern("/api/x", hosts=(SCOPE,), other_hosts=True)]
        routes_list = [
            route(OTHER, "/api/x", confirmed=False),
            route(SCOPE, "/api/x", confirmed=False),
        ]
        assert match_routes(patterns, routes_list) == [(1,)]


class TestOutputShape:
    def test_indices_are_ascending(self):
        routes_list = [
            route(SCOPE, "/api/x", method="POST", confirmed=True),
            route(SCOPE, "/api/x", method="GET", confirmed=True),
        ]
        assert match_routes([pattern("/api/x", hosts=(SCOPE,))], routes_list) == [(0, 1)]

    def test_identical_patterns_give_identical_results(self):
        routes_list = [route(SCOPE, "/api/x", confirmed=True)]
        first = match_routes([pattern("/api/x", hosts=(SCOPE,))], routes_list)
        second = match_routes([pattern("/api/x", hosts=(SCOPE,)), pattern("/api/x", hosts=(SCOPE,))], routes_list)
        assert first == [(0,)]
        assert second == [(0,), (0,)]

    def test_empty_inputs(self):
        assert match_routes([], [route(SCOPE, "/x")]) == []
        assert match_routes([pattern("/x", hosts=(SCOPE,))], []) == [()]


class TestMentionPattern:
    """One stored JS mention reduced to its matcher pattern (D20)."""

    def test_host_with_literal_source_claims_that_host_strictly(self):
        result = mention_pattern("/api/x", "GET", "", SCOPE, "literal")
        assert result == RoutePattern(
            path_template="/api/x", method="GET", operation_key="", hosts=(SCOPE,), other_hosts=False
        )

    def test_host_with_config_source_is_also_strict(self):
        assert mention_pattern("/api/x", "GET", "", SCOPE, "config").other_hosts is False

    def test_page_and_asset_sources_open_the_foreign_branch(self):
        for source in ("page", "asset"):
            result = mention_pattern("/api/x", "GET", "", SCOPE, source)
            assert result.hosts == (SCOPE,)
            assert result.other_hosts is True

    def test_unknown_source_is_strict_like_literal(self):
        # A host with no known source ranks as unknown: strict, port included.
        assert mention_pattern("/api/x", "GET", "", SCOPE, "").other_hosts is False
        assert mention_pattern("/api/x", "GET", "", SCOPE, "banana").other_hosts is False

    def test_no_host_opens_only_the_foreign_branch(self):
        result = mention_pattern("/api/x", "GET", "", "", "page")
        assert result.hosts == ()
        assert result.other_hosts is True

    def test_method_is_normalized_and_empty_means_unknown(self):
        assert mention_pattern("/api/x", " post ", "op", "", "page").method == "POST"
        assert mention_pattern("/api/x", "", "op", "", "page").method == "UNKNOWN"
        assert mention_pattern("/api/x", None, "op", "", "page").method == "UNKNOWN"  # type: ignore[arg-type]

    def test_operation_key_travels(self):
        assert mention_pattern("/api/x", "GET", "getItem", SCOPE, "literal").operation_key == "getItem"

    def test_negative_different_source_branches_stay_separate_patterns(self):
        literal = mention_pattern("/api/x", "GET", "", SCOPE, "literal")
        page = mention_pattern("/api/x", "GET", "", SCOPE, "page")
        assert literal != page  # one claims the foreign branch too
