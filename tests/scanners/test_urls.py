"""URL helpers shared by scanners: identifiers, endpoint patterns, static extensions.

Covers the four helpers added to :mod:`pwnproxy.shared.scan.urls` for the object-level
scanners (``is_identifier``, ``object_identifier``, ``endpoint_pattern``,
``static_extension``). The cases come from the private suite that exercised them through
the authorization matrix (``test_matrix_urls.py`` in ``pwnproxy-pro``); the expectations
come from the design (D6/D7), never from what the code returns.

``parse``/``netloc_of``/``path_of`` were already in the public repo and are not tested
here.
"""

from __future__ import annotations

from pwnproxy.shared.scan import urls


class TestIsIdentifier:
    def test_numbers_uuids_and_long_hex_segments_are_identifiers(self):
        # Object keys of the three shapes the matrix treats as object-level (D7).
        assert [
            urls.is_identifier(segment)
            for segment in (
                "8812",
                "3f1a2b9c-1111-2222-3333-444455556666",
                "0123456789abcdef0123456789abcdef",
            )
        ] == [True, True, True]

    def test_verbs_short_hex_and_hyphenated_slugs_are_not_identifiers(self):
        # A missed negative here turns a verb (or a 15-char token) into an object.
        assert [
            urls.is_identifier(segment)
            for segment in (
                "monthly",
                "items",
                "1234567890abcde",
                "order-8812",
                "",
            )
        ] == [False, False, False, False, False]


class TestObjectIdentifier:
    def test_only_the_last_segment_counts_as_the_object(self):
        # /api/orders/8812/items ends in a verb: the flow is not object-level (D7).
        assert (
            urls.object_identifier("/api/orders/8812"),
            urls.object_identifier("/api/orders/8812/items"),
            urls.object_identifier("/api/reports/monthly"),
            urls.object_identifier("/"),
        ) == ("8812", None, None, None)


class TestEndpointPattern:
    def test_numeric_uuid_and_hex_segments_become_the_same_endpoint(self):
        # The query string is dropped: counts are per resource, not per query.
        urls_under_test = (
            "https://lab.test/api/users/42",
            "https://lab.test/api/users/77?page=2",
            "https://lab.test/api/users/3f1a2b9c-1111-2222-3333-444455556666",
            "https://lab.test/api/users/0123456789abcdef0123456789abcdef",
        )

        assert [urls.endpoint_pattern(url) for url in urls_under_test] == [
            "/api/users/{id}",
            "/api/users/{id}",
            "/api/users/{id}",
            "/api/users/{id}",
        ]

    def test_a_verb_after_the_identifier_stays_literal(self):
        # Only identifier segments are templated; the verb is part of the endpoint.
        assert urls.endpoint_pattern("/api/orders/8812/items") == "/api/orders/{id}/items"

    def test_an_unparsable_url_degrades_to_the_root_endpoint(self):
        # Never raises and never invents a path for garbage input.
        assert (
            urls.endpoint_pattern("not a url"),
            urls.endpoint_pattern("/"),
            urls.endpoint_pattern("https://lab.test"),
        ) == ("/", "/", "/")


class TestStaticExtension:
    def test_the_extension_of_the_last_segment_is_returned_lower_cased(self):
        # The extension is what makes a flow static before any request is built.
        assert [
            urls.static_extension(path)
            for path in (
                "/static/app.js",
                "/img/logo.PNG",
                "/fonts/inter.woff2",
                "/archive.tar.gz",
            )
        ] == [".js", ".png", ".woff2", ".gz"]

    def test_a_path_without_extension_has_none(self):
        # A dot in a directory (or a numeric id) is not an extension: /api/orders/8812
        # must stay a replayable flow.
        assert [
            urls.static_extension(path)
            for path in (
                "/api/orders/8812",
                "/theme",
                "/v1.2/app",
                "/",
                "",
            )
        ] == ["", "", "", "", ""]
