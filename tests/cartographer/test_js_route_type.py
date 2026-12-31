"""Route type classifier: pure decision over the lexical facts of a literal.

The type (``api`` / ``page`` / ``link`` / ``unknown``) is computed here and
NOT persisted nor exposed by the API yet, so the tests pin the pure decision
table and the fact gathering over a real bundle, never a stored field.
"""

from __future__ import annotations

import dataclasses

from pwnproxy.services.cartographer.js_call_context import RouteContext
from pwnproxy.services.cartographer.js_lexer import index_bundle
from pwnproxy.services.cartographer.js_slicer import slice_js_bundle
from pwnproxy.services.cartographer.route_type import (
    RouteTypeFacts,
    classify_route_type,
    route_type_facts,
)
from pwnproxy.services.cartographer.schemas import EndpointEntry


class TestPureDecision:
    def test_http_call_is_api_even_inside_an_href_value(self):
        facts = RouteTypeFacts(
            path_template="/api/v1/items",
            method="POST",
            http_call=True,
            property_key="href",
            container_keys=frozenset({"href"}),
        )
        assert classify_route_type(facts) == "api"

    def test_demonstrated_method_is_api_even_when_path_looks_like_a_page(self):
        facts = RouteTypeFacts(path_template="/settings", method="GET", http_call=True)
        assert classify_route_type(facts) == "api"

    def test_router_object_path_is_page(self):
        facts = RouteTypeFacts(
            path_template="/settings/profile",
            property_key="path",
            container_keys=frozenset({"path", "name", "component"}),
        )
        assert classify_route_type(facts) == "page"

    def test_route_manifest_key_is_page(self):
        facts = RouteTypeFacts(path_template="/dashboard", in_route_manifest=True)
        assert classify_route_type(facts) == "page"

    def test_plain_object_path_without_router_keys_is_unknown(self):
        facts = RouteTypeFacts(
            path_template="/settings/profile",
            property_key="path",
            container_keys=frozenset({"path", "value"}),
        )
        assert classify_route_type(facts) == "unknown"

    def test_link_property_keys_and_anchor_fragments_are_link(self):
        assert (
            classify_route_type(
                RouteTypeFacts(path_template="/account/reset", property_key="href")
            ),
            classify_route_type(
                RouteTypeFacts(path_template="/account/reset", property_key="to")
            ),
            classify_route_type(
                RouteTypeFacts(path_template="/account/reset", property_key="link")
            ),
            classify_route_type(RouteTypeFacts(path_template="/docs/#button")),
        ) == ("link", "link", "link", "link")

    def test_api_path_shape_without_call_is_api(self):
        assert (
            classify_route_type(RouteTypeFacts(path_template="/api/v1/orders")),
            classify_route_type(RouteTypeFacts(path_template="/graphql")),
            classify_route_type(RouteTypeFacts(path_template="/v2/sessions")),
        ) == ("api", "api", "api")

    def test_bare_string_is_unknown(self):
        assert classify_route_type(RouteTypeFacts(path_template="/assets/logo.png")) == "unknown"


def _literal_end(source: str, start: int) -> int:
    quote = source[start]
    pos = start + 1
    while pos < len(source):
        if source[pos] == quote and source[pos - 1] != "\\":
            return pos + 1
        pos += 1
    return len(source)


class TestFactsOverABundle:
    def test_bundle_literals_get_their_lexical_facts(self):
        source = (
            'var routes=[{path:"/settings/profile",name:"profile",'
            'component:"./ProfilePage"}];'
            'var nav={href:"/account/reset",label:"Reset"};'
            'client.post("/api/v1/orders",{orderId: 1});'
            'var raw = "/docs/#button";'
            'var other = "/assets/logo.png";'
        )
        slice_result = slice_js_bundle(source, "app.js")
        index = index_bundle(source)
        context = RouteContext(source, index)
        by_path = {e.path_template: e for e in slice_result.endpoints}

        types: dict[str, str] = {}
        for path, entry in by_path.items():
            start = entry.bundle_offset
            end = _literal_end(source, start)
            facts = context.facts_for(start)
            gathered = route_type_facts(
                source,
                context,
                start,
                end,
                path_template=path,
                method=facts.method,
                http_call=facts.established,
            )
            types[path] = classify_route_type(gathered)

        assert types == {
            "/settings/profile": "page",
            "/account/reset": "link",
            "/api/v1/orders": "api",
            "/docs/#button": "link",
            "/assets/logo.png": "unknown",
        }

    def test_type_is_not_persisted_nor_exposed_on_the_endpoint_contract(self):
        names = {f.name for f in dataclasses.fields(EndpointEntry)}
        assert "route_type" not in names
        assert "type" not in names
        entry = EndpointEntry(
            kind="shadow", method="GET", host="", path_template="/api/v1/items"
        )
        assert "route_type" not in entry.to_dict()
