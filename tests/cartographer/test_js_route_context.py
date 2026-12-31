"""Per-call context contract for the deterministic JS route extraction.

Each route literal is attributed the facts of the CALL that carries it — its
method, body/query keys, GraphQL operation name, literal prefix and the text
read for gates and sink tags — never the facts of a neighbouring call that
happens to sit inside the same merged anchor window.

Expectations come from the extraction contract, not from observed output.
Synthetic fixtures only: hosts under ``*.example.test`` and invented paths.
"""

from __future__ import annotations

from pwnproxy.services.cartographer.js_slicer import slice_js_bundle


def _rows(source: str, asset: str = "app.js"):
    """Full endpoint rows (all attributed fields) as sorted tuples."""
    result = slice_js_bundle(source, asset)
    return sorted(
        (
            e.method,
            e.host,
            e.path_template,
            e.operation_key,
            tuple(e.body_keys),
            tuple(e.query_keys),
            tuple(e.required_gates),
            tuple(e.sink_tags),
        )
        for e in result.endpoints
    )


class TestNeighbourIsolation:
    def test_method_and_body_come_from_each_calls_own_context(self):
        source = (
            'a.get("/api/orders");'
            'b.post("/api/users/delete",{userId:x,reason:y});'
            'c.delete("/api/cart");'
        )
        assert _rows(source) == [
            ("DELETE", "", "/api/cart", "", (), (), (), ()),
            ("GET", "", "/api/orders", "", (), (), (), ()),
            ("POST", "", "/api/users/delete", "", ("userId", "reason"), (), (), ()),
        ]

    def test_body_keys_of_one_call_do_not_attach_to_a_neighbouring_get(self):
        source = (
            'client.post("/api/v1/orders",{orderId: o, coupon: c});'
            'client.get("/api/v1/profile");'
        )
        assert _rows(source) == [
            ("GET", "", "/api/v1/profile", "", (), (), (), ()),
            ("POST", "", "/api/v1/orders", "", ("orderId", "coupon"), (), (), ()),
        ]

    def test_gates_and_sink_tags_of_one_call_do_not_leak_to_a_neighbour(self):
        source = (
            'client.post("/api/v1/hooks",{webhookUrl: u, headers: h});'
            'client.get("/api/v1/status", {guard: isAdmin});'
        )
        assert _rows(source) == [
            ("GET", "", "/api/v1/status", "", (), (), ("isAdmin",), ()),
            (
                "POST",
                "",
                "/api/v1/hooks",
                "",
                ("webhookUrl",),
                (),
                (),
                ("ssrf_webhook_candidate",),
            ),
        ]

    def test_multiple_calls_in_one_object_argument_keep_their_own_method(self):
        source = 'var r = [{a: c.get("/api/v1/one")}, {b: c.post("/api/v1/two", {k: v})}];'
        assert _rows(source) == [
            ("GET", "", "/api/v1/one", "", (), (), (), ()),
            ("POST", "", "/api/v1/two", "", ("k",), (), (), ()),
        ]


class TestMethodVocabulary:
    def test_fetch_without_options_is_get_and_opaque_options_are_unknown(self):
        source = (
            'fetch("/api/v1/plain");'
            'fetch("/api/v1/opaque", requestOptions);'
            'fetch("/api/v1/patched", {method: "PATCH", body: JSON.stringify({title: t})});'
        )
        assert _rows(source) == [
            ("GET", "", "/api/v1/plain", "", (), (), (), ()),
            ("PATCH", "", "/api/v1/patched", "", ("title",), (), (), ()),
            ("UNKNOWN", "", "/api/v1/opaque", "", (), (), (), ()),
        ]

    def test_axios_config_object(self):
        source = (
            'axios({url: "/api/v1/items", method: "post", data: {name: n}, '
            "params: {page: p, size: s}});"
        )
        assert _rows(source) == [
            ("POST", "", "/api/v1/items", "", ("name",), ("page", "size"), (), ()),
        ]

    def test_axios_config_object_with_non_literal_method_is_unknown(self):
        source = 'axios({url: "/api/v1/items", method: verb, data: {name: n}});'
        assert _rows(source) == [
            ("UNKNOWN", "", "/api/v1/items", "", ("name",), (), (), ()),
        ]

    def test_jquery_ajax_config_object(self):
        source = '$.ajax({url: "/legacy/v1/run", type: "PUT", data: {flag: f}});'
        assert _rows(source) == [
            ("PUT", "", "/legacy/v1/run", "", ("flag",), (), (), ()),
        ]

    def test_xhr_open_literal_method(self):
        source = 'xhr.open("DELETE", "/api/v1/sessions/42");'
        assert _rows(source) == [
            ("DELETE", "", "/api/v1/sessions/{param}", "", (), (), (), ()),
        ]

    def test_indirect_call_form_and_form_suffix(self):
        source = '(0,x.PostForm)("/api/v1/uploads", {fileId: f});'
        assert _rows(source) == [
            ("POST", "", "/api/v1/uploads", "", ("fileId",), (), (), ()),
        ]

    def test_uppercase_verb_members(self):
        source = 'c.Post("/api/v1/a", {x: 1});c.Put("/api/v1/b", {y: 2});c.Delete("/api/v1/c");'
        assert _rows(source) == [
            ("DELETE", "", "/api/v1/c", "", (), (), (), ()),
            ("POST", "", "/api/v1/a", "", ("x",), (), (), ()),
            ("PUT", "", "/api/v1/b", "", ("y",), (), (), ()),
        ]

    def test_method_option_only_counts_inside_the_call(self):
        source = (
            'client.post("/api/v1/first", {k: v});'
            'var cfg = {method: "PUT"};'
            'client.patch("/api/v1/second");'
        )
        assert _rows(source) == [
            ("PATCH", "", "/api/v1/second", "", (), (), (), ()),
            ("POST", "", "/api/v1/first", "", ("k",), (), (), ()),
        ]

    def test_params_option_becomes_query_keys_not_body_keys(self):
        source = 'client.get("/api/v1/list", {params: {page: p, size: s}});'
        assert _rows(source) == [
            ("GET", "", "/api/v1/list", "", (), ("page", "size"), (), ()),
        ]

    def test_transport_option_keys_are_never_body_keys(self):
        source = (
            'client.post("/api/v1/upload", {headers: {"x-a": 1}, credentials: c, '
            "timeout: 1000});"
        )
        assert _rows(source) == [
            ("POST", "", "/api/v1/upload", "", (), (), (), ()),
        ]

    def test_scope_gate_in_the_call_is_kept_while_xml_urn_is_not(self):
        source = (
            'client.post("/api/v1/audit", {scope: hasScope("organization:audit:write"), '
            'headers: {"x-ns": "urn:schemas-microsoft-com:vml"}});'
        )
        assert _rows(source) == [
            (
                "POST",
                "",
                "/api/v1/audit",
                "",
                ("scope",),
                (),
                ("organization:audit:write",),
                ("admin_mutation",),
            ),
        ]

    def test_rpc_style_post_options_object_is_not_a_body(self):
        source = 'Yn.Post("/orders", {prefix: "/portal", timeout: 5});'
        assert _rows(source) == [
            ("POST", "", "/portal/orders", "", (), (), (), ()),
            ("UNKNOWN", "", "/portal", "", (), (), (), ()),
        ]


class TestMethodNeedsProof:
    """A method is asserted only when the call's own code proves it."""

    def test_axios_url_and_config_argument(self):
        source = (
            'axios("/api/v1/a",{method:"post",data:{k:1}});'
            'axios("/api/v1/b", requestConfig);'
            'axios("/api/v1/c");'
        )
        assert _rows(source) == [
            ("GET", "", "/api/v1/c", "", (), (), (), ()),
            ("POST", "", "/api/v1/a", "", ("k",), (), (), ()),
            ("UNKNOWN", "", "/api/v1/b", "", (), (), (), ()),
        ]

    def test_jquery_ajax_url_and_options_argument(self):
        source = (
            '$.ajax("/legacy/v1/run",{type:"PUT",data:{flag:f}});'
            '$.ajax("/legacy/v1/opaque", opts);'
        )
        assert _rows(source) == [
            ("PUT", "", "/legacy/v1/run", "", ("flag",), (), (), ()),
            ("UNKNOWN", "", "/legacy/v1/opaque", "", (), (), (), ()),
        ]

    def test_spread_in_options_blocks_the_method_unless_the_literal_is_after_it(self):
        source = (
            'fetch("/api/v1/spread-only",{...o});'
            'fetch("/api/v1/spread-before",{...o, method:"POST"});'
            'fetch("/api/v1/spread-after",{method:"POST", ...o});'
            'axios("/api/v1/axios-spread",{...o});'
            'axios("/api/v1/axios-after",{...o, method:"PUT"});'
            'axios({url:"/api/v1/axios-config-spread", ...o});'
            '$.ajax("/legacy/v1/ajax-spread",{...o});'
            '$.ajax("/legacy/v1/ajax-after",{...o, type:"DELETE"});'
        )
        assert _rows(source) == [
            ("DELETE", "", "/legacy/v1/ajax-after", "", (), (), (), ()),
            ("POST", "", "/api/v1/spread-before", "", (), (), (), ()),
            ("PUT", "", "/api/v1/axios-after", "", (), (), (), ()),
            ("UNKNOWN", "", "/api/v1/axios-config-spread", "", (), (), (), ()),
            ("UNKNOWN", "", "/api/v1/axios-spread", "", (), (), (), ()),
            ("UNKNOWN", "", "/api/v1/spread-after", "", (), (), (), ()),
            ("UNKNOWN", "", "/api/v1/spread-only", "", (), (), (), ()),
            ("UNKNOWN", "", "/legacy/v1/ajax-spread", "", (), (), (), ()),
        ]

    def test_unreadable_options_object_is_unknown_not_optionless(self):
        long_value = "x" * 2100
        source = (
            f'fetch("/api/v1/long",{{headers:{{x:"{long_value}"}},method:"POST"}});'
            'fetch("/api/v1/computed",{[key]: 1, method: "POST"});'
            'fetch("/api/v1/open", {method: "POST");'
        )
        assert _rows(source) == [
            ("UNKNOWN", "", "/api/v1/computed", "", (), (), (), ()),
            ("UNKNOWN", "", "/api/v1/long", "", (), (), (), ()),
            ("UNKNOWN", "", "/api/v1/open", "", (), (), (), ()),
        ]

    def test_literal_inside_a_callback_argument_is_not_the_outer_calls_url(self):
        source = (
            'q.get(function(){return zz("/api/v1/in-function")});'
            'q.get(() => zz("/api/v1/arrow-paren"));'
            'q.get(x => zz("/api/v1/arrow-bare"));'
            'var w=function(u){return q.get(function(){return zz(u)})};'
            'w("/api/v1/wrapped-callback");'
        )
        assert _rows(source) == [
            ("UNKNOWN", "", "/api/v1/arrow-bare", "", (), (), (), ()),
            ("UNKNOWN", "", "/api/v1/arrow-paren", "", (), (), (), ()),
            ("UNKNOWN", "", "/api/v1/in-function", "", (), (), (), ()),
            ("UNKNOWN", "", "/api/v1/wrapped-callback", "", (), (), (), ()),
        ]

    def test_bare_lowercase_verbs_are_not_http_but_member_and_uppercase_are(self):
        source = (
            'get("/api/v1/bare-get");'
            'post("/api/v1/bare-post", {k: 1});'
            'a.get("/api/v1/member-get");'
            'Post("/api/v1/bare-upper", {k: 2});'
        )
        assert _rows(source) == [
            ("GET", "", "/api/v1/member-get", "", (), (), (), ()),
            ("POST", "", "/api/v1/bare-upper", "", ("k",), (), (), ()),
            ("UNKNOWN", "", "/api/v1/bare-get", "", (), (), (), ()),
            ("UNKNOWN", "", "/api/v1/bare-post", "", (), (), (), ()),
        ]


class TestBodyKeysFromTheBodyArgument:
    """Body keys come from the body value, not from an options wrapper."""

    def test_options_object_with_data_and_prefix_takes_the_data_value(self):
        source = 'c.post("/api/e",{data:{k:1},prefix:"/v1"});'
        assert _rows(source) == [
            ("POST", "", "/v1/api/e", "", ("k",), (), (), ()),
        ]

    def test_options_object_with_body_key_and_headers(self):
        source = 'c.post("/api/h",{body:{x:1,y:2},headers:{a:1}});'
        assert _rows(source) == [
            ("POST", "", "/api/h", "", ("x", "y"), (), (), ()),
        ]

    def test_body_object_with_a_real_data_field_keeps_its_own_keys(self):
        source = 'c.post("/api/i",{data:{k:1}});c.post("/api/j",{data:{k:1},id:5});'
        assert _rows(source) == [
            ("POST", "", "/api/i", "", ("data",), (), (), ()),
            ("POST", "", "/api/j", "", ("data", "id"), (), (), ()),
        ]

    def test_options_only_object_is_not_a_body(self):
        source = 'c.post("/api/n",{prefix:"/v2",headers:{a:1}});'
        assert _rows(source) == [
            ("POST", "", "/v2/api/n", "", (), (), (), ()),
        ]

    def test_identifier_bound_to_one_literal_object_in_the_same_scope(self):
        source = 'function s(n){var b={name:n,role:1};return c.post("/api/f",b)}'
        assert _rows(source) == [
            ("POST", "", "/api/f", "", ("name", "role"), (), (), ()),
        ]

    def test_ambiguous_or_unproven_identifiers_yield_no_body_keys(self):
        source = (
            'function s(n){var b={name:n};b={role:1};return c.post("/api/f",b)}'
            'function t(n){var b={name:n};return c.post("/api/g",b)}'
            'var outer={name:1};function u(outer){return c.post("/api/h",outer)}'
            'function other(){var z={name:1};}function v(){return c.post("/api/k",z)}'
            'var built=makeBody();c.post("/api/m",built);'
        )
        assert _rows(source) == [
            ("POST", "", "/api/f", "", (), (), (), ()),
            ("POST", "", "/api/g", "", ("name",), (), (), ()),
            ("POST", "", "/api/h", "", (), (), (), ()),
            ("POST", "", "/api/k", "", (), (), (), ()),
            ("POST", "", "/api/m", "", (), (), (), ()),
        ]


class TestWrappers:
    def test_named_wrapper_resolves_to_its_definition(self):
        source = (
            'var f=function(u){return fetch(u,{method:"POST"})};'
            'f("/api/v1/wrapped");'
        )
        assert _rows(source) == [
            ("POST", "", "/api/v1/wrapped", "", (), (), (), ()),
        ]

    def test_wrapper_prefix_only_applies_when_literal(self):
        source = (
            'var d=function(u){return (0,v.Post)(u,{prefix:"/portal"})};'
            'd("/orders");'
            'var e=function(u,p){return (0,v.Post)(u,{prefix:p})};'
            'e("/invoices");'
        )
        assert _rows(source) == [
            ("POST", "", "/invoices", "", (), (), (), ()),
            ("POST", "", "/portal/orders", "", (), (), (), ()),
            ("UNKNOWN", "", "/portal", "", (), (), (), ()),
        ]

    def test_wrapper_redefined_in_another_scope_uses_the_visible_one(self):
        source = (
            "function pageA(){var f=function(u){return fetch(u,{method:'POST'})};"
            "f('/api/v1/a');}"
            " function pageB(){var f=function(u){return fetch(u,{method:'DELETE'})};"
            "f('/api/v1/b');}"
        )
        assert _rows(source) == [
            ("DELETE", "", "/api/v1/b", "", (), (), (), ()),
            ("POST", "", "/api/v1/a", "", (), (), (), ()),
        ]

    def test_wrapper_definition_in_a_sibling_scope_is_not_visible(self):
        source = (
            "function pageA(){var f=function(u){return fetch(u,{method:'POST'})};"
            "f('/api/v1/a');}"
            " function pageB(){f('/api/v1/b');}"
        )
        assert _rows(source) == [
            ("POST", "", "/api/v1/a", "", (), (), (), ()),
            ("UNKNOWN", "", "/api/v1/b", "", (), (), (), ()),
        ]

    def test_wrapper_parameter_shadows_outer_wrapper_name(self):
        source = (
            "var f=function(u){return fetch(u,{method:'POST'})};"
            "function page(f){f('/api/v1/shadowed');}"
            "f('/api/v1/visible');"
        )
        assert _rows(source) == [
            ("POST", "", "/api/v1/visible", "", (), (), (), ()),
            ("UNKNOWN", "", "/api/v1/shadowed", "", (), (), (), ()),
        ]

    def test_wrapper_cycle_terminates_without_guessing(self):
        source = (
            "var f=function(u){return g(u)};"
            "var g=function(u){return f(u)};"
            "f('/api/v1/cyclic');"
        )
        assert _rows(source) == [
            ("UNKNOWN", "", "/api/v1/cyclic", "", (), (), (), ()),
        ]

    def test_wrapper_hops_are_bounded_to_three(self):
        source = (
            'var w1=function(u){return fetch(u,{method:"POST"})};'
            'var w2=function(u){return w1(u)};'
            'var w3=function(u){return w2(u)};'
            'var w4=function(u){return w3(u)};'
            'w3("/api/v1/three");'
            'w4("/api/v1/four");'
        )
        assert _rows(source) == [
            ("POST", "", "/api/v1/three", "", (), (), (), ()),
            ("UNKNOWN", "", "/api/v1/four", "", (), (), (), ()),
        ]

    def test_wrapper_reassigned_to_a_non_callable_is_not_used_afterwards(self):
        source = (
            'var f=function(u){return fetch(u,{method:"POST"})};'
            'f("/api/v1/before");'
            "f={value:1};"
            'f("/api/v1/after");'
        )
        assert _rows(source) == [
            ("POST", "", "/api/v1/before", "", (), (), (), ()),
            ("UNKNOWN", "", "/api/v1/after", "", (), (), (), ()),
        ]

    def test_curried_wrapper_takes_method_prefix_and_body_from_both_calls(self):
        source = (
            'var V=function(e){return function(t){return (0,Yn.Post)(e,t,'
            '{prefix:"/pre"})}};'
            'V("/items")({name: n, count: 1});'
        )
        assert _rows(source) == [
            ("POST", "", "/pre/items", "", ("name", "count"), (), (), ()),
        ]

    def test_curried_wrapper_without_second_call_keeps_method_only(self):
        source = (
            'var V=function(e){return function(t){return (0,Yn.Post)(e,t,'
            '{method:"POST",body:t})}};'
            'var pending = V("/items");'
        )
        assert _rows(source) == [
            ("POST", "", "/items", "", (), (), (), ()),
        ]


class TestNonHttpLookalikes:
    def test_map_set_headers_and_search_params_get_delete_are_not_http(self):
        source = (
            "const headers = new Headers();"
            'headers.get("/api/v1/thing");'
            "const set = new Set();"
            'set.delete("/api/v1/tag");'
            "const m = new Map();"
            'm.get("/api/v1/key");'
            'searchParams.get("/api/v1/search");'
            'params.delete("/api/v1/filter");'
        )
        assert _rows(source) == [
            ("UNKNOWN", "", "/api/v1/filter", "", (), (), (), ()),
            ("UNKNOWN", "", "/api/v1/key", "", (), (), (), ()),
            ("UNKNOWN", "", "/api/v1/search", "", (), (), (), ()),
            ("UNKNOWN", "", "/api/v1/tag", "", (), (), (), ()),
            ("UNKNOWN", "", "/api/v1/thing", "", (), (), (), ()),
        ]

    def test_set_bound_in_the_same_scope_is_not_http_but_another_name_still_is(self):
        source = (
            "function a(){var s=new Set();s.delete('/api/v1/a');}"
            "function b(){var s=client;s.delete('/api/v1/b');}"
        )
        assert _rows(source) == [
            ("DELETE", "", "/api/v1/b", "", (), (), (), ()),
            ("UNKNOWN", "", "/api/v1/a", "", (), (), (), ()),
        ]

    def test_replace_find_concat_and_create_element_are_not_http(self):
        source = (
            's.replace("/api/v1/old", "/api/v1/new");'
            'n.find("/api/v1/workbook");'
            '"x".concat("/api/v1/joined");'
            'n.createElement("a",{href:"/api/v1/href"});'
        )
        assert _rows(source) == [
            ("UNKNOWN", "", "/api/v1/href", "", (), (), (), ()),
            ("UNKNOWN", "", "/api/v1/joined", "", (), (), (), ()),
            ("UNKNOWN", "", "/api/v1/new", "", (), (), (), ()),
            ("UNKNOWN", "", "/api/v1/old", "", (), (), (), ()),
            ("UNKNOWN", "", "/api/v1/workbook", "", (), (), (), ()),
        ]

    def test_router_objects_produce_no_body_keys(self):
        source = (
            'var routes=[{path:"/settings/profile",name:"profile",'
            'component:"./ProfilePage"}];'
        )
        assert _rows(source) == [
            ("UNKNOWN", "", "/settings/profile", "", (), (), (), ()),
        ]

    def test_router_objects_inside_a_helper_wrapper_get_no_body_keys(self):
        """A route literal inside a non-HTTP helper call gets no body/query keys.

        The helper wrapper (an arrow argument to an unknown function) and the
        sibling options object of that same call are not an HTTP request: the
        literal's own call proves no method, so nothing about a body is read.
        """
        source = (
            'const routes = O(()=>[{path:"/campaign/destination",label:"x",type:1}],'
            '{params:{id:5},query:{q:1}});'
            'moment("/api/v1/format", {method:"POST", data:{k:1}});'
        )
        assert _rows(source) == [
            ("UNKNOWN", "", "/api/v1/format", "", (), (), (), ()),
            ("UNKNOWN", "", "/campaign/destination", "", (), (), (), ()),
        ]


class TestLiteralRejections:
    def test_comment_versus_string_containing_comment_marker(self):
        source = (
            'var s = "text /* with a marker";'
            'client.post("/api/v1/real", {k: v});'
            '/* "/api/v1/in-block-comment" */'
            '// "/api/v1/in-line-comment"'
        )
        assert _rows(source) == [
            ("POST", "", "/api/v1/real", "", ("k",), (), (), ()),
        ]

    def test_block_source_map_comments_and_control_characters_are_rejected(self):
        source = (
            '/*# sourceMappingURL=https://cdn.example.test/app.js.map */\n'
            'var a = "/*# sourceURL=https://cdn.example.test/app.js";\n'
            'var b = "/api/v1/ctrl\x07bell";\n'
            'fetch("/api/v1/ok", {method: "GET"});'
        )
        assert _rows(source) == [
            ("GET", "", "/api/v1/ok", "", (), (), (), ()),
        ]

    def test_template_interpolation_and_neighbouring_call(self):
        source = (
            "var t = `${base}/api/v1/users/${userId}`;"
            'fetch(t, {method: "DELETE"});'
        )
        assert _rows(source) == [
            ("UNKNOWN", "", "/api/v1/users/{param}", "", (), (), (), ()),
        ]

    def test_template_literal_in_a_call_keeps_its_call_method(self):
        source = (
            'client.put(`/api/v1/orgs/${orgId}/settings`, {theme: theme});'
            'fetch(`${base}/v1/items/${itemId}`);'
        )
        assert _rows(source) == [
            ("GET", "", "/v1/items/{param}", "", (), (), (), ()),
            ("PUT", "", "/api/v1/orgs/{param}/settings", "", ("theme",), (), (), ()),
        ]

    def test_truncated_bundle_does_not_crash_and_does_not_guess(self):
        source = 'client.post("/api/v1/truncated"'
        assert _rows(source) == [
            ("UNKNOWN", "", "/api/v1/truncated", "", (), (), (), ()),
        ]
        open_string = 'client.post("/api/v1/open", {body: "unterminated'
        assert _rows(open_string) == [
            ("UNKNOWN", "", "/api/v1/open", "", (), (), (), ()),
        ]


class TestJqueryGetDataIsQuery:
    """jQuery sends ``data`` of a GET in the query string, never in a body."""

    def test_ajax_config_object_get_data_becomes_query_keys(self):
        source = '$.ajax({url: "/legacy/v1/list", method: "GET", data: {q: t, page: p}});'
        assert _rows(source) == [
            ("GET", "", "/legacy/v1/list", "", (), ("q", "page"), (), ()),
        ]

    def test_ajax_type_get_spelling_becomes_query_keys(self):
        source = '$.ajax({url: "/legacy/v1/search", type: "GET", data: {scope: s}});'
        assert _rows(source) == [
            ("GET", "", "/legacy/v1/search", "", (), ("scope",), (), ()),
        ]

    def test_ajax_url_and_options_argument_get_data_becomes_query_keys(self):
        source = '$.ajax("/legacy/v1/filter", {method: "GET", data: {city: c}});'
        assert _rows(source) == [
            ("GET", "", "/legacy/v1/filter", "", (), ("city",), (), ()),
        ]

    def test_ajax_post_keeps_data_as_body_keys(self):
        source = '$.ajax({url: "/legacy/v1/submit", method: "POST", data: {form: f}});'
        assert _rows(source) == [
            ("POST", "", "/legacy/v1/submit", "", ("form",), (), (), ()),
        ]

    def test_get_shorthand_second_argument_becomes_query_keys(self):
        source = '$.get("/legacy/v1/items", {q: t, limit: n});'
        assert _rows(source) == [
            ("GET", "", "/legacy/v1/items", "", (), ("q", "limit"), (), ()),
        ]

    def test_post_shorthand_keeps_data_as_body_keys(self):
        source = '$.post("/legacy/v1/orders", {sku: s, qty: n});'
        assert _rows(source) == [
            ("POST", "", "/legacy/v1/orders", "", ("sku", "qty"), (), (), ()),
        ]

    def test_jquery_namespace_and_get_without_data(self):
        source = (
            'jQuery.ajax({url: "/legacy/v1/ns", method: "GET", data: {k: v}});'
            '$.get("/legacy/v1/plain");'
        )
        assert _rows(source) == [
            ("GET", "", "/legacy/v1/ns", "", (), ("k",), (), ()),
            ("GET", "", "/legacy/v1/plain", "", (), (), (), ()),
        ]


class TestMethodFixedByNameIgnoresOptionsObject:
    """A wrapper named ``Post`` fixes POST; its options argument proves nothing."""

    def test_indirect_post_with_spread_options_stays_post(self):
        source = '(0,x.Post)("/api/v1/orders", {...o});'
        assert _rows(source) == [
            ("POST", "", "/api/v1/orders", "", (), (), (), ()),
        ]

    def test_indirect_post_with_spread_before_method_option_stays_post(self):
        source = '(0,x.Post)("/api/v1/items", {...o, method: "GET"});'
        assert _rows(source) == [
            ("POST", "", "/api/v1/items", "", (), (), (), ()),
        ]

    def test_post_member_with_computed_key_options_stays_post(self):
        source = 'api.Post("/api/v1/computed", {[k]: v});'
        assert _rows(source) == [
            ("POST", "", "/api/v1/computed", "", (), (), (), ()),
        ]

    def test_post_member_with_identifier_options_stays_post(self):
        source = 'api.Post("/api/v1/opaque", opts);'
        assert _rows(source) == [
            ("POST", "", "/api/v1/opaque", "", (), (), (), ()),
        ]

    def test_post_form_wrapper_with_spread_options_stays_post(self):
        source = '(0,c.PostForm)("/api/v1/upload", {...o});'
        assert _rows(source) == [
            ("POST", "", "/api/v1/upload", "", (), (), (), ()),
        ]


class TestOperationNamesPerCall:
    def test_operation_name_of_one_graphql_call_does_not_leak_to_another(self):
        source = (
            'fetch("/graphql", {method: "POST", body: JSON.stringify('
            '{query: q, operationName: "UpdateRole"})});'
            'fetch("/graphql", {method: "POST", body: JSON.stringify('
            '{query: q2, operationName: "Viewer"})});'
        )
        assert _rows(source) == [
            (
                "POST",
                "",
                "/graphql",
                "UpdateRole",
                ("query", "operationName"),
                (),
                (),
                (),
            ),
            (
                "POST",
                "",
                "/graphql",
                "Viewer",
                ("query", "operationName"),
                (),
                (),
                (),
            ),
        ]

    def test_inline_graphql_operation_name_from_bound_template(self):
        source = (
            'var q = `mutation CreateToken { createToken(name: "x") }`;'
            'client.post("/graphql", {query: q});'
        )
        assert _rows(source) == [
            ("POST", "", "/graphql", "CreateToken", ("query",), (), (), ()),
        ]
