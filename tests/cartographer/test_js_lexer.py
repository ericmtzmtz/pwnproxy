"""Lexer contract tests for :mod:`pwnproxy.services.cartographer.js_lexer`.

Each test pins one desync hazard of minified bundles: escaped quotes, comments
with unbalanced braces, regex literals vs division, nested template
literals, comma-separated minified declarator chains, multi-hop callback
resolution across a 100 KB gap, minified-name collisions, resolution budgets
and region-safe windowing.
"""

from __future__ import annotations

import time

from pwnproxy.services.cartographer.js_lexer import (
    BundleBindingIndex,
    balanced_window,
    index_bundle,
    resolve_callback_hops,
)


def _spans_of(index, kind):
    return [span for span in index.non_code_spans if span.kind == kind]


class TestRegionSync:
    def test_escaped_quotes_do_not_desync(self):
        source = (
            'var msg = "he said \\"hi\\""; '
            "var single = 'it\\'s'; "
            "function afterEscapes() { return msg; }"
        )
        index = index_bundle(source)
        assert "afterEscapes" in index.bindings
        strings = _spans_of(index, "string")
        assert len(strings) == 2
        assert source[strings[0].start : strings[0].end] == '"he said \\"hi\\""'
        assert source[strings[1].start : strings[1].end] == "'it\\'s'"

    def test_comment_with_unbalanced_braces_is_skipped(self):
        source = "/* { ((( }}} */ function foo() { bar(1); }"
        index = index_bundle(source)
        assert "foo" in index.bindings
        span = index.bindings["foo"][0]
        assert source[span.start : span.end] == "function foo() { bar(1); }"
        assert span.callees == ("bar",)
        comments = _spans_of(index, "comment")
        assert len(comments) == 1
        assert source[comments[0].start : comments[0].end].startswith("/* {")

    def test_regex_literal_versus_division(self):
        source = (
            "var re = /https?:\\/\\/api\\/v1\\//g; "
            "var q = a / b / c; "
            "function afterMath() { return q; }"
        )
        index = index_bundle(source)
        regexes = _spans_of(index, "regex")
        assert len(regexes) == 1
        assert source[regexes[0].start : regexes[0].end] == "/https?:\\/\\/api\\/v1\\//g"
        # The division chain must not be mistaken for a regex (no desync):
        assert "afterMath" in index.bindings

    def test_nested_template_literals_stay_in_sync(self):
        source = 'const g = `${a ? `${b}/x` : c}/y`; function afterTpl() { return g; }'
        index = index_bundle(source)
        templates = _spans_of(index, "template")
        assert len(templates) == 1
        assert source[templates[0].start : templates[0].end] == "`${a ? `${b}/x` : c}/y`"
        assert "afterTpl" in index.bindings

    def test_empty_source_indexes_nothing(self):
        index = index_bundle("")
        assert index.bindings == {}
        assert index.non_code_spans == []
        assert index.contains_non_code(0) is False


class TestBindingIndex:
    def test_minified_comma_sequence(self):
        source = "let a=1,wz=e=>{return qH(e)},qH=(r,n)=>r===n,z=2;"
        index = index_bundle(source)
        assert set(index.bindings) == {"wz", "qH"}
        wz = index.bindings["wz"][0]
        assert source[wz.start : wz.end] == "wz=e=>{return qH(e)}"
        assert wz.kind == "arrow"
        assert wz.callees == ("qH",)
        qh = index.bindings["qH"][0]
        assert source[qh.start : qh.end] == "qH=(r,n)=>r===n"

    def test_function_declarations_and_async_forms(self):
        source = (
            "function plain(u){ return fetch(u); } "
            "async function loadAll(u){ return fetch(u); } "
            "const k = async (x)=>{ return helper(x); };"
        )
        index = index_bundle(source)
        assert set(index.bindings) == {"plain", "loadAll", "k"}
        plain = index.bindings["plain"][0]
        assert plain.kind == "function"
        assert plain.callees == ("fetch",)
        load_all = index.bindings["loadAll"][0]
        assert source[load_all.start : load_all.end].startswith("async function loadAll")
        assert load_all.callees == ("fetch",)
        k = index.bindings["k"][0]
        assert k.kind == "arrow"
        assert k.callees == ("helper",)

    def test_assignment_to_function_expression(self):
        source = "var handler = function run(evt){ dispatch(evt); };"
        index = index_bundle(source)
        assert "handler" in index.bindings
        span = index.bindings["handler"][0]
        assert span.kind == "function"
        assert span.callees == ("dispatch",)

    def test_member_calls_and_control_flow_are_not_callees(self):
        source = "function f(){ obj.method(1); if (x) { g(2); } return h; }"
        index = index_bundle(source)
        span = index.bindings["f"][0]
        assert span.callees == ("g",)

    def test_contains_non_code_uses_binary_search(self):
        source = 'var s = "payload here"; function f(){}'
        index = index_bundle(source)
        string_span = _spans_of(index, "string")[0]
        inside = (string_span.start + string_span.end) // 2
        assert index.contains_non_code(inside) is True
        assert index.contains_non_code(0) is False
        assert index.contains_non_code(len(source) - 1) is False


def _build_two_hop_source(gap_chars: int = 120_000) -> str:
    """``o -> wz -> qH`` with *gap_chars* of filler between o and wz."""
    filler = "qq=1," * (gap_chars // 6 + 1)
    return (
        "var o=(e)=>{return wz(e)};"
        + filler
        + "wz=(r)=>{return qH(r)},tail=2,qH=(a,b)=>a===b;"
    )


class TestResolveCallbackHops:
    def test_two_hops_across_100kb_gap(self):
        source = _build_two_hop_source()
        assert len(source) > 100_000
        index = index_bundle(source)
        joined, hops = resolve_callback_hops(source, index, "o", max_hops=3)
        assert hops == 3
        assert "wz=(r)=>{return qH(r)}" in joined
        assert "qH=(a,b)=>a===b" in joined
        # Default budget of 2 hops stops after resolving wz.
        joined2, hops2 = resolve_callback_hops(source, index, "o")
        assert hops2 == 2
        assert "wz=" in joined2
        assert "qH=(a,b)" not in joined2

    def test_unknown_identifier_resolves_to_nothing(self):
        source = _build_two_hop_source(gap_chars=60)
        index = index_bundle(source)
        assert resolve_callback_hops(source, index, "ghost") == ("", 0)

    def test_collision_picks_binding_nearest_anchor(self):
        far = "var farpad=1;" * 200
        source = f"o=(x)=>{{return FAAR(x)}};{far}mid=3;o=(y)=>{{return NEAR(y)}};end=4;"
        index = index_bundle(source)
        assert len(index.bindings["o"]) == 2
        anchor = source.index("NEAR")
        joined, _hops = resolve_callback_hops(source, index, "o", anchor_offset=anchor)
        assert "NEAR" in joined
        assert "FAAR" not in joined

    def test_unique_name_is_found_whole_file_far_from_anchor(self):
        source = _build_two_hop_source()
        index = index_bundle(source)
        # Anchor at offset 0 but wz/qH live past 100 KB: unique names still resolve.
        joined, hops = resolve_callback_hops(source, index, "qH", anchor_offset=0)
        assert hops == 1
        assert "qH=(a,b)=>a===b" in joined

    def test_max_total_chars_caps_resolution(self):
        source = _build_two_hop_source(gap_chars=60)
        index = index_bundle(source)
        root = index.bindings["o"][0]
        root_len = root.end - root.start
        joined, hops = resolve_callback_hops(
            source, index, "o", max_hops=3, max_total_chars=root_len
        )
        assert hops == 1
        assert joined == source[root.start : root.end]


class TestBalancedWindow:
    def test_does_not_split_a_long_string(self):
        long_string = '"' + "x" * 500 + '"'
        source = "var a=1; var s = " + long_string + "; function z(){}"
        anchor = source.index(long_string) + 250
        start, end, text = balanced_window(source, anchor)
        assert start <= anchor < end
        assert text.startswith('"')
        assert source[start:end].count('"') == 2  # both quotes inside the window

    def test_does_not_split_a_comment(self):
        # Comment longer than pre_chars + anchor depth: the raw window would
        # start inside it, so the boundary must snap to the opening "/*".
        comment = "/* " + "d" * 600 + " */"
        source = "var a=1; " + comment + " function w(){}"
        anchor = source.index(comment) + 400
        start, _end, text = balanced_window(source, anchor)
        assert text.startswith("/*")

    def test_plain_code_window_is_centered_on_the_anchor(self):
        source = "code;" * 600  # 3000 chars: room for a full 750-char window
        anchor = 1500
        start, end, text = balanced_window(source, anchor, pre_chars=220, max_chars=750)
        assert end - start == 750
        assert start == anchor - 220
        assert text == source[start:end]


class TestNestedAssignmentRegression:
    """Deeply nested ``a0=(a1=(…))`` RHS expressions stay linear.

    Closure/IIFE bundles (e.g. ``recaptcha__en.js``) chain assignments whose
    right-hand side is a parenthesised expression. The parameter-list skipper
    used to run the full MUTATING ``_step`` scanner over arbitrary
    expressions, so every nested ``y = (…)`` re-scanned the rest of the file
    once per level (2^30 passes, 10+ GB of duplicated spans, minutes of CPU).
    The read-only scanner must abort oversized parameter lists in O(1) and
    never re-record regions.

    The cost bound is RELATIVE: the nested bundle is timed against a flat
    bundle of the same filler and length, built and measured on the same
    machine in the same run. An absolute wall-clock ceiling measures machine
    throughput, not the lexer's complexity: it failed on a loaded CI runner
    (0.271 s and 0.328 s) with no change to ``js_lexer.py``. The ratio
    nested/flat stays flat when the scan is linear (1.1-1.3 measured here) and
    grows exponentially when the skipper re-scans (a reconstruction of the mutating
    scanner: 6x the flat cost at depth 6, 238x at depth 12 on a small bundle,
    and the test shape uses depth 30).
    """

    def test_deeply_nested_paren_assignments_stay_linear(self):
        inner = "function named(){ var x = 1; return fetch(x); }"
        nested_expr = f"({inner})()"
        for k in range(29, -1, -1):
            nested_expr = f"a{k}=({nested_expr})"
        flat_expr = f"({inner})()"
        # Reference source: the same shape without the 30 assignment levels,
        # with the same filler units so both bundles are the same size (they
        # differ only by the nesting, ~250 chars out of 850 KB).
        filler_unit = 'fetch("/api/v1/x");var q=1;/*' + "p" * 30 + "*/"
        filler = filler_unit * (850_000 // len(filler_unit) + 1)
        nested_source = nested_expr + filler
        flat_source = flat_expr + filler
        assert len(nested_source) >= 850_000
        assert len(flat_source) >= 850_000
        assert abs(len(nested_source) - len(flat_source)) < 1_000

        # Alternate flat/nested three times and compare the minimum of each:
        # taking the minimum on both sides filters out a one-off stall.
        flat_times: list[float] = []
        nested_times: list[float] = []
        nested_indexes: list[BundleBindingIndex] = []
        for _ in range(3):
            start = time.perf_counter()
            index_bundle(flat_source)
            flat_times.append(time.perf_counter() - start)
            start = time.perf_counter()
            nested_indexes.append(index_bundle(nested_source))
            nested_times.append(time.perf_counter() - start)

        assert min(nested_times) <= 3 * min(flat_times)
        index = nested_indexes[-1]
        # No duplicated spans: re-scan passes must not re-record regions.
        keys = [(span.start, span.end) for span in index.non_code_spans]
        assert len(keys) == len(set(keys))
        # The real binding inside the IIFE is still resolved.
        assert "named" in index.bindings
        span = index.bindings["named"][0]
        assert nested_source[span.start : span.end] == inner
        assert span.callees == ("fetch",)