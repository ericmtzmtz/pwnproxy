import pytest

from pwnproxy.plugins.scanners.xss.payloads import (
    ATTR_BREAKOUT_PAYLOADS,
    COMMENT_BREAKOUT_PAYLOADS,
    HTML_BODY_PAYLOADS,
    JS_STRING_PAYLOADS,
    SVG_NAMESPACE_PAYLOADS,
    URL_CONTEXT_PAYLOADS,
    get_payloads_for_context,
    get_payloads_for_context_for,
)

CONTEXT_LISTS = {
    "html_body": HTML_BODY_PAYLOADS,
    "html_attr": ATTR_BREAKOUT_PAYLOADS,
    "js_string": JS_STRING_PAYLOADS,
    "url": URL_CONTEXT_PAYLOADS,
    "html_comment": COMMENT_BREAKOUT_PAYLOADS,
    "svg_namespace": SVG_NAMESPACE_PAYLOADS,
}

EXPECTED_FAST = {
    "html_body": ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>"],
    "html_attr": ['" onmouseover=alert(1) "', "' onfocus=alert(1) '"],
    "js_string": ["';alert(1)//", "</script><script>alert(1)</script>"],
    "url": ["javascript:alert(1)"],
    "html_comment": ["--><script>alert(1)</script>"],
    "svg_namespace": ["javascript:alert(1)"],
}


class TestPayloadCounts:
    def test_html_body_has_new_payloads(self):
        descs = {p.description for p in HTML_BODY_PAYLOADS}
        assert "WAF evasion via details ontoggle" in descs
        assert "Filter evasion via nested script tags" in descs
        assert "HTML5 video source onerror" in descs
        assert "Cookie exfiltration via fetch" in descs
        assert "Stealth console.log (stored XSS)" in descs
        assert len(HTML_BODY_PAYLOADS) == 17

    def test_attr_has_polyglot(self):
        descs = {p.description for p in ATTR_BREAKOUT_PAYLOADS}
        assert "Polyglot across contexts" in descs
        assert len(ATTR_BREAKOUT_PAYLOADS) == 9

    def test_js_has_template_literal(self):
        descs = {p.description for p in JS_STRING_PAYLOADS}
        assert "Template-literal JS string breakout" in descs
        assert "Cookie steal via fetch breakout" in descs
        assert len(JS_STRING_PAYLOADS) == 7

    def test_url_has_base64(self):
        descs = {p.description for p in URL_CONTEXT_PAYLOADS}
        assert "Javascript confirm dialog" in descs
        assert "Data URI base64-encoded script" in descs
        assert len(URL_CONTEXT_PAYLOADS) == 4

    def test_comment_has_svg(self):
        descs = {p.description for p in COMMENT_BREAKOUT_PAYLOADS}
        assert "HTML comment close + svg onload" in descs
        assert len(COMMENT_BREAKOUT_PAYLOADS) == 3

    def test_svg_namespace_payloads(self):
        assert len(SVG_NAMESPACE_PAYLOADS) == 2


class TestGetPayloadsForContext:
    def test_returns_empty_for_unknown(self):
        assert get_payloads_for_context("unknown") == []

    def test_returns_svg_payloads(self):
        payloads = get_payloads_for_context("svg_namespace")
        assert len(payloads) == 2
        assert all(p.context == "svg_namespace" for p in payloads)


class TestDepthTiers:
    @pytest.mark.parametrize("context", sorted(CONTEXT_LISTS))
    def test_tiers_are_cumulative_supersets(self, context):
        fast = get_payloads_for_context(context, "fast")
        standard = get_payloads_for_context(context, "standard")
        deep = get_payloads_for_context(context, "deep")
        fast_values = [p.value for p in fast]
        standard_values = [p.value for p in standard]
        deep_values = [p.value for p in deep]
        assert set(fast_values) <= set(standard_values) <= set(deep_values)
        assert deep == CONTEXT_LISTS[context]
        assert len(fast_values) >= 1

    @pytest.mark.parametrize("context", sorted(CONTEXT_LISTS))
    def test_fast_returns_exactly_the_canonical_payloads(self, context):
        fast = get_payloads_for_context(context, "fast")
        assert [p.value for p in fast] == EXPECTED_FAST[context]

    def test_all_declared_tiers_are_valid_and_fast_belongs_to_context(self):
        valid = {"fast", "standard", "deep"}
        for context, payloads in CONTEXT_LISTS.items():
            assert {p.tier for p in payloads} <= valid
            for payload in payloads:
                if payload.tier == "fast":
                    assert payload in CONTEXT_LISTS[context]
                    assert payload.value in EXPECTED_FAST[context]

    def test_unknown_context_returns_empty_at_fast(self):
        assert get_payloads_for_context("unknown", "fast") == []

    def test_invalid_depth_raises_value_error(self):
        with pytest.raises(ValueError, match="^invalid depth 'bogus' - expected fast\\|standard\\|deep$"):
            get_payloads_for_context("html_body", "bogus")

    def test_default_depth_returns_full_list(self):
        assert get_payloads_for_context("html_body") == HTML_BODY_PAYLOADS

    def test_bound_helper_filters_by_depth(self):
        fast_html_body = get_payloads_for_context_for("fast")("html_body")
        assert [p.value for p in fast_html_body] == EXPECTED_FAST["html_body"]
        with pytest.raises(ValueError, match="^invalid depth 'bogus' - expected fast\\|standard\\|deep$"):
            get_payloads_for_context_for("bogus")
