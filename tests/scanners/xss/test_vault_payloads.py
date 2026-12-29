"""Regression tests for the vault-sourced XSS payloads (step 3 of the depth series).

Every payload from the vault list is checked against the payload registry (depth
filtering and its declared tier) and against the real exploitable gate
(``ContextAnalyzer.is_exploitable``) using one template body per context.
None of them may be reachable at ``depth="fast"``.
"""

import pytest

from pwnproxy.plugins.scanners.xss.context import ContextAnalyzer, ReflectionContext
from pwnproxy.plugins.scanners.xss.payloads import get_payloads_for_context

# (context, value, tier, description) — the exact contract of the vault additions.
VAULT_PAYLOADS = [
    ("html_body", "<svg/onload=alert(1)>", "standard", "SVG onload without space (slash form)"),
    ("html_body", "<ScRiPt>alert(1)</ScRiPt>", "standard", "Mixed-case script tag"),
    ("html_body", "<video src=1 onerror=alert(1)>", "standard", "Video src onerror handler"),
    ("html_body", "<input autofocus onfocus=alert(1)>", "standard", "Input autofocus onfocus handler"),
    ("html_body", "<img src=x onerror=alert('XSS');>", "deep", "Img onerror with quoted alert"),
    (
        "html_body",
        '<image xlink:href="http://127.0.0.1/x.svg">',
        "deep",
        "SVG image xlink:href remote SVG",
    ),
    ("html_attr", '"><svg onload=alert(1)>', "standard", "Double-quote breakout into svg onload"),
    ("html_attr", '" autofocus onfocus="alert(1)', "standard", "Attribute injection autofocus onfocus"),
    ("html_attr", '"><img src=x onerror=alert(1)>', "standard", "Double-quote breakout into img onerror"),
    ("html_attr", '" onmouseover="alert(1)', "deep", "Attribute injection onmouseover"),
    ("js_string", "\\';alert(1)//", "standard", "Escaped single-quote JS string breakout"),
]

CONTEXT_BODIES = {
    "html_body": "<div>{payload}</div>",
    "html_attr": '<input value="{payload}">',
    "js_string": '<script>var x = "{payload}"</script>',
}

EXPECTED_CONTEXT = {
    "html_body": ReflectionContext.HTML_BODY,
    "html_attr": ReflectionContext.HTML_ATTR,
    "js_string": ReflectionContext.JS_STRING,
}

EXPECTED_REASON = {
    "html_body": "html_body unescaped markup",
    "html_attr": "html_attr breakout",
    "js_string": "js_string breakout",
}

_IDS = [f"{context}:{value}" for context, value, _, _ in VAULT_PAYLOADS]


class TestVaultPayloadsRegistered:
    @pytest.mark.parametrize(("context", "value", "tier", "description"), VAULT_PAYLOADS, ids=_IDS)
    def test_payload_is_registered_with_declared_tier(self, context, value, tier, description):
        matching = [p for p in get_payloads_for_context(context, "deep") if p.value == value]
        assert [(p.context, p.value, p.description, p.tier) for p in matching] == [
            (context, value, description, tier)
        ]

    @pytest.mark.parametrize(("context", "value", "tier", "description"), VAULT_PAYLOADS, ids=_IDS)
    def test_payload_depth_visibility_follows_its_tier(self, context, value, tier, description):
        visible = {
            depth: value in [p.value for p in get_payloads_for_context(context, depth)]
            for depth in ("standard", "deep", "fast")
        }
        assert visible == {"standard": tier == "standard", "deep": True, "fast": False}

    def test_no_vault_payload_is_reachable_at_fast(self):
        fast_values = {
            context: [p.value for p in get_payloads_for_context(context, "fast")]
            for context in CONTEXT_BODIES
        }
        leaked = [(context, value) for context, value, _, _ in VAULT_PAYLOADS if value in fast_values[context]]
        assert leaked == []


class TestVaultPayloadsExploitable:
    @pytest.mark.parametrize(("context", "value", "tier", "description"), VAULT_PAYLOADS, ids=_IDS)
    def test_payload_is_exploitable_with_real_gate(self, context, value, tier, description):
        body = CONTEXT_BODIES[context].format(payload=value)
        result = ContextAnalyzer().is_exploitable(body, value)
        assert (value in body, result) == (
            True,
            (True, [EXPECTED_CONTEXT[context]], EXPECTED_REASON[context]),
        )
