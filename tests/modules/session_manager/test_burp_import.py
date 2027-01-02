"""Unit tests for Burp project-config scope parsing (moved out of apps/)."""

import pytest

from pwnproxy.services.session.burp_import import BurpScopeError, parse_burp_scope
from pwnproxy.services.session.manager import ScopeConfig


def _scope(result: dict) -> ScopeConfig:
    return ScopeConfig(
        {"in_scope": result["include"], "out_of_scope": result["exclude"], "enabled": True}
    )


class TestParseBurpScope:
    def test_target_scope_prefix_url_and_pattern_rules(self):
        data = {
            "target": {
                "scope": {
                    "include": [
                        {"prefix": "https://api.example.com/*"},
                        {"url": "https://static.example.com/app.js"},
                        {"pattern": "https://cdn.example.com/*"},
                    ],
                    "exclude": [{"prefix": "https://api.example.com/admin/*"}],
                }
            }
        }
        assert parse_burp_scope(data) == {
            "include": [
                "https://api.example.com/*",
                "https://static.example.com/app.js",
                "https://cdn.example.com/*",
            ],
            "exclude": ["https://api.example.com/admin/*"],
        }

    def test_protocol_host_port_file_rule_is_reconstructed(self):
        data = {
            "scope": {
                "in_scope": [
                    {
                        "protocol": "https",
                        "host": r"^api\.example\.com$",
                        "port": "8443",
                        "file": r"^/v1/.*$",
                    }
                ],
                "out_of_scope": [],
            }
        }
        assert parse_burp_scope(data) == {
            "include": ["https://api.example.com:8443/v1/*"],
            "exclude": [],
        }

    def test_default_port_and_missing_file_get_plain_suffix(self):
        data = {
            "target": {
                "scope": {
                    "include": [
                        {"protocol": "https", "host": "api.example.com", "port": "443"}
                    ]
                }
            }
        }
        assert parse_burp_scope(data) == {
            "include": ["https://api.example.com/*"],
            "exclude": [],
        }

    def test_file_without_leading_slash_is_skipped_as_an_include(self):
        data = {
            "target": {
                "scope": {
                    "include": [
                        {
                            "protocol": "http",
                            "host": "api.example.com",
                            "file": "v1/$",
                        }
                    ]
                }
            }
        }
        result = parse_burp_scope(data)
        assert result["include"] == []
        assert len(result["skipped"]) == 1 and "v1/$" in result["skipped"][0]

    def test_rule_without_host_is_dropped_but_others_survive(self):
        data = {
            "target": {
                "scope": {
                    "include": [
                        {"protocol": "https"},
                        {"prefix": "https://api.example.com/*"},
                    ]
                }
            }
        }
        assert parse_burp_scope(data) == {
            "include": ["https://api.example.com/*"],
            "exclude": [],
        }

    def test_no_scope_returns_none(self):
        assert parse_burp_scope({}) is None
        assert parse_burp_scope({"target": {"scope": {}}}) is None
        assert parse_burp_scope({"target": {"scope": {"include": [], "exclude": []}}}) is None

    def test_non_dict_rules_are_ignored(self):
        data = {
            "target": {
                "scope": {
                    "include": ["https://api.example.com/*", {"prefix": "https://ok.example.com/*"}]
                }
            }
        }
        assert parse_burp_scope(data) == {
            "include": ["https://ok.example.com/*"],
            "exclude": [],
        }


class TestBurpRegexConversion:
    """Burp regex rules convert to globs the real scope gate accepts."""

    def test_h1_http_https_twins_collapse_to_one_bare_host(self):
        data = {
            "target": {
                "scope": {
                    "include": [
                        {
                            "enabled": True,
                            "protocol": "http",
                            "host": r"^.*\.hilton\.com$",
                            "port": "^80$",
                            "file": "^/.*",
                        },
                        {
                            "enabled": True,
                            "protocol": "https",
                            "host": r"^.*\.hilton\.com$",
                            "port": "^443$",
                            "file": "^/.*",
                        },
                    ],
                    "exclude": [
                        {
                            "enabled": True,
                            "protocol": "https",
                            "host": r"^jobs\.hilton\.com$",
                            "port": "^443$",
                            "file": "^/.*",
                        }
                    ],
                }
            }
        }
        result = parse_burp_scope(data)
        assert result == {
            "include": ["*.hilton.com"],
            "exclude": ["https://jobs.hilton.com/*"],
        }
        gate = _scope(result)
        assert tuple(
            gate.target_blocked_reason(url)
            for url in (
                "https://www.hilton.com/es",
                "https://evil.com/",
                "https://jobs.hilton.com/",
                "http://www.hilton.com/x",
                "http://jobs.hilton.com/",
            )
        ) == (None, "out_of_scope", "out_of_scope", None, None)

    def test_huntdeck_any_protocol_multi_label_regex(self):
        data = {
            "target": {
                "scope": {
                    "include": [
                        {"enabled": True, "protocol": "any", "host": r"^([^./]+\.)+stripe\.com$"}
                    ],
                    "exclude": [
                        {"enabled": True, "protocol": "any", "host": r"^([^./]+\.)+link\.co$"}
                    ],
                }
            }
        }
        result = parse_burp_scope(data)
        assert result == {"include": ["*.stripe.com"], "exclude": ["*.link.co"]}
        gate = _scope(result)
        assert (
            gate.target_blocked_reason("https://a.b.stripe.com/x"),
            gate.target_blocked_reason("https://evil.com/x"),
            gate.target_blocked_reason("https://a.link.co/x"),
        ) == (None, "out_of_scope", "out_of_scope")

    def test_mid_label_wildcard_in_host_is_a_glob(self):
        data = {
            "target": {
                "scope": {
                    "include": [
                        {"enabled": True, "protocol": "https", "host": r"^.*api-v3.*\.example\.com$"}
                    ],
                    "exclude": [],
                }
            }
        }
        result = parse_burp_scope(data)
        assert result == {"include": ["https://*api-v3*.example.com/*"], "exclude": []}
        gate = _scope(result)
        assert (
            gate.target_blocked_reason("https://xapi-v3x.example.com/"),
            gate.target_blocked_reason("https://api-v3.example.com/"),
            gate.target_blocked_reason("https://other.example.com/"),
        ) == (None, None, "out_of_scope")

    def test_non_default_port_and_real_path_are_kept(self):
        data = {
            "scope": {
                "in_scope": [
                    {
                        "enabled": True,
                        "protocol": "https",
                        "host": r"^api\.example\.com$",
                        "port": "8443",
                        "file": r"^/v1/.*",
                    }
                ],
                "out_of_scope": [],
            }
        }
        result = parse_burp_scope(data)
        assert result == {"include": ["https://api.example.com:8443/v1/*"], "exclude": []}
        gate = _scope(result)
        assert (
            gate.target_blocked_reason("https://api.example.com:8443/v1/users"),
            gate.target_blocked_reason("https://api.example.com:8443/v2"),
            gate.target_blocked_reason("https://api.example.com:8443/login"),
            gate.target_blocked_reason("https://api.example.com/v1/users"),
        ) == (None, "out_of_scope", "out_of_scope", "out_of_scope")

    def test_path_restriction_with_any_protocol_emits_both_schemes(self):
        data = {
            "scope": {
                "include": [
                    {
                        "enabled": True,
                        "protocol": "any",
                        "host": r"^example\.com$",
                        "file": r"^/mcp.*",
                    }
                ]
            }
        }
        assert parse_burp_scope(data) == {
            "include": ["http://example.com/mcp*", "https://example.com/mcp*"],
            "exclude": [],
        }

    def test_disabled_rules_are_skipped(self):
        data = {
            "scope": {
                "include": [
                    {"enabled": False, "protocol": "https", "host": r"^off\.example\.com$"},
                    {"enabled": True, "protocol": "https", "host": r"^on\.example\.com$"},
                ],
                "exclude": [{"enabled": False, "protocol": "https", "host": r"^off\.example\.com$"}],
            }
        }
        assert parse_burp_scope(data) == {"include": ["https://on.example.com/*"], "exclude": []}

    def test_unconvertible_include_is_reported_not_dropped(self):
        data = {
            "scope": {
                "include": [
                    {"enabled": True, "protocol": "any", "host": r"^(a|b)\.example\.com$"},
                    {"enabled": True, "protocol": "any", "host": r"^ok\.example\.com$"},
                ]
            }
        }
        result = parse_burp_scope(data)
        assert result["include"] == ["ok.example.com"]
        assert len(result["skipped"]) == 1 and "(a|b)" in result["skipped"][0]

    def test_unconvertible_exclude_refuses_the_whole_import(self):
        data = {
            "scope": {
                "include": [{"enabled": True, "protocol": "any", "host": r"^ok\.example\.com$"}],
                "exclude": [{"enabled": True, "protocol": "any", "host": r"^(bad|worse)\.example\.com$"}],
            }
        }
        with pytest.raises(BurpScopeError) as excinfo:
            parse_burp_scope(data)
        assert "(bad|worse)" in str(excinfo.value)


def _include(*rules: dict) -> dict:
    return {"target": {"scope": {"include": list(rules), "exclude": []}}}


def _exclude(*rules: dict) -> dict:
    return {
        "target": {
            "scope": {
                "include": [{"enabled": True, "protocol": "any", "host": r"^ok\.example\.com$"}],
                "exclude": list(rules),
            }
        }
    }


def _exclude_gate(parsed: dict) -> ScopeConfig:
    """Gate whose include covers the ``*.example.com`` URLs in the cases."""
    return ScopeConfig(
        {"in_scope": ["*.example.com"], "out_of_scope": parsed["exclude"], "enabled": True}
    )


R = lambda **kw: {"enabled": True, **kw}  # noqa: E731


INCLUDE_CASES = [
    # (id, include rules, produced include list, url expectations)
    (
        "https-only-keeps-scheme",
        [R(protocol="https", host=r"^api\.example\.com$", port="^443$", file="^/.*")],
        ["https://api.example.com/*"],
        [("https://api.example.com/x", None), ("http://api.example.com/x", "out_of_scope")],
    ),
    (
        "http-only-keeps-scheme",
        [R(protocol="http", host=r"^api\.example\.com$", port="^80$", file="^/.*")],
        ["http://api.example.com/*"],
        [("http://api.example.com/x", None), ("https://api.example.com/x", "out_of_scope")],
    ),
    (
        "twins-collapse",
        [
            R(protocol="http", host=r"^.*\.hilton\.com$", port="^80$", file="^/.*"),
            R(protocol="https", host=r"^.*\.hilton\.com$", port="^443$", file="^/.*"),
        ],
        ["*.hilton.com"],
        [("http://a.hilton.com/x", None), ("https://b.hilton.com/x", None)],
    ),
    (
        "any-single-rule-bare-host",
        [R(protocol="any", host=r"^([^./]+\.)+stripe\.com$")],
        ["*.stripe.com"],
        [("https://a.b.stripe.com/x", None), ("http://a.stripe.com/x", None)],
    ),
    (
        "crossed-port-http-443-kept",
        [R(protocol="http", host=r"^a\.example\.com$", port="^443$", file="^/.*")],
        ["http://a.example.com:443/*"],
        [
            ("http://a.example.com:443/x", None),
            ("http://a.example.com/x", "out_of_scope"),
            ("https://a.example.com:443/x", "out_of_scope"),
        ],
    ),
    (
        "crossed-port-https-80-kept",
        [R(protocol="https", host=r"^a\.example\.com$", port="^80$", file="^/.*")],
        ["https://a.example.com:80/*"],
        [
            ("https://a.example.com:80/x", None),
            ("https://a.example.com/x", "out_of_scope"),
            ("http://a.example.com:80/x", "out_of_scope"),
        ],
    ),
    (
        "any-port-80-is-http",
        [R(protocol="any", host=r"^a\.example\.com$", port="^80$", file="^/.*")],
        ["http://a.example.com/*"],
        [("http://a.example.com/x", None), ("https://a.example.com/x", "out_of_scope")],
    ),
    (
        "any-port-443-is-https",
        [R(protocol="any", host=r"^a\.example\.com$", port="^443$", file="^/.*")],
        ["https://a.example.com/*"],
        [("https://a.example.com/x", None), ("http://a.example.com/x", "out_of_scope")],
    ),
    (
        "any-port-8443-both-schemes",
        [R(protocol="any", host=r"^a\.example\.com$", port="^8443$", file="^/.*")],
        ["http://a.example.com:8443/*", "https://a.example.com:8443/*"],
        [
            ("http://a.example.com:8443/x", None),
            ("https://a.example.com:8443/x", None),
            ("https://a.example.com/x", "out_of_scope"),
        ],
    ),
    (
        "prefix-path-no-dollar",
        [R(protocol="https", host=r"^a\.example\.com$", file=r"^/logout")],
        ["https://a.example.com/logout*"],
        [
            ("https://a.example.com/logout", None),
            ("https://a.example.com/logout/x", None),
            ("https://a.example.com/login", "out_of_scope"),
        ],
    ),
    (
        "anchored-exact-path",
        [R(protocol="https", host=r"^a\.example\.com$", file=r"^/admin$")],
        ["https://a.example.com/admin"],
        [
            ("https://a.example.com/admin", None),
            ("https://a.example.com/admin/x", "out_of_scope"),
        ],
    ),
    (
        "root-path-is-not-everything",
        [R(protocol="https", host=r"^a\.example\.com$", file=r"^/$")],
        ["https://a.example.com/"],
        [
            ("https://a.example.com/", None),
            ("https://a.example.com/x", "out_of_scope"),
        ],
    ),
    (
        "file-php-end-anchor",
        [R(protocol="https", host=r"^a\.example\.com$", file=r"^/.*\.php$")],
        ["https://a.example.com/*.php"],
        [
            ("https://a.example.com/index.php", None),
            ("https://a.example.com/index.html", "out_of_scope"),
        ],
    ),
    (
        "file-not-starting-slash-skipped",
        [R(protocol="https", host=r"^a\.example\.com$", file=r"^.*\.php$")],
        [],
        [],
    ),
    (
        "unanchored-wild-host-skipped",
        [R(protocol="https", host=r".*\.hilton\.com", file=r"^/.*")],
        [],
        [],
    ),
    (
        "escaped-star-in-path-skipped",
        [R(protocol="https", host=r"^a\.example\.com$", file=r"^/a\*b$")],
        [],
        [],
    ),
]


@pytest.mark.parametrize(
    ("rules", "expected_patterns", "url_checks"),
    [case[1:] for case in INCLUDE_CASES],
    ids=[case[0] for case in INCLUDE_CASES],
)
def test_include_conversion(rules, expected_patterns, url_checks):
    result = parse_burp_scope(_include(*rules))
    assert result["include"] == expected_patterns
    if not expected_patterns:
        assert len(result["skipped"]) == len(rules)
        return
    gate = _scope(result)
    assert {url: gate.target_blocked_reason(url) for url, _ in url_checks} == {
        url: expected for url, expected in url_checks
    }


EXCLUDE_CASES = [
    (
        "exclude-one-scheme-keeps-it",
        [R(protocol="https", host=r"^bad\.example\.com$", port="^443$", file="^/.*")],
        ["https://bad.example.com/*"],
        [
            ("https://bad.example.com/x", "out_of_scope"),
            ("http://bad.example.com/x", None),
        ],
    ),
    (
        "exclude-prefix-path-no-dollar",
        [R(protocol="https", host=r"^a\.example\.com$", file=r"^/logout")],
        ["https://a.example.com/logout*"],
        [
            ("https://a.example.com/logout/x", "out_of_scope"),
            ("https://a.example.com/login", None),
        ],
    ),
    (
        "exclude-php-broadens-to-host",
        [R(protocol="https", host=r"^allowed\.example\.com$", file=r"^.*\.php$")],
        ["https://allowed.example.com/*"],
        [("https://allowed.example.com/x", "out_of_scope")],
    ),
    (
        "exclude-escaped-star-broadens",
        [R(protocol="https", host=r"^allowed\.example\.com$", file=r"^/a\*b$")],
        ["https://allowed.example.com/a*b"],
        [
            ("https://allowed.example.com/axxb", "out_of_scope"),
            ("https://allowed.example.com/zzz", None),
        ],
    ),
    (
        "exclude-unanchored-host-gets-wildcards",
        [R(protocol="https", host=r"\.hilton\.com$", file=r"^/.*")],
        ["https://*.hilton.com/*"],
        [
            ("https://x.hilton.com/x", "out_of_scope"),
            ("https://plain.example.com/x", None),
        ],
    ),
]


@pytest.mark.parametrize(
    ("rules", "expected_patterns", "url_checks"),
    [case[1:] for case in EXCLUDE_CASES],
    ids=[case[0] for case in EXCLUDE_CASES],
)
def test_exclude_conversion(rules, expected_patterns, url_checks):
    result = parse_burp_scope(_exclude(*rules))
    assert result["exclude"] == expected_patterns
    gate = _exclude_gate(result)
    assert {url: gate.target_blocked_reason(url) for url, _ in url_checks} == {
        url: expected for url, expected in url_checks
    }
