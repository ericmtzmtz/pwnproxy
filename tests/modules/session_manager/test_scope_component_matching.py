"""Tests for the component-wise ``ScopeConfig`` matcher and ``is_out_of_scope``.

The scope gate must never accept a foreign URL because a scope pattern happens
to match text in the path, query or fragment. The legacy whole-string matcher
is copied here (only in this test) to prove the new rule can only narrow what
the gate accepted before and that ``out_of_scope`` stays as broad as it was.

Synthetic hosts only: ``*.acme.example`` scope, ``attacker.test`` foreign,
``cdn.globex.test`` third party.
"""

from __future__ import annotations

from fnmatch import fnmatch
from urllib.parse import urlparse

import pytest

from pwnproxy.services.session.manager import ScopeConfig


def _legacy_match(pattern: str, target: str) -> bool:
    """Exact copy of the pre-fix ``ScopeConfig._match``."""
    if fnmatch(target, pattern):
        return True
    return bool(pattern.startswith("*.") and fnmatch(target, pattern[2:]))


def _legacy_candidates(url: str) -> tuple[str, str, str]:
    """Exact copy of the pre-fix candidate tuple."""
    parsed = urlparse(url)
    return parsed.netloc or "", parsed.hostname or "", url


def _legacy_in_scope_matches(in_scope: list[str], url: str) -> bool:
    candidates = _legacy_candidates(url)
    return any(
        _legacy_match(pattern, candidate)
        for pattern in in_scope
        for candidate in candidates
    )


def _legacy_out_of_scope_matches(out_of_scope: list[str], url: str) -> bool:
    candidates = _legacy_candidates(url)
    return any(
        _legacy_match(pattern, candidate)
        for pattern in out_of_scope
        for candidate in candidates
    )


def _legacy_is_in_scope(
    in_scope: list[str], out_of_scope: list[str], url: str
) -> bool:
    """Exact copy of the pre-fix ``ScopeConfig.is_in_scope`` (scope enabled)."""
    if _legacy_out_of_scope_matches(out_of_scope, url):
        return False
    return _legacy_in_scope_matches(in_scope, url)


def _scope(in_scope: list[str], out_of_scope: list[str] | None = None) -> ScopeConfig:
    return ScopeConfig(
        {"enabled": True, "in_scope": in_scope, "out_of_scope": out_of_scope or []}
    )


#: URLs that leaked under the old whole-string comparison: a wildcard pattern
#: matched text in the query, path or fragment of a foreign host.
LEAK_CASES = [
    (
        "wildcard-query",
        ["*.acme.example"],
        "https://attacker.test/?next=a.acme.example",
    ),
    (
        "wildcard-path",
        ["*.acme.example"],
        "https://attacker.test/path/a.acme.example",
    ),
    (
        "wildcard-fragment",
        ["*.acme.example"],
        "https://attacker.test/#a.acme.example",
    ),
    (
        "scheme-wildcard-query",
        ["https://*.acme.example/*"],
        "https://attacker.test/?next=https://a.acme.example/x",
    ),
    (
        "scheme-wild-host-query",
        ["https://*acme.example/*"],
        "https://attacker.test/?next=https://app.acme.example/x",
    ),
    (
        "port-wildcard-query",
        ["*.acme.example:8443"],
        "https://attacker.test/?next=app.acme.example:8443",
    ),
]


class TestScopeLeakRegressions:
    @pytest.mark.parametrize(
        ("in_scope", "url"),
        [case[1:] for case in LEAK_CASES],
        ids=[case[0] for case in LEAK_CASES],
    )
    def test_foreign_url_with_scope_text_in_query_is_not_in_scope(self, in_scope, url):
        assert _legacy_is_in_scope(in_scope, [], url) is True
        assert _scope(in_scope).is_in_scope(url) is False

    def test_fail_closed_on_non_numeric_port(self):
        url = "https://app.acme.example:abc/api"
        assert _legacy_is_in_scope(["*.acme.example"], [], url) is True
        assert _scope(["*.acme.example"]).is_in_scope(url) is False

    def test_fail_closed_on_backslash_in_authority(self):
        url = "https://app.acme.example\\@attacker.test/api"
        assert _legacy_is_in_scope(["*"], [], url) is True
        assert _scope(["*"]).is_in_scope(url) is False

    def test_fail_closed_on_empty_port(self):
        url = "https://app.acme.example:/api"
        assert _legacy_is_in_scope(["*.acme.example"], [], url) is True
        assert _scope(["*.acme.example"]).is_in_scope(url) is False


class TestScopePositiveMatches:
    @pytest.mark.parametrize(
        ("in_scope", "out_of_scope", "url", "expected"),
        [
            (["*.acme.example"], [], "https://app.acme.example/api/v1/users", True),
            (["*.acme.example"], [], "https://acme.example/", True),
            (["*.acme.example"], [], "https://other.test/", False),
            (["api.target.com"], [], "https://api.target.com/endpoint", True),
            (["api.target.com"], [], "https://other.target.com/endpoint", False),
            (["localhost:4280"], [], "http://localhost:4280/sqli/?id=1", True),
            (["localhost:4280"], [], "https://localhost:4280/other", True),
            (["localhost:4280"], [], "http://localhost:8080/other", False),
            (["localhost"], [], "http://localhost:4280/other", True),
            (["127.0.0.1:*"], [], "http://127.0.0.1:9999/x", True),
            (["127.0.0.1:*"], [], "http://127.0.0.1/x", False),
            (["*://app.example.com/*"], [], "https://app.example.com/x", True),
            (["*://app.example.com/*"], [], "http://app.example.com/x?y=1", True),
            (["*target.com*"], [], "https://api.target.com/x", True),
            (["*.acme.example"], ["status.acme.example"], "https://status.acme.example/x", False),
            (["*.acme.example"], ["https://app.acme.example/logout*"], "https://app.acme.example/api/v1", True),
            (["*.acme.example"], ["https://app.acme.example/logout*"], "https://app.acme.example/logout/confirm", False),
            (["*.acme.example"], [], "HTTPS://APP.ACME.EXAMPLE/API/V1", True),
            (["*.Acme.Example"], [], "https://app.acme.example/api", True),
            (["https://app.acme.example/*"], [], "HTTPS://APP.ACME.EXAMPLE/API?Q=1", True),
            (["https://APP.ACME.EXAMPLE/*"], [], "https://app.acme.example/api", True),
        ],
        ids=[
            "wildcard",
            "apex",
            "wildcard-negative",
            "simple-host",
            "simple-host-negative",
            "localhost-port",
            "localhost-port-https",
            "localhost-other-port",
            "localhost-any-port",
            "ip-wildcard-port",
            "ip-wildcard-port-negative",
            "scheme-wildcard",
            "scheme-wildcard-http",
            "substring-host",
            "out-of-scope-host",
            "out-of-scope-path-other",
            "out-of-scope-path-match",
            "uppercase-url",
            "uppercase-pattern",
            "uppercase-url-burp",
            "uppercase-burp-pattern",
        ],
    )
    def test_scope_gate_matches(self, in_scope, out_of_scope, url, expected):
        scope = _scope(in_scope, out_of_scope)
        assert scope.is_in_scope(url) is expected


class TestBurpImportScopePatterns:
    @staticmethod
    def _rule(**rule):
        from pwnproxy.services.session.burp_import import _parse_url_rule

        return _parse_url_rule(rule)

    def test_burp_pattern_shapes_match_and_reject_by_component(self):
        default_host = self._rule(protocol="https", host="app.acme.example")
        with_path = self._rule(protocol="https", host="app.acme.example", file="/api/*")
        with_port = self._rule(
            protocol="https", host="app.acme.example", port="8443", file="/api/*"
        )
        with_http = self._rule(protocol="http", host="127.0.0.1", port="9999", file="/*")
        assert (default_host, with_path, with_port, with_http) == (
            "https://app.acme.example/*",
            "https://app.acme.example/api/*",
            "https://app.acme.example:8443/api/*",
            "http://127.0.0.1:9999/*",
        )
        cases = [
            (
                default_host,
                "https://app.acme.example/anything?x=1",
                True,
            ),
            (default_host, "https://other.acme.example/anything", False),
            (
                default_host,
                "https://attacker.test/?next=https://app.acme.example/x",
                False,
            ),
            (with_path, "https://app.acme.example/api/v1/users", True),
            (with_path, "https://app.acme.example/api/v1/users?x=1", True),
            (with_path, "https://app.acme.example/login", False),
            (with_port, "https://app.acme.example:8443/api/v1/users", True),
            (with_port, "https://app.acme.example/api/v1/users", False),
            (with_port, "https://app.acme.example:8443/login", False),
            (with_http, "http://127.0.0.1:9999/vulnerabilities/sqli/?id=1", True),
            (with_http, "http://127.0.0.1:8080/other", False),
            (with_http, "http://127.0.0.1:9999/login", True),
        ]
        actual = {
            (pattern, url): _scope([pattern]).is_in_scope(url) for pattern, url, _ in cases
        }
        assert actual == {(pattern, url): expected for pattern, url, expected in cases}


class TestScopeNarrowingAndOutOfScopeBreadth:
    PATTERNS = [
        "*.acme.example",
        "acme.example",
        "app.acme.example",
        "localhost",
        "localhost:4280",
        "127.0.0.1:*",
        "*target.com*",
        "https://app.acme.example/*",
        "https://*.acme.example/*",
        "https://app.acme.example/api/*",
        "https://app.acme.example/logout*",
        "https://app.acme.example:8443/api/*",
        "https://app.acme.example",
        "*://app.example.com/*",
        "*.tenant.github.io",
        "*",
        "https://*",
    ]
    URLS = [
        "https://app.acme.example/api/v1/users",
        "https://app.acme.example/login",
        "https://app.acme.example/API/V1",
        "https://acme.example/",
        "https://acme.example/api?x=1",
        "https://app.acme.example:8443/api/v1",
        "https://app.acme.example:443/api/v1",
        "https://api.target.com/x",
        "https://sub.tenant.github.io/x",
        "https://tenant.github.io/x",
        "http://localhost:4280/vulnerabilities/sqli/?id=1",
        "http://localhost:8080/other",
        "http://127.0.0.1:9999/x",
        "https://attacker.test/?next=a.acme.example",
        "https://attacker.test/path/a.acme.example",
        "https://attacker.test/?next=https://a.acme.example/x",
        "https://attacker.test/?next=app.acme.example:8443",
        "https://attacker.test/#a.acme.example",
        "https://app.acme.example:abc/api",
        "https://app.acme.example\\@attacker.test/api",
    ]

    def test_new_rule_can_only_narrow_in_scope(self):
        leaks: list[tuple[str, str]] = []
        for pattern in self.PATTERNS:
            scope = _scope([pattern])
            for url in self.URLS:
                new = scope.is_in_scope(url)
                old = _legacy_is_in_scope([pattern], [], url)
                if new and not old:
                    leaks.append((pattern, url))
        assert leaks == []

    def test_out_of_scope_exclusions_stay_as_broad(self):
        out_patterns = [
            "status.acme.example",
            "*.acme.example",
            "https://app.acme.example/logout*",
            "https://*.acme.example/api/*",
            "localhost:4280",
        ]
        for out_pattern in out_patterns:
            scope = _scope(["*"], [out_pattern])
            for url in self.URLS:
                legacy_excluded = _legacy_out_of_scope_matches([out_pattern], url)
                if legacy_excluded:
                    assert scope.is_in_scope(url) is False, (out_pattern, url)
                    assert scope.is_out_of_scope(url) is True, (out_pattern, url)

    def test_foreign_url_excluded_by_out_of_scope_pattern_stays_excluded(self):
        scope = _scope(["*"], ["*.acme.example"])
        url = "https://attacker.test/?next=a.acme.example"
        assert _legacy_is_in_scope(["*"], ["*.acme.example"], url) is False
        assert (
            scope.is_in_scope(url),
            scope.is_out_of_scope(url),
        ) == (False, True)


class TestScopeOutOfScopeMethod:
    def test_host_exclusion(self):
        scope = ScopeConfig(
            {
                "enabled": True,
                "in_scope": ["*.target.com"],
                "out_of_scope": ["status.target.com"],
            }
        )
        assert {
            url: (scope.is_in_scope(url), scope.is_out_of_scope(url))
            for url in (
                "https://status.target.com/api/v1/users",
                "https://api.target.com/api/v1/users",
            )
        } == {
            "https://status.target.com/api/v1/users": (False, True),
            "https://api.target.com/api/v1/users": (True, False),
        }

    def test_path_exclusion_only_matches_that_path(self):
        scope = ScopeConfig(
            {
                "enabled": True,
                "in_scope": ["*.target.com"],
                "out_of_scope": ["https://app.target.com/logout*"],
            }
        )
        assert {
            url: (scope.is_in_scope(url), scope.is_out_of_scope(url))
            for url in (
                "https://app.target.com/api/v1/users",
                "https://app.target.com/logout",
                "https://app.target.com/logout/confirm",
                "https://other.target.com/logout",
            )
        } == {
            "https://app.target.com/api/v1/users": (True, False),
            "https://app.target.com/logout": (False, True),
            "https://app.target.com/logout/confirm": (False, True),
            "https://other.target.com/logout": (True, False),
        }

    def test_port_rule_uses_same_candidates_as_gate(self):
        scope = ScopeConfig(
            {
                "enabled": True,
                "in_scope": ["*.target.com"],
                "out_of_scope": ["https://app.target.com:8443/*"],
            }
        )
        assert {
            url: (scope.is_in_scope(url), scope.is_out_of_scope(url))
            for url in (
                "https://app.target.com:8443/api/v1/users",
                "https://app.target.com/api/v1/users",
            )
        } == {
            "https://app.target.com:8443/api/v1/users": (False, True),
            "https://app.target.com/api/v1/users": (True, False),
        }

    def test_without_defined_scope_nothing_is_out_of_scope(self):
        disabled = ScopeConfig(
            {
                "enabled": False,
                "in_scope": ["*.target.com"],
                "out_of_scope": ["status.target.com"],
            }
        )
        no_rules = ScopeConfig(
            {
                "enabled": True,
                "in_scope": [],
                "out_of_scope": ["status.target.com"],
            }
        )
        assert {
            name: (
                scope.is_in_scope("https://status.target.com/x"),
                scope.is_out_of_scope("https://status.target.com/x"),
            )
            for name, scope in (("disabled", disabled), ("no_rules", no_rules))
        } == {
            "disabled": (True, False),
            "no_rules": (True, False),
        }
