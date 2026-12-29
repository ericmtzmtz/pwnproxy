"""Equivalence tests of the compiled scope matcher against the frozen oracle.

``pwnproxy.services.session.scope_match`` replaced the per-pattern ``fnmatch``
walk of ``ScopeConfig`` (the security gate that decides which URLs may be
touched) with compiled matchers. These tests pin that the verdicts of
``ScopeConfig.is_in_scope`` / ``is_out_of_scope`` and of the module's entry
points are **exactly** those of the previous rule, copied to
``tests/shared/_scope_oracle.py`` (commit dbdf2df):

* a hand-written table with every known trap (Burp-shaped patterns, ``*.x``
  apex, ``host:*``, classes, spaces, uppercase, IPv6, ``user@``, backslashes,
  broken ports, empty or scheme-less URLs, non-text patterns);
* 20,000 generated pairs with a fixed seed, built from related hosts, paths and
  patterns, checking that enough of them land inside and outside the scope;
* both platform normalizations (``ntpath.normcase`` and ``posixpath.normcase``)
  and that a matcher compiled with one is never used with the other;
* ``append`` on the live lists takes effect on the next call;
* a thousand checks compile the scope once.

All hosts are synthetic (``acme-*.example`` and friends).
"""

from __future__ import annotations

import ntpath
import os
import posixpath
import random
import re
from collections.abc import Callable
from typing import Any

import pytest

from pwnproxy.services.session import scope_match
from pwnproxy.services.session.manager import ScopeConfig

from ._scope_oracle import OracleScopeConfig

#: Exceptions a malformed pattern or URL may raise; a verdict is compared as
#: ``("ok", bool)`` or ``("raises", ExceptionType)``.
_Caught = (AttributeError, TypeError, ValueError, re.error)

_RESULT = tuple[str, Any]


def _call(fn: Callable[[str], bool], url: str) -> _RESULT:
    """Outcome of one verdict: ``("ok", bool)`` or ``("raises", type name)``."""
    try:
        return ("ok", bool(fn(url)))
    except _Caught as exc:
        return ("raises", type(exc).__name__)


def _data(in_scope: list[Any], out_of_scope: list[Any], enabled: bool | None = True) -> dict[str, Any]:
    data: dict[str, Any] = {"in_scope": in_scope, "out_of_scope": out_of_scope}
    if enabled is not None:
        data["enabled"] = enabled
    return data


def _verdicts(data: dict[str, Any], url: str) -> dict[str, _RESULT]:
    """Every verdict of the old rule, the new ``ScopeConfig`` and the module."""
    oracle = OracleScopeConfig(data)
    config = ScopeConfig(data)
    in_patterns = data["in_scope"]
    out_patterns = data["out_of_scope"]
    return {
        "oracle_in_scope": _call(oracle.is_in_scope, url),
        "oracle_out_of_scope": _call(oracle.is_out_of_scope, url),
        "oracle_matches_in_scope": _call(oracle._matches_in_scope, url),
        "oracle_matches_out_of_scope": _call(oracle._matches_out_of_scope, url),
        "config_in_scope": _call(config.is_in_scope, url),
        "config_out_of_scope": _call(config.is_out_of_scope, url),
        "module_matches_in_scope": _call(lambda candidate: scope_match.matches_in_scope(in_patterns, candidate), url),
        "module_matches_out_of_scope": _call(
            lambda candidate: scope_match.matches_out_of_scope(out_patterns, candidate),
            url,
        ),
    }


def _equivalent(data: dict[str, Any], url: str) -> dict[str, _RESULT]:
    """Differences between the oracle and the new implementation for one pair."""
    verdicts = _verdicts(data, url)
    expected = {
        "config_in_scope": verdicts["oracle_in_scope"],
        "config_out_of_scope": verdicts["oracle_out_of_scope"],
        "module_matches_in_scope": verdicts["oracle_matches_in_scope"],
        "module_matches_out_of_scope": verdicts["oracle_matches_out_of_scope"],
    }
    actual = {key: verdicts[key] for key in expected}
    return {key: (expected[key], actual[key]) for key in expected if expected[key] != actual[key]}


# --- Hand-written table: one row per trap -------------------------------------

Host = "app.acme-1.example"

HANDWRITTEN_CASES: list[tuple[str, dict[str, Any], str]] = [
    (
        "burp-host-and-path",
        _data([f"https://{Host}/api/*"], []),
        f"https://{Host}/api/v1/users",
    ),
    (
        "burp-path-with-query",
        _data([f"https://{Host}/api/*"], []),
        f"https://{Host}/api/v1/users?x=1&y=2",
    ),
    (
        "burp-path-other",
        _data([f"https://{Host}/api/*"], []),
        f"https://{Host}/login",
    ),
    ("star-dot-apex", _data(["*.acme-1.example"], []), "https://acme-1.example/"),
    (
        "star-dot-multi-label-apex",
        _data(["*.svc.acme-1.example"], []),
        "https://svc.acme-1.example/x",
    ),
    (
        "host-port-wildcard",
        _data([f"{Host}:*"], []),
        f"https://{Host}:8443/x",
    ),
    ("host-port-wildcard-without-port", _data([f"{Host}:*"], []), f"https://{Host}/x"),
    (
        "out-of-scope-host-port",
        _data(["*.acme-1.example"], [f"{Host}:8443"]),
        f"https://{Host}:8443/api",
    ),
    (
        "class-seq",
        _data(["*.acme-[12].example"], []),
        "https://app.acme-1.example/x",
    ),
    (
        "class-seq-negative",
        _data(["*.acme-[12].example"], []),
        "https://app.acme-3.example/x",
    ),
    (
        "class-negated",
        _data(["*.acme-1.example"], [f"https://{Host}/api/v[!0-9]/*"]),
        f"https://{Host}/api/vx/list",
    ),
    (
        "class-negated-digit",
        _data(["*.acme-1.example"], [f"https://{Host}/api/v[!0-9]/*"]),
        f"https://{Host}/api/v7/list",
    ),
    (
        "question-mark-path",
        _data([f"https://{Host}/api/v?/*"], []),
        f"https://{Host}/api/v1/users",
    ),
    (
        "question-mark-host",
        _data(["app.acme-?.example"], []),
        "https://app.acme-1.example/x",
    ),
    (
        "spaces-around-include",
        _data(["  *.acme-1.example  "], []),
        "https://app.acme-1.example/x",
    ),
    (
        "spaces-around-out-of-scope-not-stripped",
        _data(["*.acme-1.example"], ["  *.acme-1.example  "]),
        "https://app.acme-1.example/x",
    ),
    (
        "space-inside-burp-pattern",
        _data([f"https://{Host} /api/*"], []),
        f"https://{Host}/api/x",
    ),
    (
        "uppercase-url-inside",
        _data(["*.acme-1.example"], []),
        "HTTPS://APP.ACME-1.EXAMPLE/API/V1",
    ),
    (
        "uppercase-pattern-inside",
        _data(["*.ACME-1.Example"], []),
        "https://app.acme-1.example/api",
    ),
    (
        "uppercase-path-is-case-sensitive",
        _data([f"https://{Host}/API/*"], []),
        f"https://{Host}/api/v1",
    ),
    (
        "uppercase-out-of-scope-is-case-insensitive",
        _data(["*"], ["*.ACME-1.EXAMPLE"]),
        "https://APP.ACME-1.EXAMPLE/api",
    ),
    (
        "ipv6-burp-shape",
        _data(["http://[2001:db8::1]:8080/*"], []),
        "http://[2001:db8::1]:8080/x",
    ),
    (
        "ipv6-bare-pattern-needs-port",
        _data(["2001:db8::1"], []),
        "http://[2001:db8::1]:8080/x",
    ),
    (
        "ipv6-out-of-scope-netloc",
        _data(["*"], ["[2001:db8::1]:8080"]),
        "http://[2001:db8::1]:8080/x",
    ),
    (
        "ipv6-unclosed-bracket",
        _data(["*"], []),
        "http://[2001:db8::1/x",
    ),
    (
        "userinfo-candidate",
        _data(["*.acme-1.example"], []),
        f"https://user@{Host}/x",
    ),
    (
        "userinfo-out-of-scope",
        _data(["*.acme-1.example"], [f"user@{Host}"]),
        f"https://user@{Host}/x",
    ),
    (
        "backslash-authority-fails-closed",
        _data(["*"], []),
        f"https://{Host}\\@attacker.test/api",
    ),
    (
        "backslash-authority-out-of-scope",
        _data(["*"], ["*attacker.test*"]),
        f"https://{Host}\\@attacker.test/api",
    ),
    (
        "non-numeric-port",
        _data(["*.acme-1.example"], []),
        f"https://{Host}:abc/api",
    ),
    (
        "non-numeric-port-out-of-scope-host",
        _data(["*.acme-1.example"], ["*.acme-1.example"]),
        f"https://{Host}:abc/api",
    ),
    ("empty-port", _data(["*.acme-1.example"], []), f"https://{Host}:/api"),
    ("double-colon-authority", _data(["*"], []), "http://a:b:c/x"),
    ("empty-url-inside", _data(["*"], []), ""),
    ("empty-url-out-of-scope", _data(["*"], ["*"]), ""),
    ("scheme-less-url", _data(["*.acme-1.example"], []), f"{Host}/api"),
    (
        "scheme-less-url-out-of-scope",
        _data(["*"], [f"*{Host}*"]),
        f"{Host}/api",
    ),
    ("network-path-url", _data(["*.acme-1.example"], []), "//app.acme-1.example/x"),
    ("fragment-in-url", _data(["*.acme-1.example"], []), f"https://{Host}/x#a.acme-1.example"),
    ("leak-through-query", _data(["*.acme-1.example"], []), "https://attacker.test/?next=a.acme-1.example"),
    (
        "burp-wildcard-host-path",
        _data(["https://*.acme-1.example/ruta/*"], []),
        "https://api.acme-1.example/ruta/x?y=1",
    ),
    (
        "scheme-wildcard",
        _data(["*://app.acme-1.example/*"], []),
        "http://app.acme-1.example/x?y=1",
    ),
    (
        "host-substring-pattern",
        _data(["*acme-1*"], []),
        "https://api.acme-1.example/x",
    ),
    (
        "localhost-any-port",
        _data(["localhost"], []),
        "http://localhost:4280/x",
    ),
    (
        "star-dot-localhost-apex",
        _data(["*.localhost"], []),
        "http://localhost:4280/x",
    ),
    (
        "malformed-class-is-literal",
        _data(["app.acme-1.example["], []),
        "http://app.acme-1.example[/x",
    ),
    (
        "consecutive-stars",
        _data([f"https://{Host}/**/api/*"], []),
        f"https://{Host}/x/y/api/z",
    ),
    (
        "regex-metacharacters-are-literals",
        _data([f"https://{Host}/a+b(c).*/d"], []),
        f"https://{Host}/a+b(c).x/d",
    ),
    (
        "port-pattern-on-out-of-scope-uses-netloc",
        _data(["*"], [f"{Host}:8080"]),
        f"https://{Host}:8080/x",
    ),
    (
        "port-pattern-on-out-of-scope-other-port",
        _data(["*"], [f"{Host}:8080"]),
        f"https://{Host}:9090/x",
    ),
    ("empty-include-pattern", _data(["", "   "], []), f"https://{Host}/x"),
    ("enabled-false-short-circuits", _data(["*.other.example"], [f"{Host}"], enabled=False), f"https://{Host}/x"),
    ("auto-enabled-from-in-scope", _data(["*.acme-1.example"], [], enabled=None), f"https://{Host}/x"),
    ("empty-in-scope-no-rules", _data([], [f"{Host}"]), f"https://{Host}/x"),
    ("none-in-in-scope", _data([None], []), f"https://{Host}/x"),
    ("none-then-match-in-in-scope", _data([None, "*.acme-1.example"], []), f"https://{Host}/x"),
    ("match-then-object-short-circuits", _data(["*.acme-1.example", object()], []), f"https://{Host}/x"),
    ("object-in-in-scope-raises", _data([object()], []), f"https://{Host}/x"),
    ("int-in-in-scope-raises", _data([42], []), f"https://{Host}/x"),
    ("none-in-out-of-scope-raises", _data(["*"], [None]), f"https://{Host}/x"),
    ("match-before-none-in-out-short-circuits", _data(["*"], ["*.acme-1.example", None]), f"https://{Host}/x"),
    ("none-before-match-in-out-raises", _data(["*"], [None, "*.acme-1.example"]), f"https://{Host}/x"),
    ("int-in-out-of-scope-raises", _data(["*"], [42]), f"https://{Host}/x"),
    ("path-query-target", _data([f"https://{Host}/api/v1?x=*"], []), f"https://{Host}/api/v1?x=2"),
    ("path-pattern-without-query-misses-query", _data([f"https://{Host}/api/v1"], []), f"https://{Host}/api/v1?x=2"),
    ("trailing-space-url", _data(["*.acme-1.example"], []), f"https://{Host}/x "),
    ("leading-space-url", _data(["*.acme-1.example"], []), f" https://{Host}/x"),
    # ``*.`` is stripped exactly once: ``*.*.acme-1.example`` excludes
    # ``app.acme-1.example`` but not the apex ``acme-1.example``.
    (
        "double-star-dot-exclusion-apex",
        _data(["*"], ["*.*.acme-1.example"]),
        "https://acme-1.example/",
    ),
    (
        "double-star-dot-exclusion-subdomain",
        _data(["*"], ["*.*.acme-1.example"]),
        "https://app.acme-1.example/",
    ),
]


class TestHandwrittenTraps:
    @pytest.mark.parametrize(
        ("data", "url"),
        [case[1:] for case in HANDWRITTEN_CASES],
        ids=[case[0] for case in HANDWRITTEN_CASES],
    )
    def test_new_implementation_equals_frozen_oracle(self, data: dict[str, Any], url: str):
        assert _equivalent(data, url) == {}

    def test_the_table_covers_both_verdicts(self):
        """The table must exercise accepted, rejected and excluded URLs."""

        def verdict(data: dict[str, Any], url: str) -> tuple[bool, bool]:
            scope = OracleScopeConfig(data)
            return _call(scope.is_in_scope, url) == ("ok", True), _call(scope.is_out_of_scope, url) == ("ok", True)

        outcomes = [verdict(data, url) for _, data, url in HANDWRITTEN_CASES]
        inside, rejected, excluded = (
            sum(1 for accepted, _ in outcomes if accepted),
            sum(1 for accepted, _ in outcomes if not accepted),
            sum(1 for _, is_excluded in outcomes if is_excluded),
        )
        assert (inside > 0, rejected > 0, excluded > 0) == (True, True, True), (
            inside,
            rejected,
            excluded,
        )


# --- Exhaustive small alphabet --------------------------------------------------


def _all_strings(alphabet: str, max_length: int) -> list[str]:
    """Every string over *alphabet* of length 0..*max_length*."""
    result: list[str] = [""]
    frontier = [""]
    for _ in range(max_length):
        frontier = [prefix + char for prefix in frontier for char in alphabet]
        result.extend(frontier)
    return result


class TestExhaustiveSmallAlphabet:
    """Every pattern of length 1..5 over ``* . a`` against every host of length 0..4.

    ``*.`` is removed once by the apex fallback, so ``*.*.a`` excludes
    ``b.a``-shaped hosts without excluding the apex ``a``. Only an exhaustive
    sweep catches a variant that gets its apex applied twice.
    """

    PATTERNS = _all_strings("*.a", 5)[1:]  # drop the length-0 string
    HOSTS = _all_strings(".a", 4)

    def test_every_pattern_and_host_matches_the_oracle(self):
        assert (len(self.PATTERNS), len(self.HOSTS)) == (363, 31)
        differences: list[tuple[str, str, str, dict[str, _RESULT]]] = []
        for pattern in self.PATTERNS:
            include_data = _data([pattern], [])
            exclude_data = _data(["*"], [pattern])
            for host in self.HOSTS:
                url = f"https://{host}/"
                for mode, data in (("include", include_data), ("exclude", exclude_data)):
                    oracle = OracleScopeConfig(data)
                    config = ScopeConfig(data)
                    expected = (
                        _call(oracle.is_in_scope, url),
                        _call(oracle.is_out_of_scope, url),
                    )
                    actual = (
                        _call(config.is_in_scope, url),
                        _call(config.is_out_of_scope, url),
                    )
                    if actual != expected:
                        differences.append(
                            (
                                mode,
                                pattern,
                                url,
                                {
                                    "expected_in_scope": expected[0],
                                    "actual_in_scope": actual[0],
                                    "expected_out_of_scope": expected[1],
                                    "actual_out_of_scope": actual[1],
                                },
                            )
                        )
        assert differences[:10] == []


# --- Generated pairs ----------------------------------------------------------

_DOMAINS = ["acme-1.example", "acme-2.example", "globex-3.test", "initech-4.example"]
_HOST_PREFIXES = ["app", "api", "api.v2", "svc-01", "cdn"]
_PORTS = ["", ":80", ":443", ":8080", ":8443"]
_SCHEMES = ["http", "https", "HTTPS", ""]
_PATHS = ["/", "/api/v1/users", "/api/items", "/private/secret", "/logout/confirm", "/api/v1?x=1", ""]


def _a_host(rng: random.Random, domain: str | None = None) -> str:
    """Synthetic hostname (related to *domain* when given)."""
    chosen = domain or rng.choice(_DOMAINS)
    roll = rng.random()
    if roll < 0.08:
        return "127.0.0.1"
    if roll < 0.14:
        return "localhost"
    if roll < 0.20:
        return f"[2001:db8::{rng.randrange(1, 5)}]"
    return f"{rng.choice(_HOST_PREFIXES)}.{chosen}"


def _default_port(host: str, rng: random.Random) -> str:
    if host.startswith("[") or host in ("127.0.0.1", "localhost"):
        return rng.choice(["", ":8080", ":8443"])
    return rng.choice(_PORTS)


def _a_url(rng: random.Random, host: str, scheme: str, port: str, path: str) -> str:
    """A URL for *host*, with one of the odd shapes the gate must survive."""
    userinfo = "user@" if rng.random() < 0.12 else ""
    if rng.random() < 0.12 and ":" not in host:
        port = rng.choice([":abc", ":", ":999999"])
    if rng.random() < 0.5 and path and "?" not in path:
        path = path + "?x=1&y=2"
    if scheme:
        url = f"{scheme}://{userinfo}{host}{port}{path}"
    elif rng.random() < 0.5:
        url = f"//{userinfo}{host}{port}{path}"
    else:
        url = f"{host}{port}{path}"
    if rng.random() < 0.08:
        url = f"{url}#frag-{rng.randrange(9)}"
    if rng.random() < 0.06:
        url = url.upper() if rng.random() < 0.5 else f" {url}"
    if rng.random() < 0.05 and host:
        url = url.replace(host, f"{host}\\@attacker.test", 1)
    return url


def _matching_pattern(rng: random.Random, host: str, scheme: str, port: str, path: str) -> str:
    """A pattern that has a good chance of matching the URL built around it."""
    domain = host.split(".", 1)[1] if "." in host and not host.startswith("[") else host
    shape = rng.randrange(9)
    if shape == 0:
        return host
    if shape == 1:
        return f"*.{domain}"
    if shape == 2:
        return domain
    if shape == 3:
        base_scheme = scheme.lower() if scheme else rng.choice(["http", "https"])
        return f"{base_scheme}://{host}{port}/*"
    if shape == 4:
        base_scheme = scheme.lower() if scheme else rng.choice(["http", "https"])
        return f"{base_scheme}://{host}/{path.lstrip('/')}*" if path else f"{base_scheme}://{host}/*"
    if shape == 5:
        return f"{host}:{port[1:] if port else rng.choice(['80', '443'])}"
    if shape == 6:
        return f"{host}:*"
    if shape == 7:
        stem = domain.split(".")[0]
        return f"{stem[:2]}*{domain[-4:]}"
    return f"*{domain}*"


def _unrelated_pattern(rng: random.Random, host: str) -> str:
    """A pattern on an unrelated synthetic host."""
    other = rng.choice([d for d in _DOMAINS if d not in host]) if any(d not in host for d in _DOMAINS) else _DOMAINS[0]
    shape = rng.randrange(6)
    if shape == 0:
        return f"other-{rng.randrange(50)}.{other}"
    if shape == 1:
        return f"*.{other}"
    if shape == 2:
        return f"https://{other}/{rng.choice(['api', 'admin', 'static'])}/*"
    if shape == 3:
        return f"*.{other}:{rng.choice(['8080', '8443'])}"
    if shape == 4:
        return f"[{rng.choice(['1-3', '!a-z'])}].{other}"
    return f"*.{other}.example"


def _generated_case(rng: random.Random, index: int) -> tuple[dict[str, Any], str]:
    """One (scope data, URL) pair; the mode of ``index`` decides its family."""
    mode = index % 10
    domain = rng.choice(_DOMAINS)
    host = _a_host(rng, domain)
    scheme = rng.choice(_SCHEMES)
    port = _default_port(host, rng)
    path = rng.choice(_PATHS)
    url = _a_url(rng, host, scheme, port, path)
    in_scope: list[Any] = []
    out_of_scope: list[Any] = []
    if mode < 4:  # inside: an include rule tailored to the URL
        in_scope.append(_matching_pattern(rng, host, scheme, port, path))
        for _ in range(rng.randrange(3)):
            in_scope.append(_unrelated_pattern(rng, host))
        for _ in range(rng.randrange(3)):
            out_of_scope.append(_unrelated_pattern(rng, host))
    elif mode < 7:  # excluded by an out_of_scope rule
        in_scope.append(rng.choice(["*", f"*.{domain}", f"https://{host}/*", host]))
        out_of_scope.append(_matching_pattern(rng, host, scheme, port, path))
        for _ in range(rng.randrange(2)):
            in_scope.append(_unrelated_pattern(rng, host))
    else:  # matches no include rule
        for _ in range(rng.randrange(1, 4)):
            in_scope.append(_unrelated_pattern(rng, host))
        if rng.random() < 0.4:
            out_of_scope.append(_unrelated_pattern(rng, host))
    enabled: bool | None = True
    roll = rng.random()
    if roll < 0.05:
        enabled = False
    elif roll < 0.10:
        enabled = None
    return _data(in_scope, out_of_scope, enabled), url


class TestGeneratedEquivalence:
    def test_twenty_thousand_related_pairs_match_the_oracle(self):
        rng = random.Random(20261227)
        pairs = [_generated_case(rng, index) for index in range(20_000)]
        differences: list[tuple[int, dict[str, _RESULT], str]] = []
        inside = 0
        excluded = 0
        for index, (data, url) in enumerate(pairs):
            oracle = OracleScopeConfig(data)
            if _call(oracle.is_in_scope, url) == ("ok", True):
                inside += 1
            if _call(oracle.is_out_of_scope, url) == ("ok", True):
                excluded += 1
            diff = _equivalent(data, url)
            if diff:
                differences.append((index, diff, url))
        assert differences[:5] == []
        # The generator must really exercise both sides of the gate.
        assert (inside >= 4_000, 20_000 - inside >= 4_000, excluded >= 1_000) == (True, True, True)


# --- Windows vs POSIX normalization -------------------------------------------


def _with_normcase(monkeypatch: pytest.MonkeyPatch, norm: Callable[[str], str]) -> None:
    """Use *norm* in the oracle (through ``os.path.normcase``) and in the module."""
    monkeypatch.setattr(os.path, "normcase", norm)
    monkeypatch.setattr(scope_match, "normcase", norm)


class TestPlatformNormCase:
    CASES = [
        # Uppercase pattern against a lowercase URL: only Windows folds case.
        (
            _data(["*"], ["APP.ACME-1.EXAMPLE"]),
            "https://app.acme-1.example/api",
        ),
        # Uppercase path in the full-URL candidate: same difference.
        (
            _data(["*"], ["https://app.acme-1.example/LOGOUT*"]),
            "https://app.acme-1.example/logout/confirm",
        ),
        # Apex and lowercased hostname candidates agree on both platforms.
        (
            _data(["*"], ["*.acme-1.example"]),
            "https://acme-1.example/",
        ),
    ]

    @pytest.mark.parametrize(
        ("norm", "expected_out_of_scope"),
        [
            (ntpath.normcase, [True, True, True]),
            (posixpath.normcase, [False, False, True]),
        ],
        ids=["windows", "posix"],
    )
    def test_both_platforms_match_the_oracle(
        self,
        monkeypatch: pytest.MonkeyPatch,
        norm: Callable[[str], str],
        expected_out_of_scope: list[bool],
    ):
        _with_normcase(monkeypatch, norm)
        actual = [
            _call(
                lambda url, data=data: scope_match.matches_out_of_scope(data["out_of_scope"], url),
                url,
            )
            for data, url in self.CASES
        ]
        oracle = [_call(OracleScopeConfig(data)._matches_out_of_scope, url) for data, url in self.CASES]
        # Same verdict as the oracle and the platform's documented rule.
        assert (actual, actual == oracle) == (
            [("ok", value) for value in expected_out_of_scope],
            True,
        )

    def test_compiled_with_one_platform_is_not_used_with_the_other(self, monkeypatch: pytest.MonkeyPatch):
        patterns = ("APP.ACME-1.EXAMPLE",)
        url = "https://app.acme-1.example/api"
        # Captured before any patch: on POSIX, ``os.path`` IS ``posixpath``
        # (the same module object), so patching ``os.path.normcase`` to the
        # Windows function would leak into ``posixpath.normcase`` itself if
        # it were re-read after that patch instead of reusing these.
        real_windows_norm = ntpath.normcase
        real_posix_norm = posixpath.normcase
        windows = scope_match._out_of_scope_matcher(patterns, real_windows_norm)
        posix = scope_match._out_of_scope_matcher(patterns, real_posix_norm)
        assert (
            windows is not None,
            posix is not None,
            windows is not posix,
        ) == (True, True, True)
        _with_normcase(monkeypatch, real_windows_norm)
        first = scope_match.matches_out_of_scope(patterns, url)
        _with_normcase(monkeypatch, real_posix_norm)
        second = scope_match.matches_out_of_scope(patterns, url)
        assert (first, second) == (True, False)


# --- Live list mutation and compile-once --------------------------------------


class TestLiveLists:
    def test_append_on_out_of_scope_applies_to_the_next_call(self):
        config = ScopeConfig({"enabled": True, "in_scope": ["*.acme-1.example"], "out_of_scope": []})
        url = "https://app.acme-1.example/private/secret"
        before = config.is_in_scope(url)
        config.out_of_scope.append("https://app.acme-1.example/private/*")
        after = config.is_in_scope(url)
        assert (before, after) == (True, False)

    def test_append_on_in_scope_applies_to_the_next_call(self):
        config = ScopeConfig({"enabled": True, "in_scope": ["*.other.example"], "out_of_scope": []})
        url = "https://app.acme-1.example/api"
        before = config.is_in_scope(url)
        config.in_scope.append("*.acme-1.example")
        after = config.is_in_scope(url)
        assert (before, after) == (False, True)

    def test_replacing_the_list_applies_to_the_next_call(self):
        config = ScopeConfig({"enabled": True, "in_scope": ["*.acme-1.example"], "out_of_scope": []})
        url = "https://app.acme-1.example/private/secret"
        before = config.is_in_scope(url)
        config.out_of_scope = ["*.acme-1.example"]
        after = config.is_in_scope(url)
        assert (before, after) == (True, False)

    def test_lists_are_the_objects_received_by_the_constructor(self):
        in_scope = ["*.acme-1.example"]
        out_of_scope = ["status.acme-1.example"]
        config = ScopeConfig({"enabled": True, "in_scope": in_scope, "out_of_scope": out_of_scope})
        assert (config.in_scope is in_scope, config.out_of_scope is out_of_scope) == (
            True,
            True,
        )

    def test_thousand_checks_compile_the_scope_once(self):
        scope_match._out_of_scope_matcher.cache_clear()
        scope_match._in_scope_matcher.cache_clear()
        config = ScopeConfig(
            {
                "enabled": True,
                "in_scope": ["*.acme-1.example", "https://app.acme-1.example/api/*"],
                "out_of_scope": ["https://app.acme-1.example/api/private/*"],
            }
        )
        urls = [
            "https://app.acme-1.example/api/v1",
            "https://app.acme-1.example/api/private/x",
            "https://other.example/",
        ]
        for check in range(1000):
            config.is_in_scope(urls[check % len(urls)])
        assert (
            scope_match._out_of_scope_matcher.cache_info().misses,
            scope_match._in_scope_matcher.cache_info().misses,
        ) == (1, 1)
