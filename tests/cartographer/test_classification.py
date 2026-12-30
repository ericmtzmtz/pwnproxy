"""Contract tests for :mod:`pwnproxy.services.cartographer.classification`.

Synthetic fixtures only (``*.acme.example`` scope, ``cdn.globex.test`` third
party, ``acme.saashost.test`` / ``other.saashost.test`` tenant pair, mirror
domains ``auth.initech.test`` / ``demo.initech.test``, ``few.templates.test``,
``idp.initech.test``, multi-tenant ``*.tenant.github.io`` (apex ``tenant.github.io``
is ``in_scope`` per the scope gate; ``tenant.herokuapp.com`` is ``related``),
``acme-staging.test``, ``acmecdn.test``, ``status.acme.example`` out of scope and
``qa.othercorp.test``).
"""

from __future__ import annotations

import pytest

from pwnproxy.services.cartographer.classification import (
    MULTI_TENANT_PLATFORMS,
    build_classification_context,
    classify_endpoint,
    is_dynamic_host,
    is_malformed_host,
    is_route_noise,
    is_targetable_host,
    normalize_host,
)
from pwnproxy.services.cartographer.schemas import EndpointEntry
from pwnproxy.services.cartographer.traffic_diff import CatalogFlow, TrafficCatalog
from pwnproxy.services.session.manager import ScopeConfig

SHARED_TEMPLATES = ("/api/v1/users", "/api/v1/items", "/api/v1/orders")


def _scope(
    in_scope: tuple[str, ...] = ("*.acme.example",),
    out_of_scope: tuple[str, ...] = ("status.acme.example",),
    enabled: bool = True,
) -> ScopeConfig:
    return ScopeConfig(
        {"enabled": enabled, "in_scope": list(in_scope), "out_of_scope": list(out_of_scope)}
    )


def _flow(flow_id: int, host: str, path: str) -> CatalogFlow:
    return CatalogFlow(
        flow_id=flow_id, method="GET", host=host, path=path, status_code=200, operation_key=""
    )


def _endpoint(host: str, path: str) -> EndpointEntry:
    return EndpointEntry(kind="shadow", method="GET", host=host, path_template=path)


def _main_context():
    """Scope ``*.acme.example``; app templates live in traffic, mirror in endpoints."""
    flows = [
        _flow(index + 1, "app.acme.example", path)
        for index, path in enumerate(SHARED_TEMPLATES)
    ]
    endpoints = [
        *[_endpoint("auth.initech.test", path) for path in SHARED_TEMPLATES],
        *[_endpoint("few.templates.test", path) for path in SHARED_TEMPLATES[:2]],
    ]
    return build_classification_context(_scope(), TrafficCatalog(flows=flows), endpoints)


class TestRelatedFixtures:
    def test_scope_categories_for_all_fixture_hosts(self):
        context = _main_context()
        hosts = [
            "app.acme.example",
            "cdn.globex.test",
            "acme.saashost.test",
            "other.saashost.test",
            "auth.initech.test",
            "demo.initech.test",
            "few.templates.test",
            "acmecdn.test",
            "acme-staging.test",
            "qa.othercorp.test",
            "status.acme.example",
        ]
        actual = {host: classify_endpoint(host, "/api/v1/users", "", context) for host in hosts}
        assert actual == {
            "app.acme.example": "in_scope",
            "cdn.globex.test": "third_party",
            "acme.saashost.test": "related",
            "other.saashost.test": "third_party",
            "auth.initech.test": "related",
            "demo.initech.test": "related",
            "few.templates.test": "third_party",
            "acmecdn.test": "related",
            "acme-staging.test": "related",
            "qa.othercorp.test": "third_party",
            "status.acme.example": "out_of_scope",
        }

    def test_out_of_scope_wins_over_in_scope_and_related(self):
        context = _main_context()
        actual = {
            path: classify_endpoint("status.acme.example", path, "", context)
            for path in ("", "/", "/api/v1/users", "/api/v1/items")
        }
        assert actual == {
            "": "out_of_scope",
            "/": "out_of_scope",
            "/api/v1/users": "out_of_scope",
            "/api/v1/items": "out_of_scope",
        }

    def test_mirror_domain_related_by_three_shared_templates(self):
        # 2 shared templates stay third_party; 3 shared templates qualify the domain.
        flows = [
            _flow(index + 1, "app.acme.example", path)
            for index, path in enumerate(SHARED_TEMPLATES)
        ]
        endpoints = [
            *[_endpoint("auth.initech.test", path) for path in SHARED_TEMPLATES],
            *[_endpoint("few.templates.test", path) for path in SHARED_TEMPLATES[:2]],
        ]
        context = build_classification_context(_scope(), TrafficCatalog(flows=flows), endpoints)
        actual = {
            host: classify_endpoint(host, "/api/v1/users", "", context)
            for host in ("auth.initech.test", "demo.initech.test", "few.templates.test")
        }
        assert actual == {
            "auth.initech.test": "related",
            "demo.initech.test": "related",
            "few.templates.test": "third_party",
        }

    def test_templates_from_traffic_and_endpoints_combine_with_placeholders(self):
        # app.acme.example: 1 template from traffic + 2 from endpoints = 3
        # auth.initech.test: numeric id in traffic and {param} in JS normalize alike.
        flows = [
            _flow(1, "app.acme.example", "/api/v1/users/123"),
            _flow(2, "auth.initech.test", "/api/v1/users/456"),
            _flow(3, "auth.initech.test", "/api/v1/items/789"),
        ]
        endpoints = [
            _endpoint("app.acme.example", "/api/v1/users/{param}"),
            _endpoint("app.acme.example", "/api/v1/items/{param}"),
            _endpoint("app.acme.example", "/api/v1/orders/{param}"),
            _endpoint("auth.initech.test", "/api/v1/orders/{param}"),
        ]
        context = build_classification_context(_scope(), TrafficCatalog(flows=flows), endpoints)
        actual = {
            host: classify_endpoint(host, "/api/v1/users", "", context)
            for host in ("app.acme.example", "auth.initech.test")
        }
        assert actual == {"app.acme.example": "in_scope", "auth.initech.test": "related"}

    def test_idp_with_only_protocol_routes_is_third_party(self):
        protocol_paths = (
            "/.well-known/openid-configuration",
            "/.well-known/oauth-authorization-server",
            "/oauth2/authorize",
            "/oauth2/token",
            "/oauth2/userinfo",
            "/oauth2/revoke",
            "/oauth2/introspect",
        )
        flows = [
            *[_flow(index + 1, "app.acme.example", path) for index, path in enumerate(protocol_paths)],
            *[
                _flow(index + 101, "idp.initech.test", path)
                for index, path in enumerate(protocol_paths)
            ],
        ]
        context = build_classification_context(_scope(), TrafficCatalog(flows=flows), [])
        actual = {
            host: classify_endpoint(host, "/oauth2/token", "", context)
            for host in ("app.acme.example", "idp.initech.test")
        }
        assert actual == {"app.acme.example": "in_scope", "idp.initech.test": "third_party"}

    def test_two_label_public_suffix_carries_the_registrable_domain(self):
        scope = _scope(in_scope=("*.acme.co.uk",), out_of_scope=())
        context = build_classification_context(scope, None, [])
        actual = {
            host: classify_endpoint(host, "/api/v1/users", "", context)
            for host in ("shop.acme.co.uk", "acme-cdn.co.uk", "acmecdn.co.uk", "other.co.uk")
        }
        assert actual == {
            "shop.acme.co.uk": "in_scope",
            "acme-cdn.co.uk": "related",
            "acmecdn.co.uk": "related",
            "other.co.uk": "third_party",
        }


class TestMultiTenantPlatforms:
    def test_platform_constants_frozen(self):
        assert set(MULTI_TENANT_PLATFORMS) == {
            "github.io",
            "herokuapp.com",
            "azurewebsites.net",
            "cloudfront.net",
            "amazonaws.com",
            "vercel.app",
            "netlify.app",
            "web.app",
            "firebaseapp.com",
            "appspot.com",
            "workers.dev",
            "pages.dev",
            "windows.net",
        }

    def test_tenant_brand_and_other_tenant(self):
        scope = _scope(in_scope=("*.tenant.github.io",), out_of_scope=())
        context = build_classification_context(scope, None, [])
        actual = {
            host: classify_endpoint(host, "/api/v1/users", "", context)
            for host in (
                "tenant.github.io",
                "other.github.io",
                "sub.tenant.github.io",
                "tenant.herokuapp.com",
            )
        }
        assert actual == {
            "tenant.github.io": "in_scope",
            "other.github.io": "third_party",
            "sub.tenant.github.io": "in_scope",
            "tenant.herokuapp.com": "related",
        }

    def test_platform_only_pattern_contributes_no_brand(self):
        scope = _scope(in_scope=("*.github.io",), out_of_scope=())
        context = build_classification_context(scope, None, [])
        actual = {
            "brands": context.brands,
            "unmatched": classify_endpoint("acme.saashost.test", "/api/v1/users", "", context),
        }
        assert actual == {"brands": frozenset(), "unmatched": "third_party"}


class TestNoScopeIsDefined:
    @pytest.mark.parametrize(
        "scope_config",
        [
            None,
            ScopeConfig(
                {
                    "enabled": False,
                    "in_scope": ["*.acme.example"],
                    "out_of_scope": ["status.acme.example"],
                }
            ),
            ScopeConfig({"enabled": True, "in_scope": [], "out_of_scope": ["status.acme.example"]}),
        ],
        ids=["no-scope", "scope-off-with-rules", "enabled-empty-in-scope"],
    )
    def test_nothing_is_third_party_related_or_out_of_scope(self, scope_config):
        flows = [
            _flow(index + 1, "app.acme.example", path)
            for index, path in enumerate(SHARED_TEMPLATES)
        ]
        endpoints = [_endpoint("auth.initech.test", path) for path in SHARED_TEMPLATES]
        context = build_classification_context(scope_config, TrafficCatalog(flows=flows), endpoints)
        hosts = [
            "app.acme.example",
            "cdn.globex.test",
            "acme.saashost.test",
            "auth.initech.test",
            "demo.initech.test",
            "status.acme.example",
            "qa.othercorp.test",
        ]
        actual = {host: classify_endpoint(host, "/api/v1/users", "", context) for host in hosts}
        assert actual == {host: "unknown" for host in hosts}

    def test_static_and_noise_still_apply_without_scope(self):
        context = build_classification_context(None, None, [])
        actual = {
            "static": classify_endpoint("cdn.globex.test", "/brand/logo.svg", "", context),
            "noise": classify_endpoint("cdn.globex.test", '/,greedy:!0,inside:{"x"', "", context),
            "framework": classify_endpoint("cdn.globex.test", "/_next/:path+", "", context),
        }
        assert actual == {"static": "static", "noise": "noise", "framework": "unknown"}


class TestHostNormalizationAndValidation:
    def test_normalize_host(self):
        cases = {
            "https://api.acme.example:443/x.js": "api.acme.example",
            "https://api.acme.example:8443/x.js": "api.acme.example:8443",
            "http://api.acme.example:80/x.js": "api.acme.example",
            "https://api.acme.example:80/x.js": "api.acme.example:80",
            "wss://api.acme.example:443/ws": "api.acme.example",
            "ws://api.acme.example:80/ws": "api.acme.example",
            "https://token@cdn.globex.test/a.js": "cdn.globex.test",
            "https://user:pass@app.acme.example/path": "app.acme.example",
            "  APP.ACME.EXAMPLE  ": "app.acme.example",
            "api.acme.example:8443": "api.acme.example:8443",
            "https://api.acme.example?x=1": "api.acme.example",
            "": "",
        }
        assert {raw: normalize_host(raw) for raw in cases} == cases

    def test_ports_keep_their_hostname_category(self):
        context = _main_context()
        actual = {
            "api.acme.example:8443": classify_endpoint(
                "api.acme.example:8443", "/api/v1/users", "", context
            ),
            "cdn.globex.test:8443": classify_endpoint(
                "cdn.globex.test:8443", "/api/v1/users", "", context
            ),
            "credential": classify_endpoint(
                "https://token@cdn.globex.test/a.js", "/api/v1/users", "", context
            ),
        }
        assert actual == {
            "api.acme.example:8443": "in_scope",
            "cdn.globex.test:8443": "third_party",
            "credential": "third_party",
        }

    def test_is_malformed_host_table(self):
        malformed = [
            "localhost",
            "localhost:5200",
            "capi",
            "gateway.",
            "www.{param}",
            "a..b",
            "api{param}.acme.example",
            "api$(x).acme.example",
            "127.0.0.1",
            "0.0.0.0",
            "::1",
            "foo*bar.acme.example",
            "a<b.acme.example",
            "{param}",
        ]
        valid = [
            "",
            "app.acme.example",
            "api.acme.example:8443",
            "{param}.app.acme.example",
            "acme.saashost.test",
        ]
        assert {host: is_malformed_host(host) for host in malformed} == {
            host: True for host in malformed
        }
        assert {host: is_malformed_host(host) for host in valid} == {
            host: False for host in valid
        }

    def test_malformed_host_is_noise_and_empty_host_is_unknown(self):
        context = _main_context()
        malformed = [
            "localhost",
            "capi",
            "gateway.",
            "a..b",
            "api$(x).acme.example",
            "www.{param}${Object.}",
            "{param}{param}",
        ]
        actual = {host: classify_endpoint(host, "/api/v1/users", "", context) for host in malformed}
        actual[""] = classify_endpoint("", "/api/internal", "", context)
        assert actual == {
            **{host: "noise" for host in malformed},
            "": "unknown",
        }

    def test_is_dynamic_host_table(self):
        dynamic = [
            "{param}",
            "{param}.{param}",
            "www.{param}",
            "api{param}.acme.example",
            "gateway{param}",
            "www.{env}acme.example",
            "api.{param}:8443",
        ]
        not_dynamic = [
            "",
            "app.acme.example",
            "{param}.app.acme.example",
            "localhost",
            "gateway.",
            "a..b",
            "www.{param}${Object.}",
            "{param}{param}",
            "*.acme.example",
            "127.0.0.1",
        ]
        assert {
            "dynamic": {host: is_dynamic_host(host) for host in dynamic},
            "not_dynamic": {host: is_dynamic_host(host) for host in not_dynamic},
        } == {
            "dynamic": {host: True for host in dynamic},
            "not_dynamic": {host: False for host in not_dynamic},
        }

    def test_dynamic_host_is_unknown_never_a_scope_category(self):
        context = _main_context()
        wildcard = build_classification_context(_scope(in_scope=("*",), out_of_scope=()), None, [])
        excluded = build_classification_context(
            _scope(in_scope=("*.other.test",), out_of_scope=("*",)), None, []
        )
        dynamic = [
            "www.{param}",
            "api{param}.acme.example",
            "acme.{param}",
            "api.{param}",
            "{param}",
            "{param}.{param}",
            "gateway{param}",
            "www.{env}acme.example",
        ]
        assert {
            "main": {host: classify_endpoint(host, "/api/v1/users", "", context) for host in dynamic},
            "wildcard_in_scope": {
                host: classify_endpoint(host, "/api/v1/users", "", wildcard) for host in dynamic
            },
            "out_of_scope": {
                host: classify_endpoint(host, "/api/v1/users", "", excluded) for host in dynamic
            },
        } == {
            "main": {host: "unknown" for host in dynamic},
            "wildcard_in_scope": {host: "unknown" for host in dynamic},
            "out_of_scope": {host: "unknown" for host in dynamic},
        }

    def test_is_targetable_host_table(self):
        expected = {
            "app.acme.example": True,
            "api.acme.example:8443": True,
            "": False,
            "localhost": False,
            "a..b": False,
            "api$(x).acme.example": False,
            "www.{param}": False,
            "api{param}.acme.example": False,
            "{param}.acme.example": False,
            "gateway{param}": False,
        }
        assert {host: is_targetable_host(host) for host in expected} == expected

    def test_dynamic_host_path_rules(self):
        context = _main_context()
        cases = {
            ("api.{param}", "/widget/latest/index.js"): "static",
            ("api.{param}", "/assets/app.css"): "static",
            ("api.{param}", "/users/123/export"): "unknown",
            ("api.{param}", "/a"): "unknown",
            ("api.{param}", "/users/{param}"): "unknown",
            ("api.{param}", "/connect/callback/{param}"): "unknown",
            ("api.{param}", "/a;b"): "noise",
            ("api.{param}", r"/(\d+)/([^/]+)/x"): "noise",
            ("api.{param}", ""): "noise",
            ("api.{param}", "/"): "noise",
            ("api.{param}", "/{param}"): "noise",
            ("api.{param}", "/{param}/"): "noise",
            ("api.{param}", "/{param}/{id}"): "noise",
        }
        assert {
            key: classify_endpoint(key[0], key[1], "", context) for key in cases
        } == cases

    def test_placeholder_left_of_registrable_domain_is_valid(self):
        context = _main_context()
        actual = classify_endpoint("{param}.app.acme.example", "/api/v1/users", "", context)
        assert actual == "in_scope"


class TestOnlyHostEntries:
    def test_only_host_entries_classify_by_host(self):
        context = _main_context()
        actual = {
            ("acme.saashost.test", ""): classify_endpoint("acme.saashost.test", "", "", context),
            ("acme.saashost.test", "/"): classify_endpoint("acme.saashost.test", "/", "", context),
            ("app.acme.example", "/"): classify_endpoint("app.acme.example", "/", "", context),
            ("cdn.globex.test", ""): classify_endpoint("cdn.globex.test", "", "", context),
            ("{param}", ""): classify_endpoint("{param}", "", "", context),
        }
        assert actual == {
            ("acme.saashost.test", ""): "related",
            ("acme.saashost.test", "/"): "related",
            ("app.acme.example", "/"): "in_scope",
            ("cdn.globex.test", ""): "third_party",
            ("{param}", ""): "noise",
        }


class TestPathRules:
    def test_static_extensions_by_path(self):
        context = _main_context()
        paths = {
            "/brand/logo.svg": "static",
            "/assets/app.css": "static",
            "/fonts/x.woff2": "static",
            "/media/demo.mp4": "static",
            "/static/app.js": "static",
            "/static/app.js.map": "static",
            # Build-machine source paths embedded in bundles are static too.
            "/__w/repo/repo/apps/x/src/app/app.tsx": "static",
            "/src/components/App.vue": "static",
            "/styles/theme.scss": "static",
            "/api/v1/openapi.json": "in_scope",
            "/sitemap.xml": "in_scope",
            "/index.html": "in_scope",
            # `.md` is NOT static: it can be signal.
            "/docs/notes.md": "in_scope",
            "/users/{param}/export": "in_scope",
            "/": "in_scope",
            "": "in_scope",
        }
        actual = {
            path: classify_endpoint("app.acme.example", path, "", context) for path in paths
        }
        assert actual == paths

    def test_source_file_paths_are_static_even_without_host(self):
        # Real build-machine source paths arrive host-less; static wins over
        # the unknown/no-host bucket and stays hidden (never deleted).
        context = _main_context()
        paths = [
            "/__w/repo/repo/apps/x/src/app/app.tsx",
            "/src/main.ts",
            "/src/App.jsx",
            "/src/Widget.svelte",
            "/styles/base.sass",
            "/styles/mixins.less",
        ]
        assert {path: classify_endpoint("", path, "", context) for path in paths} == {
            path: "static" for path in paths
        }

    def test_framework_patterns_are_not_noise(self):
        context = _main_context()
        framework = [
            "/_next/:path+",
            "/preview/slug/[[...slug]]",
            "/signin/*",
            "$batch",
            "$metadata",
            "[x]",
            "[[...x]]",
            ":x",
            ":x+",
            ":x*",
            "/",
            "",
        ]
        actual = {
            path: classify_endpoint("app.acme.example", path, "", context) for path in framework
        }
        assert actual == {path: "in_scope" for path in framework}

    def test_code_fragments_are_route_noise(self):
        context = _main_context()
        code_fragments = [
            '/,greedy:!0,inside:{"x"',
            r"/(\d+)/([^/]+)/x",
            "/docs${(0,tj.OH)(",
            "/users/foo bar",
            "/a;b",
            "/a\\b",
            "/a|b",
            "/a<b",
            "/(unbalanced",
            "/unclosed${path",
            "/it's",
        ]
        actual = {
            path: classify_endpoint("app.acme.example", path, "", context)
            for path in code_fragments
        }
        assert actual == {path: "noise" for path in code_fragments}

    def test_closed_template_expression_is_not_noise(self):
        assert {
            "closed": is_route_noise("/x/${id}/detail"),
            "root": is_route_noise("/"),
            "empty": is_route_noise(""),
            "framework": is_route_noise("/preview/slug/[[...slug]]"),
            "unclosed": is_route_noise("/x/${id"),
        } == {
            "closed": False,
            "root": False,
            "empty": False,
            "framework": False,
            "unclosed": True,
        }


class TestScopeCoherence:
    """Classifier ``in_scope``/``out_of_scope`` must equal the ScopeConfig gate
    evaluated on ``https://{host}{path_template}``."""

    CASES = [
        # id, in_scope, out_of_scope, host, path, expected
        ("apex", ("*.acme.example",), (), "acme.example", "/api/v1/users", "in_scope"),
        ("wildcard", ("*.acme.example",), (), "app.acme.example", "/api/v1/users", "in_scope"),
        (
            "multi-tenant-apex",
            ("*.tenant.github.io",),
            (),
            "tenant.github.io",
            "/api/v1/users",
            "in_scope",
        ),
        (
            "multi-tenant-wildcard",
            ("*.tenant.github.io",),
            (),
            "sub.tenant.github.io",
            "/api/v1/users",
            "in_scope",
        ),
        (
            "multi-tenant-brand-related",
            ("*.tenant.github.io",),
            (),
            "tenant.herokuapp.com",
            "/api/v1/users",
            "related",
        ),
        (
            "multi-tenant-other",
            ("*.tenant.github.io",),
            (),
            "other.github.io",
            "/api/v1/users",
            "third_party",
        ),
        (
            "port-wildcard-host",
            ("*.acme.example",),
            (),
            "api.acme.example:8443",
            "/api/v1/users",
            "in_scope",
        ),
        (
            "port-qualified-pattern-host-with-port",
            ("https://api.acme.example:8443/*",),
            (),
            "api.acme.example:8443",
            "/api/v1/users",
            "in_scope",
        ),
        (
            "port-qualified-pattern-host-without-port",
            ("https://api.acme.example:8443/*",),
            (),
            "api.acme.example",
            "/api/v1/users",
            "related",
        ),
        (
            "host-exclusion",
            ("*.acme.example",),
            ("status.acme.example",),
            "status.acme.example",
            "/api/v1/users",
            "out_of_scope",
        ),
        (
            "path-exclusion-other-path",
            ("*.acme.example",),
            ("https://app.acme.example/logout*",),
            "app.acme.example",
            "/api/v1/users",
            "in_scope",
        ),
        (
            "path-exclusion-matching-path",
            ("*.acme.example",),
            ("https://app.acme.example/logout*",),
            "app.acme.example",
            "/logout/confirm",
            "out_of_scope",
        ),
        (
            "path-include-other-host",
            ("https://app.acme.example/api/*",),
            (),
            "cdn.globex.test",
            "/api/v1/users",
            "third_party",
        ),
        (
            "path-include-other-path",
            ("https://app.acme.example/api/*",),
            (),
            "app.acme.example",
            "/login",
            "related",
        ),
    ]

    @pytest.mark.parametrize(
        ("in_scope", "out_of_scope", "host", "path", "expected"),
        [case[1:] for case in CASES],
        ids=[case[0] for case in CASES],
    )
    def test_classifier_matches_scope_gate(self, in_scope, out_of_scope, host, path, expected):
        scope = _scope(in_scope=in_scope, out_of_scope=out_of_scope)
        context = build_classification_context(scope, None, [])
        url = f"https://{host}{path}"
        in_scope_gate = scope.is_in_scope(url)
        out_of_scope_gate = scope.is_out_of_scope(url)
        actual = {
            "category": classify_endpoint(host, path, "", context),
            "gate_in": in_scope_gate,
            "gate_out": out_of_scope_gate,
        }
        if expected == "in_scope":
            assert actual == {"category": "in_scope", "gate_in": True, "gate_out": False}
        elif expected == "out_of_scope":
            assert actual == {"category": "out_of_scope", "gate_in": False, "gate_out": True}
        else:
            assert actual == {"category": expected, "gate_in": False, "gate_out": False}

    def test_prompt_example_path_exclusion_keeps_other_paths_visible(self):
        scope = _scope(
            in_scope=("*.acme.example",),
            out_of_scope=("https://app.acme.example/logout*",),
        )
        context = build_classification_context(scope, None, [])
        actual = {
            path: classify_endpoint("app.acme.example", path, "", context)
            for path in ("/api/v1/users", "/logout", "/logout/confirm")
        }
        assert actual == {
            "/api/v1/users": "in_scope",
            "/logout": "out_of_scope",
            "/logout/confirm": "out_of_scope",
        }


class TestBurpImportPatterns:
    """Pattern formats produced by ``pwnproxy/services/session/burp_import.py``."""

    @staticmethod
    def _rule(**rule):
        from pwnproxy.services.session.burp_import import _parse_url_rule

        return _parse_url_rule(rule)

    def test_burp_generated_patterns_agree_with_scope_gate(self):
        include_default = self._rule(protocol="https", host="app.acme.example")
        include_path = self._rule(
            protocol="https", host="app.acme.example", file="/api/*"
        )
        include_port = self._rule(
            protocol="https", host="app.acme.example", port="8443", file="/api/*"
        )
        exclude_path = self._rule(
            protocol="https", host="app.acme.example", file="/logout*"
        )
        assert (
            include_default,
            include_path,
            include_port,
            exclude_path,
        ) == (
            "https://app.acme.example/*",
            "https://app.acme.example/api/*",
            "https://app.acme.example:8443/api/*",
            "https://app.acme.example/logout*",
        )

        include_scope = _scope(in_scope=(include_default,), out_of_scope=())
        include_path_scope = _scope(in_scope=(include_path,), out_of_scope=())
        include_port_scope = _scope(in_scope=(include_port,), out_of_scope=())
        exclude_scope = _scope(
            in_scope=("*.acme.example",), out_of_scope=(exclude_path,)
        )

        def categories(scope, cases):
            context = build_classification_context(scope, None, [])
            return {
                (host, path): (
                    classify_endpoint(host, path, "", context),
                    scope.is_in_scope(f"https://{host}{path}"),
                )
                for host, path in cases
            }

        assert categories(
            include_scope,
            [
                ("app.acme.example", "/api/v1/users"),
                ("cdn.globex.test", "/api/v1/users"),
            ],
        ) == {
            ("app.acme.example", "/api/v1/users"): ("in_scope", True),
            ("cdn.globex.test", "/api/v1/users"): ("third_party", False),
        }
        assert categories(
            include_path_scope,
            [
                ("app.acme.example", "/api/v1/users"),
                ("app.acme.example", "/login"),
                ("cdn.globex.test", "/api/v1/users"),
            ],
        ) == {
            ("app.acme.example", "/api/v1/users"): ("in_scope", True),
            ("app.acme.example", "/login"): ("related", False),
            ("cdn.globex.test", "/api/v1/users"): ("third_party", False),
        }
        assert categories(
            include_port_scope,
            [
                ("app.acme.example:8443", "/api/v1/users"),
                ("app.acme.example", "/api/v1/users"),
                ("app.acme.example:8443", "/login"),
                ("cdn.globex.test", "/api/v1/users"),
            ],
        ) == {
            ("app.acme.example:8443", "/api/v1/users"): ("in_scope", True),
            ("app.acme.example", "/api/v1/users"): ("related", False),
            ("app.acme.example:8443", "/login"): ("related", False),
            ("cdn.globex.test", "/api/v1/users"): ("third_party", False),
        }
        assert categories(
            exclude_scope,
            [
                ("app.acme.example", "/api/v1/users"),
                ("app.acme.example", "/logout"),
            ],
        ) == {
            ("app.acme.example", "/api/v1/users"): ("in_scope", True),
            ("app.acme.example", "/logout"): ("out_of_scope", False),
        }


class TestContext:
    def test_context_exposes_brands_and_in_scope_templates(self):
        context = _main_context()
        assert (
            context.scope_enabled,
            context.scope_defined,
            context.in_scope_patterns,
            context.brands,
            context.in_scope_templates,
            context.host_templates["app.acme.example"],
        ) == (
            True,
            True,
            ("*.acme.example",),
            frozenset({"acme"}),
            frozenset(SHARED_TEMPLATES),
            frozenset(SHARED_TEMPLATES),
        )

    def test_enabled_scope_without_rules_is_not_defined(self):
        context = build_classification_context(
            _scope(in_scope=(), enabled=True), None, []
        )
        assert (
            context.scope_enabled,
            context.scope_defined,
            context.in_scope_patterns,
            context.brands,
            context.in_scope_templates,
        ) == (True, False, (), frozenset(), frozenset())
