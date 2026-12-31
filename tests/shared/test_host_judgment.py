"""Unit tests of the Host-header judgment (task 0.3 of ``pwnagent-framework-gaps``).

``judge_host_header`` is the one rule both the REST gate and (later, task
0.7) the pwnagent loop must share: the target URL always goes through
``ScopeConfig.target_blocked_reason``, a foreign ``Host`` is judged as
``<scheme>://<Host><path>`` by the same verdict, and the single exception is a
live DNS canary ``Host`` (``<token>.<dns domain>``) minted via
``POST /api/v1/oob/canary``. The global registry is reset around each test.
"""
import time

import pytest

from pwnproxy.services.session.host_judgment import (
    DEFAULT_DNS_DOMAIN,
    host_part,
    judge_host_header,
)
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.target_policy import (
    TARGET_OUT_OF_SCOPE,
    TARGET_SCOPE_NO_RULES,
    TARGET_SCOPE_OFF,
)
from pwnproxy.shared import canary as canary_module

DOMAIN = "oob.pwnproxy.local"


def _scope(enabled=True, in_scope=None):
    return ScopeConfig({"enabled": enabled, "in_scope": in_scope or ["127.0.0.1:*"]})


@pytest.fixture(autouse=True)
def _fresh_registry(monkeypatch):
    monkeypatch.setattr(canary_module, "_registry", canary_module.CanaryRegistry())


class TestHostPart:
    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("example.com", "example.com"),
            ("example.com:8443", "example.com"),
            ("EXAMPLE.COM", "example.com"),
            ("[::1]:8080", "::1"),
            ("", ""),
        ],
    )
    def test_port_is_dropped_and_host_lowercased(self, value, expected):
        assert host_part(value) == expected


class TestUrlVerdictAlwaysRuns:
    def test_a_blocked_url_is_refused_even_with_a_canary_host(self):
        registry = canary_module.get_registry()
        canary = registry.create("s-1")
        host = f"{canary.token}.{DOMAIN}"
        scope = _scope(in_scope=["acme.example"])
        assert judge_host_header(scope, "http://127.0.0.1:9/", host, DOMAIN) == TARGET_OUT_OF_SCOPE

    def test_scope_off_wins_over_everything(self):
        scope = ScopeConfig({"enabled": False, "in_scope": ["127.0.0.1:*"]})
        assert judge_host_header(scope, "http://127.0.0.1:9/", None, DOMAIN) == TARGET_SCOPE_OFF

    def test_scope_without_rules_refuses(self):
        scope = ScopeConfig({"enabled": True, "in_scope": []})
        assert judge_host_header(scope, "http://127.0.0.1:9/", None, DOMAIN) == TARGET_SCOPE_NO_RULES


class TestNoDivergence:
    def test_no_host_header_is_allowed(self):
        assert judge_host_header(_scope(), "http://127.0.0.1:9/", None, DOMAIN) is None

    def test_empty_host_header_is_allowed(self):
        assert judge_host_header(_scope(), "http://127.0.0.1:9/", "  ", DOMAIN) is None

    def test_host_equal_to_url_host_is_allowed(self):
        assert judge_host_header(_scope(), "http://127.0.0.1:9/", "127.0.0.1:9", DOMAIN) is None

    def test_host_case_insensitive_equality_is_allowed(self):
        scope = _scope(in_scope=["app.acme.example"])
        assert judge_host_header(scope, "http://app.acme.example/x", "APP.ACME.EXAMPLE", DOMAIN) is None


class TestForeignHostIsJudgedAsItsOwnUrl:
    def test_a_foreign_host_is_refused(self):
        scope = _scope(in_scope=["127.0.0.1:*"])
        assert judge_host_header(scope, "http://127.0.0.1:9/", "evil.example", DOMAIN) == TARGET_OUT_OF_SCOPE

    def test_a_foreign_host_inside_the_scope_is_allowed(self):
        scope = _scope(in_scope=["127.0.0.1:*", "app.acme.example"])
        assert judge_host_header(scope, "http://127.0.0.1:9/", "app.acme.example", DOMAIN) is None

    def test_the_url_path_is_kept_when_judging_the_host(self):
        """The Host verdict is ``<scheme>://<Host><path>``: the path of the URL
        travels with the Host, so a scope rule that names the path decides."""
        scope = ScopeConfig(
            {
                "enabled": True,
                "in_scope": ["127.0.0.1:*", "app.acme.example"],
                "out_of_scope": ["*/admin"],
            }
        )
        assert (
            judge_host_header(scope, "http://127.0.0.1:9/admin", "app.acme.example", DOMAIN)
            == TARGET_OUT_OF_SCOPE
        )
        assert (
            judge_host_header(scope, "http://127.0.0.1:9/api/x", "app.acme.example", DOMAIN)
            is None
        )


class TestLiveCanaryException:
    def _host(self, ttl_s=60.0, created_at=None):
        canary = canary_module.get_registry().create("scan-1", ttl_s=ttl_s)
        if created_at is not None:
            canary.created_at = created_at
        return f"{canary.token}.{DOMAIN}"

    def test_a_live_canary_host_is_allowed(self):
        assert judge_host_header(_scope(), "http://127.0.0.1:9/", self._host(), DOMAIN) is None

    def test_an_expired_canary_host_is_refused(self):
        host = self._host(ttl_s=60.0, created_at=time.time() - 61)
        assert judge_host_header(_scope(), "http://127.0.0.1:9/", host, DOMAIN) == TARGET_OUT_OF_SCOPE

    def test_an_unminted_canary_lookalike_is_refused(self):
        host = f"0123456789abcdef.{DOMAIN}"
        assert judge_host_header(_scope(), "http://127.0.0.1:9/", host, DOMAIN) == TARGET_OUT_OF_SCOPE

    def test_a_canary_for_another_domain_is_refused(self):
        canary = canary_module.get_registry().create("scan-1")
        host = f"{canary.token}.other.example"
        assert judge_host_header(_scope(), "http://127.0.0.1:9/", host, DOMAIN) == TARGET_OUT_OF_SCOPE

    def test_a_deeper_subdomain_of_a_live_token_is_not_a_canary(self):
        canary = canary_module.get_registry().create("scan-1")
        host = f"extra.{canary.token}.{DOMAIN}"
        assert judge_host_header(_scope(), "http://127.0.0.1:9/", host, DOMAIN) == TARGET_OUT_OF_SCOPE

    def test_the_default_domain_constant_matches_the_dns_server_default(self):
        assert DEFAULT_DNS_DOMAIN == "oob.pwnproxy.local"
