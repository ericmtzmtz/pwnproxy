"""The per-session auto-scan switch: OFF by default, one rule decides.

The switch lives on ``ProxyConfig.auto_scan_enabled`` (persisted in the
session's ``proxy.json``) and is read by ``FlowFilter`` either through
``set_auto_scan_enabled`` or, live, through its ``auto_scan_provider``. The
rule the deliveries use is ``FlowFilter.allow_active_scan``: env brake +
switch + target policy. ``allow_scan_gate`` (crawler ``scan_while_crawl``)
drops the switch only — the user asked for that scan.

The sentences are asserted literally: they are part of the contract the API
publishes and the Web UI shows.
"""

import ast
import json
from pathlib import Path

import pwnproxy
from pwnproxy.services.session.manager import ProxyConfig, ScopeConfig
from pwnproxy.shared.flow_filter import (
    AUTO_SCAN_BLOCKED_SWITCH_OFF,
    FlowFilter,
)

URL_IN_SCOPE = "http://localhost:3000/rest/user/login"
URL_OUT_OF_SCOPE = "https://content-autofill.googleapis.com/v1/pages"
SCOPE_OPEN = {"enabled": True, "in_scope": ["localhost:3000"]}
SCOPE_OFF = "Scope is off: active scanners only run on in-scope traffic. Turn the scope on."
NO_RULES = "Scope has no include rules: add at least one target to scan."
ENV_OFF = "Auto-scan is disabled (PWNPROXY_AUTO_SCAN=false)."
SWITCH_OFF = "Auto-scan is off for this session. Turn it on in the Proxy page."


class TestProxyConfigAutoScanSwitch:
    def test_default_is_off(self):
        config = ProxyConfig()

        assert (config.auto_scan_enabled, config.to_dict()["auto_scan_enabled"]) == (
            False,
            False,
        )

    def test_old_proxy_json_without_the_key_reads_off(self, tmp_path):
        old = tmp_path / "proxy.json"
        old.write_text(
            json.dumps(
                {
                    "ssl_insecure": True,
                    "upstream": None,
                    "capture_enabled": True,
                }
            )
        )

        config = ProxyConfig(json.loads(old.read_text()))

        assert (config.capture_enabled, config.auto_scan_enabled) == (True, False)

    def test_only_a_json_true_turns_it_on(self):
        verdicts = [
            ("json true", True, True),
            ("json false", False, False),
            ("string", "true", False),
            ("number", 1, False),
            ("null", None, False),
        ]

        assert [
            ProxyConfig({"auto_scan_enabled": value}).auto_scan_enabled
            for _, value, _ in verdicts
        ] == [expected for _, _, expected in verdicts]

    def test_to_dict_round_trips_the_switch(self):
        assert ProxyConfig(ProxyConfig({"auto_scan_enabled": True}).to_dict()).auto_scan_enabled is True


class TestSwitchDecision:
    def test_default_closed_even_with_an_open_scope(self, monkeypatch):
        """Browsing an in-scope host must not scan it until the switch is on."""
        monkeypatch.delenv("PWNPROXY_AUTO_SCAN", raising=False)
        flow_filter = FlowFilter(ScopeConfig(SCOPE_OPEN))

        assert (
            flow_filter.auto_scan_enabled,
            flow_filter.allow_active_scan(URL_IN_SCOPE),
            flow_filter.active_scan_blocked_reason(),
        ) == (False, False, SWITCH_OFF)

    def test_switch_on_and_open_scope_allows_active_scan(self, monkeypatch):
        monkeypatch.delenv("PWNPROXY_AUTO_SCAN", raising=False)
        flow_filter = FlowFilter(ScopeConfig(SCOPE_OPEN))
        flow_filter.set_auto_scan_enabled(True)

        assert (
            flow_filter.allow_active_scan(URL_IN_SCOPE),
            flow_filter.active_scan_blocked_reason(),
        ) == (True, None)

    def test_provider_wins_over_the_local_field(self, monkeypatch):
        monkeypatch.delenv("PWNPROXY_AUTO_SCAN", raising=False)
        owner = ProxyConfig()
        flow_filter = FlowFilter(
            ScopeConfig(SCOPE_OPEN),
            auto_scan_provider=lambda: owner.auto_scan_enabled,
        )
        flow_filter.set_auto_scan_enabled(True)
        off = flow_filter.allow_active_scan(URL_IN_SCOPE)

        owner.auto_scan_enabled = True
        on = flow_filter.allow_active_scan(URL_IN_SCOPE)

        assert (off, on) == (False, True)

    def test_capture_and_switch_do_not_affect_each_other(self, monkeypatch):
        monkeypatch.delenv("PWNPROXY_AUTO_SCAN", raising=False)
        flow_filter = FlowFilter(ScopeConfig(SCOPE_OPEN))

        # Switch on, capture off: capture says no, active scan says yes.
        flow_filter.set_auto_scan_enabled(True)
        flow_filter.set_capture_enabled(False)
        capture_off = (
            flow_filter.allow(URL_IN_SCOPE),
            flow_filter.allow_active_scan(URL_IN_SCOPE),
        )

        # Switch off, capture on: capture says yes, active scan says no.
        flow_filter.set_auto_scan_enabled(False)
        flow_filter.set_capture_enabled(True)
        switch_off = (
            flow_filter.allow(URL_IN_SCOPE),
            flow_filter.allow_active_scan(URL_IN_SCOPE),
        )

        assert (capture_off, switch_off) == ((False, True), (True, False))

    def test_out_of_scope_url_is_blocked_with_switch_and_scope_on(self, monkeypatch):
        monkeypatch.delenv("PWNPROXY_AUTO_SCAN", raising=False)
        flow_filter = FlowFilter(ScopeConfig(SCOPE_OPEN))
        flow_filter.set_auto_scan_enabled(True)

        assert flow_filter.allow_active_scan(URL_OUT_OF_SCOPE) is False

    def test_reason_precedence_env_brake_first(self, monkeypatch):
        monkeypatch.setenv("PWNPROXY_AUTO_SCAN", "false")
        reasons = []
        for scope, switch in (
            (ScopeConfig({"enabled": False, "in_scope": []}), False),
            (ScopeConfig(SCOPE_OPEN), True),
        ):
            flow_filter = FlowFilter(scope)
            flow_filter.set_auto_scan_enabled(switch)
            reasons.append(
                (flow_filter.allow_active_scan(URL_IN_SCOPE), flow_filter.active_scan_blocked_reason())
            )

        assert reasons == [(False, ENV_OFF), (False, ENV_OFF)]

    def test_reason_precedence_switch_then_scope_sentences(self, monkeypatch):
        monkeypatch.delenv("PWNPROXY_AUTO_SCAN", raising=False)
        results = []
        for scope_data, switch in (
            ({"enabled": False, "in_scope": []}, False),
            ({"enabled": True, "in_scope": []}, False),
            (SCOPE_OPEN, False),
            ({"enabled": False, "in_scope": ["localhost:3000"]}, True),
            ({"enabled": True, "in_scope": []}, True),
            (SCOPE_OPEN, True),
        ):
            flow_filter = FlowFilter(ScopeConfig(scope_data))
            flow_filter.set_auto_scan_enabled(switch)
            results.append(flow_filter.active_scan_blocked_reason())

        assert results == [SWITCH_OFF, SWITCH_OFF, SWITCH_OFF, SCOPE_OFF, NO_RULES, None]

    def test_reason_sentence_is_the_published_one(self):
        assert AUTO_SCAN_BLOCKED_SWITCH_OFF == SWITCH_OFF


class TestScanGateSwitchFree:
    """``scan_while_crawl`` was asked for explicitly: the switch does not apply."""

    def test_switch_off_with_scope_open_allows_the_gate(self, monkeypatch):
        monkeypatch.delenv("PWNPROXY_AUTO_SCAN", raising=False)
        flow_filter = FlowFilter(ScopeConfig(SCOPE_OPEN))

        assert (
            flow_filter.auto_scan_enabled,
            flow_filter.allow_scan_gate(URL_IN_SCOPE),
        ) == (False, True)

    def test_scope_closed_blocks_the_gate(self, monkeypatch):
        monkeypatch.delenv("PWNPROXY_AUTO_SCAN", raising=False)
        verdicts = [
            FlowFilter(ScopeConfig({"enabled": False, "in_scope": []})).allow_scan_gate(
                URL_IN_SCOPE
            ),
            FlowFilter(ScopeConfig({"enabled": True, "in_scope": []})).allow_scan_gate(
                URL_IN_SCOPE
            ),
            FlowFilter(ScopeConfig(SCOPE_OPEN)).allow_scan_gate(URL_OUT_OF_SCOPE),
        ]

        assert verdicts == [False, False, False]

    def test_env_brake_blocks_the_gate(self, monkeypatch):
        monkeypatch.setenv("PWNPROXY_AUTO_SCAN", "false")

        assert FlowFilter(ScopeConfig(SCOPE_OPEN)).allow_scan_gate(URL_IN_SCOPE) is False


def _package_root() -> Path:
    return Path(pwnproxy.__file__).resolve().parent


class TestEnvVarSingleReader:
    def test_only_flow_filter_reads_pwnproxy_auto_scan(self):
        root = _package_root()
        readers = sorted(
            str(path.relative_to(root)).replace("\\", "/")
            for path in root.rglob("*.py")
            if "PWNPROXY_AUTO_SCAN" in path.read_text(encoding="utf-8", errors="ignore")
        )

        assert readers == ["shared/flow_filter.py"]

    def test_no_proxy_module_imports_auto_scan_enabled(self):
        root = _package_root()
        offenders = []
        for path in (root / "services" / "proxy").rglob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.ImportFrom)
                    and node.module == "pwnproxy.shared.flow_filter"
                    and any(alias.name == "auto_scan_enabled" for alias in node.names)
                ):
                    offenders.append(str(path.relative_to(root)))

        assert offenders == []
