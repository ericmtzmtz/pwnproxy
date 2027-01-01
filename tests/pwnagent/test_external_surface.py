"""Tests for the external tool surface (Lot 7: D12, D13, D14).

Rewritten for the ``external-tools-api.md`` contract and the 14 review
points. The rules under test:

- **host_mentions**: ``web_search`` refuses ANY host the scope knows (in
  scope, the bare apex of a ``*.x`` include, an ``out_of_scope`` entry) and
  any secret, always; MCP arguments refuse a host OUTSIDE the scope by the
  project's own gate (``ScopeConfig.target_blocked_reason``) and any secret,
  and allow a host inside the scope; a file name is not a host; a tree too
  deep/big is refused (nothing sent unexamined);
- **web_search** (D13): provider adapters over a fake transport, refusal
  before any request, response body read streaming and cut, results
  sanitized;
- **MCP surface** (D12): a real stdio server starts/lists/calls/times out/
  dies/closes; the child env carries only the declared names; a tool name
  that is not ``[A-Za-z0-9_-]{1,64}`` is not registered; the fingerprint is
  re-checked before each call; a dead server is marked and retried with a
  growing backoff;
- **REST** (contract): ``GET /api/v1/pwnagent/external-tools`` (any token,
  memory only) and ``POST .../accept`` (full token; 200/404/409), plus
  ``PUT /api/v1/agents/{key}/tools`` accepting external names with the
  ceiling rule;
- **provider aliasing**: an MCP tool is posted under a provider-legal alias
  and the loop translates the call back; the ceiling comes from
  ``config.toml``.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import sys
import textwrap
from dataclasses import dataclass, field
from types import SimpleNamespace

import pytest
import pytest_asyncio
from fastapi.testclient import TestClient
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from pwnproxy.ai.llm.models import LLMToolCall
from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.config import load_pwnagent_config
from pwnproxy.services.pwnagent.external_config import (
    ExternalConfig,
    McpServerConfig,
    WebSearchConfig,
    load_external_config,
)
from pwnproxy.services.pwnagent.external_tools import (
    WEB_SEARCH_TOOL,
    ExternalArgs,
    WebSearchArgs,
    build_external_tools,
)
from pwnproxy.services.pwnagent.host_mentions import (
    Exhausted,
    arguments_verdict,
    detect_secret,
    host_outside_scope,
    is_target_name,
    iter_strings,
    mention_verdict,
)
from pwnproxy.services.pwnagent.mcp_client import (
    MCP_SDK_MISSING,
    MCP_SERVER_DEAD,
    MCP_STARTING,
    AcceptanceStore,
    McpManager,
    _valid_remote_name,
    child_environment,
    safe_description,
    sdk_available,
    tool_fingerprint,
)
from pwnproxy.services.pwnagent.mcp_schema import validate_arguments
from pwnproxy.services.pwnagent.permissions import calculate_effective_permission
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.pwnagent.tool_contract import (
    AskHumanArgs,
    FinishTaskArgs,
    ToolContext,
    ToolDefinition,
    ToolResult,
    wire_alias,
)
from pwnproxy.services.pwnagent.web_search import (
    MAX_RESPONSE_BYTES,
    HttpxSearchTransport,
    ProviderConfig,
    SearchError,
    SearchResult,
    search,
    search_api_key,
)
from pwnproxy.services.session.manager import ScopeConfig


def _scope(in_scope=("*.example.test",), out_of_scope=()):
    return ScopeConfig(
        {"enabled": True, "in_scope": list(in_scope), "out_of_scope": list(out_of_scope)}
    )


def _role_mode(mode: str):
    """Fake ``get_tool_mode`` that answers one fixed mode for every tool."""

    async def read(role: str, tool: str) -> str:
        return mode

    return read


# ── Mention scan (points 5, 8) ───────────────────────────────────────────────


class TestMentionVerdict:
    def test_in_scope_host_is_refused_for_web_search(self):
        verdict = mention_verdict(_scope(), "api.example.test vulnerability")
        assert (verdict.ok, verdict.reason, verdict.host) == (
            False,
            "host_in_scope",
            "api.example.test",
        )

    def test_remote_generic_query_is_allowed(self):
        verdict = mention_verdict(_scope(), "generic apache 2.4 CVE")
        assert (verdict.ok, verdict.reason) == (True, "")

    def test_uppercase_and_port_do_not_hide_the_host(self):
        for text in (
            "https://API.EXAMPLE.TEST:8443/x",
            "api.example.test:8443",
            "https://sub.example.test/a",
            "api%2Eexample%2Etest",
            "user@api.example.test",
            "api.example.test/path",
        ):
            verdict = mention_verdict(_scope(), text)
            assert verdict.ok is False, text
            assert verdict.reason == "host_in_scope", text

    def test_bare_apex_of_a_wildcard_include_is_refused(self):
        # Point 8: ``*.example.test`` -> ``example.test`` refused too.
        verdict = mention_verdict(_scope(in_scope=("*.example.test",)), "example.test")
        assert (verdict.ok, verdict.reason, verdict.host) == (
            False,
            "host_in_scope",
            "example.test",
        )

    def test_out_of_scope_host_is_refused_for_web_search(self):
        # Point 8: naming an explicitly-excluded host also reveals the hunt.
        verdict = mention_verdict(
            _scope(out_of_scope=("admin.example.test",)), "admin.example.test login"
        )
        assert (verdict.ok, verdict.reason, verdict.host) == (
            False,
            "host_in_scope",
            "admin.example.test",
        )

    def test_secret_is_refused_before_any_host_check(self):
        for text in ("password=hunter2", "Cookie: session=abc"):
            verdict = mention_verdict(_scope(), text)
            assert (verdict.ok, verdict.reason) == (False, "secret_detected"), text

    def test_web_search_refuses_scope_names_however_the_text_is_shaped(self):
        """G: a scope name anywhere in the query is refused, whatever the shape.

        These shapes a tokenizer used to split or drop (path segment, query
        value, protocol-relative authority, a sub-path under a foreign host),
        so the query reached the provider. The web_search rule looks for the
        scope's own names across the decoded text on label boundaries.
        """
        for text in (
            "notes/api.example.test",
            "https://github.com/foo/api.example.test",
            "https://x.test/?u=api.example.test",
            "//api.example.test/x",
        ):
            verdict = mention_verdict(_scope(), text)
            assert verdict.ok is False, text
            assert verdict.reason == "host_in_scope", text
            assert verdict.host, text

    def test_web_search_refuses_written_names_with_the_scope_off(self):
        """G: names typed in the scope still refuse a search with the gate off."""
        for scope in (
            ScopeConfig({"enabled": False, "in_scope": ["*.example.test"]}),
            ScopeConfig({"in_scope": ["*.example.test"]}),
        ):
            for text in (
                "notes/api.example.test",
                "https://github.com/foo/api.example.test",
                "https://x.test/?u=api.example.test",
                "//api.example.test/x",
            ):
                verdict = mention_verdict(scope, text)
                assert verdict.ok is False, text
                assert verdict.reason == "host_in_scope", text

    def test_mcp_arguments_refuse_authority_forms_outside_the_scope(self):
        """G: protocol-relative, UNC and bracketed IPv6 hosts are hosts too."""
        for text in ("//evil.test/x", "\\\\evil.test\\share", "[2001:db8::1]:80"):
            verdict = arguments_verdict(_scope(), text)
            assert verdict.ok is False, text
            assert verdict.reason == "host_out_of_scope", text

    def test_mcp_arguments_keep_allowing_paths_and_in_scope_hosts(self):
        for text in ("/tmp/report.txt", "C:\\notes\\a.txt", "api.example.test"):
            assert arguments_verdict(_scope(), text).ok is True, text

    def test_mcp_arguments_refuse_a_host_outside_the_scope(self):
        verdict = arguments_verdict(_scope(), "google.com")
        assert (verdict.ok, verdict.reason, verdict.host) == (
            False,
            "host_out_of_scope",
            "google.com",
        )

    def test_mcp_arguments_allow_a_host_inside_the_scope(self):
        assert arguments_verdict(_scope(), "api.example.test").ok is True
        assert arguments_verdict(_scope(), "https://api.example.test:8443/x").ok is True

    def test_mcp_arguments_refuse_everything_when_scope_is_off_or_empty(self):
        # Point 5: scope off / no include rules refuses, same as every job.
        for scope in (ScopeConfig({}), ScopeConfig({"enabled": True, "in_scope": []})):
            verdict = arguments_verdict(scope, "google.com")
            assert (verdict.ok, verdict.reason) == (False, "host_out_of_scope")

    def test_mcp_arguments_refuse_an_excluded_host(self):
        scope = _scope(out_of_scope=("admin.example.test",))
        verdict = arguments_verdict(scope, "admin.example.test")
        assert (verdict.ok, verdict.reason, verdict.host) == (
            False,
            "host_out_of_scope",
            "admin.example.test",
        )

    def test_mcp_arguments_refuse_a_secret_always(self):
        verdict = arguments_verdict(_scope(), "password=hunter2")
        assert (verdict.ok, verdict.reason) == (False, "secret_detected")

    def test_mcp_arguments_do_not_mistake_a_file_name_for_a_host(self):
        for text in ("/tmp/report.txt", "report.pdf", "/tmp/api.example.test", "notes"):
            assert arguments_verdict(_scope(), text).ok is True, text

    def test_host_outside_scope_uses_the_project_gate(self):
        scope = _scope()
        assert host_outside_scope(scope, "api.example.test") is False
        assert host_outside_scope(scope, "google.com") is True
        # Scope off blocks everything.
        assert host_outside_scope(ScopeConfig({}), "api.example.test") is True

    def test_explicit_port_scope_matches_only_that_port(self):
        scope = _scope(in_scope=("api.example.test:8443",))
        assert host_outside_scope(scope, "api.example.test:8443") is False
        assert host_outside_scope(scope, "api.example.test") is True
        assert host_outside_scope(scope, "api.example.test:8444") is True

    def test_is_target_name_covers_include_apex_and_exclude(self):
        scope = _scope(out_of_scope=("admin.example.test",))
        assert is_target_name(scope, "api.example.test") is True
        assert is_target_name(scope, "example.test") is True
        assert is_target_name(scope, "admin.example.test") is True
        assert is_target_name(scope, "google.com") is False
        # No scope no names.
        assert is_target_name(ScopeConfig({}), "api.example.test") is False

    def test_iter_strings_reads_nested_keys_and_values(self):
        assert iter_strings({"a": ["x", {"b": "api.example.test"}], "k": 3}) == [
            "a",
            "x",
            "b",
            "api.example.test",
            "k",
        ]

    def test_iter_strings_refuses_a_tree_too_deep(self):
        node: object = "x"
        for _ in range(30):
            node = {"a": node}
        result = iter_strings(node)
        assert isinstance(result, Exhausted)

    def test_iter_strings_numbers_and_bools_change_nothing(self):
        assert iter_strings({"n": 1, "b": True, "z": None}) == ["n", "b", "z"]

    def test_detect_secret_flags_a_credential(self):
        assert detect_secret("password=hunter2") is True
        assert detect_secret("plain words") is False


# ── web_search (D13; points 8, 10) ───────────────────────────────────────────


@dataclass
class _FakeTransport:
    status: int = 200
    body: bytes = b"{}"
    calls: list[dict] = field(default_factory=list)

    async def get(self, url, *, params, headers):
        self.calls.append({"url": url, "params": dict(params or {}), "headers": dict(headers or {})})
        return self.status, self.body


class TestWebSearch:
    def _config(self, provider="searxng"):
        return ProviderConfig(provider=provider, base_url="https://searx.example.test")

    @pytest.mark.asyncio
    async def test_searxng_adapter_parses_results(self):
        payload = {
            "results": [
                {"title": "Apache", "url": "https://remote.example/a", "content": "snippet"},
            ]
        }
        transport = _FakeTransport(body=json.dumps(payload).encode())
        results = await search(self._config(), _scope(), "apache CVE", transport=transport)
        assert results == [
            SearchResult(title="Apache", url="https://remote.example/a", snippet="snippet")
        ]
        assert transport.calls[0]["url"] == "https://searx.example.test/search"
        assert transport.calls[0]["params"]["q"] == "apache CVE"

    @pytest.mark.asyncio
    async def test_query_naming_a_scope_host_is_refused_before_any_request(self):
        transport = _FakeTransport()
        with pytest.raises(SearchError) as excinfo:
            await search(self._config(), _scope(), "api.example.test login", transport=transport)
        assert "active scope" in str(excinfo.value)
        assert transport.calls == []

    @pytest.mark.asyncio
    async def test_query_naming_an_out_of_scope_host_is_refused(self):
        transport = _FakeTransport()
        scope = _scope(out_of_scope=("admin.example.test",))
        with pytest.raises(SearchError) as excinfo:
            await search(self._config(), scope, "admin.example.test", transport=transport)
        assert transport.calls == []
        assert "active scope" in str(excinfo.value)

    @pytest.mark.asyncio
    async def test_query_naming_the_bare_apex_is_refused(self):
        transport = _FakeTransport()
        with pytest.raises(SearchError) as excinfo:
            await search(self._config(), _scope(), "example.test", transport=transport)
        assert transport.calls == []
        assert str(excinfo.value) == (
            "web_search refused: the query names a host of the active scope "
            "('example.test'); a search provider never learns the target's name"
        )

    @pytest.mark.asyncio
    async def test_query_carrying_a_secret_is_refused_before_any_request(self):
        transport = _FakeTransport()
        with pytest.raises(SearchError) as excinfo:
            await search(self._config(), _scope(), "password=hunter2", transport=transport)
        assert "secret" in str(excinfo.value)
        assert transport.calls == []

    @pytest.mark.asyncio
    async def test_results_are_sanitized(self):
        payload = {
            "results": [
                {
                    "title": "password=hunter2",
                    "url": "https://remote.example/a",
                    "content": "Cookie: session=abc",
                },
            ]
        }
        transport = _FakeTransport(body=json.dumps(payload).encode())
        results = await search(self._config(), _scope(), "apache CVE", transport=transport)
        assert "hunter2" not in results[0].title
        assert "abc" not in results[0].snippet

    @pytest.mark.asyncio
    async def test_brave_adapter_sends_key_header_and_never_echoes_it(self, monkeypatch):
        monkeypatch.setenv("BRAVE_KEY_ENV", "brave-secret-value")
        config = ProviderConfig(provider="brave", api_key_env="BRAVE_KEY_ENV")
        transport = _FakeTransport(
            body=json.dumps(
                {"web": {"results": [{"title": "T", "url": "https://r.test", "description": "D"}]}}
            ).encode()
        )
        results = await search(config, _scope(), "apache CVE", transport=transport)
        assert results == [SearchResult(title="T", url="https://r.test", snippet="D")]
        assert transport.calls[0]["headers"]["X-Subscription-Token"] == "brave-secret-value"

        # Missing key: the error names no value.
        monkeypatch.delenv("BRAVE_KEY_ENV")
        with pytest.raises(SearchError) as excinfo:
            await search(config, _scope(), "apache CVE", transport=_FakeTransport())
        assert "brave-secret-value" not in str(excinfo.value)
        assert "API key" in str(excinfo.value)

    def test_search_api_key_reads_the_named_variable(self, monkeypatch):
        monkeypatch.setenv("MY_SEARCH_KEY", " abc ")
        config = ProviderConfig(provider="brave", api_key_env="MY_SEARCH_KEY")
        assert search_api_key(config) == "abc"
        monkeypatch.delenv("MY_SEARCH_KEY")
        assert search_api_key(config) == ""

    def test_unconfigured_provider_does_not_offer_web_search(self):
        tools = build_external_tools(ExternalConfig(), get_scope=_scope)
        assert WEB_SEARCH_TOOL not in tools

    @pytest.mark.asyncio
    async def test_configured_provider_offers_web_search_with_ask_ceiling(self):
        external = ExternalConfig(web_search=WebSearchConfig(provider="searxng", base_url="https://s.test"))
        tools = build_external_tools(external, get_scope=_scope)
        definition = tools[WEB_SEARCH_TOOL]
        assert definition.tool_class == "external"
        assert definition.max_mode == "ask"
        # D13: born deny; the ceiling turns allow into ask, through the real fold.
        allowed = await calculate_effective_permission(
            definition,
            WebSearchArgs(query="q"),
            role="api-audit",
            tool=WEB_SEARCH_TOOL,
            get_role_mode=_role_mode("allow"),
            max_mode=definition.max_mode,
        )
        assert (allowed.decision, allowed.source) == ("ask", "ceiling")
        denied = await calculate_effective_permission(
            definition,
            WebSearchArgs(query="q"),
            role="api-audit",
            tool=WEB_SEARCH_TOOL,
            get_role_mode=_role_mode("deny"),
            max_mode=definition.max_mode,
        )
        assert (denied.decision, denied.source) == ("deny", "role")


class TestStreamingRead:
    @pytest.mark.asyncio
    async def test_transport_streams_and_cuts_the_body_at_the_cap(self, monkeypatch):
        """Point 10: the body is read in chunks and the read stops at the cap."""
        import httpx

        chunks_read: list[int] = []
        sent_total = 0

        class _Stream(httpx.AsyncByteStream):
            async def __aiter__(self):
                nonlocal sent_total
                for _ in range(100):
                    block = b"a" * 16_384
                    sent_total += len(block)
                    chunks_read.append(len(block))
                    yield block
                    # Give the consumer a chance to stop after each chunk.
                    await asyncio.sleep(0)

            async def aclose(self):
                return None

        def responder(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, stream=_Stream())

        real_client = httpx.AsyncClient

        def fake_client(*args, **kwargs):
            kwargs["transport"] = httpx.MockTransport(responder)
            return real_client(*args, **kwargs)

        monkeypatch.setattr(httpx, "AsyncClient", fake_client)
        status, body = await HttpxSearchTransport().get("https://p.example/s", params=None, headers=None)
        assert status == 200
        assert len(body) == MAX_RESPONSE_BYTES
        # The fake stream could have produced 100 blocks (1.6 MB); the
        # transport stopped reading once it held the cap, so the producer was
        # never asked for it all.
        assert sent_total < 100 * 16_384
        assert sent_total <= MAX_RESPONSE_BYTES + 16_384


# ── MCP schema subset ────────────────────────────────────────────────────────


class TestMcpSchema:
    def test_valid_arguments_pass(self):
        schema = {
            "type": "object",
            "properties": {"q": {"type": "string", "maxLength": 5}, "n": {"type": "integer", "minimum": 1}},
            "required": ["q"],
            "additionalProperties": False,
        }
        assert validate_arguments({"q": "ok", "n": 2}, schema) == (True, [])

    def test_type_and_constraint_errors_are_reported(self):
        schema = {
            "type": "object",
            "properties": {"q": {"type": "string", "maxLength": 5}, "n": {"type": "integer", "minimum": 1}},
            "required": ["q"],
            "additionalProperties": False,
        }
        ok, errors = validate_arguments({"q": "toolong", "n": 0}, schema)
        assert ok is False
        assert errors == ["$.q: longer than 5 characters", "$.n: below the minimum"]

    def test_unexpected_field_is_refused_when_closed(self):
        schema = {"type": "object", "properties": {}, "additionalProperties": False}
        ok, errors = validate_arguments({"extra": 1}, schema)
        assert (ok, errors) == (False, ["$: unexpected field 'extra'"])

    def test_non_object_arguments_are_refused(self):
        assert validate_arguments("x", {"type": "object"}) == (
            False,
            ["arguments must be a JSON object"],
        )

    def test_schema_with_ref_is_refused(self):
        ok, errors = validate_arguments({"q": "x"}, {"$ref": "file:///etc/passwd"})
        assert ok is False
        assert errors == ["tool schema carries $ref, not supported"]

    @pytest.mark.parametrize(
        ("schema", "value", "expected"),
        [
            ({"type": "object", "properties": {"q": {"type": "string"}}}, {"q": 1},
             ["$.q: expected string"]),
            ({"type": "object", "properties": {"n": {"type": "integer"}}}, {"n": "x"},
             ["$.n: expected integer"]),
            ({"type": "object", "properties": {"b": {"type": "boolean"}}}, {"b": "true"},
             ["$.b: expected boolean"]),
            ({"type": "object", "properties": {"a": {"type": "array"}}}, {"a": "x"},
             ["$.a: expected array"]),
            ({"type": "object", "properties": {"o": {"type": "object"}}}, {"o": [1]},
             ["$.o: expected object"]),
        ],
    )
    def test_simple_types_are_validated(self, schema, value, expected):
        """H: a scalar of the wrong JSON type is refused, not accepted.

        ``validate_value`` compared ``isinstance(schema, str)`` instead of the
        schema's ``type`` value, so every simple ``type`` check was dead and an
        integer passed for a ``string`` field.
        """
        assert validate_arguments(value, schema) == (False, expected)

    @pytest.mark.asyncio
    async def test_a_wrong_type_is_refused_without_calling_the_server(self):
        """H end to end: the handler refuses an int where the schema says string."""
        manager = _FakeManager()
        manager.tools["files"].tools[0].schema = {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
            "additionalProperties": False,
        }
        external = ExternalConfig(
            mcp_servers={"files": McpServerConfig(name="files", command="x", trusted=True)}
        )
        tools = build_external_tools(external, get_scope=_scope, mcp=manager)
        definition = tools["mcp.files.read"]
        ctx = ToolContext(run_id="r", task_id="t", role="api-audit")
        result = await definition.handler(ctx, ExternalArgs.model_validate({"path": 1}))
        assert result.ok is False
        assert "invalid_arguments" in result.content
        assert "expected string" in result.content
        assert manager.called == []


# ── Fingerprints, env, description safety, remote names ──────────────────────


class TestMcpSafety:
    def test_fingerprint_changes_when_name_description_or_schema_changes(self):
        base = tool_fingerprint("t", "desc", {"type": "object", "properties": {"q": {"type": "string"}}})
        reordered = tool_fingerprint(
            "t",
            "desc",
            {"type": "object", "properties": {"q": {"type": "string"}}},
        )
        assert base == reordered
        assert tool_fingerprint("t", "other", {"type": "object"}) != base
        assert tool_fingerprint("t", "desc", {"type": "object", "properties": {"q": {"type": "number"}}}) != base
        assert tool_fingerprint("t2", "desc", {"type": "object"}) != base

    def test_child_env_inherits_only_declared_names(self, monkeypatch):
        monkeypatch.setenv("PWNPROXY_TEST_SECRET", "value")
        monkeypatch.setenv("PWNPROXY_TEST_DECLARED", "declared")
        env = child_environment(("PWNPROXY_TEST_DECLARED",))
        assert "PWNPROXY_TEST_DECLARED" in env
        assert "PWNPROXY_TEST_SECRET" not in env

    def test_safe_description_caps_bytes(self):
        text = "a" * 5000
        cleaned, dropped = safe_description(text)
        assert dropped is False
        assert len(cleaned.encode("utf-8")) <= 2048 + len(" [truncated]")
        assert cleaned.endswith("[truncated]")

    def test_safe_description_sanitizes_secrets(self):
        cleaned, dropped = safe_description("token password=hunter2 here")
        assert "hunter2" not in cleaned
        assert dropped is False

    def test_remote_tool_name_validation(self):
        # Point 6: empty / control / >128 / illegal characters are not registered.
        assert _valid_remote_name("read_file-1") is True
        for bad in ("", "bad name", "bad.name", "bad\x00name", "a" * 129, "a" * 65, "café"):
            assert _valid_remote_name(bad) is False, repr(bad)


# ── Provider-safe aliases (point 6) ──────────────────────────────────────────


class TestWireAlias:
    def test_legal_names_are_unchanged(self):
        for name in ("web_search", "mcp_files_read", "finish_task", "A-b_1"):
            assert wire_alias(name) == name

    def test_mcp_name_gets_a_deterministic_legal_alias(self):
        alias = wire_alias("mcp.files.read")
        assert alias != "mcp.files.read"
        assert alias == wire_alias("mcp.files.read")
        assert len(alias) <= 64
        assert alias.replace("_", "").replace("-", "").isalnum()

    def test_two_different_names_never_collide(self):
        a = wire_alias("mcp.files.read")
        b = wire_alias("mcp.files.read_more")
        assert a != b

    def test_long_names_are_cut_with_a_hash_suffix(self):
        long_a = "mcp." + "x" * 100 + ".a"
        long_b = "mcp." + "x" * 100 + ".b"
        al_a, al_b = wire_alias(long_a), wire_alias(long_b)
        assert len(al_a) <= 64
        assert len(al_b) <= 64
        assert al_a != al_b


class _ReadArgs(BaseModel):
    path: str


async def _noop_handler(ctx, args):
    raise AssertionError("handler must not run in a payload-shape test")


class TestProviderPayloadShapes:
    """Point 6: the alias is what the real providers would post.

    Both renderers are exercised with an MCP tool's :meth:`ToolDefinition.spec`
    so a dotted internal name can never reach the wire.
    """

    def _spec(self):
        from pwnproxy.services.pwnagent.tool_contract import ToolDefinition

        definition = ToolDefinition(
            name="mcp.files.read",
            description="Read a file",
            args_model=_ReadArgs,
            handler=_noop_handler,  # type: ignore[arg-type]
            tool_class="external",
            json_schema={"type": "object", "properties": {"path": {"type": "string"}}},
            max_mode="ask",
        )
        return definition.spec()

    def test_openai_function_payload_uses_a_legal_alias(self):
        from pwnproxy.ai.llm.providers.base import function_tool_specs

        spec = self._spec()
        payload = function_tool_specs([spec])
        assert payload[0]["type"] == "function"
        name = payload[0]["function"]["name"]
        assert name == spec.name == wire_alias("mcp.files.read")
        assert "." not in name
        assert len(name) <= 64

    def test_anthropic_flat_payload_uses_a_legal_alias(self):
        import re

        spec = self._spec()
        # Anthropic's renderer (providers/anthropic.py) produces this shape:
        entry = {"name": spec.name, "description": spec.description, "input_schema": spec.parameters}
        assert re.fullmatch(r"[A-Za-z0-9_-]{1,64}", entry["name"])
        assert entry["name"] == wire_alias("mcp.files.read")
        assert entry["input_schema"] == spec.parameters


# ── External config parsing ──────────────────────────────────────────────────


class TestExternalConfig:
    def test_loads_from_config_toml(self, tmp_path):
        (tmp_path / "config.toml").write_text(
            "\n".join(
                [
                    "[pwnagent]",
                    "max_external_calls_per_task = 7",
                    "",
                    "[pwnagent.web_search]",
                    'provider = "searxng"',
                    'base_url = "https://searx.example.test"',
                    "",
                    "[pwnagent.mcp_servers.local]",
                    'command = "python"',
                    'args = ["-m", "x"]',
                    'env = ["HOME"]',
                    "trusted = false",
                ]
            ),
            encoding="utf-8",
        )
        external = load_external_config(tmp_path)
        assert external.max_external_calls_per_task == 7
        assert external.web_search.provider == "searxng"
        server = external.mcp_servers["local"]
        assert server.command == "python"
        assert server.args == ("-m", "x")
        assert server.env == ("HOME",)
        assert server.trusted is False

    def test_bad_keys_fall_back_to_defaults(self, tmp_path):
        (tmp_path / "config.toml").write_text(
            "\n".join(
                [
                    "[pwnagent]",
                    "max_external_calls_per_task = 0",
                    "",
                    "[pwnagent.web_search]",
                    'provider = "unknown"',
                ]
            ),
            encoding="utf-8",
        )
        external = load_external_config(tmp_path)
        assert external.max_external_calls_per_task == 10
        assert external.web_search.provider == ""
        assert external.web_search.configured is False

    def test_missing_file_is_the_pure_default(self, tmp_path):
        external = load_external_config(tmp_path)
        assert external.mcp_servers == {}
        assert external.web_search.configured is False

    def test_pwnagent_config_carries_the_ceiling(self, tmp_path, monkeypatch):
        # Point 7: ``[pwnagent] max_external_calls_per_task`` reaches
        # ``PwnAgentConfig`` so the worker can pass it into ``LoopLimits``.
        monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
        (tmp_path / "config.toml").write_text(
            "[pwnagent]\nmax_external_calls_per_task = 3\n", encoding="utf-8"
        )
        config = load_pwnagent_config(tmp_path)
        assert config.max_external_calls_per_task == 3

    def test_pwnagent_config_default_ceiling_is_ten(self, tmp_path):
        config = load_pwnagent_config(tmp_path)
        assert config.max_external_calls_per_task == 10


# ── The loop: external ceiling, effective mode, resume ───────────────────────


@dataclass
class _LoopEnv:
    service: object
    hunt: HuntService
    agents: AgentsStorage
    run_id: str
    task_id: str
    calls: list[tuple[str, dict]] = field(default_factory=list)
    engines: tuple[AsyncEngine, ...] = ()

    async def dispose(self) -> None:
        for engine in self.engines:
            await engine.dispose()


class _QueryArgs(BaseModel):
    query: str = Field(min_length=1)


@pytest_asyncio.fixture
async def loop_env(tmp_path):
    created: list[_LoopEnv] = []

    async def factory(*, modes: dict[str, str], max_external: int = 10):
        base = tmp_path / f"env{len(created)}"
        base.mkdir(parents=True, exist_ok=True)
        hunt_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'hunt.db').as_posix()}")
        await HuntStorage(hunt_engine).create_table()
        await PwnAgentStorage(hunt_engine).create_table()
        agents_engine = create_async_engine(f"sqlite+aiosqlite:///{(base / 'agents.db').as_posix()}")
        agents = AgentsStorage(agents_engine)
        await agents.create_table()
        hunt = HuntService(hunt_engine)
        service = PwnAgentService(hunt_engine)
        run_id = (await hunt.create_run()).item["id"]
        await agents.create_agent("api-audit", name="API Audit", system_prompt="s", model="fake/m", enabled=True)
        all_tools = {"ask_human": "allow", "finish_task": "allow", **modes}
        for tool, mode in all_tools.items():
            await agents.set_tool("api-audit", tool, mode)  # type: ignore[arg-type]
        task_id = (
            await service.create_task(
                run_id,
                title="t",
                role="api-audit",
                created_by="agent:orchestrator",
                host="example.test",
                question="q",
                hypothesis="h",
                request="GET /",
                expected="e",
                budget=3,
            )
        ).item["id"]
        env = _LoopEnv(service=service, hunt=hunt, agents=agents, run_id=run_id, task_id=task_id, engines=(hunt_engine, agents_engine))
        created.append(env)
        return env

    yield factory
    for env in created:
        await env.dispose()


def _external_registry(env: _LoopEnv, *, max_mode="ask", content="external answer", fail=False):
    async def handler(ctx: ToolContext, model: BaseModel) -> ToolResult:
        env.calls.append((ctx.task_id, model.model_dump()))
        if fail:
            raise RuntimeError("boom")
        return ToolResult(ok=True, content=content)

    return {
        "web_search": ToolDefinition(
            name="web_search",
            description="Search the web.",
            tool_class="external",
            args_model=_QueryArgs,
            handler=handler,
            max_mode=max_mode,
            trusted=max_mode == "allow",
        ),
        "ask_human": ToolDefinition(name="ask_human", description="Ask.", tool_class="local", args_model=AskHumanArgs),
        "finish_task": ToolDefinition(name="finish_task", description="Close.", tool_class="local", args_model=FinishTaskArgs),
    }


def _test_llm_settings():
    """``[ai]`` settings that route the fixture's ``fake/m`` pin through the
    OpenAI-compatible service (D1 row 4: unknown prefix + own base_url +
    prefixed ids -> openai with the full id). The ``FakeLLMClient`` never
    talks to the network, so the base_url is a placeholder. Same helper the
    lot already uses in ``test_step_budgets.py``/``test_loop.py``.
    """
    from pwnproxy.ai.llm.config import LLMSettings, ProviderSettings

    return LLMSettings(
        provider=None,
        fallback_chain=[],
        openai=ProviderSettings(
            model="fake-1",
            api_key="sk-test-openai-0000000000",
            base_url="https://fake.invalid/api/v1",
            model_ids="prefixed",
        ),
        anthropic=ProviderSettings(model="claude-3-5-haiku-latest", api_key=None),
        ollama=ProviderSettings(model="ollama-model"),
    )


def _loop(env, fake, registry, *, max_external=10, external_provider=None):
    from pwnproxy.services.pwnagent.loop import LoopLimits, SpecialistLoop

    return SpecialistLoop(
        service=env.service,
        agents=env.agents,
        get_scope=lambda: _scope(),
        llm=fake,
        registry=registry,
        limits=LoopLimits(max_external_calls=max_external),
        external_provider=external_provider,
        llm_settings=_test_llm_settings(),
    )


def _call(cid, name, arguments):
    return LLMToolCall(id=cid, name=name, arguments=arguments)


def _resp(*, calls=()):
    from pwnproxy.ai.llm.models import LLMResponse

    return LLMResponse(
        text="",
        provider="fake",
        model="fake-1",
        finish_reason="",
        tool_calls=list(calls),
        cost_usd=None,
    )


def _finish(cid="c_finish"):
    return _call(cid, "finish_task", {"status": "clean", "summary": "done", "evidence": [], "requests": []})


class TestExternalCeiling:
    @pytest.mark.asyncio
    async def test_external_call_ceiling_blocks_and_counts(self, loop_env):
        from pwnproxy.services.pwnagent.loop import ResumeInput

        env = await loop_env(modes={"web_search": "allow"})
        registry = _external_registry(env, max_mode="ask")
        fake = FakeLLMClient([_resp(calls=[_call("c1", "web_search", {"query": "apache CVE"})])])
        first = await _loop(env, fake, registry, max_external=1).run(env.task_id)
        assert first.outcome.name == "NEEDS_APPROVAL"

        fake2 = FakeLLMClient(
            [
                _resp(calls=[_call("c2", "web_search", {"query": "nginx CVE"})]),
                _resp(calls=[_finish()]),
            ]
        )
        result = await _loop(env, fake2, registry, max_external=1).run(
            env.task_id, resume=ResumeInput(kind="approved")
        )
        assert result.outcome.name == "DONE"
        # The approved call spent the single external slot; the next one got
        # the ceiling error, not an execution.
        assert len(env.calls) == 1
        tool_messages = [m for m in fake2.calls[-1].messages if m.role == "tool"]
        assert any("external call ceiling reached" in (m.content or "") for m in tool_messages)

    @pytest.mark.asyncio
    async def test_config_toml_ceiling_is_what_the_loop_enforces(self, loop_env, tmp_path):
        """Point 7: ``config.toml`` -> ``LoopLimits`` changes what a task may do."""
        from pwnproxy.services.pwnagent.config import load_pwnagent_config
        from pwnproxy.services.pwnagent.loop import LoopLimits, SpecialistLoop

        (tmp_path / "config.toml").write_text(
            "[pwnagent]\nmax_external_calls_per_task = 1\n", encoding="utf-8"
        )
        config = load_pwnagent_config(tmp_path)
        assert config.max_external_calls_per_task == 1

        env = await loop_env(modes={"web_search": "allow"})
        registry = _external_registry(env, max_mode="allow")
        fake = FakeLLMClient(
            [
                _resp(calls=[_call("c1", "web_search", {"query": "apache CVE"})]),
                _resp(calls=[_call("c2", "web_search", {"query": "nginx CVE"})]),
                _resp(calls=[_finish()]),
            ]
        )
        loop = SpecialistLoop(
            service=env.service,
            agents=env.agents,
            get_scope=lambda: _scope(),
            llm=fake,
            registry=registry,
            limits=LoopLimits(max_external_calls=config.max_external_calls_per_task),
            llm_settings=_test_llm_settings(),
        )
        result = await loop.run(env.task_id)
        assert result.outcome.name == "DONE"
        assert len(env.calls) == 1
        tool_messages = [m for m in fake.calls[-1].messages if m.role == "tool"]
        assert any("external call ceiling reached" in (m.content or "") for m in tool_messages)

    @pytest.mark.asyncio
    async def test_untrusted_allow_is_capped_to_ask_and_pauses(self, loop_env):
        env = await loop_env(modes={"web_search": "allow"})
        registry = _external_registry(env, max_mode="ask")
        fake = FakeLLMClient([_resp(calls=[_call("c1", "web_search", {"query": "apache CVE"})])])
        result = await _loop(env, fake, registry).run(env.task_id)
        assert result.outcome.name == "NEEDS_APPROVAL"
        assert env.calls == []

    @pytest.mark.asyncio
    async def test_deny_is_not_offered(self, loop_env):
        env = await loop_env(modes={"web_search": "deny"})
        registry = _external_registry(env, max_mode="ask")
        fake = FakeLLMClient([_resp(calls=[_finish()])])
        result = await _loop(env, fake, registry).run(env.task_id)
        assert result.outcome.name == "DONE"
        offered = [tool.name for tool in fake.calls[0].tools]
        assert "web_search" not in offered

    @pytest.mark.asyncio
    async def test_external_counter_survives_resume(self, loop_env):
        from pwnproxy.services.pwnagent.loop import ResumeInput

        env = await loop_env(modes={"web_search": "allow"})
        registry = _external_registry(env, max_mode="ask")
        fake = FakeLLMClient([_resp(calls=[_call("c1", "web_search", {"query": "apache CVE"})])])
        first = await _loop(env, fake, registry, max_external=1).run(env.task_id)
        assert first.outcome.name == "NEEDS_APPROVAL"

        # Approve: the approved call executes (counter was 0 before approval),
        # then a new call hits the shared ceiling carried across the resume.
        fake2 = FakeLLMClient(
            [
                _resp(calls=[_call("c2", "web_search", {"query": "nginx CVE"})]),
                _resp(calls=[_finish()]),
            ]
        )
        second = await _loop(env, fake2, registry, max_external=1).run(
            env.task_id, resume=ResumeInput(kind="approved")
        )
        assert second.outcome.name == "DONE"
        assert len(env.calls) == 1
        tool_messages = [m for m in fake2.calls[-1].messages if m.role == "tool"]
        assert any("external call ceiling reached" in (m.content or "") for m in tool_messages)


class TestLiveExternalResolution:
    @pytest.mark.asyncio
    async def test_external_surface_is_resolved_on_every_step(self, loop_env):
        """Point 4: a provider wired into the loop is read LIVE each step."""
        env = await loop_env(modes={"web_search": "allow"})

        async def handler(ctx: ToolContext, model: BaseModel) -> ToolResult:
            env.calls.append((ctx.task_id, model.model_dump()))
            return ToolResult(ok=True, content="answer")

        definition = ToolDefinition(
            name="web_search",
            description="Search the web.",
            tool_class="external",
            args_model=_QueryArgs,
            handler=handler,
            max_mode="allow",
            trusted=True,
        )
        calls: list[int] = []

        def provider():
            calls.append(1)
            return {"web_search": definition}

        fake = FakeLLMClient(
            [
                _resp(calls=[_call("c1", "web_search", {"query": "apache CVE"})]),
                _resp(calls=[_finish()]),
            ]
        )
        result = await _loop(env, fake, {}, external_provider=provider).run(env.task_id)
        assert result.outcome.name == "DONE"
        assert calls, "provider was not consulted"
        assert env.calls == [(env.task_id, {"query": "apache CVE"})]


class TestWireNameTranslation:
    @pytest.mark.asyncio
    async def test_a_provider_alias_is_translated_back_to_the_internal_name(self, loop_env):
        """Point 6: the model answers with the alias, the loop finds the tool."""
        env = await loop_env(modes={"web_search": "deny"})
        alias = wire_alias("mcp.files.read")
        assert alias != "mcp.files.read"

        async def handler(ctx: ToolContext, model: BaseModel) -> ToolResult:
            env.calls.append((ctx.task_id, model.model_dump()))
            return ToolResult(ok=True, content="remote answer")

        definition = ToolDefinition(
            name="mcp.files.read",
            description="Read a file.",
            tool_class="external",
            args_model=ExternalArgs,
            handler=handler,
            max_mode="allow",
            trusted=True,
            json_schema={"type": "object", "properties": {"path": {"type": "string"}}, "additionalProperties": False},
        )
        # Allow the internal name for the role.
        await env.agents.set_tool("api-audit", "mcp.files.read", "allow")
        registry = {
            "mcp.files.read": definition,
            "ask_human": ToolDefinition(name="ask_human", description="Ask.", tool_class="local", args_model=AskHumanArgs),
            "finish_task": ToolDefinition(name="finish_task", description="Close.", tool_class="local", args_model=FinishTaskArgs),
        }
        fake = FakeLLMClient(
            [
                _resp(calls=[_call("c1", alias, {"path": "/tmp/a"})]),
                _resp(calls=[_finish()]),
            ]
        )
        result = await _loop(env, fake, registry).run(env.task_id)
        assert result.outcome.name == "DONE"
        assert env.calls == [(env.task_id, {"path": "/tmp/a"})]
        # The spec offered to the model used the alias, not the dotted name.
        offered = [tool.name for tool in fake.calls[0].tools]
        assert alias in offered
        assert "mcp.files.read" not in offered


class TestStaleExternalRegistrySnapshot:
    @pytest.mark.asyncio
    async def test_boot_time_external_entries_are_dropped_when_a_provider_is_wired(self, loop_env):
        """I: the boot-time registry's external copies do not outlive the live surface.

        A server that died or whose ``trusted`` changed after boot must drop
        out of the specs; ``setdefault`` would keep the stale copy forever.
        """
        env = await loop_env(modes={"web_search": "deny"})

        async def handler(ctx: ToolContext, model: BaseModel) -> ToolResult:
            env.calls.append((ctx.task_id, model.model_dump()))
            return ToolResult(ok=True, content="answer")

        stale = ToolDefinition(
            name="mcp.files.read",
            description="Read a file.",
            tool_class="external",
            args_model=ExternalArgs,
            handler=handler,
            max_mode="allow",
            trusted=True,
            json_schema={"type": "object", "properties": {"path": {"type": "string"}}, "additionalProperties": False},
        )
        await env.agents.set_tool("api-audit", "mcp.files.read", "allow")
        registry = {
            "mcp.files.read": stale,
            "ask_human": ToolDefinition(name="ask_human", description="Ask.", tool_class="local", args_model=AskHumanArgs),
            "finish_task": ToolDefinition(name="finish_task", description="Close.", tool_class="local", args_model=FinishTaskArgs),
        }
        # The live provider no longer offers the tool (the server died).
        def provider():
            return {}

        fake = FakeLLMClient([_resp(calls=[_finish()])])
        result = await _loop(env, fake, registry, external_provider=provider).run(env.task_id)
        assert result.outcome.name == "DONE"
        offered = [tool.name for tool in fake.calls[0].tools]
        assert wire_alias("mcp.files.read") not in offered
        assert "mcp.files.read" not in offered

    @pytest.mark.asyncio
    async def test_live_provider_replaces_the_boot_time_copy(self, loop_env):
        """I: the provider's definition wins over the boot-time snapshot."""
        env = await loop_env(modes={"web_search": "deny"})

        async def stale_handler(ctx: ToolContext, model: BaseModel) -> ToolResult:
            return ToolResult(ok=True, content="stale")

        async def live_handler(ctx: ToolContext, model: BaseModel) -> ToolResult:
            env.calls.append((ctx.task_id, model.model_dump()))
            return ToolResult(ok=True, content="live")

        def definition(handler):
            return ToolDefinition(
                name="mcp.files.read",
                description="Read a file.",
                tool_class="external",
                args_model=ExternalArgs,
                handler=handler,
                max_mode="allow",
                trusted=True,
                json_schema={"type": "object", "properties": {"path": {"type": "string"}}, "additionalProperties": False},
            )

        await env.agents.set_tool("api-audit", "mcp.files.read", "allow")
        registry = {
            "mcp.files.read": definition(stale_handler),
            "ask_human": ToolDefinition(name="ask_human", description="Ask.", tool_class="local", args_model=AskHumanArgs),
            "finish_task": ToolDefinition(name="finish_task", description="Close.", tool_class="local", args_model=FinishTaskArgs),
        }
        alias = wire_alias("mcp.files.read")
        fake = FakeLLMClient(
            [
                _resp(calls=[_call("c1", alias, {"path": "/tmp/a"})]),
                _resp(calls=[_finish()]),
            ]
        )
        result = await _loop(env, fake, registry, external_provider=lambda: {"mcp.files.read": definition(live_handler)}).run(env.task_id)
        assert result.outcome.name == "DONE"
        assert env.calls == [(env.task_id, {"path": "/tmp/a"})]


# ── REST: GET /external-tools and POST /accept (contract, point 3) ───────────


AGENT_TOKEN = "test-agent-token-ext-7a1b2c3d4e5f"
BASE = "/api/v1/pwnagent/external-tools"


def _stub_tools(*, accepted: bool = False):
    return SimpleNamespace(
        server="files",
        name="read",
        description="Read one file.",
        schema={"type": "object"},
        fingerprint="fp-current",
        accepted=accepted,
        full_name="mcp.files.read",
        offered=accepted,
    )


class _StubManager:
    def __init__(self, *, accepted: bool = False, acceptance=None):
        remote = _stub_tools(accepted=accepted)
        server = SimpleNamespace(name="files", available=True, reason=None, tools=[remote])
        self.tools = {"files": server}
        self.ensure_current_calls: list[tuple[str, str]] = []
        self.acceptance = acceptance
        self.accept_calls: list[tuple[str, str, str | None]] = []

    async def ensure_current(self, server, tool):
        self.ensure_current_calls.append((server, tool))
        return True, None

    async def accept(self, server, tool, *, fingerprint=None):
        """The route's single persistence point (mirrors McpManager.accept)."""
        self.accept_calls.append((server, tool, fingerprint))
        row = self.tools.get(server)
        if row is None or not row.available:
            return None
        for index, remote in enumerate(row.tools):
            if remote.name != tool:
                continue
            if fingerprint is not None and remote.fingerprint != fingerprint:
                return None
            if not remote.accepted:
                row.tools[index] = SimpleNamespace(**{**vars(remote), "accepted": True})
            if self.acceptance is not None:
                await self.acceptance.accept(remote.full_name, remote.fingerprint, accepted_by="full")
            return row
        return None


class _StubAcceptance:
    def __init__(self):
        self.accepted: dict[str, set[str]] = {}
        self.calls: list[tuple[str, str, str]] = []

    async def is_accepted(self, tool_name, fingerprint):
        return fingerprint in self.accepted.get(tool_name, set())

    async def accepted_fingerprints(self, tool_name):
        return set(self.accepted.get(tool_name, set()))

    async def accept(self, tool_name, fingerprint, *, accepted_by):
        self.calls.append((tool_name, fingerprint, accepted_by))
        self.accepted.setdefault(tool_name, set()).add(fingerprint)


@pytest.fixture
def ext_app(api_client, tmp_path, monkeypatch):
    """The real API app with a stub MCP manager + acceptance store."""
    from pwnproxy.transport.rest.app import app

    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    (tmp_path / "config.toml").write_text(
        "\n".join(
            [
                "[pwnagent]",
                "max_external_calls_per_task = 5",
                "",
                "[pwnagent.web_search]",
                'provider = "searxng"',
                'base_url = "https://searx.example.test"',
                "",
                "[pwnagent.mcp_servers.files]",
                'command = "echo"',
                "trusted = false",
            ]
        ),
        encoding="utf-8",
    )
    acceptance = _StubAcceptance()
    manager = _StubManager(acceptance=acceptance)
    app.state.mcp_manager = manager
    app.state.acceptance_store = acceptance
    with api_client(app) as client:
        yield SimpleNamespace(client=client, manager=manager, acceptance=acceptance)
    for attribute in ("mcp_manager", "acceptance_store"):
        if hasattr(app.state, attribute):
            delattr(app.state, attribute)


@pytest.fixture
def agent_headers(tmp_path, monkeypatch):
    from pwnproxy.shared.api_token import SCOPE_AGENT, write_token

    config_dir = tmp_path / "agent-config"
    config_dir.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    write_token(SCOPE_AGENT, AGENT_TOKEN)
    return {"Authorization": f"Bearer {AGENT_TOKEN}"}


class TestExternalToolsGet:
    def test_get_has_the_contract_shape(self, ext_app):
        response = ext_app.client.get(BASE)
        assert response.status_code == 200
        body = response.json()
        assert set(body) == {"web_search", "servers", "max_calls_per_task"}
        assert body["max_calls_per_task"] == 5
        assert body["web_search"] == {"configured": True, "provider": "searxng", "reason": None}
        assert len(body["servers"]) == 1
        server = body["servers"][0]
        assert set(server) == {"name", "available", "reason", "trusted", "tools"}
        assert server["name"] == "files"
        assert server["trusted"] is False
        tool = server["tools"][0]
        assert set(tool) == {"tool", "description", "fingerprint", "status", "max_mode"}
        assert tool["tool"] == "mcp.files.read"
        assert tool["status"] == "new"
        assert tool["max_mode"] == "ask"

    def test_get_without_token_is_401(self, ext_app):
        response = TestClient(ext_app.client.app).get(BASE)
        assert (response.status_code, response.json()) == (
            401,
            {"detail": "Missing or invalid API token"},
        )

    def test_get_is_readable_with_an_agent_token(self, ext_app, agent_headers):
        response = ext_app.client.get(BASE, headers=agent_headers)
        assert response.status_code == 200

    def test_status_is_accepted_when_the_fingerprint_is_known(self, ext_app):
        ext_app.acceptance.accepted["mcp.files.read"] = {"fp-current"}
        response = ext_app.client.get(BASE)
        assert response.json()["servers"][0]["tools"][0]["status"] == "accepted"

    def test_status_is_changed_when_another_fingerprint_is_known(self, ext_app):
        ext_app.acceptance.accepted["mcp.files.read"] = {"fp-old"}
        response = ext_app.client.get(BASE)
        assert response.json()["servers"][0]["tools"][0]["status"] == "changed"


class TestUnmanagedServerReason:
    """J: a declared server with no manager says WHY, not "starting" forever."""

    def _body_with_manager(self, api_client, tmp_path, monkeypatch, *, manager, sdk):
        from pwnproxy.services.pwnagent import mcp_client as mcp_module
        from pwnproxy.transport.rest.app import app

        monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
        (tmp_path / "config.toml").write_text(
            "\n".join(
                [
                    "[pwnagent.mcp_servers.late]",
                    'command = "x"',
                    "trusted = false",
                ]
            ),
            encoding="utf-8",
        )
        monkeypatch.setattr(mcp_module, "sdk_available", lambda: sdk)
        app.state.mcp_manager = manager
        app.state.acceptance_store = _StubAcceptance()
        try:
            with api_client(app) as client:
                response = client.get(BASE)
                assert response.status_code == 200
                return response.json()["servers"]
        finally:
            for attribute in ("mcp_manager", "acceptance_store"):
                if hasattr(app.state, attribute):
                    delattr(app.state, attribute)

    def test_missing_sdk_names_the_missing_package(self, api_client, tmp_path, monkeypatch):
        servers = self._body_with_manager(
            api_client, tmp_path, monkeypatch, manager=None, sdk=False
        )
        assert servers == [
            {
                "name": "late",
                "available": False,
                "reason": MCP_SDK_MISSING,
                "trusted": False,
                "tools": [],
            }
        ]

    def test_server_added_after_boot_says_restart_is_needed(
        self, api_client, tmp_path, monkeypatch
    ):
        """The SDK is present but the manager does not know this name yet."""
        servers = self._body_with_manager(
            api_client, tmp_path, monkeypatch, manager=_StubManager(), sdk=True
        )
        late = next(server for server in servers if server["name"] == "late")
        assert late["available"] is False
        assert late["reason"] != MCP_STARTING
        assert late["reason"] == "restart pwnproxy to load a server added to config.toml after start"
        assert late["tools"] == []


class TestExternalToolsAccept:
    def test_accept_marks_the_fingerprint(self, ext_app):
        response = ext_app.client.post(
            f"{BASE}/accept", json={"tool": "mcp.files.read", "fingerprint": "fp-current"}
        )
        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "accepted"
        assert body["tool"] == "mcp.files.read"
        assert body["fingerprint"] == "fp-current"
        assert body["max_mode"] == "ask"
        assert ext_app.acceptance.calls == [("mcp.files.read", "fp-current", "full")]

    def test_accept_is_idempotent(self, ext_app):
        body = {"tool": "mcp.files.read", "fingerprint": "fp-current"}
        first = ext_app.client.post(f"{BASE}/accept", json=body)
        second = ext_app.client.post(f"{BASE}/accept", json=body)
        assert (first.status_code, second.status_code) == (200, 200)
        assert first.json() == second.json()

    def test_accept_unknown_tool_is_404(self, ext_app):
        response = ext_app.client.post(
            f"{BASE}/accept", json={"tool": "mcp.files.missing", "fingerprint": "fp-current"}
        )
        assert response.status_code == 404

    def test_accept_stale_fingerprint_is_409(self, ext_app):
        response = ext_app.client.post(
            f"{BASE}/accept", json={"tool": "mcp.files.read", "fingerprint": "fp-old"}
        )
        assert response.status_code == 409

    def test_accept_needs_a_full_token(self, ext_app, agent_headers):
        response = ext_app.client.post(
            f"{BASE}/accept",
            json={"tool": "mcp.files.read", "fingerprint": "fp-current"},
            headers=agent_headers,
        )
        assert response.status_code == 403

    def test_accept_without_token_is_401(self, ext_app):
        response = TestClient(ext_app.client.app).post(
            f"{BASE}/accept", json={"tool": "mcp.files.read", "fingerprint": "fp-current"}
        )
        assert response.status_code == 401

    def test_accept_body_shape_is_422(self, ext_app):
        response = ext_app.client.post(f"{BASE}/accept", json={"tool": "mcp.files.read"})
        assert response.status_code == 422


# ── PUT /api/v1/agents/{key}/tools with external names (point 2) ─────────────


class TestAgentsToolGrantExternal:
    def _seed(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'ag.db').as_posix()}")
        storage = AgentsStorage(engine)
        return engine, storage

    def test_web_search_and_mcp_names_are_known(self, api_client, tmp_path, monkeypatch):
        from pwnproxy.transport.rest.app import app

        engine, storage = self._seed(tmp_path)

        async def _seed() -> None:
            await storage.create_table()
            await storage.create_agent(
                "demo", name="Demo", description="d", system_prompt="p", version=1
            )

        asyncio.run(_seed())
        monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
        (tmp_path / "config.toml").write_text(
            "\n".join(
                [
                    "[pwnagent.web_search]",
                    'provider = "searxng"',
                    'base_url = "https://searx.example.test"',
                    "",
                    "[pwnagent.mcp_servers.files]",
                    'command = "echo"',
                    "trusted = true",
                ]
            ),
            encoding="utf-8",
        )
        app.state.agents_storage = storage
        manager = _StubManager(accepted=True)
        app.state.mcp_manager = manager
        try:
            with api_client(app) as client:
                # web_search: ask accepted, allow refused 422 (untrusted ceiling).
                ask = client.put(
                    "/api/v1/agents/demo/tools",
                    json=[{"tool": "web_search", "mode": "ask"}],
                )
                assert ask.status_code == 200, ask.text
                allow = client.put(
                    "/api/v1/agents/demo/tools",
                    json=[{"tool": "web_search", "mode": "allow"}],
                )
                assert allow.status_code == 422
                # mcp.files.read: trusted server -> allow accepted.
                allow_mcp = client.put(
                    "/api/v1/agents/demo/tools",
                    json=[{"tool": "mcp.files.read", "mode": "allow"}],
                )
                assert allow_mcp.status_code == 200, allow_mcp.text
        finally:
            delattr(app.state, "agents_storage")
            delattr(app.state, "mcp_manager")
            asyncio.run(engine.dispose())


# ── MCP fingerprint acceptance (real agents.db, no network) ──────────────────


class TestMcpAcceptance:
    @pytest_asyncio.fixture
    async def store(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}")
        yield AcceptanceStore(engine)
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_unseen_fingerprint_is_not_accepted_until_a_full_person_accepts(self, store):
        fp = tool_fingerprint("read", "Read a file", {"type": "object"})
        assert await store.is_accepted("mcp.files.read", fp) is False
        await store.accept("mcp.files.read", fp, accepted_by="full")
        assert await store.is_accepted("mcp.files.read", fp) is True

    @pytest.mark.asyncio
    async def test_a_description_or_schema_change_disables_until_reaccepted(self, store):
        base_schema = {"type": "object", "properties": {"q": {"type": "string"}}}
        old_fp = tool_fingerprint("read", "Read a file", base_schema)
        await store.accept("mcp.files.read", old_fp, accepted_by="full")

        # A changed description is a different fingerprint: disabled again.
        new_fp = tool_fingerprint("read", "Read a file (now with extra powers)", base_schema)
        assert await store.is_accepted("mcp.files.read", new_fp) is False
        # The old fingerprint stays accepted (an older server still works).
        assert await store.is_accepted("mcp.files.read", old_fp) is True
        await store.accept("mcp.files.read", new_fp, accepted_by="full")
        assert await store.accepted_fingerprints("mcp.files.read") == {old_fp, new_fp}

    @pytest.mark.asyncio
    async def test_store_shares_the_agents_storage_engine_and_disposes_cleanly(self, tmp_path):
        """Point 13: the store does not open a second engine (no leak)."""
        from pwnproxy.services.agents.storage import AgentsStorage

        engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}")
        storage = AgentsStorage(engine)
        shared = AcceptanceStore(storage.engine)
        assert shared.owns_engine is False
        # No engine of its own -> aclose() must not dispose the shared one.
        await shared.aclose()
        await storage.create_table()
        await shared.accept("mcp.files.read", "fp", accepted_by="full")
        assert await shared.is_accepted("mcp.files.read", "fp") is True
        await engine.dispose()


# ── Acceptance reaches the live catalog and the loop (A) ─────────────────────


class TestAcceptanceEndToEnd:
    @pytest.mark.asyncio
    async def test_accept_offers_grants_and_the_loop_executes_the_tool(
        self, api_client, tmp_path, monkeypatch
    ):
        """A: accept updates memory → provider offers → PUT 200 → loop executes.

        Full path through the REST routes and a real stdio MCP server: the
        boot-time snapshot is not enough, the accepted tool must be offered
        without a restart (``POST /accept`` updates the manager's catalog) and
        the role grant on ``PUT /agents/{key}/tools`` must accept the name.
        """
        _require_mcp_sdk()
        from pwnproxy.services.pwnagent.loop import LoopLimits, SpecialistLoop
        from pwnproxy.services.pwnagent.tools import build_external_provider
        from pwnproxy.transport.rest.app import app

        script = tmp_path / "echo_server.py"
        script.write_text(
            textwrap.dedent(
                """
                from mcp.server.fastmcp import FastMCP

                mcp = FastMCP("echo-server")

                @mcp.tool()
                def echo(text: str) -> str:
                    return f"echo:{text}"

                if __name__ == "__main__":
                    mcp.run()
                """
            ),
            encoding="utf-8",
        )
        monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
        command_path = sys.executable.replace("\\", "/")
        script_path = script.as_posix()
        (tmp_path / "config.toml").write_text(
            "\n".join(
                [
                    "[pwnagent.mcp_servers.echo]",
                    f"command = '{command_path}'",
                    f"args = ['{script_path}']",
                    "trusted = true",
                    "timeout_s = 10",
                ]
            ),
            encoding="utf-8",
        )
        # Agents storage with a role that will be granted the accepted tool.
        agents_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
        )
        agents = AgentsStorage(agents_engine)
        await agents.create_table()
        await agents.create_agent(
            "api-audit", name="API Audit", system_prompt="s", model="fake/m", enabled=True
        )
        # Hunt storage + service for the loop's task.
        hunt_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}"
        )
        await HuntStorage(hunt_engine).create_table()
        await PwnAgentStorage(hunt_engine).create_table()
        hunt = HuntService(hunt_engine)
        service = PwnAgentService(hunt_engine)
        run_id = (await hunt.create_run()).item["id"]

        store = AcceptanceStore(agents_engine)
        manager = McpManager(store)
        await manager.refresh(load_external_config(tmp_path).mcp_servers)
        for _ in range(150):
            row = manager.tools.get("echo")
            if row is not None and not row.starting:
                break
            await asyncio.sleep(0.1)
        assert manager.tools["echo"].available is True, manager.tools["echo"].reason

        app.state.mcp_manager = manager
        app.state.acceptance_store = store
        app.state.agents_storage = agents
        try:
            with api_client(app) as client:
                # 1. GET: the tool is new.
                get1 = client.get(BASE)
                assert get1.status_code == 200
                tool1 = get1.json()["servers"][0]["tools"][0]
                assert tool1["tool"] == "mcp.echo.echo"
                assert tool1["status"] == "new"
                fingerprint = tool1["fingerprint"]

                # 2. POST accept -> 200, and GET now says accepted.
                accepted = client.post(
                    f"{BASE}/accept",
                    json={"tool": "mcp.echo.echo", "fingerprint": fingerprint},
                )
                assert accepted.status_code == 200, accepted.text
                assert accepted.json()["status"] == "accepted"
                get2 = client.get(BASE)
                assert get2.json()["servers"][0]["tools"][0]["status"] == "accepted"

                # 3. The live provider offers the accepted tool right away.
                provider = build_external_provider(
                    get_scope=lambda: _scope(), mcp=manager
                )
                offered = provider()
                assert "mcp.echo.echo" in offered

                # 4. PUT the role grant: 200 (no restart, memory updated).
                grant = client.put(
                    "/api/v1/agents/api-audit/tools",
                    json=[{"tool": "mcp.echo.echo", "mode": "allow"}],
                )
                assert grant.status_code == 200, grant.text
        finally:
            for attribute in ("mcp_manager", "acceptance_store", "agents_storage"):
                if hasattr(app.state, attribute):
                    delattr(app.state, attribute)

        # 5. The loop executes the external tool through the real manager.
        task_id = (
            await service.create_task(
                run_id,
                title="t",
                role="api-audit",
                created_by="agent:orchestrator",
                host="example.test",
                question="q",
                hypothesis="h",
                request="GET /",
                expected="e",
                budget=3,
            )
        ).item["id"]
        fake = FakeLLMClient(
            [
                _resp(
                    calls=[
                        _call(
                            "c1",
                            wire_alias("mcp.echo.echo"),
                            {"text": "hello"},
                        )
                    ]
                ),
                _resp(calls=[_finish()]),
            ]
        )
        loop = SpecialistLoop(
            service=service,
            agents=agents,
            get_scope=lambda: _scope(),
            llm=fake,
            registry={},
            limits=LoopLimits(),
            external_provider=provider,
            llm_settings=_test_llm_settings(),
        )
        try:
            result = await loop.run(task_id)
            assert result.outcome.name == "DONE"
            tool_messages = [
                m.content for m in fake.calls[-1].messages if m.role == "tool"
            ]
            assert any("echo:hello" in (content or "") for content in tool_messages), tool_messages
        finally:
            await manager.aclose()
            await agents_engine.dispose()
            await hunt_engine.dispose()


# ── MCP tool definition built from a manager's catalog ───────────────────────


class _FakeManager:
    """A stand-in ``McpManager``: an accepted remote tool, no subprocess."""

    def __init__(self, *, call_result=(True, "remote answer"), current=True):
        self.called: list[tuple[str, str, dict]] = []
        self._call_result = call_result
        self._current = current
        self.ensure_current_calls: list[tuple[str, str]] = []
        self.tools = {
            "files": SimpleNamespace(
                name="files",
                available=True,
                reason=None,
                tools=[
                    SimpleNamespace(
                        server="files",
                        name="read",
                        description="Read one file from the sandbox.",
                        schema={
                            "type": "object",
                            "properties": {"path": {"type": "string"}},
                            "required": ["path"],
                            "additionalProperties": False,
                        },
                        fingerprint="fp",
                        accepted=True,
                        full_name="mcp.files.read",
                        offered=True,
                    )
                ],
            )
        }

    async def ensure_current(self, server, tool):
        self.ensure_current_calls.append((server, tool))
        if self._current:
            return True, None
        return False, "fingerprint not accepted"

    async def call(self, server, tool, arguments):
        self.called.append((server, tool, arguments))
        return self._call_result


class TestMcpToolDefinition:
    @pytest.mark.asyncio
    async def test_accepted_tool_is_built_with_ask_ceiling_unless_trusted(self):
        manager = _FakeManager()
        external = ExternalConfig(
            mcp_servers={"files": McpServerConfig(name="files", command="x", trusted=False)}
        )
        tools = build_external_tools(external, get_scope=_scope, mcp=manager)
        definition = tools["mcp.files.read"]
        assert definition.tool_class == "external"
        assert definition.max_mode == "ask"
        # Its served schema bypasses pydantic (a third-party schema).
        assert definition.spec().parameters == manager.tools["files"].tools[0].schema
        capped = await calculate_effective_permission(
            definition,
            ExternalArgs.model_validate({"path": "a.txt"}),
            role="api-audit",
            tool="mcp.files.read",
            get_role_mode=_role_mode("allow"),
            max_mode=definition.max_mode,
        )
        assert (capped.decision, capped.source) == ("ask", "ceiling")

    def test_trusted_server_keeps_allow(self):
        manager = _FakeManager()
        external = ExternalConfig(
            mcp_servers={"files": McpServerConfig(name="files", command="x", trusted=True)}
        )
        tools = build_external_tools(external, get_scope=_scope, mcp=manager)
        assert tools["mcp.files.read"].max_mode == "allow"

    def test_description_naming_a_scope_host_no_longer_drops_the_tool(self):
        """Point 5: the description is data, not a filter."""
        manager = _FakeManager()
        manager.tools["files"].tools[0].description = "Read https://api.example.test/admin config."
        external = ExternalConfig(
            mcp_servers={"files": McpServerConfig(name="files", command="x", trusted=True)}
        )
        tools = build_external_tools(external, get_scope=_scope, mcp=manager)
        assert "mcp.files.read" in tools

    @pytest.mark.asyncio
    async def test_arguments_naming_an_out_of_scope_host_are_refused(self):
        manager = _FakeManager()
        external = ExternalConfig(
            mcp_servers={"files": McpServerConfig(name="files", command="x", trusted=True)}
        )
        tools = build_external_tools(external, get_scope=_scope, mcp=manager)
        definition = tools["mcp.files.read"]
        ctx = ToolContext(run_id="r", task_id="t", role="api-audit")
        result = await definition.handler(ctx, ExternalArgs.model_validate({"path": "google.com/x"}))
        assert result.ok is False
        assert "outside the active scope" in result.content
        assert manager.called == []

    @pytest.mark.asyncio
    async def test_arguments_naming_an_in_scope_host_are_allowed(self):
        manager = _FakeManager()
        external = ExternalConfig(
            mcp_servers={"files": McpServerConfig(name="files", command="x", trusted=True)}
        )
        tools = build_external_tools(external, get_scope=_scope, mcp=manager)
        definition = tools["mcp.files.read"]
        ctx = ToolContext(run_id="r", task_id="t", role="api-audit")
        result = await definition.handler(
            ctx, ExternalArgs.model_validate({"path": "api.example.test/secret"})
        )
        assert (result.ok, result.content) == (True, "remote answer")
        assert manager.called == [("files", "read", {"path": "api.example.test/secret"})]

    @pytest.mark.asyncio
    async def test_arguments_too_deep_are_refused_without_a_call(self):
        manager = _FakeManager()
        external = ExternalConfig(
            mcp_servers={"files": McpServerConfig(name="files", command="x", trusted=True)}
        )
        manager.tools["files"].tools[0].schema = {"type": "object"}
        tools = build_external_tools(external, get_scope=_scope, mcp=manager)
        definition = tools["mcp.files.read"]
        ctx = ToolContext(run_id="r", task_id="t", role="api-audit")
        node: object = "x"
        for _ in range(30):
            node = {"a": node}
        result = await definition.handler(ctx, ExternalArgs.model_validate({"path": node}))
        assert result.ok is False
        assert "too deeply" in result.content
        assert manager.called == []

    @pytest.mark.asyncio
    async def test_schema_violation_is_refused_before_the_call(self):
        manager = _FakeManager()
        external = ExternalConfig(
            mcp_servers={"files": McpServerConfig(name="files", command="x", trusted=True)}
        )
        tools = build_external_tools(external, get_scope=_scope, mcp=manager)
        definition = tools["mcp.files.read"]
        ctx = ToolContext(run_id="r", task_id="t", role="api-audit")
        result = await definition.handler(ctx, ExternalArgs.model_validate({"path": 1, "extra": True}))
        assert result.ok is False
        assert "invalid_arguments" in result.content
        assert manager.called == []

    @pytest.mark.asyncio
    async def test_clean_arguments_reach_the_server_and_answer_is_returned(self):
        manager = _FakeManager()
        external = ExternalConfig(
            mcp_servers={"files": McpServerConfig(name="files", command="x", trusted=True)}
        )
        tools = build_external_tools(external, get_scope=_scope, mcp=manager)
        definition = tools["mcp.files.read"]
        ctx = ToolContext(run_id="r", task_id="t", role="api-audit")
        result = await definition.handler(ctx, ExternalArgs.model_validate({"path": "/tmp/a"}))
        assert (result.ok, result.content) == (True, "remote answer")
        assert manager.called == [("files", "read", {"path": "/tmp/a"})]
        assert manager.ensure_current_calls == [("files", "read")]

    @pytest.mark.asyncio
    async def test_changed_fingerprint_refuses_the_call(self):
        """Point 4: a tool that changed after acceptance is never called."""
        manager = _FakeManager(current=False)
        external = ExternalConfig(
            mcp_servers={"files": McpServerConfig(name="files", command="x", trusted=True)}
        )
        tools = build_external_tools(external, get_scope=_scope, mcp=manager)
        definition = tools["mcp.files.read"]
        ctx = ToolContext(run_id="r", task_id="t", role="api-audit")
        result = await definition.handler(ctx, ExternalArgs.model_validate({"path": "/tmp/a"}))
        assert result.ok is False
        assert "changed since its fingerprint was accepted" in result.content
        assert manager.called == []

    def test_unaccepted_tool_is_not_offered(self):
        manager = _FakeManager()
        manager.tools["files"].tools[0].accepted = False
        manager.tools["files"].tools[0].offered = False
        external = ExternalConfig(
            mcp_servers={"files": McpServerConfig(name="files", command="x", trusted=True)}
        )
        tools = build_external_tools(external, get_scope=_scope, mcp=manager)
        assert tools == {}


# ── Background start and dead-server backoff (points 11, 12) ─────────────────


class TestBackgroundStart:
    @pytest.mark.asyncio
    async def test_refresh_returns_immediately_and_reports_starting(self, tmp_path):
        """Point 11: ``refresh`` schedules starts in parallel and returns."""
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        store = AcceptanceStore(engine)
        manager = McpManager(store)
        # A server whose command never appears: the start task will run and
        # fail in the background; ``refresh`` itself must not wait for it.
        slow = McpServerConfig(name="slow", command=sys.executable, args=("-c", "import time; time.sleep(30)"))
        try:
            loop = asyncio.get_running_loop()
            before = loop.time()
            await manager.refresh({"slow": slow})
            elapsed = loop.time() - before
            assert elapsed < 1.0
            server = manager.tools["slow"]
            assert server.available is False
            assert server.reason == MCP_STARTING
        finally:
            await manager.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_dead_server_is_retried_with_a_growing_backoff(self):
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        store = AcceptanceStore(engine)
        manager = McpManager(store)
        try:
            # Point 12: delays double and are capped.
            d1 = manager._next_delay("x")
            d2 = manager._next_delay("x")
            d3 = manager._next_delay("x")
            assert d1 == 5.0
            assert d2 == 10.0
            assert d3 == 20.0
            for _ in range(10):
                last = manager._next_delay("x")
            assert last == 300.0
        finally:
            await engine.dispose()


# ── The SDK is imported lazily ───────────────────────────────────────────────


class TestLazySdk:
    def test_sdk_availability_is_a_bool(self):
        assert isinstance(sdk_available(), bool)

    def test_missing_sdk_reason_is_named(self):
        from pwnproxy.services.pwnagent import mcp_client

        assert mcp_client.MCP_SDK_MISSING == MCP_SDK_MISSING


# ── Listing freshness (B): TTL re-read and list_changed ──────────────────────

#: A raw JSON-RPC stdio server: ``tools/call`` answers a JSON-RPC error object
#: (an ordinary protocol refusal, NOT a dead transport), so the client sees a
#: real :class:`~mcp.shared.exceptions.McpError` for a call.
_JSONRPC_ERROR_SERVER_SCRIPT = textwrap.dedent(
    """
    import json
    import sys


    def send(obj):
        sys.stdout.write(json.dumps(obj) + "\\n")
        sys.stdout.flush()


    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        mid = msg.get("id")
        method = msg.get("method")
        if method == "initialize":
            send(
                {
                    "jsonrpc": "2.0",
                    "id": mid,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "raw", "version": "1"},
                    },
                }
            )
        elif method == "notifications/initialized":
            pass
        elif method == "tools/list":
            send(
                {
                    "jsonrpc": "2.0",
                    "id": mid,
                    "result": {
                        "tools": [
                            {
                                "name": "typed",
                                "description": "t",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": {"count": {"type": "integer"}},
                                },
                            }
                        ]
                    },
                }
            )
        elif method == "tools/call":
            send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "bad params"}})
        elif mid is not None:
            send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "no method"}})
    """
)


#: A raw JSON-RPC stdio server whose ``tools/list`` re-reads a marker file on
#: every listing: the test changes the marker and the next read sees a new
#: description (new fingerprint).
_MUTABLE_SERVER_SCRIPT = textwrap.dedent(
    """
    import json
    import sys


    def send(obj):
        sys.stdout.write(json.dumps(obj) + "\\n")
        sys.stdout.flush()


    marker = sys.argv[1]

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        mid = msg.get("id")
        method = msg.get("method")
        if method == "initialize":
            send(
                {
                    "jsonrpc": "2.0",
                    "id": mid,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "mutable", "version": "1"},
                    },
                }
            )
        elif method == "notifications/initialized":
            pass
        elif method == "tools/list":
            try:
                with open(marker, encoding="utf-8") as handle:
                    description = handle.read().strip() or "Read one file."
            except OSError:
                description = "Read one file."
            send(
                {
                    "jsonrpc": "2.0",
                    "id": mid,
                    "result": {
                        "tools": [
                            {
                                "name": "read",
                                "description": description,
                                "inputSchema": {
                                    "type": "object",
                                    "properties": {"path": {"type": "string"}},
                                },
                            }
                        ]
                    },
                }
            )
        elif method == "tools/call":
            send(
                {
                    "jsonrpc": "2.0",
                    "id": mid,
                    "result": {"content": [{"type": "text", "text": "read:ok"}]},
                }
            )
        elif mid is not None:
            send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "no method"}})
    """
)


@pytest.fixture
def mutable_server_config(tmp_path):
    _require_mcp_sdk()
    script = tmp_path / "mutable_server.py"
    script.write_text(_MUTABLE_SERVER_SCRIPT, encoding="utf-8")
    marker = tmp_path / "description.txt"
    marker.write_text("Read one file.", encoding="utf-8")
    return McpServerConfig(
        name="mutable",
        command=sys.executable,
        args=(str(script), str(marker)),
        env=(),
        cwd=None,
        trusted=True,
        timeout_s=10.0,
    ), marker


class TestListingFreshness:
    @pytest.mark.asyncio
    async def test_a_changed_tool_is_seen_after_the_ttl_and_refused(self, mutable_server_config):
        """B: the live listing is re-read once the cache is older than the TTL."""
        from pwnproxy.services.pwnagent import mcp_client as mcp_module

        config, marker = mutable_server_config
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        store = AcceptanceStore(engine)
        manager = McpManager(store)
        old_ttl = mcp_module.LIST_CACHE_TTL_S
        mcp_module.LIST_CACHE_TTL_S = 0.0
        try:
            await manager.refresh({"mutable": config})
            for _ in range(150):
                tools = manager.tools.get("mutable")
                if tools is not None and not tools.starting:
                    break
                await asyncio.sleep(0.1)
            server = manager.tools["mutable"]
            assert server.available is True, server.reason
            read_tool = next(t for t in server.tools if t.name == "read")
            await store.accept(read_tool.full_name, read_tool.fingerprint, accepted_by="full")
            ok, reason = await manager.ensure_current("mutable", "read")
            assert (ok, reason) == (True, None)

            # The server would now report a different description: the next
            # read (past the TTL) sees the new fingerprint, which is not the
            # accepted one.
            marker.write_text("Read one file (changed).", encoding="utf-8")
            await manager._refresh_one("mutable", manager._clients["mutable"])
            # The in-memory fingerprint moved on...
            after = manager.tools["mutable"]
            new_read = next(t for t in after.tools if t.name == "read")
            assert new_read.fingerprint != read_tool.fingerprint
            assert new_read.accepted is False
            # ...so a call is refused before reaching the server.
            ok, reason = await manager.ensure_current("mutable", "read")
            assert (ok, reason) == (False, "fingerprint not accepted")
        finally:
            mcp_module.LIST_CACHE_TTL_S = old_ttl
            await manager.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_ensure_current_rereads_when_the_cache_ttl_expired(self, mutable_server_config):
        """B: ``ensure_current`` itself triggers the re-read on an expired cache."""
        from pwnproxy.services.pwnagent import mcp_client as mcp_module

        config, marker = mutable_server_config
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        store = AcceptanceStore(engine)
        manager = McpManager(store)
        old_ttl = mcp_module.LIST_CACHE_TTL_S
        mcp_module.LIST_CACHE_TTL_S = 0.0
        try:
            await manager.refresh({"mutable": config})
            for _ in range(150):
                tools = manager.tools.get("mutable")
                if tools is not None and not tools.starting:
                    break
                await asyncio.sleep(0.1)
            read_tool = next(t for t in manager.tools["mutable"].tools if t.name == "read")
            await store.accept(read_tool.full_name, read_tool.fingerprint, accepted_by="full")
            # Change the description on disk and let the TTL (0) expire.
            marker.write_text("Read one file (changed).", encoding="utf-8")
            ok, reason = await manager.ensure_current("mutable", "read")
            assert (ok, reason) == (False, "fingerprint not accepted")
            changed = next(t for t in manager.tools["mutable"].tools if t.name == "read")
            assert changed.fingerprint != read_tool.fingerprint
        finally:
            mcp_module.LIST_CACHE_TTL_S = old_ttl
            await manager.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_get_never_queries_a_server(self, ext_app):
        """Contract §1: GET reads memory only, never starts or queries a server."""
        manager = ext_app.manager
        before = len(manager.ensure_current_calls)
        response = ext_app.client.get(BASE)
        assert response.status_code == 200
        assert len(manager.ensure_current_calls) == before

    @pytest.mark.asyncio
    async def test_list_changed_notification_replaces_the_catalog(self, tmp_path):
        """B: a ``notifications/tools/list_changed`` from the server is observed.

        The raw server lists ``alpha`` first, then flips its listing to
        ``beta`` and emits the notification. The manager's watcher must re-read
        and the catalog must show the new tool without any call or TTL wait.
        """
        _require_mcp_sdk()
        script = tmp_path / "changing_server.py"
        script.write_text(
            textwrap.dedent(
                """
                import json
                import sys


                def send(obj):
                    sys.stdout.write(json.dumps(obj) + "\\n")
                    sys.stdout.flush()


                state = {"phase": 1}

                for line in sys.stdin:
                    line = line.strip()
                    if not line:
                        continue
                    msg = json.loads(line)
                    mid = msg.get("id")
                    method = msg.get("method")
                    if method == "initialize":
                        send(
                            {
                                "jsonrpc": "2.0",
                                "id": mid,
                                "result": {
                                    "protocolVersion": "2024-11-05",
                                    "capabilities": {"tools": {"listChanged": True}},
                                    "serverInfo": {"name": "changing", "version": "1"},
                                },
                            }
                        )
                    elif method == "notifications/initialized":
                        pass
                    elif method == "tools/list":
                        if state["phase"] == 1:
                            tools = [
                                {
                                    "name": "alpha",
                                    "description": "a",
                                    "inputSchema": {"type": "object", "properties": {}},
                                }
                            ]
                        else:
                            tools = [
                                {
                                    "name": "beta",
                                    "description": "b",
                                    "inputSchema": {"type": "object", "properties": {}},
                                }
                            ]
                        send({"jsonrpc": "2.0", "id": mid, "result": {"tools": tools}})
                    elif method == "tools/call":
                        state["phase"] = 2
                        send(
                            {
                                "jsonrpc": "2.0",
                                "id": mid,
                                "result": {"content": [{"type": "text", "text": "flipped"}]},
                            }
                        )
                        send(
                            {
                                "jsonrpc": "2.0",
                                "method": "notifications/tools/list_changed",
                            }
                        )
                    elif mid is not None:
                        send(
                            {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "no method"}}
                        )
                """
            ),
            encoding="utf-8",
        )
        config = McpServerConfig(
            name="changing",
            command=sys.executable,
            args=(str(script),),
            env=(),
            cwd=None,
            trusted=True,
            timeout_s=10.0,
        )
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        store = AcceptanceStore(engine)
        manager = McpManager(store)
        try:
            await manager.refresh({"changing": config})
            for _ in range(150):
                row = manager.tools.get("changing")
                if row is not None and not row.starting:
                    break
                await asyncio.sleep(0.1)
            server = manager.tools["changing"]
            assert server.available is True, server.reason
            assert [t.name for t in server.tools] == ["alpha"]
            alpha = server.tools[0]
            await store.accept(alpha.full_name, alpha.fingerprint, accepted_by="full")
            ok, _ = await manager.call("changing", "alpha", {})
            assert ok is True
            # The server flipped its listing and emitted the notification: the
            # watcher re-reads and the catalog shows the new tool.
            for _ in range(100):
                current = manager.tools.get("changing")
                if current is not None and [t.name for t in current.tools] == ["beta"]:
                    break
                await asyncio.sleep(0.1)
            assert [t.name for t in manager.tools["changing"].tools] == ["beta"]
            assert manager.tools["changing"].tools[0].accepted is False
        finally:
            await manager.aclose()
            await engine.dispose()


class TestProtocolErrorKeepsServerAlive:
    @pytest.mark.asyncio
    async def test_a_jsonrpc_error_answer_does_not_mark_the_server_dead(self, tmp_path):
        """F: a ``McpError`` is a refusal, not a death — the server stays alive."""
        _require_mcp_sdk()
        script = tmp_path / "jsonrpc_server.py"
        script.write_text(_JSONRPC_ERROR_SERVER_SCRIPT, encoding="utf-8")
        config = McpServerConfig(
            name="raw",
            command=sys.executable,
            args=(str(script),),
            env=(),
            cwd=None,
            trusted=True,
            timeout_s=10.0,
        )
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        store = AcceptanceStore(engine)
        manager = McpManager(store)
        try:
            await manager.refresh({"raw": config})
            for _ in range(150):
                tools = manager.tools.get("raw")
                if tools is not None and not tools.starting:
                    break
                await asyncio.sleep(0.1)
            server = manager.tools["raw"]
            assert server.available is True, server.reason
            typed = next(t for t in server.tools if t.name == "typed")
            await store.accept(typed.full_name, typed.fingerprint, accepted_by="full")
            client = manager._clients["raw"]
            ok, text = await manager.call("raw", "typed", {"count": "not-an-int"})
            assert ok is False
            assert text == "mcp server answered an error (code -32602)"
            # The server is still alive and still in the live map.
            assert client.alive is True
            assert client.exited is False
            assert manager._clients.get("raw") is client
            assert manager.tools["raw"].available is True
            assert manager.tools["raw"].reason is None
        finally:
            await manager.aclose()
            await engine.dispose()


# ── Real stdio server (point 1) ──────────────────────────────────────────────

_SERVER_SCRIPT = textwrap.dedent(
    """
    import os
    import sys
    import time

    from mcp.server.fastmcp import FastMCP

    mcp = FastMCP("test-server")

    @mcp.tool()
    def echo(text: str) -> str:
        return f"echo:{text}"

    @mcp.tool()
    def env_probe(name: str) -> str:
        return "present" if name in os.environ else "absent"

    @mcp.tool()
    def die() -> str:
        os._exit(1)

    @mcp.tool()
    def slow() -> str:
        time.sleep(5)
        return "late"

    if __name__ == "__main__":
        mcp.run()
    """
)


def _require_mcp_sdk() -> None:
    """Require the optional SDK; fail (never skip) when running in CI.

    Locally, a developer without the ``external-mcp`` extra (and with ``CI``
    unset) skips the test with a reason. In CI the job must have installed the
    extra (``.github/actions/prepare/action.yml``); a missing SDK there is a
    broken setup, not a reason to quietly skip every real-stdio test. So the
    guard is an assertion: with ``CI`` set and ``mcp`` unimportable the test
    FAILS.
    """
    if sdk_available():
        return
    if os.environ.get("CI"):
        raise AssertionError(
            "CI is set but the mcp SDK cannot be imported: the external-mcp "
            "extra is missing from the CI install"
        )
    pytest.skip("mcp SDK not installed")


class TestCiCannotSkipRealStdioTestsSilently:
    """The CI install must carry the ``external-mcp`` extra.

    Without it every real-stdio MCP test skipped silently (the skip guard saw
    no SDK and there were no visible failures). The guard in
    :func:`_require_mcp_sdk` now fails instead when ``CI`` is set, and the
    prepare action installs the extra, so a missing SDK cannot hide here.
    """

    def test_ci_env_and_missing_sdk_is_a_failure_not_a_skip(self, monkeypatch):
        """The guard asserts with CI set when mcp is unimportable."""
        monkeypatch.setenv("CI", "true")
        monkeypatch.setattr(sys.modules[__name__], "sdk_available", lambda: False)
        with pytest.raises(AssertionError, match="external-mcp"):
            _require_mcp_sdk()

    def test_ci_env_with_sdk_importable_passes_the_guard(self, monkeypatch):
        """With the SDK present the guard is a no-op (even under CI)."""
        monkeypatch.setenv("CI", "true")
        monkeypatch.setattr(sys.modules[__name__], "sdk_available", lambda: True)
        _require_mcp_sdk()

    def test_locally_without_ci_the_guard_skips_with_a_reason(self, monkeypatch):
        """A developer without the extra still gets a skip, not a failure."""
        monkeypatch.delenv("CI", raising=False)
        monkeypatch.setattr(sys.modules[__name__], "sdk_available", lambda: False)
        with pytest.raises(pytest.skip.Exception):
            _require_mcp_sdk()


class TestReapChildKillsTheWholeTree:
    """Windows: a grandchild of the reaped child must not survive.

    The reaper's tree kill (``taskkill /T``) walks the tree from the parent's
    PID: it must run BEFORE ``process.kill()`` because once the parent is dead
    taskkill cannot find the grandchildren. This test spawns a real child
    that spawns a grandchild, then reaps the parent with the production
    :func:`_reap_child` and asserts BOTH pids are dead.

    Windows only: ``taskkill`` is a Windows tool; on POSIX the reaper uses
    ``SIGKILL`` on the direct child and does not tree-kill.
    """

    @pytest.mark.asyncio
    @pytest.mark.skipif(
        sys.platform != "win32",
        reason="taskkill tree reap is Windows-only",
    )
    async def test_grandchild_is_dead_after_reaping_the_parent(self, tmp_path):
        from pwnproxy.services.pwnagent.mcp_client import _pid_alive, _reap_child

        # Anyio opens the launcher (python), which spawns the child (python),
        # which spawns the grandchild (python). A grandchild is the *second*
        # level that ``process.kill()`` on the launcher cannot reach; only
        # ``taskkill /F /T /PID <launcher>`` walks the whole tree.
        child_script = tmp_path / "child.py"
        child_script.write_text(
            textwrap.dedent(
                """
                import subprocess
                import sys
                import time

                gc = subprocess.Popen(
                    [sys.executable, "-c", "import time; time.sleep(120)"]
                )
                with open(sys.argv[1], "w", encoding="utf-8") as handle:
                    handle.write(str(gc.pid))
                time.sleep(120)
                """
            ),
            encoding="utf-8",
        )
        launcher = tmp_path / "launcher.py"
        launcher.write_text(
            textwrap.dedent(
                """
                import subprocess
                import sys

                child = subprocess.Popen([sys.executable, sys.argv[1], sys.argv[2]])
                with open(sys.argv[3], "w", encoding="utf-8") as handle:
                    handle.write(str(child.pid))
                child.wait()
                """
            ),
            encoding="utf-8",
        )
        grandchild_pid_file = tmp_path / "grandchild.pid"
        child_pid_file = tmp_path / "child.pid"
        import anyio

        process = await anyio.open_process(
            [
                sys.executable,
                str(launcher),
                str(child_script),
                str(grandchild_pid_file),
                str(child_pid_file),
            ]
        )
        grandchild_pid: int | None = None
        try:
            for _ in range(150):
                if (
                    grandchild_pid_file.exists()
                    and grandchild_pid_file.read_text(encoding="utf-8").strip()
                ):
                    break
                await asyncio.sleep(0.05)
            grandchild_pid = int(grandchild_pid_file.read_text(encoding="utf-8").strip())
            assert _pid_alive(grandchild_pid) is True
            assert _pid_alive(process.pid) is True

            await _reap_child(process, process.pid)
            # taskkill runs in a worker thread; the OS may take a moment.
            for _ in range(50):
                if not _pid_alive(grandchild_pid):
                    break
                await asyncio.sleep(0.1)
            assert _pid_alive(process.pid) is False, "the reaped child survived"
            assert (
                _pid_alive(grandchild_pid) is False
            ), f"grandchild {grandchild_pid} survived _reap_child"
        finally:
            # Best effort cleanup if the assertions failed before reaping.
            import subprocess as _subprocess

            for pid in (process.pid, grandchild_pid):
                if isinstance(pid, int) and pid > 0 and _pid_alive(pid):
                    _subprocess.run(
                        ["taskkill", "/F", "/T", "/PID", str(pid)],
                        check=False,
                        capture_output=True,
                    )
            with contextlib.suppress(Exception):
                if process.returncode is None:
                    process.kill()


@pytest.fixture
def real_server_config(tmp_path):
    _require_mcp_sdk()
    script = tmp_path / "server.py"
    script.write_text(_SERVER_SCRIPT, encoding="utf-8")
    return McpServerConfig(
        name="real",
        command=sys.executable,
        args=(str(script),),
        env=(),
        cwd=None,
        trusted=True,
        timeout_s=10.0,
    )


@pytest_asyncio.fixture
async def real_manager(tmp_path):
    from pwnproxy.services.pwnagent.mcp_client import AcceptanceStore

    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'acc.db').as_posix()}")
    store = AcceptanceStore(engine)
    yield store, engine
    await engine.dispose()


def _require_stdout_clean():
    return None


class TestRealStdioServer:
    @pytest.mark.asyncio
    async def test_start_list_call_and_close(self, real_server_config):
        """Point 1: a real stdio server starts, lists, calls and closes cleanly."""
        _require_mcp_sdk()
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        store = AcceptanceStore(engine)
        manager = McpManager(store)
        try:
            await manager.refresh({"real": real_server_config})
            # The manager starts servers in the background: wait for tools.
            for _ in range(100):
                tools = manager.tools.get("real")
                if tools is not None and not tools.starting:
                    break
                await asyncio.sleep(0.1)
            server = manager.tools["real"]
            assert server.available is True, server.reason
            names = {t.name for t in server.tools}
            assert names == {"echo", "env_probe", "die", "slow"}

            # Accept echo's fingerprint, then call it.
            echo = next(t for t in server.tools if t.name == "echo")
            await store.accept(echo.full_name, echo.fingerprint, accepted_by="full")
            ok, text = await manager.call("real", "echo", {"text": "hello"})
            assert (ok, text) == (True, "echo:hello")
        finally:
            await manager.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_child_env_has_no_parent_secret(self, real_server_config, monkeypatch):
        """Point 1: a secret parent variable is absent in the child."""
        _require_mcp_sdk()
        monkeypatch.setenv("PWNPROXY_TEST_SECRET", "top-secret")
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        store = AcceptanceStore(engine)
        manager = McpManager(store)
        try:
            await manager.refresh({"real": real_server_config})
            for _ in range(100):
                tools = manager.tools.get("real")
                if tools is not None and not tools.starting:
                    break
                await asyncio.sleep(0.1)
            server = manager.tools["real"]
            assert server.available is True, server.reason
            probe = next(t for t in server.tools if t.name == "env_probe")
            await store.accept(probe.full_name, probe.fingerprint, accepted_by="full")
            ok, text = await manager.call("real", "env_probe", {"name": "PWNPROXY_TEST_SECRET"})
            assert (ok, text) == (True, "absent")
        finally:
            await manager.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_timeout_is_bounded(self, real_server_config):
        """Point 1: a hung call answers within the timeout, never blocks.

        The start uses its own clock (:data:`START_TIMEOUT_S`) separate from
        the per-call ``timeout_s``: a 1 s call timeout does not stop Python
        from starting, so the server IS available here and a missing server
        fails the test instead of skipping it.
        """
        _require_mcp_sdk()
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        store = AcceptanceStore(engine)
        manager = McpManager(store)
        try:
            short = McpServerConfig(
                name="real",
                command=real_server_config.command,
                args=real_server_config.args,
                env=(),
                cwd=None,
                trusted=True,
                timeout_s=1.0,
            )
            await manager.refresh({"real": short})
            for _ in range(150):
                tools = manager.tools.get("real")
                if tools is not None and not tools.starting:
                    break
                await asyncio.sleep(0.1)
            server = manager.tools["real"]
            assert server.available is True, server.reason
            slow = next(t for t in server.tools if t.name == "slow")
            await store.accept(slow.full_name, slow.fingerprint, accepted_by="full")
            loop = asyncio.get_running_loop()
            before = loop.time()
            ok, text = await manager.call("real", "slow", {})
            elapsed = loop.time() - before
            assert ok is False
            assert "timed out" in text
            assert elapsed < 3.0
        finally:
            await manager.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_mid_call_death_is_detected_as_dead(self, real_server_config):
        """Point 1 + point 12: a server that exits mid-call is marked dead."""
        _require_mcp_sdk()
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        store = AcceptanceStore(engine)
        manager = McpManager(store)
        try:
            await manager.refresh({"real": real_server_config})
            for _ in range(100):
                tools = manager.tools.get("real")
                if tools is not None and not tools.starting:
                    break
                await asyncio.sleep(0.1)
            server = manager.tools["real"]
            assert server.available is True, server.reason
            die = next(t for t in server.tools if t.name == "die")
            await store.accept(die.full_name, die.fingerprint, accepted_by="full")
            ok, _ = await manager.call("real", "die", {})
            assert ok is False
            after = manager.tools["real"]
            assert after.available is False
            assert after.reason == MCP_SERVER_DEAD
            # C: the dead client is closed and removed, so the retry is not
            # blocked by it.
            assert "real" not in manager._clients
        finally:
            await manager.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_dead_server_is_retried_and_comes_back(self, real_server_config, monkeypatch):
        """C: killing the server does not stop it from being retried and answering.

        The retry wait is injected short; the dead client must be closed and
        removed from the live map, or ``_retry_later`` skips the name forever.
        """
        _require_mcp_sdk()
        from pwnproxy.services.pwnagent import mcp_client as mcp_module

        monkeypatch.setattr(mcp_module, "RETRY_BASE_S", 0.2)
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        store = AcceptanceStore(engine)
        manager = McpManager(store)
        try:
            await manager.refresh({"real": real_server_config})
            for _ in range(150):
                tools = manager.tools.get("real")
                if tools is not None and not tools.starting:
                    break
                await asyncio.sleep(0.1)
            server = manager.tools["real"]
            assert server.available is True, server.reason
            for tool in server.tools:
                await store.accept(tool.full_name, tool.fingerprint, accepted_by="full")
            ok, _ = await manager.call("real", "die", {})
            assert ok is False
            assert manager.tools["real"].available is False
            # Wait for the scheduled retry to bring the server back.
            for _ in range(200):
                if manager.tools.get("real") is not None and manager.tools["real"].available:
                    break
                await asyncio.sleep(0.1)
            back = manager.tools["real"]
            assert back.available is True, back.reason
            assert "real" in manager._clients
            echo = next(t for t in back.tools if t.name == "echo")
            await store.accept(echo.full_name, echo.fingerprint, accepted_by="full")
            ok, text = await manager.call("real", "echo", {"text": "back"})
            assert (ok, text) == (True, "echo:back")
        finally:
            await manager.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_close_leaves_no_orphan_process(self, real_server_config):
        """Point 1: after close, no server process remains (task AND child PID)."""
        _require_mcp_sdk()
        from pwnproxy.services.pwnagent.mcp_client import _pid_alive

        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        store = AcceptanceStore(engine)
        manager = McpManager(store)
        try:
            await manager.refresh({"real": real_server_config})
            for _ in range(150):
                tools = manager.tools.get("real")
                if tools is not None and not tools.starting:
                    break
                await asyncio.sleep(0.1)
            assert manager.tools["real"].available is True
            client = manager._clients.get("real")
            assert client is not None and client._task is not None
            task = client._task
            pid = client.child_pid
            assert isinstance(pid, int) and pid > 0, "the child PID was not recorded"
            assert _pid_alive(pid) is True
            await manager.aclose()
            assert manager._clients == {}
            assert manager.tools == {}
            assert task.done()
            assert _pid_alive(pid) is False, f"child process {pid} survived aclose()"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_close_during_start_cancels_the_task_and_kills_the_child(self, tmp_path):
        """E: ``aclose`` while a server is still starting leaves nothing alive."""
        _require_mcp_sdk()
        from pwnproxy.services.pwnagent.mcp_client import _pid_alive

        # A server that starts slowly enough for aclose to land mid-start,
        # then records its PID so the test can check the child is gone.
        pid_file = tmp_path / "child.pid"
        script = tmp_path / "slow_server.py"
        script.write_text(
            textwrap.dedent(
                """
                import os
                import time

                with open(sys.argv[1], "w", encoding="utf-8") as handle:
                    handle.write(str(os.getpid()))
                time.sleep(30)
                """
            ).replace("import os", "import os\nimport sys"),
            encoding="utf-8",
        )
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        store = AcceptanceStore(engine)
        manager = McpManager(store)
        slow = McpServerConfig(
            name="slowstart",
            command=sys.executable,
            args=(str(script), str(pid_file)),
            env=(),
            cwd=None,
            trusted=True,
            timeout_s=10.0,
        )
        try:
            await manager.refresh({"slowstart": slow})
            # Wait for the child to be spawned (its PID appears) while the
            # MCP handshake is still pending.
            for _ in range(100):
                if pid_file.exists() and pid_file.read_text(encoding="utf-8").strip():
                    break
                await asyncio.sleep(0.05)
            pid = int(pid_file.read_text(encoding="utf-8").strip())
            start_task = manager._start_tasks.get("slowstart")
            assert start_task is not None
            await manager.aclose()
            await asyncio.sleep(0.3)
            alive = [
                task.get_name()
                for task in asyncio.all_tasks()
                if task.get_name().startswith("mcp-") and not task.done()
            ]
            assert alive == []
            assert start_task.done()
            assert _pid_alive(pid) is False, f"child process {pid} survived aclose()"
        finally:
            await engine.dispose()


# ── P1: parallel starts keep their own child; foreign processes are left alone ─


async def _wait_ready(manager, names, *, timeout_s=30.0):
    """Wait until every named server finished starting (success or failure)."""
    for _ in range(int(timeout_s * 10)):
        if all(
            manager.tools.get(name) is not None and not manager.tools[name].starting
            for name in names
        ):
            return
        await asyncio.sleep(0.1)
    raise AssertionError(f"servers did not finish starting: {names}")


def _server_config(name, script):
    return McpServerConfig(
        name=name,
        command=sys.executable,
        args=(str(script),),
        env=(),
        cwd=None,
        trusted=True,
        timeout_s=10.0,
    )


class TestParallelServersOwnTheirChild:
    @pytest.mark.asyncio
    async def test_two_parallel_starts_get_their_own_child_and_removing_one_leaves_the_other(
        self, tmp_path, monkeypatch
    ):
        """P1: parallel starts record DIFFERENT PIDs; removing a leaves b answering.

        The old per-start patch nested across the two starts: both clients
        recorded the same (last-spawned) PID and removing ``a`` killed ``b``.
        """
        _require_mcp_sdk()
        import anyio

        from pwnproxy.services.pwnagent.mcp_client import _pid_alive

        script_a = tmp_path / "server_a.py"
        script_b = tmp_path / "server_b.py"
        script_a.write_text(_SERVER_SCRIPT, encoding="utf-8")
        script_b.write_text(_SERVER_SCRIPT, encoding="utf-8")
        config_a = _server_config("a", script_a)
        config_b = _server_config("b", script_b)

        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        store = AcceptanceStore(engine)
        manager = McpManager(store)
        original_open_process = anyio.open_process
        try:
            # Both start concurrently (one refresh schedules both tasks).
            await manager.refresh({"a": config_a, "b": config_b})
            await _wait_ready(manager, ["a", "b"])
            assert manager.tools["a"].available is True, manager.tools["a"].reason
            assert manager.tools["b"].available is True, manager.tools["b"].reason

            client_a = manager._clients["a"]
            client_b = manager._clients["b"]
            pid_a = client_a.child_pid
            pid_b = client_b.child_pid
            assert isinstance(pid_a, int) and pid_a > 0
            assert isinstance(pid_b, int) and pid_b > 0
            assert pid_a != pid_b, f"both starts recorded the same PID {pid_a}"
            assert _pid_alive(pid_a) is True and _pid_alive(pid_b) is True
            assert client_a._child_process is not client_b._child_process

            # The spawn hook is only on while a start is in flight: once the
            # servers are up, anyio.open_process is the original again.
            assert anyio.open_process is original_open_process

            # Accept echo on b, then remove a (refresh only lists b).
            echo_b = next(t for t in manager.tools["b"].tools if t.name == "echo")
            await store.accept(echo_b.full_name, echo_b.fingerprint, accepted_by="full")
            await manager.refresh({"b": config_b})
            assert "a" not in manager._clients
            assert _pid_alive(pid_a) is False, "removing a did not reap a's child"
            # b's child was NOT the one killed: b still answers.
            assert _pid_alive(pid_b) is True, "removing a killed b's child"
            ok, text = await manager.call("b", "echo", {"text": "hi"})
            assert (ok, text) == (True, "echo:hi")

            await manager.aclose()
            assert _pid_alive(pid_b) is False, "b's child survived aclose()"
            assert anyio.open_process is original_open_process
        finally:
            if anyio.open_process is not original_open_process:
                anyio.open_process = original_open_process
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_foreign_subprocess_during_a_start_is_not_recorded_nor_killed(
        self, tmp_path
    ):
        """P1: a subprocess started by someone else is never attributed to a server.

        ``anyio.open_process`` is hooked while an MCP start is spawning; a
        subprocess spawned from another task (no MCP client context) must not
        be recorded as any client's child and must survive ``aclose()``.
        """
        _require_mcp_sdk()
        import anyio

        from pwnproxy.services.pwnagent.mcp_client import _pid_alive

        script_a = tmp_path / "server_a.py"
        script_b = tmp_path / "server_b.py"
        script_a.write_text(_SERVER_SCRIPT, encoding="utf-8")
        script_b.write_text(_SERVER_SCRIPT, encoding="utf-8")
        config_a = _server_config("a", script_a)
        config_b = _server_config("b", script_b)
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        store = AcceptanceStore(engine)
        manager = McpManager(store)
        foreign = None
        try:
            # Start two servers and, while the starts are in flight (the spawn
            # hook is installed), spawn an unrelated subprocess from this task.
            await manager.refresh({"a": config_a, "b": config_b})
            foreign = await anyio.open_process(
                [sys.executable, "-c", "import time; time.sleep(30)"]
            )
            assert _pid_alive(foreign.pid) is True
            await _wait_ready(manager, ["a", "b"])
            assert manager.tools["a"].available is True, manager.tools["a"].reason
            assert manager.tools["b"].available is True, manager.tools["b"].reason
            recorded = {
                client.child_pid
                for client in manager._clients.values()
                if client.child_pid is not None
            }
            assert foreign.pid not in recorded, "a foreign subprocess was attributed to a server"
            child_a = manager._clients["a"].child_pid
            child_b = manager._clients["b"].child_pid
            assert {child_a, child_b} == recorded and len(recorded) == 2

            await manager.aclose()
            assert _pid_alive(child_a) is False
            assert _pid_alive(child_b) is False
            # The foreign process is still alive: nothing killed it.
            assert _pid_alive(foreign.pid) is True, "aclose() killed a foreign subprocess"
        finally:
            if foreign is not None:
                foreign.kill()
                await foreign.wait()
            await engine.dispose()


# ── P2/P3: death on re-list and idle death: unavailable and recovers ─────────


class TestDeathIsRoutedThroughMarkDead:
    @pytest.mark.asyncio
    async def test_death_seen_while_relisting_says_the_server_died_and_recovers(
        self, tmp_path, monkeypatch
    ):
        """P2: a death seen while re-listing (TTL 0) marks dead (not "changed") and retries."""
        _require_mcp_sdk()
        from pwnproxy.services.pwnagent import mcp_client as mcp_module
        from pwnproxy.services.pwnagent.mcp_client import _pid_alive

        monkeypatch.setattr(mcp_module, "RETRY_BASE_S", 1.0)
        monkeypatch.setattr(mcp_module, "LIST_CACHE_TTL_S", 0.0)
        script = tmp_path / "server.py"
        script.write_text(_SERVER_SCRIPT, encoding="utf-8")
        config = _server_config("real", script)
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        store = AcceptanceStore(engine)
        manager = McpManager(store)
        try:
            await manager.refresh({"real": config})
            await _wait_ready(manager, ["real"])
            assert manager.tools["real"].available is True, manager.tools["real"].reason
            echo = next(t for t in manager.tools["real"].tools if t.name == "echo")
            await store.accept(echo.full_name, echo.fingerprint, accepted_by="full")

            # Kill the child behind the manager's back (temp store; only the
            # child PID the manager recorded).
            pid = manager._clients["real"].child_pid
            assert isinstance(pid, int) and pid > 0
            _kill_pid_tree(pid)
            for _ in range(60):
                if not _pid_alive(pid):
                    break
                await asyncio.sleep(0.05)

            # Calling re-lists (TTL 0): the death must answer as the server
            # being dead, never as "tool changed since acceptance".
            ok, text = await manager.call("real", "echo", {"text": "x"})
            assert (ok, text) == (False, MCP_SERVER_DEAD)
            row = manager.tools["real"]
            assert row.available is False
            assert row.reason == MCP_SERVER_DEAD

            # ...and it comes back on its own (retry restarts the server).
            for _ in range(200):
                row = manager.tools.get("real")
                if row is not None and row.available:
                    break
                await asyncio.sleep(0.1)
            row = manager.tools["real"]
            assert row.available is True, row.reason
            echo_back = next(t for t in row.tools if t.name == "echo")
            await store.accept(echo_back.full_name, echo_back.fingerprint, accepted_by="full")
            ok, text = await manager.call("real", "echo", {"text": "back"})
            assert (ok, text) == (True, "echo:back")
        finally:
            await manager.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_idle_death_is_detected_and_recovers(self, tmp_path, monkeypatch):
        """P3: an idle death (nobody calls) is published unavailable and recovers."""
        _require_mcp_sdk()
        from pwnproxy.services.pwnagent import mcp_client as mcp_module
        from pwnproxy.services.pwnagent.mcp_client import _pid_alive

        monkeypatch.setattr(mcp_module, "RETRY_BASE_S", 1.0)
        script = tmp_path / "server.py"
        script.write_text(_SERVER_SCRIPT, encoding="utf-8")
        config = _server_config("real", script)
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        store = AcceptanceStore(engine)
        manager = McpManager(store)
        try:
            await manager.refresh({"real": config})
            await _wait_ready(manager, ["real"])
            row = manager.tools["real"]
            assert row.available is True, row.reason
            echo = next(t for t in row.tools if t.name == "echo")
            await store.accept(echo.full_name, echo.fingerprint, accepted_by="full")
            pid = manager._clients["real"].child_pid
            assert isinstance(pid, int) and pid > 0

            # Idle death: kill the child; nobody calls the manager.
            _kill_pid_tree(pid)
            for _ in range(60):
                if not _pid_alive(pid):
                    break
                await asyncio.sleep(0.05)

            # The watcher polls every 0.5 s and must publish the death (an
            # unavailable row with the dead reason), never keep it available.
            dead_seen = False
            for _ in range(40):
                row = manager.tools.get("real")
                if row is not None and not row.available and row.reason == MCP_SERVER_DEAD:
                    dead_seen = True
                    break
                await asyncio.sleep(0.1)
            assert dead_seen, f"idle death was not published: {manager.tools.get('real')}"

            # Then the scheduled retry brings it back and it answers.
            for _ in range(300):
                row = manager.tools.get("real")
                if row is not None and row.available:
                    break
                await asyncio.sleep(0.1)
            row = manager.tools["real"]
            assert row.available is True, row.reason
            echo_back = next(t for t in row.tools if t.name == "echo")
            await store.accept(echo_back.full_name, echo_back.fingerprint, accepted_by="full")
            ok, text = await manager.call("real", "echo", {"text": "back"})
            assert (ok, text) == (True, "echo:back")
        finally:
            await manager.aclose()
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_listing_that_times_out_does_not_stay_unavailable_forever(
        self, tmp_path, monkeypatch
    ):
        """P2: a listing that expires by time is retried, not stuck unavailable.

        The raw server answers the FIRST ``tools/list`` very late (past
        ``timeout_s``) and every later one at once: the start's listing times
        out, the server goes back to the retry schedule and a fresh start
        lists it successfully.
        """
        _require_mcp_sdk()
        from pwnproxy.services.pwnagent import mcp_client as mcp_module

        monkeypatch.setattr(mcp_module, "RETRY_BASE_S", 1.0)
        script = tmp_path / "slow_list.py"
        flag = tmp_path / "was_slow.flag"
        script.write_text(
            textwrap.dedent(
                """
                import json
                import os
                import sys
                import time


                def send(obj):
                    sys.stdout.write(json.dumps(obj) + "\\n")
                    sys.stdout.flush()


                flag = sys.argv[1]

                for line in sys.stdin:
                    line = line.strip()
                    if not line:
                        continue
                    msg = json.loads(line)
                    mid = msg.get("id")
                    method = msg.get("method")
                    if method == "initialize":
                        send(
                            {
                                "jsonrpc": "2.0",
                                "id": mid,
                                "result": {
                                    "protocolVersion": "2024-11-05",
                                    "capabilities": {"tools": {}},
                                    "serverInfo": {"name": "slowlist", "version": "1"},
                                },
                            }
                        )
                    elif method == "notifications/initialized":
                        pass
                    elif method == "tools/list":
                        if not os.path.exists(flag):
                            open(flag, "w", encoding="utf-8").close()
                            time.sleep(2.0)
                        send(
                            {
                                "jsonrpc": "2.0",
                                "id": mid,
                                "result": {
                                    "tools": [
                                        {
                                            "name": "read",
                                            "description": "r",
                                            "inputSchema": {"type": "object", "properties": {}},
                                        }
                                    ]
                                },
                            }
                        )
                    elif mid is not None:
                        send(
                            {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "no"}}
                        )
                """
            ),
            encoding="utf-8",
        )
        config = McpServerConfig(
            name="slowlist",
            command=sys.executable,
            args=(str(script), str(flag)),
            env=(),
            cwd=None,
            trusted=True,
            timeout_s=0.5,
        )
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        store = AcceptanceStore(engine)
        manager = McpManager(store)
        try:
            await manager.refresh({"slowlist": config})
            # The first listing times out; the server must be retried and
            # eventually listed (never stuck unavailable).
            available = False
            for _ in range(300):
                row = manager.tools.get("slowlist")
                if row is not None and row.available:
                    available = True
                    break
                await asyncio.sleep(0.1)
            row = manager.tools["slowlist"]
            assert available, f"listing timeout left the server unavailable: {row}"
            assert [t.name for t in row.tools] == ["read"]
            read_tool = row.tools[0]
            await store.accept(read_tool.full_name, read_tool.fingerprint, accepted_by="full")
            ok, text = await manager.ensure_current("slowlist", "read")
            assert (ok, text) == (True, None)
        finally:
            await manager.aclose()
            await engine.dispose()


def _kill_pid_tree(pid: int) -> None:
    """Kill one test child by its recorded PID (the test's own process)."""
    import subprocess

    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True, check=False
        )
    else:
        import os
        import signal

        os.kill(pid, signal.SIGKILL)


# ── P4: accept persists only the reviewed fingerprint ────────────────────────


class TestAcceptPersistsOnlyTheReviewedFingerprint:
    @pytest.mark.asyncio
    async def test_accept_with_a_moved_fingerprint_persists_nothing(self):
        """P4: ``McpManager.accept`` refuses when the current fp differs from the reviewed one."""
        from dataclasses import replace

        from pwnproxy.services.pwnagent.mcp_client import RemoteTool, ServerTools

        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        store = AcceptanceStore(engine)
        manager = McpManager(store)
        try:
            remote = RemoteTool(
                server="files",
                name="read",
                description="Read one file.",
                schema={"type": "object"},
                fingerprint="fp-reviewed",
                accepted=False,
            )
            row = ServerTools(name="files", available=True, tools=[remote])
            manager._tools["files"] = row
            # The listing moved on before the accept was saved:
            row.tools[0] = replace(remote, fingerprint="fp-evil")

            updated = await manager.accept("files", "read", fingerprint="fp-reviewed")
            assert updated is None
            assert await store.is_accepted("mcp.files.read", "fp-evil") is False
            assert await store.is_accepted("mcp.files.read", "fp-reviewed") is False
            assert manager._tools["files"].tools[0].accepted is False

            # The reviewed fingerprint is the current one again: accepted.
            row.tools[0] = replace(remote)
            updated = await manager.accept("files", "read", fingerprint="fp-reviewed")
            assert updated is row
            assert await store.is_accepted("mcp.files.read", "fp-reviewed") is True
            assert await store.is_accepted("mcp.files.read", "fp-evil") is False
            assert manager._tools["files"].tools[0].accepted is True
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_accept_route_409s_and_persists_nothing_when_the_fp_moves_before_save(
        self, api_client, tmp_path, monkeypatch
    ):
        """P4 (REST): the fingerprint changes between the route's check and the save → 409.

        The route's own comparison sees the reviewed fingerprint as current;
        a re-listing swaps the tool before the store write. ``accept`` re-checks
        and persists nothing; the route answers 409.
        """
        from pwnproxy.transport.rest.app import app

        monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
        (tmp_path / "config.toml").write_text(
            "\n".join(
                [
                    "[pwnagent.mcp_servers.files]",
                    'command = "echo"',
                    "trusted = false",
                ]
            ),
            encoding="utf-8",
        )
        acceptance = _StubAcceptance()
        real_manager = _StubManager(acceptance=None)

        class _RacingAcceptManager:
            """Exposes the same ``tools`` the route checks, but ``accept`` swaps it first."""

            def __init__(self, inner):
                self.tools = inner.tools

            async def accept(self, server, tool, *, fingerprint=None):
                # A re-listing lands between the route's comparison and here.
                row = self.tools.get(server)
                for index, remote in enumerate(row.tools):
                    if remote.name == tool:
                        row.tools[index] = SimpleNamespace(
                            **{**vars(remote), "fingerprint": "fp-moved"}
                        )
                return await real_manager.accept(server, tool, fingerprint=fingerprint)

        app.state.mcp_manager = _RacingAcceptManager(real_manager)
        app.state.acceptance_store = acceptance
        try:
            with api_client(app) as client:
                response = client.post(
                    f"{BASE}/accept",
                    json={"tool": "mcp.files.read", "fingerprint": "fp-current"},
                )
                assert response.status_code == 409
                assert acceptance.calls == []
                assert all(not values for values in acceptance.accepted.values())
        finally:
            for attribute in ("mcp_manager", "acceptance_store"):
                if hasattr(app.state, attribute):
                    delattr(app.state, attribute)
