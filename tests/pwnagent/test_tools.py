"""Tests for the 23-tool registry (Lot B2 + D18).

Expected values come from the real REST contracts (routers in
``pwnproxy/transport/rest`` and the MCP builders they freeze): method, route,
params/body omission rules, projected fields, coverage fields, error shapes
(404/409/422/500), the 3800-byte budget without splitting JSON, background
polling (done/timeout/cancelled) and, against the real FastAPI app with a
temporary session, the scope gate for ``repeater_send``/``replay_flow``, a
proposed discard with no map effect, and the missing-agent-token answer.
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool

from pwnproxy.services.agents.seeds import LOCAL_TOOLS, REQUEST_TOOLS
from pwnproxy.services.cartographer.schemas import CartographerRunSummary, EndpointEntry
from pwnproxy.services.cartographer.storage import CartographerStorage
from pwnproxy.services.pwnagent.api_client import ApiReply, InProcessAgentApi
from pwnproxy.services.pwnagent.tool_contract import (
    AskHumanArgs,
    FinishReviewArgs,
    FinishTaskArgs,
    ToolContext,
)
from pwnproxy.services.pwnagent.tools import (
    MAX_CONTENT_BYTES,
    ProposeChainCandidateArgs,
    RepeaterSendArgs,
    SetFindingCvssArgs,
    UpdateChainCandidateArgs,
    build_tool_registry,
)
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.store import TaskStore
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.shared.db import Base as CoreBase
from pwnproxy.shared.db import FlowRecord
from pwnproxy.shared.findings.storage import FindingStorage
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.task_model import create_task_engine, init_task_db
from pwnproxy.transport.rest.app import app

CTX = ToolContext(run_id="run-1", task_id="agent-task-1", role="surface-cleaner")
SECRET = "SECRET-VALUE-DO-NOT-LEAK"


class FakeApi:
    """In-memory AgentApi: queued replies keyed by (method, path-prefix)."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict | None, object]] = []
        self._queues: dict[tuple[str, str], list[ApiReply]] = {}

    def queue(self, method: str, path_prefix: str, *replies: ApiReply) -> FakeApi:
        self._queues.setdefault((method, path_prefix), []).extend(replies)
        return self

    async def call(self, method, path, *, params=None, json=None) -> ApiReply:
        self.calls.append((method, path, dict(params) if params else None, json))
        for (queued_method, prefix), replies in self._queues.items():
            if queued_method == method and path.startswith(prefix) and replies:
                return replies.pop(0)
        raise AssertionError(f"unexpected API call: {method} {path} params={params} json={json}")


def _registry(api: FakeApi, **kwargs):
    kwargs.setdefault("wait_s", 0)
    kwargs.setdefault("sleep", _no_sleep)
    return build_tool_registry(api, **kwargs)


async def _no_sleep(_seconds: float) -> None:
    return None


def _json(content: str) -> dict:
    return json.loads(content)


async def _run(registry, tool_name: str, **kwargs):
    definition = registry[tool_name]
    assert definition.handler is not None
    return await definition.handler(CTX, definition.args_model(**kwargs))


# ── Registry shape ───────────────────────────────────────────────────────────


class TestRegistryShape:
    def test_exactly_the_29_tools_with_their_classes(self):
        registry = build_tool_registry(FakeApi(), sleep=_no_sleep)
        # D14: ``transform_data`` and ``compare_flows`` are new local
        # closed tools; the seeds list predates them (new tools are born deny
        # in the existing roles, D15), so the registry adds them here.
        assert set(registry) == set(LOCAL_TOOLS) | set(REQUEST_TOOLS) | {"transform_data", "compare_flows"}
        assert len(registry) == 31
        for name in (*LOCAL_TOOLS, "transform_data", "compare_flows"):
            assert registry[name].tool_class == "local", name
        for name in REQUEST_TOOLS:
            assert registry[name].tool_class == "request", name

    def test_loop_signals_carry_no_handler(self):
        registry = build_tool_registry(FakeApi(), sleep=_no_sleep)
        assert registry["ask_human"].handler is None
        assert registry["ask_human"].args_model is AskHumanArgs
        assert registry["finish_task"].handler is None
        assert registry["finish_task"].args_model is FinishTaskArgs
        assert registry["finish_review"].handler is None
        assert registry["finish_review"].args_model is FinishReviewArgs

    def test_every_tool_describes_itself_to_the_model(self):
        registry = build_tool_registry(FakeApi(), sleep=_no_sleep)
        for definition in registry.values():
            spec = definition.spec()
            assert spec.name == definition.name
            assert isinstance(spec.parameters, dict)

    def test_args_models_forbid_run_id_and_unknown_fields(self):
        with pytest.raises(ValidationError) as excinfo:
            ProposeChainCandidateArgs(
                run_id="run-1",
                shared_key="k",
                write_endpoint={"method": "GET", "host": "h", "route_template": "/a"},
                read_endpoint={"method": "GET", "host": "h", "route_template": "/b"},
                hypothesis="h",
            )
        assert "run_id" in str(excinfo.value)

    def test_repeater_send_exposes_no_raw_mode_or_tab(self):
        assert "wire_mode" not in RepeaterSendArgs.model_fields
        assert "tab_id" not in RepeaterSendArgs.model_fields


# ── Local tools against a fake API ───────────────────────────────────────────


class TestLocalToolsFakeApi:
    @pytest.mark.asyncio
    async def test_search_flows_compacts_and_omits_empty_params(self):
        api = FakeApi().queue(
            "GET",
            "/api/v1/flows",
            ApiReply(
                200,
                [
                    {
                        "id": 7,
                        "method": "GET",
                        "url": "http://h.example/a",
                        "status_code": 200,
                        "request_headers": {"Cookie": f"session={SECRET}"},
                        "request_body": "req-body",
                        "response_headers": {"Content-Type": "application/json"},
                        "response_body": "resp-body",
                        "timestamp": "2026-12-29T00:00:00+00:00",
                    }
                ],
            ),
        )
        result = await _run(_registry(api), "search_flows", host="h.example")
        assert result.ok is True
        assert api.calls == [
            ("GET", "/api/v1/flows", {"limit": 25, "offset": 0, "host": "h.example"}, None)
        ]
        payload = _json(result.content)
        assert payload == {
            "flows": [
                {
                    "id": 7,
                    "method": "GET",
                    "url": "http://h.example/a",
                    "status_code": 200,
                    "content_type": "application/json",
                    "response_length": 9,
                    "timestamp": "2026-12-29T00:00:00+00:00",
                    # Additive (31-dic-2026): the projection carries the
                    # session identity label; null here (no JWT in the cookie).
                    "session_identity": None,
                }
            ],
            "returned": 1,
        }
        assert SECRET not in result.content
        assert "resp-body" not in result.content

    @pytest.mark.asyncio
    async def test_get_flow_redacts_headers_and_truncates_bodies(self):
        api = FakeApi().queue(
            "GET",
            "/api/v1/flows/",
            ApiReply(
                200,
                {
                    "id": 3,
                    "method": "POST",
                    "url": "http://h.example/pay",
                    "status_code": 201,
                    "request_headers": {
                        "Cookie": f"session={SECRET}",
                        "Authorization": f"Bearer {SECRET}",
                        "X-Trace": "t-1",
                    },
                    "request_body": "r" * 3000,
                    "response_headers": {"Content-Type": "text/plain"},
                    "response_body": "s" * 3000,
                    "timestamp": "2026-12-29T00:00:00+00:00",
                    "duration_ms": 12.5,
                    "error": None,
                    "tls": False,
                    "comment_count": 0,
                    "request_body_truncated": False,
                    "response_body_truncated": False,
                },
            ),
        )
        result = await _run(_registry(api), "get_flow", flow_id=3)
        assert result.ok is True
        assert api.calls[0][1] == "/api/v1/flows/3"
        payload = _json(result.content)
        assert payload["request_headers"]["Cookie"] == "[redacted]"
        assert payload["request_headers"]["Authorization"] == "[redacted]"
        assert payload["request_headers"]["X-Trace"] == "t-1"
        assert "[truncated" in payload["request_body"]
        assert "[truncated" in payload["response_body"]
        assert SECRET not in result.content
        assert len(result.content.encode("utf-8")) <= MAX_CONTENT_BYTES

    @pytest.mark.asyncio
    async def test_get_app_map_params_and_endpoint_projection(self):
        api = FakeApi().queue(
            "GET",
            "/api/v1/cartographer/map",
            ApiReply(
                200,
                {
                    "has_run": True,
                    "run_id": "run-9",
                    "summary": {"endpoints": 1},
                    "endpoints": [
                        {
                            "kind": "shadow",
                            "method": "GET",
                            "host": "app.example",
                            "path_template": "/api/x",
                            "risk": "high",
                            "category": "in_scope",
                            "slice_snippet": "snippet",
                            "not_a_field": "drop me",
                        }
                    ],
                    "ghost_fields": [],
                    "chunks": [],
                    "websockets": [],
                    "boundaries": [],
                    "category_counts": {"in_scope": 1},
                },
            ),
        )
        result = await _run(
            _registry(api), "get_app_map", section="endpoints", include_hidden=True, tested=False
        )
        assert result.ok is True
        _method, _path, params, _json_body = api.calls[0]
        assert params == {
            "section": "endpoints",
            "limit": 100,
            "offset": 0,
            "include_hidden": True,
            "tested": False,
        }
        payload = _json(result.content)
        assert payload["endpoints"] == [
            {
                "kind": "shadow",
                "method": "GET",
                "host": "app.example",
                "path_template": "/api/x",
                "risk": "high",
                "category": "in_scope",
                "slice_snippet": "snippet",
            }
        ]

    @pytest.mark.asyncio
    async def test_get_app_tree_omits_root_node_and_keeps_child_ids(self):
        api = FakeApi().queue(
            "GET",
            "/api/v1/cartographer/tree",
            ApiReply(
                200,
                {
                    "has_run": True,
                    "run_id": "run-9",
                    "node": None,
                    "children": [
                        {
                            "id": "in_scope|app.example",
                            "label": "app.example",
                            "endpoint_count": 4,
                            "nested": {"drop": True},
                        }
                    ],
                    "total_children": 1,
                    "trail": [],
                    "connections": {},
                },
            ),
        )
        result = await _run(_registry(api), "get_app_tree")
        assert result.ok is True
        assert "node" not in api.calls[0][2]
        payload = _json(result.content)
        assert payload["children"] == [
            {"id": "in_scope|app.example", "label": "app.example", "endpoint_count": 4}
        ]

    @pytest.mark.asyncio
    async def test_list_findings_uses_page_params_and_scanner_path(self):
        api = FakeApi().queue(
            "GET",
            "/api/v1/findings/xss",
            ApiReply(
                200,
                {
                    "items": [
                        {
                            "id": 1,
                            "scanner": "xss",
                            "url": "http://h.example/?q=x",
                            "method": "GET",
                            "param_name": "q",
                            "param_location": "query",
                            "technique": "reflected",
                            "severity": "high",
                            "confidence": "confirmed",
                            "payload": "p" * 900,
                            "evidence": "e" * 900,
                            "fingerprint": "should-be-dropped",
                            "timestamp": "2026-12-29T00:00:00+00:00",
                            "occurrences": 2,
                        }
                    ],
                    "total": 1,
                    "page": 2,
                    "per_page": 10,
                },
            ),
        )
        result = await _run(
            _registry(api), "list_findings", scanner="xss", page=2, per_page=10
        )
        assert result.ok is True
        assert api.calls[0][1] == "/api/v1/findings/xss"
        assert api.calls[0][2] == {"page": 2, "per_page": 10}
        payload = _json(result.content)
        assert "fingerprint" not in payload["items"][0]
        assert payload["total"] == 1
        assert payload["items"][0]["payload"].endswith("chars]")

    @pytest.mark.asyncio
    async def test_get_scan_results_keeps_coverage_truth(self):
        api = FakeApi().queue(
            "GET",
            "/api/v1/scan/",
            ApiReply(
                200,
                {
                    "status": "completed",
                    "url": "http://h.example/",
                    "findings_count": 3,
                    "findings": [
                        {"scanner": "xss", "url": "http://h.example/a", "method": "GET",
                         "param_name": "q", "param_location": "query", "technique": "t",
                         "severity": "high", "confidence": "confirmed",
                         "payload": "1", "evidence": "e"},
                        {"scanner": "xss", "url": "http://h.example/b", "method": "GET",
                         "param_name": "r", "param_location": "query", "technique": "t",
                         "severity": "low", "confidence": "tentative",
                         "payload": "2", "evidence": "e"},
                        {"scanner": "sqli", "url": "http://h.example/c", "method": "GET",
                         "param_name": "id", "param_location": "query", "technique": "t",
                         "severity": "critical", "confidence": "confirmed",
                         "payload": "3", "evidence": "e"},
                    ],
                    "coverage": {
                        "xss": {
                            "scanner": "xss",
                            "status": "ran",
                            "points_total": 9,
                            "points_truncated": 2,
                            "requests_sent": 40,
                            "requests_failed": 3,
                            "points": [{"name": "q", "location": "query", "truncated": True}],
                            "capped": False,
                            "skip_reason": None,
                            "error": "oob down",
                        }
                    },
                    "error": None,
                },
            ),
        )
        result = await _run(_registry(api), "get_scan_results", scan_id="scan-1")
        assert result.ok is True
        payload = _json(result.content)
        assert payload["coverage"]["xss"] == {
            "status": "ran",
            "requests_sent": 40,
            "requests_failed": 3,
            "points_total": 9,
            "points_truncated": 2,
            "capped": False,
            "skip_reason": None,
            "error": "oob down",
            "findings_count": 2,
        }
        # A scanner with findings but no coverage entry is shown honestly.
        assert payload["coverage"]["sqli"] == {"status": "unknown", "findings_count": 1}
        assert payload["findings_count"] == 3

    @pytest.mark.asyncio
    async def test_get_task_never_returns_raw_config(self):
        api = FakeApi().queue(
            "GET",
            "/api/v1/tasks/",
            ApiReply(
                200,
                {
                    "id": "t-1",
                    "type": "repeater",
                    "status": "completed",
                    "progress": 1,
                    "total": 1,
                    "config": {
                        "raw_request": f"GET http://h.example/ HTTP/1.1\r\nCookie: s={SECRET}",
                        "url": "http://h.example/",
                        "cookies": SECRET,
                    },
                    "result": {"status_code": 200, "body": "ok"},
                    "error": None,
                    "created_at": "2026-12-29T00:00:00+00:00",
                    "completed_at": "2026-12-29T00:00:01+00:00",
                },
            ),
        )
        result = await _run(_registry(api), "get_task", task_id="t-1")
        assert result.ok is True
        assert SECRET not in result.content
        assert "raw_request" not in result.content
        payload = _json(result.content)
        assert payload["config"] == {"url": "http://h.example/"}
        assert payload["result"] == {"status_code": 200, "body": "ok"}

    @pytest.mark.asyncio
    async def test_propose_discard_body_omits_empty_detail(self):
        item = {
            "id": 5,
            "host": "app.example",
            "path_prefix": "/static",
            "node": "in_scope|app.example|/static",
            "reason": "static_content",
            "reason_label": "Static content",
            "detail": "",
            "status": "proposed",
            "created_by": "agent",
            "created_at": "2026-12-29T00:00:00+00:00",
            "decided_by": None,
            "decided_at": None,
            "rows_at_decision": None,
            "endpoint_count": 2,
            "shared_count": 0,
            "risk_counts": {"high": 0, "medium": 0, "low": 2},
            "new_since_count": None,
            "can_confirm": False,
            "can_reject": False,
            "can_revoke": True,
            "extra_field": "dropped",
        }
        api = FakeApi().queue("POST", "/api/v1/cartographer/discards", ApiReply(201, item))
        result = await _run(
            _registry(api),
            "propose_discard",
            node="in_scope|app.example|/static",
            reason="static_content",
        )
        assert result.ok is True
        assert api.calls[0][3] == {
            "node": "in_scope|app.example|/static",
            "reason": "static_content",
        }
        payload = _json(result.content)
        assert payload["status"] == "proposed"
        assert "extra_field" not in payload

    @pytest.mark.asyncio
    async def test_chain_candidates_use_run_id_from_context(self):
        api = FakeApi()
        created = {
            "id": 11,
            "run_id": "run-1",
            "shared_key": "urlId",
            "write_endpoint": {"method": "POST", "host": "h.example", "route_template": "/w"},
            "read_endpoint": {"method": "GET", "host": "h.example", "route_template": "/r"},
            "status": "proposed",
            "hypothesis": "chain",
            "internal": {"drop": True},
        }
        api.queue("POST", "/api/v1/hunt/runs/", ApiReply(201, created))
        api.queue("PATCH", "/api/v1/hunt/runs/", ApiReply(200, {**created, "status": "testing"}))
        registry = _registry(api)
        result = await _run(
            registry,
            "propose_chain_candidate",
            shared_key="urlId",
            write_endpoint={"method": "POST", "host": "h.example", "route_template": "/w"},
            read_endpoint={"method": "GET", "host": "h.example", "route_template": "/r"},
            hypothesis="chain",
            evidence_flow_ids=[1, 2],
        )
        assert result.ok is True
        assert api.calls[0][1] == "/api/v1/hunt/runs/run-1/candidates"
        assert api.calls[0][3]["evidence_flow_ids"] == [1, 2]
        assert "internal" not in _json(result.content)

        result = await _run(registry, "update_chain_candidate", candidate_id=11, status="testing")
        assert result.ok is True
        assert api.calls[1][0] == "PATCH"
        assert api.calls[1][1] == "/api/v1/hunt/runs/run-1/candidates/11"
        assert api.calls[1][3] == {"status": "testing"}  # only the status travels

    @pytest.mark.asyncio
    async def test_save_report_body_and_reply_projection(self):
        api = FakeApi().queue(
            "POST",
            "/api/v1/pwnagent/reports",
            ApiReply(
                201,
                {
                    "id": 3,
                    "version": 1,
                    "series_id": "s-1",
                    "title": "SQL injection on /search",
                    "created_at": "2026-12-01T10:00:00+00:00",
                },
            ),
        )
        result = await _run(
            _registry(api),
            "save_report",
            title="SQL injection on /search",
            markdown="# Finding\n\nbody",
            finding_ids=[9],
        )
        assert result.ok is True
        assert api.calls == [
            (
                "POST",
                "/api/v1/pwnagent/reports",
                None,
                {
                    "title": "SQL injection on /search",
                    "markdown": "# Finding\n\nbody",
                    "finding_ids": [9],
                    "run_id": "run-1",
                    "task_id": "agent-task-1",
                    "agent": "surface-cleaner",
                },
            )
        ]
        # Only id and version: the write route answers nothing else.
        assert _json(result.content) == {"id": 3, "version": 1}

    @pytest.mark.asyncio
    async def test_save_report_without_replaces_omits_the_field(self):
        api = FakeApi().queue(
            "POST",
            "/api/v1/pwnagent/reports",
            ApiReply(201, {"id": 4, "version": 2, "series_id": "s-2"}),
        )
        await _run(
            _registry(api),
            "save_report",
            title="t",
            markdown="m",
            replaces_report_id=3,
        )
        assert api.calls[0][3]["replaces_report_id"] == 3

    @pytest.mark.asyncio
    async def test_add_finding_body_and_reply_projection(self):
        """The row is stored under the reserved source and the model's own
        scanner name rides in ``extra["reported_scanner"]`` (a specialist is
        not a plugin of the catalog, so its name is not a scanner the route
        accepts); the role that reported it is ``extra["reported_by"]``."""
        api = FakeApi().queue(
            "POST",
            "/api/v1/findings",
            ApiReply(201, {"id": 9, "scanner": "pwnagent", "session_id": "demo"}),
        )
        result = await _run(
            _registry(api),
            "add_finding",
            scanner="xss",
            url="http://h.example/?q=1",
            method="GET",
            param_name="q",
            param_location="query",
            technique="reflected",
            severity="high",
            confidence="confirmed",
            payload="<x>",
            evidence="reflected",
        )
        assert result.ok is True
        body = api.calls[0][3]
        assert (
            body["scanner"],
            body["extra"],
            "timestamp" in body,
            "request_data" in body,
        ) == (
            "pwnagent",
            {"reported_by": "surface-cleaner", "reported_scanner": "xss"},
            False,
            False,
        )
        assert _json(result.content) == {"id": 9}


class TestEvidenceGateTools:
    """D18: ``triage_candidate`` annotations and ``set_finding_cvss`` calls."""

    @pytest.mark.asyncio
    async def test_triage_candidate_patches_the_run_scoped_route(self):
        candidate = {
            "id": 11,
            "run_id": "run-1",
            "status": "testing",
            "shared_key": "urlId",
            "write_endpoint": {"method": "POST", "host": "h.example", "route_template": "/w"},
            "read_endpoint": {"method": "GET", "host": "h.example", "route_template": "/r"},
            "hypothesis": "chain",
            "evidence_flow_ids": [1, 2],
            "outcome_finding_id": None,
            "triage_verdict": "will_pay",
            "triage_note": "BOLA pays here",
        }
        api = FakeApi().queue("PATCH", "/api/v1/hunt/runs/", ApiReply(200, candidate))
        result = await _run(
            _registry(api),
            "triage_candidate",
            candidate_id=11,
            verdict="will_pay",
            note="BOLA pays here",
        )
        assert result.ok is True
        assert api.calls == [
            (
                "PATCH",
                "/api/v1/hunt/runs/run-1/candidates/11/triage",
                None,
                {"verdict": "will_pay", "note": "BOLA pays here"},
            )
        ]
        assert _json(result.content) == candidate

    def test_specialist_cannot_confirm_a_candidate(self):
        """Lot 2 fix (design D5): confirming belongs to the orchestrator with
        an upheld review, or to a person -- a specialist's
        ``update_chain_candidate`` no longer accepts ``confirmed``.

        Replaces the old ``test_triage_candidate_gate_error_comes_back_as_result``
        (the gate now lives behind the orchestrator's path; the specialist tool
        cannot reach it at all).
        """
        with pytest.raises(ValidationError) as excinfo:
            UpdateChainCandidateArgs(candidate_id=11, status="confirmed")
        assert "confirmed" in str(excinfo.value)
        assert UpdateChainCandidateArgs(candidate_id=11, status="testing").status == "testing"

    @pytest.mark.asyncio
    async def test_update_chain_candidate_sends_only_the_status(self):
        await_testing = {"id": 11, "status": "testing"}
        api = FakeApi().queue("PATCH", "/api/v1/hunt/runs/run-1/candidates/11", ApiReply(200, await_testing))
        result = await _run(
            _registry(api), "update_chain_candidate", candidate_id=11, status="testing"
        )
        assert result.ok is True
        assert api.calls == [
            ("PATCH", "/api/v1/hunt/runs/run-1/candidates/11", None, {"status": "testing"})
        ]
        assert _json(result.content) == await_testing

    @pytest.mark.asyncio
    async def test_set_finding_cvss_patches_and_projects_the_assessment(self):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        api = FakeApi().queue(
            "PATCH",
            "/api/v1/findings/42/cvss",
            ApiReply(
                200,
                {
                    "ok": True,
                    "finding": {
                        "id": 42,
                        "scanner": "sqli",
                        "cvss_vector": vector,
                        "cvss_score": 9.8,
                        "cvss_severity": "critical",
                    },
                },
            ),
        )
        result = await _run(
            _registry(api),
            "set_finding_cvss",
            finding_id=42,
            cvss_vector=vector,
            cvss_score=9.8,
        )
        assert result.ok is True
        assert api.calls == [
            ("PATCH", "/api/v1/findings/42/cvss", None, {"cvss_vector": vector, "cvss_score": 9.8})
        ]
        assert _json(result.content) == {
            "id": 42,
            "cvss_vector": vector,
            "cvss_score": 9.8,
            "cvss_severity": "critical",
        }

    @pytest.mark.asyncio
    async def test_set_finding_cvss_missing_finding_comes_back_as_result(self):
        api = FakeApi().queue(
            "PATCH", "/api/v1/findings/", ApiReply(404, {"detail": "Finding not found"})
        )
        result = await _run(
            _registry(api),
            "set_finding_cvss",
            finding_id=999,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            cvss_score=7.5,
        )
        assert result.ok is False
        assert _json(result.content) == {"status": 404, "detail": "Finding not found"}

    def test_set_finding_cvss_args_reject_bad_vector_and_score(self):
        with pytest.raises(ValidationError):
            SetFindingCvssArgs(
                finding_id=42, cvss_vector="CVSS:2.0/AV:N", cvss_score=5.0
            )
        with pytest.raises(ValidationError):
            SetFindingCvssArgs(
                finding_id=42,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                cvss_score=10.5,
            )


# ── Errors are results, not exceptions ───────────────────────────────────────


class TestRequestCanaryTool:
    """``request_canary`` (task 0.3a): the scan id is the loop's own, never the model's."""

    @pytest.mark.asyncio
    async def test_the_scan_id_comes_from_the_context_and_the_value_is_returned(self):
        api = FakeApi().queue(
            "POST",
            "/api/v1/oob/canary",
            ApiReply(
                200,
                {
                    "token": "0123456789abcdef",
                    "scan_id": "pwnagent:run-1:agent-task-1",
                    "channel": "dns",
                    "value": "0123456789abcdef.oob.pwnproxy.local",
                    "expires_at": 1900000000.0,
                },
            ),
        )
        result = await _run(build_tool_registry(api, sleep=_no_sleep), "request_canary")
        assert (result.ok, _json(result.content)) == (
            True,
            {
                "token": "[redacted]",
                "scan_id": "pwnagent:run-1:agent-task-1",
                "channel": "dns",
                "value": "0123456789abcdef.oob.pwnproxy.local",
                "expires_at": 1900000000.0,
            },
        )
        assert api.calls == [
            (
                "POST",
                "/api/v1/oob/canary",
                None,
                {"scan_id": "pwnagent:run-1:agent-task-1", "channel": "dns"},
            )
        ]

    @pytest.mark.asyncio
    async def test_the_http_channel_and_a_ttl_are_forwarded(self):
        api = FakeApi().queue(
            "POST",
            "/api/v1/oob/canary",
            ApiReply(
                200,
                {
                    "token": "0123456789abcdef",
                    "scan_id": "pwnagent:run-1:agent-task-1",
                    "channel": "http",
                    "value": "http://127.0.0.1:8000/cb/0123456789abcdef",
                    "expires_at": 1900000000.0,
                },
            ),
        )
        await _run(
            build_tool_registry(api, sleep=_no_sleep),
            "request_canary",
            channel="http",
            ttl_s=120,
        )
        assert api.calls == [
            (
                "POST",
                "/api/v1/oob/canary",
                None,
                {
                    "scan_id": "pwnagent:run-1:agent-task-1",
                    "channel": "http",
                    "ttl_s": 120,
                },
            )
        ]

    @pytest.mark.asyncio
    async def test_a_503_from_the_api_is_an_error_result(self):
        api = FakeApi().queue(
            "POST",
            "/api/v1/oob/canary",
            ApiReply(503, {"detail": "Start pwnproxy and its OOB DNS callback server first"}),
        )
        result = await _run(build_tool_registry(api, sleep=_no_sleep), "request_canary")
        assert result.ok is False
        assert _json(result.content)["status"] == 503


class TestErrorsAreResults:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("status", [404, 422, 500])
    async def test_http_error_statuses_return_ok_false(self, status):
        api = FakeApi().queue(
            "GET", "/api/v1/flows/", ApiReply(status, {"detail": f"boom-{status}"})
        )
        result = await _run(_registry(api), "get_flow", flow_id=99)
        assert result.ok is False
        payload = _json(result.content)
        assert payload == {"status": status, "detail": f"boom-{status}"}

    @pytest.mark.asyncio
    async def test_scope_refusal_409_keeps_its_message(self):
        api = FakeApi().queue(
            "POST",
            "/api/v1/repeater/send",
            ApiReply(
                409,
                {
                    "detail": {
                        "reason": "scope_off",
                        "message": "Session scope is off: enable it before sending traffic",
                        "urls": ["http://evil.example/"],
                    }
                },
            ),
        )
        result = await _run(
            _registry(api), "repeater_send", raw_request="GET http://evil.example/ HTTP/1.1\r\n\r\n"
        )
        assert result.ok is False
        assert "Session scope is off" in result.content

    @pytest.mark.asyncio
    async def test_validation_error_input_is_not_echoed(self):
        api = FakeApi().queue(
            "GET",
            "/api/v1/flows/",
            ApiReply(
                422,
                {
                    "detail": [
                        {
                            "loc": ["query", "limit"],
                            "msg": "Input should be less than or equal to 200",
                            "type": "less_than_equal",
                            "input": SECRET,
                        }
                    ]
                },
            ),
        )
        result = await _run(_registry(api), "get_flow", flow_id=1)
        assert result.ok is False
        assert SECRET not in result.content
        assert "less than or equal" in result.content


# ── Size budget ──────────────────────────────────────────────────────────────


class TestSizeBudget:
    @pytest.mark.asyncio
    async def test_long_flow_list_drops_rows_and_says_how_to_continue(self):
        flows = [
            {
                "id": i,
                "method": "GET",
                "url": f"http://h.example/very/long/path/{i}/" + "x" * 180,
                "status_code": 200,
                "response_headers": {"Content-Type": "text/html"},
                "response_body": "b" * 50,
                "timestamp": "2026-12-29T00:00:00+00:00",
            }
            for i in range(25)
        ]
        api = FakeApi().queue("GET", "/api/v1/flows", ApiReply(200, flows))
        result = await _run(_registry(api), "search_flows", offset=40)
        assert result.ok is True
        assert len(result.content.encode("utf-8")) <= MAX_CONTENT_BYTES
        payload = _json(result.content)  # still valid JSON, never split
        shown = len(payload["flows"])
        assert shown < 25
        assert payload["omitted"] == 25 - shown
        assert payload["next_offset"] == 40 + shown
        assert payload["returned"] == shown


# ── Background polling ───────────────────────────────────────────────────────


def _scan_reply(status: str) -> ApiReply:
    return ApiReply(
        200,
        {
            "status": status,
            "url": "http://h.example/",
            "findings_count": 0,
            "findings": [],
            "coverage": {
                "xss": {
                    "status": "skipped",
                    "points_total": 0,
                    "points_truncated": 0,
                    "requests_sent": 0,
                    "requests_failed": 0,
                    "skip_reason": "nothing injectable",
                    "error": None,
                }
            },
            "error": None,
        },
    )


class TestPolling:
    @pytest.mark.asyncio
    async def test_trigger_scan_polls_until_completed(self):
        slept: list[float] = []

        async def fake_sleep(seconds: float) -> None:
            slept.append(seconds)

        api = FakeApi()
        api.queue(
            "POST",
            "/api/v1/scan",
            ApiReply(200, {"scan_id": "scan-1", "task_id": "scan-1", "status": "running"}),
        )
        api.queue("GET", "/api/v1/scan/", _scan_reply("running"), _scan_reply("completed"))
        registry = build_tool_registry(api, wait_s=10, poll_s=2, sleep=fake_sleep)
        result = await _run(registry, "trigger_scan", url="http://h.example/", headers={"X-A": "1"})
        assert result.ok is True
        payload = _json(result.content)
        assert payload["status"] == "completed"
        assert payload["coverage"]["xss"]["skip_reason"] == "nothing injectable"
        assert api.calls[0][2]["headers"] == '{"X-A": "1"}'
        assert slept == [2, 2]

    @pytest.mark.asyncio
    async def test_trigger_scan_timeout_names_the_follow_up(self):
        api = FakeApi()
        api.queue(
            "POST",
            "/api/v1/scan",
            ApiReply(200, {"scan_id": "scan-2", "task_id": "scan-2", "status": "running"}),
        )
        api.queue("GET", "/api/v1/scan/", _scan_reply("running"), _scan_reply("running"))
        registry = build_tool_registry(api, wait_s=2, poll_s=1, sleep=_no_sleep)
        result = await _run(registry, "trigger_scan", url="http://h.example/")
        assert result.ok is True
        payload = _json(result.content)
        assert payload == {
            "scan_id": "scan-2",
            "task_id": "scan-2",
            "status": "running",
            "follow_up": {"tool": "get_scan_results", "scan_id": "scan-2"},
            "timed_out_after_s": 2,
        }

    @pytest.mark.asyncio
    async def test_cancelling_the_wait_leaves_nothing_behind(self):
        never = asyncio.Event()

        async def blocking_sleep(_seconds: float) -> None:
            await never.wait()

        api = FakeApi()
        api.queue(
            "POST",
            "/api/v1/scan",
            ApiReply(200, {"scan_id": "scan-3", "task_id": "scan-3", "status": "running"}),
        )
        registry = build_tool_registry(api, wait_s=60, poll_s=1, sleep=blocking_sleep)
        definition = registry["trigger_scan"]
        assert definition.handler is not None
        task = asyncio.create_task(
            definition.handler(CTX, definition.args_model(url="http://h.example/"))
        )
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert asyncio.all_tasks() == {asyncio.current_task()}

    @pytest.mark.asyncio
    async def test_run_cartographer_polls_task_and_omits_extension_dir(self):
        api = FakeApi()
        api.queue(
            "POST",
            "/api/v1/cartographer/run",
            ApiReply(202, {"task_id": "task-9", "status": "queued"}),
        )
        api.queue(
            "GET",
            "/api/v1/tasks/",
            ApiReply(
                200,
                {
                    "id": "task-9",
                    "type": "cartographer",
                    "status": "completed",
                    "progress": 1,
                    "total": 1,
                    "config": {"use_llm": False},
                    "result": {"run_id": "run-9", "endpoints": 12},
                    "error": None,
                    "created_at": "2026-12-29T00:00:00+00:00",
                    "completed_at": "2026-12-29T00:00:02+00:00",
                },
            ),
        )
        registry = build_tool_registry(api, wait_s=5, poll_s=1, sleep=_no_sleep)
        result = await _run(registry, "run_cartographer", use_llm=True)
        assert result.ok is True
        assert api.calls[0][3] == {
            "fetch_static_assets": False,
            "use_llm": True,
            "max_llm_slices": 40,
            "max_static_requests": 35,
        }
        payload = _json(result.content)
        assert payload["status"] == "completed"
        assert payload["result"] == {"run_id": "run-9", "endpoints": 12}

    @pytest.mark.asyncio
    async def test_plugin_action_inline_does_not_poll(self):
        api = FakeApi().queue(
            "POST",
            "/api/v1/plugins/",
            ApiReply(
                200,
                {"plugin": "p1", "action": "act", "status": "completed", "result": {"x": 1}},
            ),
        )
        result = await _run(
            _registry(api), "plugin_action", name="p1", action="act", parameters={"a": 1}
        )
        assert result.ok is True
        assert api.calls[0][3] == {"parameters": {"a": 1}}
        assert len(api.calls) == 1
        assert _json(result.content)["result"] == {"x": 1}

    @pytest.mark.asyncio
    async def test_plugin_action_with_task_polls_to_completion(self):
        api = FakeApi()
        api.queue(
            "POST",
            "/api/v1/plugins/",
            ApiReply(202, {"plugin": "p1", "action": "act", "status": "running", "task_id": "t-7"}),
        )
        api.queue(
            "GET",
            "/api/v1/tasks/",
            ApiReply(
                200,
                {
                    "id": "t-7",
                    "type": "plugin",
                    "status": "completed",
                    "progress": 1,
                    "total": 1,
                    "config": {},
                    "result": {"done": True},
                    "error": None,
                    "created_at": "2026-12-29T00:00:00+00:00",
                    "completed_at": "2026-12-29T00:00:01+00:00",
                },
            ),
        )
        registry = build_tool_registry(api, wait_s=5, poll_s=1, sleep=_no_sleep)
        result = await _run(registry, "plugin_action", name="p1", action="act")
        assert result.ok is True
        payload = _json(result.content)
        assert payload["status"] == "completed"
        assert payload["result"] == {"done": True}
        assert payload["plugin"] == "p1"


class TestRequestBodies:
    @pytest.mark.asyncio
    async def test_replay_flow_omits_untouched_mutations(self):
        api = FakeApi().queue(
            "POST",
            "/api/v1/repeater/replay-flow",
            ApiReply(
                200,
                {
                    "task_id": "t-1",
                    "status_code": 200,
                    "headers": {"content-type": "text/plain", "Set-Cookie": f"s={SECRET}"},
                    "body": "answer",
                    "body_truncated": False,
                    "elapsed_ms": 3.0,
                    "url_sent": "http://h.example/a",
                    "method_sent": "GET",
                },
            ),
        )
        result = await _run(_registry(api), "replay_flow", flow_id=4, path="/a")
        assert result.ok is True
        assert api.calls[0][3] == {"flow_id": 4, "path": "/a"}
        assert SECRET not in result.content
        payload = _json(result.content)
        assert payload["headers"]["Set-Cookie"] == "[redacted]"

    @pytest.mark.asyncio
    async def test_repeater_send_sends_standard_mode_only(self):
        api = FakeApi().queue(
            "POST",
            "/api/v1/repeater/send",
            ApiReply(
                200,
                {
                    "task_id": "t-2",
                    "status_code": 200,
                    "headers": {"content-type": "text/plain"},
                    "body_preview": "ok",
                    "timing_ms": 5.0,
                    "wire_mode": "standard",
                    "dry_run": False,
                },
            ),
        )
        result = await _run(
            _registry(api),
            "repeater_send",
            raw_request="GET http://h.example/ HTTP/1.1\r\nHost: h.example\r\n\r\n",
        )
        assert result.ok is True
        assert api.calls[0][3] == {
            "raw_request": "GET http://h.example/ HTTP/1.1\r\nHost: h.example\r\n\r\n"
        }
        assert "wire_mode" not in result.content


# ── Real FastAPI app, temporary session, no network ──────────────────────────

AGENT_TOKEN = "test-agent-token-b2-tools-9d8c7b6a"


async def _seed_real_engines(tmp_path: Path):
    traffic_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'traffic.db').as_posix()}", poolclass=NullPool
    )
    carto_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'cartographer.db').as_posix()}", poolclass=NullPool
    )
    task_engine = create_task_engine(str(tmp_path))
    async with traffic_engine.begin() as conn:
        await conn.run_sync(CoreBase.metadata.create_all)
    factory = sessionmaker(traffic_engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        session.add_all(
            [
                FlowRecord(
                    method="GET",
                    url="http://allowed.example/api/me",
                    status_code=200,
                    request_headers={
                        "Host": "allowed.example",
                        "Cookie": f"session={SECRET}",
                        "Authorization": f"Bearer {SECRET}",
                    },
                    request_body=None,
                    response_headers={"Content-Type": "application/json"},
                    response_body=b'{"me": true}',
                    timestamp=datetime(2026, 12, 29),
                ),
                FlowRecord(
                    method="GET",
                    url="http://evil.example/api/me",
                    status_code=200,
                    request_headers={"Host": "evil.example"},
                    request_body=None,
                    response_headers={},
                    response_body=None,
                    timestamp=datetime(2026, 12, 29),
                ),
            ]
        )
        await session.commit()
    storage = CartographerStorage(carto_engine)
    await storage.create_table()
    await storage.save_run(
        CartographerRunSummary(
            run_id="run-1",
            session_id="demo",
            status="completed",
            started_at="2026-12-29T00:00:00+00:00",
        ),
        endpoints=[
            EndpointEntry(
                kind="shadow",
                method="GET",
                host="app.acme.example",
                path_template="/static/a",
                risk="low",
                category="in_scope",
                host_source="literal",
            ),
            EndpointEntry(
                kind="shadow",
                method="GET",
                host="app.acme.example",
                path_template="/static/b",
                risk="high",
                category="in_scope",
                host_source="literal",
            ),
        ],
    )
    await init_task_db(task_engine)
    return traffic_engine, carto_engine, task_engine


@pytest.fixture
def real_scene(tmp_path, monkeypatch):
    """The real app over temporary engines, agent token file in a temp config."""
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    monkeypatch.delenv("PWNPROXY_MCP_TOKEN", raising=False)
    write_token(SCOPE_AGENT, AGENT_TOKEN)

    traffic_engine, carto_engine, task_engine = asyncio.run(_seed_real_engines(tmp_path))
    task_store = TaskStore(task_engine)
    asyncio.run(task_store.init())

    session_mgr = MagicMock()
    session_mgr.has_active_session = True
    session_mgr.active_name = "demo"
    session_mgr.task_store = task_store
    session_mgr.scope = ScopeConfig({"enabled": True, "in_scope": ["allowed.example"]})
    session_mgr.get_traffic_engine.return_value = traffic_engine
    session_mgr.get_cartographer_engine.return_value = carto_engine
    # The session's findings (scanner) engine: where POST /api/v1/findings
    # stores ``add_finding`` (a real table over a temporary database).
    scanner_engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'scanner_results.db').as_posix()}", poolclass=NullPool
    )
    asyncio.run(FindingStorage(scanner_engine).create_table())
    session_mgr.get_scanner_engine.return_value = scanner_engine

    previous = SimpleNamespace(
        **{name: getattr(app.state, name, None) for name in ("session_manager", "hook_bus")}
    )
    app.state.session_manager = session_mgr
    app.state.hook_bus = HookBus()
    api = InProcessAgentApi(app)  # default token reader: the agent file above
    scene = SimpleNamespace(
        api=api,
        registry=build_tool_registry(api, sleep=_no_sleep),
        task_store=task_store,
        findings_engine=scanner_engine,
    )
    yield scene
    asyncio.run(api.aclose())
    for name in ("session_manager", "hook_bus"):
        if hasattr(app.state, name):
            delattr(app.state, name)
        if getattr(previous, name) is not None:
            setattr(app.state, name, getattr(previous, name))
    asyncio.run(traffic_engine.dispose())
    asyncio.run(carto_engine.dispose())
    asyncio.run(task_engine.dispose())
    asyncio.run(scanner_engine.dispose())


class TestRealApp:
    @pytest.mark.asyncio
    async def test_get_flow_reads_and_redacts(self, real_scene):
        result = await _run(real_scene.registry, "get_flow", flow_id=1)
        assert result.ok is True
        payload = _json(result.content)
        assert payload["url"] == "http://allowed.example/api/me"
        assert payload["request_headers"]["Cookie"] == "[redacted]"
        assert payload["request_headers"]["Authorization"] == "[redacted]"
        assert SECRET not in result.content

    @pytest.mark.asyncio
    async def test_repeater_send_out_of_scope_opens_nothing(self, real_scene):
        with patch(
            "pwnproxy.transport.rest.repeater.RepeaterEngine"
        ) as engine_cls:
            result = await _run(
                real_scene.registry,
                "repeater_send",
                raw_request="GET http://evil.example/x HTTP/1.1\r\nHost: evil.example\r\n\r\n",
            )
        assert result.ok is False
        assert _json(result.content)["status"] in (409, 422)
        assert engine_cls.call_count == 0
        assert await real_scene.task_store.count(session_name="demo") == 0

    @pytest.mark.asyncio
    async def test_replay_flow_out_of_scope_opens_nothing(self, real_scene):
        with patch(
            "pwnproxy.transport.rest.flow_replay.RepeaterEngine"
        ) as engine_cls:
            result = await _run(real_scene.registry, "replay_flow", flow_id=2)
        assert result.ok is False
        assert _json(result.content)["status"] in (409, 422)
        assert engine_cls.call_count == 0
        assert await real_scene.task_store.count(session_name="demo") == 0

    @pytest.mark.asyncio
    async def test_propose_discard_stays_proposed_and_map_unchanged(self, real_scene):
        created = await _run(
            real_scene.registry,
            "propose_discard",
            node="in_scope|app.acme.example|/static",
            reason="static_content",
        )
        assert created.ok is True
        assert _json(created.content)["status"] == "proposed"

        listed = await _run(real_scene.registry, "list_discards", status="proposed")
        assert listed.ok is True
        assert _json(listed.content)["total"] == 1

        mapped = await _run(real_scene.registry, "get_app_map", section="endpoints")
        assert mapped.ok is True
        paths = [row["path_template"] for row in _json(mapped.content)["endpoints"]]
        assert paths == ["/static/b", "/static/a"] or set(paths) == {"/static/a", "/static/b"}

    @pytest.mark.asyncio
    async def test_missing_agent_token_is_a_clear_error(self, tmp_path, monkeypatch):
        empty_config = tmp_path / "empty-config"
        empty_config.mkdir()
        monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(empty_config))
        monkeypatch.delenv("PWNPROXY_MCP_TOKEN", raising=False)
        registry = build_tool_registry(InProcessAgentApi(app), sleep=_no_sleep)
        result = await _run(registry, "get_scope")
        assert result.ok is False
        payload = _json(result.content)
        assert payload["status"] == 503
        assert "pwnproxy api token --scope agent" in payload["detail"]
        assert AGENT_TOKEN not in result.content


# ── add_finding against the real API: the reserved PwnAgent source ───────────


async def _finding_rows(engine) -> list[dict]:
    """The session's ``findings`` table read through the ORM (typed columns)."""
    from pwnproxy.shared.findings.storage import FindingORM

    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        result = await session.execute(select(FindingORM).order_by(FindingORM.id))
        return [
            {column.name: getattr(row, column.name) for column in FindingORM.__table__.columns}
            for row in result.scalars().all()
        ]


#: A tentative finding: tentative never reaches the anonymous-control gate.
FINDING_ARGS = dict(
    url="http://allowed.example/api/item?id=1",
    method="GET",
    param_name="id",
    param_location="query",
    technique="IDOR / BOLA",
    severity="high",
    confidence="tentative",
    payload="",
    evidence="user 2's item came back with user 1's session",
)


class TestAddFindingRealApi:
    """``add_finding`` stores through the real ``POST /api/v1/findings``.

    A specialist is not a plugin of the catalog: its own scanner name (e.g.
    ``exploit-validator``, ``access_control``, ``idor``, ``bola``) used to be a
    ``422`` and the confirmed finding was lost. The row is stored under the
    reserved source now and the model's name rides in ``extra``.
    """

    @pytest.mark.asyncio
    async def test_agent_scanner_name_is_stored_under_the_reserved_source(self, real_scene):
        result = await _run(
            real_scene.registry,
            "add_finding",
            scanner="exploit-validator",
            **FINDING_ARGS,
        )

        rows = await _finding_rows(real_scene.findings_engine)
        assert result.ok is True, result.content
        assert _json(result.content) == {"id": 1}
        assert [
            (
                row["id"],
                row["scanner"],
                row["technique"],
                row["severity"],
                row["confidence"],
                row["extra"],
            )
            for row in rows
        ] == [
            (
                1,
                "pwnagent",
                "IDOR / BOLA",
                "high",
                "tentative",
                {"reported_by": "surface-cleaner", "reported_scanner": "exploit-validator"},
            )
        ]

    @pytest.mark.asyncio
    async def test_without_a_scanner_the_finding_is_still_stored(self, real_scene):
        result = await _run(real_scene.registry, "add_finding", **FINDING_ARGS)

        rows = await _finding_rows(real_scene.findings_engine)
        assert result.ok is True, result.content
        assert [(row["scanner"], row["extra"]) for row in rows] == [
            ("pwnagent", {"reported_by": "surface-cleaner"})
        ]

    @pytest.mark.asyncio
    async def test_two_reports_with_a_different_scanner_leave_one_row(self, real_scene):
        first = await _run(
            real_scene.registry, "add_finding", scanner="idor", **FINDING_ARGS
        )
        second = await _run(
            real_scene.registry, "add_finding", scanner="bola", **FINDING_ARGS
        )

        rows = await _finding_rows(real_scene.findings_engine)
        second_reply = _json(second.content)
        assert (first.ok, second.ok) == (True, True)
        assert [
            (row["id"], row["scanner"], row["occurrences"], row["extra"]["reported_scanner"])
            for row in rows
        ] == [(1, "pwnagent", 2, "idor")]
        assert (
            second_reply["id"],
            second_reply["scanner"],
            second_reply["duplicate"],
        ) == (1, "pwnagent", True)

    @pytest.mark.asyncio
    async def test_the_model_cannot_forge_reported_by_in_extra(self, real_scene):
        result = await _run(
            real_scene.registry,
            "add_finding",
            scanner="access_control",
            extra={"reported_by": "pentest-report", "reported_scanner": "jwt", "note": "kept"},
            **FINDING_ARGS,
        )

        rows = await _finding_rows(real_scene.findings_engine)
        assert result.ok is True, result.content
        assert [row["extra"] for row in rows] == [
            {
                "reported_by": "surface-cleaner",
                "reported_scanner": "access_control",
                "note": "kept",
            }
        ]

    @pytest.mark.asyncio
    async def test_a_confirmed_access_control_finding_without_control_is_refused(
        self, real_scene
    ):
        """The gate still reads the ORIGINAL scanner the model named: a
        confirmed access-control finding on GET with no anonymous control is
        refused with the same text and nothing is stored."""
        result = await _run(
            real_scene.registry,
            "add_finding",
            scanner="access_control",
            **{**FINDING_ARGS, "confidence": "confirmed"},
        )

        assert (result.ok, _json(result.content)) == (
            False,
            {
                "error": (
                    "a confirmed access-control finding on GET/HEAD needs an anonymous "
                    "control: replay the request twice with replay_flow (same flow, same "
                    "method), once as is (access_task_id) and once with the without_session "
                    "flag (anonymous_task_id), then cite both task ids in access_task_id "
                    "and anonymous_task_id. The control proves the data is not public."
                )
            },
        )
        assert await _finding_rows(real_scene.findings_engine) == []
