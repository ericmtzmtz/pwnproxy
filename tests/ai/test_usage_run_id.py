"""``run_id`` on the usage ledger (pwnagent lote 8, task 8.3, design D17).

Covers:

- ``LLMRequest.run_id`` reaches every ledger row an attempt produces (the
  success, the failed attempt, the fallback that answers, the rate-limited
  attempt) and does NOT reach the provider's wire body;
- a pre-existing ``ai_usage.db`` without the column survives being reopened:
  the legacy rows are kept and read back with ``run_id IS NULL``;
- ``UsageLedger.rows_for_run`` returns ONLY that run's rows, and counts the
  same calls ``hunt_turns.cost_unknown_calls`` counts: priced ok rows (their
  ``cost_usd``), unpriced ok rows (``cost_usd`` NULL), and ``timeout`` rows
  as unknown; an ``error``/``rate_limit`` row that never answered is left
  out, and a row with no ``agent`` cannot be attributed.

Everything uses a temporary SQLite file; no test touches ``~/.pwnproxy``.
"""

from __future__ import annotations

import json

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.ai.llm.client import UnifiedLLMClient
from pwnproxy.ai.llm.errors import LLMRateLimited, LLMUnavailable
from pwnproxy.ai.llm.models import LLMMessage, LLMRequest, LLMResponse
from pwnproxy.ai.llm.providers.anthropic import AnthropicProvider
from pwnproxy.ai.llm.providers.ollama import OllamaProvider
from pwnproxy.ai.llm.providers.openai import OpenAIProvider
from pwnproxy.ai.llm.testing import RecordingProvider
from pwnproxy.ai.llm.usage import UsageLedger

# The ai_usage schema of a database written before this change: without
# `agent`, `cost_usd` or `run_id`.
_OLD_SCHEMA = """
CREATE TABLE ai_usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts VARCHAR(40),
    provider VARCHAR(30) NOT NULL,
    model VARCHAR(100),
    status VARCHAR(10) NOT NULL,
    input_tokens INTEGER,
    output_tokens INTEGER,
    latency_ms INTEGER,
    error TEXT,
    request_summary TEXT,
    workflow VARCHAR(30),
    operation VARCHAR(30),
    fallback_from VARCHAR(30),
    fallback_to VARCHAR(30),
    circuit_state VARCHAR(15),
    schema_retry INTEGER,
    success BOOLEAN
)
"""


async def _seed_old_table(engine) -> None:
    async with engine.begin() as conn:
        await conn.execute(text(_OLD_SCHEMA))
        await conn.execute(
            text(
                "INSERT INTO ai_usage (ts, provider, model, status, input_tokens, "
                "output_tokens, latency_ms, success) VALUES "
                "('2026-01-01T00:00:00+00:00', 'openai', 'gpt-4', 'ok', 10, 20, 150, 1)"
            )
        )


def _req(run_id: str | None = None) -> LLMRequest:
    return LLMRequest(
        messages=[LLMMessage(role="user", content="look at /api/users")], run_id=run_id
    )


def _provider(name: str, outcomes: list) -> RecordingProvider:
    provider = RecordingProvider(outcomes=outcomes)
    provider.name = name
    return provider


class TestRunIdColumnMigration:
    @pytest.mark.asyncio
    async def test_old_table_gains_the_run_id_column_and_keeps_its_rows(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'legacy.db'}")
        await _seed_old_table(engine)

        await UsageLedger(engine)._ensure_table()

        async with engine.connect() as conn:
            columns = [
                row[1]
                for row in (await conn.execute(text("PRAGMA table_info(ai_usage)"))).fetchall()
            ]
            legacy = (
                await conn.execute(
                    text(
                        "SELECT provider, status, agent, cost_usd, run_id "
                        "FROM ai_usage WHERE id = 1"
                    )
                )
            ).one()
        assert tuple(columns) == (
            "id",
            "ts",
            "provider",
            "model",
            "status",
            "input_tokens",
            "output_tokens",
            "latency_ms",
            "error",
            "request_summary",
            "workflow",
            "operation",
            "fallback_from",
            "fallback_to",
            "circuit_state",
            "schema_retry",
            "success",
            "agent",
            "cost_usd",
            "run_id",
        )
        assert tuple(legacy) == ("openai", "ok", None, None, None)
        await engine.dispose()


class TestRunIdReachesEveryLedgerRow:
    @staticmethod
    async def _rows(engine, columns: str) -> list[tuple]:
        async with engine.connect() as conn:
            result = await conn.execute(text(f"SELECT {columns} FROM ai_usage ORDER BY id"))
            return [tuple(row) for row in result.fetchall()]

    @pytest.mark.asyncio
    async def test_on_the_failed_attempt_and_on_the_fallback_that_answers(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'usage.db'}")
        client = UnifiedLLMClient(
            providers={
                "p1": _provider("p1", [LLMUnavailable("p1", "down")]),
                "p2": _provider("p2", ["ok"]),
            },
            chain=["p1", "p2"],
            ledger=UsageLedger(engine),
        )

        await client.generate(
            _req("r-1"), workflow="pwnagent", operation="specialist_step", agent="api-audit"
        )

        assert await self._rows(engine, "provider, status, agent, run_id") == [
            ("p1", "error", "api-audit", "r-1"),
            ("p2", "ok", "api-audit", "r-1"),
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_on_a_rate_limited_attempt_and_the_retry_that_answers(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'usage.db'}")
        client = UnifiedLLMClient(
            providers={
                "p1": _provider(
                    "p1", [LLMRateLimited("p1", "429", retry_after_s=0.01), "ok"]
                )
            },
            chain=["p1"],
            ledger=UsageLedger(engine),
        )

        await client.generate(
            _req("r-2"), workflow="pwnagent", operation="orchestrator_turn", agent="orchestrator"
        )

        assert await self._rows(engine, "provider, status, agent, run_id") == [
            ("p1", "rate_limit", "orchestrator", "r-2"),
            ("p1", "ok", "orchestrator", "r-2"),
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_a_request_without_run_id_stores_null(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'usage.db'}")
        client = UnifiedLLMClient(
            providers={"p1": _provider("p1", ["ok"])}, chain=["p1"], ledger=UsageLedger(engine)
        )

        await client.generate(_req(), workflow="report", operation="analyze")

        assert await self._rows(engine, "provider, status, run_id") == [("p1", "ok", None)]
        await engine.dispose()


class TestRunIdIsNotSentToTheProvider:
    """``LLMRequest.run_id`` is for the ledger only: proved on the request body."""

    @pytest.mark.asyncio
    async def test_openai_body_has_no_run_id(self):
        seen = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen["payload"] = json.loads(request.content)
            return httpx.Response(
                200,
                json={
                    "model": "gpt-4o-mini",
                    "choices": [{"message": {"content": "hi"}}],
                    "usage": {"prompt_tokens": 1, "completion_tokens": 2},
                },
            )

        provider = OpenAIProvider(api_key="k", base_url="https://api.example.test/v1")
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            await provider.generate(_req("r-wire"), http)
        assert "run_id" not in seen["payload"]

    @pytest.mark.asyncio
    async def test_anthropic_body_has_no_run_id(self):
        seen = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen["payload"] = json.loads(request.content)
            return httpx.Response(
                200,
                json={
                    "model": "claude-x",
                    "content": [{"type": "text", "text": "hi"}],
                    "usage": {"input_tokens": 1, "output_tokens": 2},
                },
            )

        provider = AnthropicProvider(api_key="k", base_url="https://api.example.test")
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            await provider.generate(_req("r-wire"), http)
        assert "run_id" not in seen["payload"]

    @pytest.mark.asyncio
    async def test_ollama_body_has_no_run_id(self):
        seen = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen["payload"] = json.loads(request.content)
            return httpx.Response(
                200,
                json={
                    "model": "llama3.2",
                    "message": {"role": "assistant", "content": "hola"},
                    "prompt_eval_count": 1,
                    "eval_count": 2,
                },
            )

        provider = OllamaProvider(timeout_s=5)
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            await provider.generate(_req("r-wire"), http)
        assert "run_id" not in seen["payload"]


class TestRowsForRun:
    @staticmethod
    async def _ok(ledger: UsageLedger, *, agent: str, run_id: str, cost: float | None) -> None:
        await ledger.record_ok(
            LLMResponse(text="ok", provider="p", model="m", cost_usd=cost),
            agent=agent,
            run_id=run_id,
        )

    @pytest.mark.asyncio
    async def test_reads_only_this_runs_rows(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'usage.db'}")
        ledger = UsageLedger(engine)
        await self._ok(ledger, agent="api-audit", run_id="r-1", cost=0.5)
        await self._ok(ledger, agent="api-audit", run_id="r-2", cost=9.5)
        await self._ok(ledger, agent="web-vulns", run_id="r-1", cost=0.25)

        assert await ledger.rows_for_run("r-1") == [
            {"agent": "api-audit", "cost_usd": 0.5},
            {"agent": "web-vulns", "cost_usd": 0.25},
        ]
        assert await ledger.rows_for_run("r-2") == [{"agent": "api-audit", "cost_usd": 9.5}]
        assert await ledger.rows_for_run("nope") == []
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_counts_the_same_calls_the_turn_counts(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'usage.db'}")
        ledger = UsageLedger(engine)
        # an answered call with a price, and one that answered without a price
        await self._ok(ledger, agent="api-audit", run_id="r-1", cost=0.5)
        await self._ok(ledger, agent="api-audit", run_id="r-1", cost=0.75)
        # answered, no price reported: an unknown call
        await ledger.record_error("p", "timeout", "timed out", agent="api-audit", run_id="r-1")
        # never answered: error and rate_limit do not count at all
        await ledger.record_error("p", "error", "HTTP 503", agent="api-audit", run_id="r-1")
        await ledger.record_error("p", "rate_limit", "429", agent="api-audit", run_id="r-1")
        # no agent: cannot be attributed to a role
        await self._ok(ledger, agent="", run_id="r-1", cost=5.0)

        assert await ledger.rows_for_run("r-1") == [
            {"agent": "api-audit", "cost_usd": 0.5},
            {"agent": "api-audit", "cost_usd": 0.75},
            {"agent": "api-audit", "cost_usd": None},
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_legacy_rows_without_run_id_are_never_returned(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'legacy.db'}")
        await _seed_old_table(engine)
        ledger = UsageLedger(engine)

        assert await ledger.rows_for_run("r-1") == []
        await engine.dispose()
