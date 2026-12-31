"""Append-only usage ledger (ai_usage table) for cost/latency observability."""
import asyncio
import logging
from datetime import UTC, datetime

from sqlalchemy import Boolean, Column, Float, Integer, String, Text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from pwnproxy.ai.llm.models import LLMResponse
from pwnproxy.shared.config_dir import config_dir

logger = logging.getLogger(__name__)


class UsageBase(DeclarativeBase):
    pass


class UsageRecordORM(UsageBase):
    __tablename__ = "ai_usage"

    id = Column(Integer, primary_key=True, autoincrement=True)
    ts = Column(String(40), default=lambda: datetime.now(UTC).isoformat())
    provider = Column(String(30), nullable=False)
    model = Column(String(100), default="")
    status = Column(String(10), nullable=False)  # ok | error | timeout
    input_tokens = Column(Integer, default=0)
    output_tokens = Column(Integer, default=0)
    latency_ms = Column(Integer, default=0)
    error = Column(Text, nullable=True)
    request_summary = Column(Text, nullable=True)
    # Extended telemetry fields (hardening-v1 P1.3)
    workflow = Column(String(30), nullable=True)    # triage, report, scan, etc.
    operation = Column(String(30), nullable=True)   # generate, structured, etc.
    fallback_from = Column(String(30), nullable=True)  # provider that failed
    fallback_to = Column(String(30), nullable=True)    # provider tried after fallback
    circuit_state = Column(String(15), nullable=True)  # open, closed, half-open
    schema_retry = Column(Integer, default=0)
    success = Column(Boolean, default=True)
    # Role key (pwnagent's agent catalog, design.md D11) that spent this call,
    # e.g. "orchestrator" or "pwnproxy". Nullable — appended LAST so existing
    # positional-index reads of this table (e.g. tests/ai/test_llm_telemetry.py)
    # keep working unchanged against every column that came before it.
    agent = Column(String(50), nullable=True)
    # USD spent on this call (``LLMResponse.cost_usd``). Nullable and appended
    # LAST, after ``agent``, for the same positional-read reason: ``NULL``
    # means "cost unknown", never "free" — a call with no usable price must
    # not read back as a 0.0 spend.
    cost_usd = Column(Float, nullable=True)
    # Hunt run that spent this call (``LLMRequest.run_id``, design D17).
    # Nullable and appended LAST, after ``cost_usd``, for the same positional
    # read reason: rows written before the column existed stay NULL, and the
    # per-role metrics of a run read ONLY rows carrying its id.
    run_id = Column(String(64), nullable=True)


def default_ledger_engine() -> AsyncEngine:
    db_path = config_dir() / "ai_usage.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    return create_async_engine(f"sqlite+aiosqlite:///{db_path.absolute().as_posix()}", echo=False)


class UsageLedger:
    """Records one row per LLM call attempt (ok or error), append-only."""

    def __init__(self, engine: AsyncEngine):
        self._engine = engine
        self._ready = False
        self._lock = asyncio.Lock()

    async def _ensure_table(self) -> None:
        if self._ready:
            return
        async with self._lock:
            if not self._ready:
                async with self._engine.begin() as conn:
                    await conn.run_sync(UsageBase.metadata.create_all)
                await self._additive_migration()
                self._ready = True

    async def _additive_migration(self) -> None:
        """Add columns missing from a pre-existing ``ai_usage`` table.

        ``create_all`` above only creates the table when it does not exist at
        all; an older ``ai_usage.db`` that predates a new column (``agent``,
        ``cost_usd``) needs an explicit ``ALTER TABLE`` instead. Pattern shared with
        ``pwnproxy/services/crawler/storage.py`` and
        ``pwnproxy/services/cartographer/storage.py``: read the live column
        names via ``pragma_table_info``, and add only what is missing. A
        brand-new table (``create_all`` just made it) has every column
        already, so ``existing`` is empty and nothing runs.
        """
        from sqlalchemy import text

        async with self._engine.begin() as conn:
            result = await conn.execute(text("SELECT name FROM pragma_table_info('ai_usage')"))
            existing = {row[0] for row in result.fetchall()}
            if not existing:
                return
            for column, ddl in (("agent", "TEXT"), ("cost_usd", "REAL"), ("run_id", "TEXT")):
                if column not in existing:
                    await conn.execute(text(f"ALTER TABLE ai_usage ADD COLUMN {column} {ddl}"))
                    logger.info("Migrated ai_usage table: added %s column", column)

    async def record_ok(
        self,
        resp: LLMResponse,
        request_summary: str = "",
        workflow: str = "",
        operation: str = "",
        fallback_from: str = "",
        circuit_state: str = "",
        schema_retry: int = 0,
        agent: str = "",
        run_id: str = "",
    ) -> None:
        await self._ensure_table()
        from sqlalchemy.ext.asyncio import AsyncSession
        from sqlalchemy.orm import sessionmaker
        factory = sessionmaker(self._engine, class_=AsyncSession, expire_on_commit=False)
        row = UsageRecordORM(
            provider=resp.provider,
            model=resp.model,
            status="ok",
            input_tokens=resp.input_tokens,
            output_tokens=resp.output_tokens,
            latency_ms=resp.latency_ms,
            request_summary=request_summary[:200],
            workflow=workflow or None,
            operation=operation or None,
            fallback_from=fallback_from or None,
            fallback_to=resp.provider if fallback_from else None,
            circuit_state=circuit_state or None,
            schema_retry=schema_retry,
            success=True,
            agent=agent or None,
            cost_usd=resp.cost_usd,
            run_id=run_id or None,
        )
        async with factory() as session:
            session.add(row)
            await session.commit()

        # Structured log line for aggregation
        logger.info(
            "LLM call ok provider=%s model=%s latency_ms=%d tokens=%d/%d workflow=%s",
            resp.provider, resp.model, resp.latency_ms,
            resp.input_tokens, resp.output_tokens, workflow,
        )

    async def record_error(
        self,
        provider: str,
        status: str,
        message: str,
        request_summary: str = "",
        workflow: str = "",
        operation: str = "",
        fallback_from: str = "",
        fallback_to: str = "",
        circuit_state: str = "",
        schema_retry: int = 0,
        agent: str = "",
        cost_usd: float | None = None,
        run_id: str = "",
    ) -> None:
        await self._ensure_table()
        from sqlalchemy.ext.asyncio import AsyncSession
        from sqlalchemy.orm import sessionmaker
        factory = sessionmaker(self._engine, class_=AsyncSession, expire_on_commit=False)
        row = UsageRecordORM(
            provider=provider,
            model="",
            status=status,
            error=message[:500],
            request_summary=request_summary[:200],
            workflow=workflow or None,
            operation=operation or None,
            fallback_from=fallback_from or None,
            fallback_to=fallback_to or None,
            circuit_state=circuit_state or None,
            schema_retry=schema_retry,
            success=False,
            agent=agent or None,
            cost_usd=cost_usd,
            run_id=run_id or None,
        )
        async with factory() as session:
            session.add(row)
            await session.commit()

        # Structured log line for aggregation
        logger.warning(
            "LLM call fail provider=%s status=%s workflow=%s fallback_from=%s error=%s",
            provider, status, workflow, fallback_from, message[:100],
        )

    async def rows_for_run(self, run_id: str) -> list[dict[str, object]]:
        """The calls ONE hunt run made, per role: ``[{"agent", "cost_usd"}]``.

        Read-only. Only the rows a per-role cost can be built from are
        returned, with the SAME rule ``hunt_turns.cost_unknown_calls`` uses
        (see ``_RunContext.note`` in the loop and ``_CostAccumulator`` in
        the turn): a call that ANSWERED was priced (``cost_usd`` float) or
        not (``cost_usd`` NULL = unknown, counted as an unknown call); a
        call that never answered -- ``error`` or ``rate_limit`` -- charged
        nothing that the turn counts and is left out here too, so the two
        numbers stay coherent. A ``timeout`` row IS counted as unknown,
        exactly like ``MeteredLLM`` counts an ``LLMTimeout``.

        A row with no ``agent`` (a caller that did not label its role) is
        left out: it cannot be attributed to any role.

        Args:
            run_id: The hunt run to read (the ledger column is nullable, so
                rows written before it existed are never returned).

        Returns:
            One mapping per counted call, in insertion order. Empty when
            the run spent nothing or the ledger has no such rows.
        """
        await self._ensure_table()
        from sqlalchemy import select
        from sqlalchemy.ext.asyncio import async_sessionmaker

        factory = async_sessionmaker(self._engine, expire_on_commit=False)
        async with factory() as session:
            result = await session.execute(
                select(
                    UsageRecordORM.agent, UsageRecordORM.cost_usd, UsageRecordORM.status
                ).where(UsageRecordORM.run_id == run_id)
            )
            rows = result.all()
        counted: list[dict[str, object]] = []
        for agent, cost_usd, status in rows:
            if not agent:
                continue
            if status == "timeout":
                counted.append({"agent": agent, "cost_usd": None})
            elif status == "ok":
                counted.append({"agent": agent, "cost_usd": cost_usd})
        return counted
