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
            for column, ddl in (("agent", "TEXT"), ("cost_usd", "REAL")):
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
        )
        async with factory() as session:
            session.add(row)
            await session.commit()

        # Structured log line for aggregation
        logger.warning(
            "LLM call fail provider=%s status=%s workflow=%s fallback_from=%s error=%s",
            provider, status, workflow, fallback_from, message[:100],
        )
