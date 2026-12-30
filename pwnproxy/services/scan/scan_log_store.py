import logging
from datetime import datetime
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.shared.config_dir import config_dir
from pwnproxy.shared.scan.models import Base, ScanLog

logger = logging.getLogger(__name__)

# Same directory rule as every other pwnproxy state file: PWNPROXY_CONFIG_DIR
# wins (the test suite points it at a temporary directory), ~/.pwnproxy by
# default — see pwnproxy/shared/config_dir.py. Resolved per instantiation (not
# at import time) so the override is honoured no matter who imported first.


def _default_db_path() -> str:
    """Return the default ``scanner_results.db`` path for this environment."""
    return str(config_dir() / "scanner_results.db")

#: Columns added after the first release of ``scan_log``. ``create_table``
#: checks them with PRAGMA and ALTERs only what is missing, so databases
#: created before the change survive schema evolution (SQLite's CREATE TABLE
#: IF NOT EXISTS never alters an existing table).
_SCAN_LOG_ADDED_COLUMNS: tuple[tuple[str, str], ...] = (
    ("truncated", "INTEGER NOT NULL DEFAULT 0"),
    ("truncated_points", "TEXT"),
    ("requests_sent", "INTEGER NOT NULL DEFAULT 0"),
    ("requests_failed", "INTEGER NOT NULL DEFAULT 0"),
    ("skip_reason", "TEXT"),
    ("error", "TEXT"),
)


class ScanLogStore:
    def __init__(self, db_path: str | None = None):
        path = Path(db_path) if db_path else Path(_default_db_path())
        path.parent.mkdir(parents=True, exist_ok=True)
        db_url = f"sqlite+aiosqlite:///{path.absolute()}"
        self.engine = create_async_engine(db_url, echo=False)
        self.session_factory = sessionmaker(
            self.engine, class_=AsyncSession, expire_on_commit=False
        )

    async def create_table(self) -> None:
        """Create ``scan_log`` if missing and add any column a pre-existing
        table lacks (guarded ALTER; see :data:`_SCAN_LOG_ADDED_COLUMNS`)."""
        async with self.engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
            await conn.run_sync(self._ensure_scan_log_columns)

    @staticmethod
    def _ensure_scan_log_columns(conn) -> None:
        """ALTER in the columns a pre-existing ``scan_log`` table lacks.

        Checks ``PRAGMA table_info(scan_log)`` first: fresh tables (just
        created with every column) and tables that already have the columns
        are left untouched. An ALTER appends the column at the end of the
        table, which matches the ORM declaration order.
        """
        rows = conn.exec_driver_sql("PRAGMA table_info(scan_log)").fetchall()
        if not rows:
            # No table yet: create_all above just made it (or the metadata
            # call below will); nothing to alter.
            return
        existing = {row[1] for row in rows}
        for name, ddl in _SCAN_LOG_ADDED_COLUMNS:
            if name not in existing:
                conn.exec_driver_sql(f"ALTER TABLE scan_log ADD COLUMN {name} {ddl}")
                logger.info("scan_log: added column %s (pre-existing database)", name)

    async def insert_scan_log(
        self,
        flow_id: str,
        url: str,
        method: str,
        scanner_name: str,
        status: str,
        duration_ms: float | None = None,
        finding_count: int = 0,
        truncated: int = 0,
        truncated_points: str | None = None,
        requests_sent: int = 0,
        requests_failed: int = 0,
        skip_reason: str | None = None,
        error: str | None = None,
    ) -> None:
        """Insert one scan-log row.

        Args:
            truncated: How many injection points this scanner run had its
                budget cut (``ScanCoverage["points_truncated"]``).
            truncated_points: JSON list of ``PointCoverage`` dicts (words:
                ``{"name", "location", "truncated"}``) for the cut points, or
                ``None`` when nothing was truncated.
            requests_sent: HTTP requests the scanner sent
                (``ScanCoverage["requests_sent"]``).
            requests_failed: Requests of this run that got no response
                (``ScanCoverage["requests_failed"]``).
            skip_reason: Why the scanner did not run
                (``ScanCoverage["skip_reason"]``), else ``None``.
            error: Sanitized failure text (``ScanCoverage["error"]``), else
                ``None``.
        """
        now = datetime.utcnow()
        entry = ScanLog(
            flow_id=flow_id,
            url=url,
            method=method,
            scanner_name=scanner_name,
            status=status,
            duration_ms=duration_ms,
            finding_count=finding_count,
            started_at=now,
            completed_at=now,
            truncated=truncated,
            truncated_points=truncated_points,
            requests_sent=requests_sent,
            requests_failed=requests_failed,
            skip_reason=skip_reason,
            error=error,
        )
        async with self.session_factory() as session:
            session.add(entry)
            await session.commit()

    async def query_logs_grouped_by_url(
        self, limit: int = 5000
    ) -> list[dict]:
        sql = text("""
            SELECT
                url,
                method,
                GROUP_CONCAT(DISTINCT scanner_name) AS scanners,
                SUM(finding_count) AS total_findings,
                MAX(completed_at) AS last_scanned,
                AVG(duration_ms) AS avg_duration_ms
            FROM scan_log
            GROUP BY url
            ORDER BY last_scanned DESC
            LIMIT :limit
        """)
        async with self.session_factory() as session:
            result = await session.execute(sql, {"limit": limit})
            rows = []
            for row in result:
                rows.append({
                    "url": row.url,
                    "method": row.method,
                    "scanners": row.scanners,
                    "total_findings": row.total_findings or 0,
                    "last_scanned": str(row.last_scanned) if row.last_scanned else "",
                    "avg_duration_ms": round(row.avg_duration_ms, 1) if row.avg_duration_ms else 0,
                })
            return rows

    async def query_findings_for_url(
        self, url: str, limit: int = 100
    ) -> list[dict]:
        sql = text("""
            SELECT flow_id, scanner_name, status, finding_count, duration_ms, completed_at
            FROM scan_log
            WHERE url = :url
            ORDER BY completed_at DESC
            LIMIT :limit
        """)
        async with self.session_factory() as session:
            result = await session.execute(sql, {"url": url, "limit": limit})
            rows = []
            for row in result:
                rows.append({
                    "flow_id": row.flow_id,
                    "scanner_name": row.scanner_name,
                    "status": row.status,
                    "finding_count": row.finding_count,
                    "duration_ms": round(row.duration_ms, 1) if row.duration_ms else 0,
                    "completed_at": str(row.completed_at) if row.completed_at else "",
                })
            return rows

    async def dispose(self) -> None:
        await self.engine.dispose()
