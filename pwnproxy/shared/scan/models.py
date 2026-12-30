from datetime import datetime

from sqlalchemy import func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class ScanLog(Base):
    __tablename__ = "scan_log"

    id: Mapped[int] = mapped_column(primary_key=True)
    flow_id: Mapped[str]
    url: Mapped[str]
    method: Mapped[str]
    scanner_name: Mapped[str]
    status: Mapped[str]  # "completed" / "error"
    duration_ms: Mapped[float] = mapped_column(nullable=True)
    finding_count: Mapped[int] = mapped_column(default=0)
    started_at: Mapped[datetime] = mapped_column(default=func.now())
    completed_at: Mapped[datetime] = mapped_column(default=func.now())
    # Truncation reporting (openspec/changes/scan-coverage-channel): how many
    # injection points the budget cut for this scanner run, and which ones in
    # words (JSON list of {"name", "location", "truncated"} PointCoverage
    # dicts, or None when nothing was truncated). Pre-existing databases get
    # these columns through the guarded ALTER in ScanLogStore.create_table.
    truncated: Mapped[int] = mapped_column(default=0)
    truncated_points: Mapped[str | None] = mapped_column(nullable=True, default=None)
    # Glass-box reporting (openspec/changes/glass-box-hunt-mode): how many
    # HTTP requests the scanner sent, how many of them got no response, and
    # why it did not run (``skipped``) or what broke it (``failed``).
    # Pre-existing databases get these columns through the guarded ALTER in
    # ScanLogStore.create_table.
    requests_sent: Mapped[int] = mapped_column(default=0)
    requests_failed: Mapped[int] = mapped_column(default=0)
    skip_reason: Mapped[str | None] = mapped_column(nullable=True, default=None)
    error: Mapped[str | None] = mapped_column(nullable=True, default=None)
