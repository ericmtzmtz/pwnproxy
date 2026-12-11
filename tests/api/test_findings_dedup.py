"""Producers honour the one-row-per-finding contract (``findings-dedup``).

Three writers persist findings; each must publish ``finding.stored`` only for
``created``/``upgraded`` outcomes — never for a plain merge — and an upgrade
must reuse the row id tagged ``updated: true`` so clients replace instead of
append:

1. ``POST /api/v1/findings`` — 201 when new, 200 + ``"duplicate": true`` when
   merged or upgraded; a merged repeat publishes nothing.
2. The plugin loader's storage consumer — three repeats of the same finding
   emit one event; a later stronger occurrence emits a second with the same id.
3. The ``/scan`` task route — repeated findings from one scan collapse into
   one stored row.

Every rule keeps its negative: the merge case asserts *no* event arrives, and
the unchanged-shape case (first sighting) still answers 201 exactly as before.
All of these fail against the pre-dedup producers (repeats created rows, and
two identical POSTs answered 201/201).
"""

import asyncio
import contextlib
import sqlite3
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.plugins.core.base import PluginMetadata, PwnPlugin
from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.shared.bus.topics import FINDING_STORED
from pwnproxy.shared.findings.storage import FindingORM, FindingStorage
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.finding import Finding

T0 = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)

#: A full, valid body; duplicates flip payload/evidence/strength only.
VALID_BODY = {
    "scanner": "sqli",
    "url": "https://target.local/item?id=1",
    "method": "GET",
    "param_name": "id",
    "param_location": "query",
    "technique": "error-based",
    "severity": "high",
    "confidence": "confirmed",
    "payload": "' OR 1=1-- -",
    "evidence": "SQL syntax error in the response body",
}


def _finding(**overrides) -> Finding:
    base = dict(
        scanner="dedup-e2e",
        url="http://target.local/item?id=1",
        method="GET",
        param_name="id",
        param_location="query",
        technique="error-based",
        severity="high",
        confidence="confirmed",
        payload="' OR 1=1-- -",
        evidence="SQL syntax error in the response body",
        timestamp=T0,
    )
    return Finding(**{**base, **overrides})


# ---------------------------------------------------------------------------
# 1. POST /api/v1/findings
# ---------------------------------------------------------------------------

@pytest.fixture
def api(monkeypatch, api_client):
    """The real app with a mock session manager on a temp findings database."""
    from pwnproxy.transport.rest.app import app

    hook_bus = HookBus()
    saved: list[dict] = []

    async def _on_saved(row: dict) -> None:
        saved.append(row)

    monkeypatch.setattr(FindingStorage, "on_saved", staticmethod(_on_saved))

    tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
    scanner_engine = create_async_engine(f"sqlite+aiosqlite:///{Path(tmp.name) / 'scanner_results.db'}")
    asyncio.run(FindingStorage(scanner_engine).create_table())

    loader = MagicMock()
    loader.catalog.return_value = [SimpleNamespace(name="sqli")]

    session_mgr = MagicMock()
    session_mgr.active_name = "session-7"
    session_mgr.get_scanner_engine.return_value = scanner_engine

    app.state.hook_bus = hook_bus
    app.state.plugin_loader = loader
    app.state.session_manager = session_mgr

    with api_client(app) as client:
        yield SimpleNamespace(
            client=client, engine=scanner_engine, bus=hook_bus, saved=saved, tmp=tmp,
        )

    asyncio.run(scanner_engine.dispose())
    tmp.cleanup()
    for attribute in ("hook_bus", "plugin_loader", "session_manager"):
        delattr(app.state, attribute)


async def _read_rows(engine) -> list[dict]:
    from sqlalchemy.ext.asyncio import AsyncSession
    from sqlalchemy.orm import sessionmaker

    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        result = await session.execute(select(FindingORM).order_by(FindingORM.id))
        return [
            {c.name: getattr(row, c.name) for c in FindingORM.__table__.columns}
            for row in result.scalars().all()
        ]


def _rows(engine) -> list[dict]:
    """Read rows outside a running loop (TestClient-based tests)."""
    return asyncio.run(_read_rows(engine))


def _drain(client, queue, timeout: float = 0.4) -> list[dict]:
    """Collect queued bus messages, stopping at the first silence."""
    messages: list[dict] = []
    while True:
        async def _get():
            return await asyncio.wait_for(queue.get(), timeout=timeout)

        try:
            messages.append(client.portal.call(_get))
        except TimeoutError:
            return messages


def test_an_equal_repeat_is_200_duplicate_and_publishes_nothing(api):
    env = api
    stored = env.client.portal.call(lambda: env.bus.register(FINDING_STORED))
    raw = env.client.portal.call(lambda: env.bus.register("finding"))

    first = env.client.post("/api/v1/findings", json=VALID_BODY)
    assert _drain(env.client, stored) and _drain(env.client, raw)  # the creation announced

    second = env.client.post("/api/v1/findings", json=VALID_BODY)
    body = second.json()

    assert (first.status_code, second.status_code) == (201, 200)
    assert (body["duplicate"], body["outcome"], body["id"], body["occurrences"]) == (
        True, "merged", first.json()["id"], 2,
    )
    rows = _rows(env.engine)
    assert [(r["id"], r["occurrences"]) for r in rows] == [(first.json()["id"], 2)]
    # Negative: a plain merge is silent on both channels.
    assert (_drain(env.client, stored), _drain(env.client, raw)) == ([], [])


def test_a_stronger_repeat_is_200_duplicate_with_updated_event(api):
    env = api
    stored = env.client.portal.call(lambda: env.bus.register(FINDING_STORED))

    weak = {**VALID_BODY, "severity": "low", "confidence": "tentative", "evidence": "maybe"}
    strong = {**VALID_BODY, "severity": "critical", "confidence": "confirmed", "evidence": "proven"}

    assert env.client.post("/api/v1/findings", json=weak).status_code == 201
    assert _drain(env.client, stored)  # creation announced
    second = env.client.post("/api/v1/findings", json=strong)
    events = _drain(env.client, stored)

    assert second.status_code == 200
    assert (second.json()["duplicate"], second.json()["outcome"]) == (True, "upgraded")
    assert [(event["id"], event.get("updated"), event["confidence"], event["evidence"]) for event in events] == [
        (1, True, "confirmed", "proven"),
    ]
    row = _rows(env.engine)[0]
    assert (row["confidence"], row["severity"], row["evidence"], row["occurrences"]) == (
        "confirmed", "critical", "proven", 2,
    )


def test_the_first_sighting_keeps_the_historical_201_shape(api):
    env = api
    response = env.client.post("/api/v1/findings", json=VALID_BODY)
    assert (response.status_code, response.json()) == (
        201, {"id": 1, "scanner": "sqli", "session_id": "session-7"},
    )


# ---------------------------------------------------------------------------
# 2. The plugin loader's storage consumer
# ---------------------------------------------------------------------------

class _AlwaysSamePlugin(PwnPlugin):
    """Yields the very same finding on every flow — the noise this change kills."""

    def __init__(self) -> None:
        super().__init__(PluginMetadata(
            name="dedup-yield", version="1.0.0", consumes=["flow"], produces=["finding"],
        ))

    async def on_flow(self, flow: Flow):
        yield _finding()


class _EscalatingPlugin(PwnPlugin):
    """Weak first, strong afterwards: the upgrade path through the loader."""

    def __init__(self) -> None:
        super().__init__(PluginMetadata(
            name="dedup-escalate", version="1.0.0", consumes=["flow"], produces=["finding"],
        ))
        self.calls = 0

    async def on_flow(self, flow: Flow):
        self.calls += 1
        if self.calls == 1:
            yield _finding(severity="low", confidence="tentative", evidence="maybe")
        else:
            yield _finding(severity="critical", confidence="confirmed", evidence="proven")


def _flow(n: int) -> Flow:
    return Flow(id=f"flow-{n}", method="GET", url="http://target.local/item?id=1", request_headers={})


@pytest_asyncio.fixture
async def loader_env(tmp_path, monkeypatch):
    """A real loader on a real bus/storage, driven without the HTTP app."""
    from pwnproxy.plugins.core import loader as loader_module

    hook_bus = HookBus()
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'scanner_results.db'}")
    await FindingStorage(engine).create_table()
    session_manager = SimpleNamespace(active_name="demo", get_scanner_engine=lambda: engine)
    loader = PluginLoader(hook_bus)
    loader._session_manager = session_manager
    monkeypatch.setattr(loader_module, "discover_plugins", lambda path=None: [])

    stored_queue = hook_bus.register(FINDING_STORED)
    env = SimpleNamespace(bus=hook_bus, engine=engine, loader=loader, stored=stored_queue)
    try:
        yield env
    finally:
        with contextlib.suppress(Exception):
            await loader.shutdown()
        await engine.dispose()


async def _drain_async(queue, timeout: float = 0.4) -> list[dict]:
    """Collect queued bus messages, stopping at the first silence."""
    messages: list[dict] = []
    while True:
        try:
            messages.append(await asyncio.wait_for(queue.get(), timeout=timeout))
        except TimeoutError:
            return messages


@pytest.mark.asyncio
async def test_three_repeats_emit_one_event_and_one_row(loader_env):
    env = loader_env
    await env.loader.load(_AlwaysSamePlugin())
    await env.loader.start()

    for n in range(1, 4):
        env.bus.publish("flow", _flow(n))
    await asyncio.sleep(0.6)

    events = await _drain_async(env.stored)
    rows = await _read_rows(env.engine)
    assert len(events) == 1, f"repeats must not re-announce: {events}"
    assert (events[0]["id"], events[0]["occurrences"]) == (1, 1)  # announcement of the creation
    assert [(r["id"], r["occurrences"]) for r in rows] == [(1, 3)]


@pytest.mark.asyncio
async def test_a_later_stronger_occurrence_reannounces_with_updated(loader_env):
    env = loader_env
    await env.loader.load(_EscalatingPlugin())
    await env.loader.start()

    env.bus.publish("flow", _flow(1))
    await asyncio.sleep(0.4)
    env.bus.publish("flow", _flow(2))
    await asyncio.sleep(0.6)

    events = await _drain_async(env.stored)
    rows = await _read_rows(env.engine)
    assert [(e["id"], e.get("updated"), e["confidence"], e["evidence"]) for e in events] == [
        (1, None, "tentative", "maybe"),
        (1, True, "confirmed", "proven"),
    ]
    assert [(r["occurrences"], r["confidence"]) for r in rows] == [(2, "confirmed")]


# ---------------------------------------------------------------------------
# 3. The /scan task route
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_scan_task_persistence_dedupes_repeats(tmp_path):
    import importlib

    from starlette.requests import Request as StarletteRequest
    plugins_rest = importlib.import_module('pwnproxy.transport.rest.plugins')
    from pwnproxy.services.session.store import TaskStore
    from pwnproxy.shared.task_model import create_task_engine, init_task_db

    task_engine = create_task_engine(str(tmp_path / "tasks.db"))
    await init_task_db(task_engine)
    store = TaskStore(task_engine)
    await store.init()

    findings_engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'findings.db'}")
    await FindingStorage(findings_engine).create_table()

    mgr = SimpleNamespace(
        active_name="default", task_store=store,
        get_scanner_engine=lambda: findings_engine,
    )
    app = SimpleNamespace(state=SimpleNamespace(
        session_manager=mgr, task_store=store, hook_bus=None, plugin_loader=None,
    ))
    request = StarletteRequest({"type": "http", "app": app})

    weak = _finding(scanner="sqli", severity="medium", confidence="inferred", evidence="diff")
    twin = _finding(scanner="sqli", severity="medium", confidence="inferred", evidence="diff again",
                    payload="UNION SELECT 2")
    with patch("pwnproxy.services.scan.runner.scan_target", new=AsyncMock(return_value=[weak, twin])), \
         patch("pwnproxy.plugins.core.catalog.build_scan_loader", new=AsyncMock(return_value=SimpleNamespace())):
        resp = await plugins_rest.launch_scan(request=request, url="http://target.local/item?id=1", scanners="sqli")
        deadline = asyncio.get_running_loop().time() + 5
        while asyncio.get_running_loop().time() < deadline:
            task = await store.get(resp["task_id"])
            if task and task["status"] in ("completed", "failed"):
                break
            await asyncio.sleep(0.02)

    assert task["status"] == "completed", task.get("error")
    rows = await _read_rows(findings_engine)
    assert [(r["scanner"], r["occurrences"], r["evidence"]) for r in rows] == [("sqli", 2, "diff")]
    # The task result itself is untouched: it reports what the scan produced.
    assert task["result"]["count"] == 2

    await task_engine.dispose()
    await findings_engine.dispose()


# ---------------------------------------------------------------------------
# 4. Session switching: the repoint path migrates legacy databases
# ---------------------------------------------------------------------------

#: Schema exactly as ``create_table`` left it *before* the dedup columns
#: (kept identical to ``tests/shared/test_finding_storage_dedup.py``).
LEGACY_FINDINGS_DDL = """
CREATE TABLE findings (
    id INTEGER NOT NULL,
    scanner VARCHAR(50) NOT NULL,
    url TEXT NOT NULL,
    method VARCHAR(10),
    param_name VARCHAR(255),
    param_location VARCHAR(50),
    technique VARCHAR(100),
    severity VARCHAR(20),
    confidence VARCHAR(20),
    payload TEXT,
    evidence TEXT,
    timestamp DATETIME,
    extra JSON,
    request_data JSON,
    triage_score FLOAT,
    triage_verdict VARCHAR(20),
    triage_method VARCHAR(10),
    triage_reason VARCHAR(255),
    PRIMARY KEY (id)
);
CREATE TABLE triage_history (
    id INTEGER NOT NULL,
    finding_id INTEGER NOT NULL,
    verdict VARCHAR(20) NOT NULL,
    method VARCHAR(10) NOT NULL,
    score FLOAT,
    reason VARCHAR(255),
    timestamp DATETIME,
    PRIMARY KEY (id)
);
"""

_INSERT_LEGACY_ROW = (
    "INSERT INTO findings (id, scanner, url, method, param_name, param_location,"
    " technique, severity, confidence, payload, evidence, timestamp, extra,"
    " request_data, triage_score, triage_verdict, triage_method, triage_reason)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)


def _seed_legacy_scanner_db(db_path: Path) -> None:
    """Pre-dedup database: one duplicate pair (weak id=1 + strong id=2) and a lone xss."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.executescript(LEGACY_FINDINGS_DDL)
    common = ("sqli", "http://target.local/item?id=1", "GET", "id", "query", "error-based")
    conn.execute(
        _INSERT_LEGACY_ROW,
        (1, *common, "medium", "tentative", "probe-1", "slow error", "2026-01-01 00:00:00",
         "{}", None, None, None, None, None),
    )
    conn.execute(
        _INSERT_LEGACY_ROW,
        (2, *common, "critical", "confirmed", "UNION SELECT pw", "error confirmed",
         "2026-02-02 00:00:00", '{"scan_id": "t-1"}', None, 0.9, "true_positive", "llm", "yes"),
    )
    conn.execute(
        _INSERT_LEGACY_ROW,
        (3, "xss", "http://target.local/search?q=1", "GET", "q", "query", "reflected-xss",
         "low", "inferred", "p-xss", "ev-xss", "2026-03-03 00:00:00", "{}", None,
         None, None, None, None),
    )
    # History attached to the row the merge must delete (id=2)…
    conn.execute(
        "INSERT INTO triage_history (finding_id, verdict, method, score, reason, timestamp)"
        " VALUES (2, 'true_positive', 'llm', 0.9, 'yes', '2026-02-02 00:00:00')"
    )
    conn.commit()
    conn.close()


@pytest.mark.asyncio
async def test_session_repoint_migrates_a_legacy_scanner_db(tmp_path):
    """Switching to an old session migrates its database before any save.

    Regression (revisión 10-dic-2026): ``SessionManager._point_engines`` only ran
    ``FindingORM.metadata.create_all``, which *skips* a table that already
    exists — so loading a session whose ``scanner_results.db`` predates
    ``findings-dedup`` left ``findings`` without ``fingerprint``/``occurrences``/
    ``last_seen``, and every later ``save_or_merge`` (loader, POST /findings,
    /scan tasks) died on the missing column. Against that code this test fails:
    the ``save_or_merge`` below raises ``OperationalError``.
    """
    from pwnproxy.services.session.manager import SessionManager
    from pwnproxy.services.session.storage import TokenStorage
    from pwnproxy.shared.findings.storage import SaveResult

    session_dir = tmp_path / "old-session"
    _seed_legacy_scanner_db(session_dir / "scanner_results.db")

    mgr = SessionManager(
        traffic_engine=create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'traffic-src.db'}"),
        scanner_engine=create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'startup-scanner.db'}"),
        token_storage=TokenStorage(db_path=str(tmp_path / "tokens-src.db")),
    )
    # The real switch/load path: every session operation funnels through here.
    await mgr._point_engines(session_dir)
    live = mgr.get_scanner_engine()

    # A third occurrence of the legacy identity merges instead of exploding.
    result = await FindingStorage(live).save_or_merge(
        _finding(scanner="sqli", payload="third sighting")
    )
    rows = await _read_rows(live)
    from sqlalchemy import text

    async with live.connect() as conn:
        indexes = (
            await conn.execute(
                text("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='findings'")
            )
        ).scalars().all()
        history = (await conn.execute(text("SELECT finding_id FROM triage_history ORDER BY id"))).all()

    survivor = next(r for r in rows if r["scanner"] == "sqli")
    assert result == SaveResult(id=1, outcome="merged", occurrences=3)
    assert [(r["id"], r["scanner"], r["occurrences"]) for r in rows] == [(1, "sqli", 3), (3, "xss", 1)]
    # The survivor carries the strongest legacy occurrence and its triage verdict.
    assert (survivor["confidence"], survivor["severity"]) == ("confirmed", "critical")
    assert (survivor["payload"], survivor["triage_verdict"]) == ("UNION SELECT pw", "true_positive")
    assert len(survivor["fingerprint"]) == 64
    # last_seen advanced past the newest legacy timestamp of the group.
    assert str(survivor["last_seen"])[:10] > "2026-02-02"
    # History followed the survivor; the unique index is in place.
    assert [h[0] for h in history] == [1]
    assert "uq_findings_fingerprint" in indexes


@pytest.mark.asyncio
async def test_bare_create_all_on_legacy_db_neither_merges_nor_crashes(tmp_path):
    """Why the repoint must call the migration, not ``create_all``.

    On a pre-existing table ``create_all`` skips it entirely: it must NOT try to
    create the unique ``fingerprint`` index (the column does not exist yet —
    that would explode) and it merges nothing. Only ``FindingStorage.create_table``
    (create_all + additive migration) leaves the database usable.
    """
    db_path = tmp_path / "scanner_results.db"
    _seed_legacy_scanner_db(db_path)
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")

    async with engine.begin() as conn:
        await conn.run_sync(FindingORM.metadata.create_all)  # must not raise

    from sqlalchemy import text

    async with engine.connect() as conn:
        cols = {
            row[0]
            for row in await conn.execute(text("SELECT name FROM pragma_table_info('findings')"))
        }
        total = (await conn.execute(text("SELECT COUNT(*) FROM findings"))).scalar()
    await engine.dispose()

    assert "fingerprint" not in cols  # create_all alone did not migrate
    assert total == 3  # …and did not merge the duplicate pair
