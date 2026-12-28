"""Every data path follows ``PWNPROXY_CONFIG_DIR`` — exercised in a subprocess.

The child process gets its own HOME/USERPROFILE and (in the first case) a
``PWNPROXY_CONFIG_DIR`` pointing at a DIFFERENT temp folder. It exercises a
new session, traffic, findings, tokens, AI usage and Repeater tabs, then
reports where each file landed. The parent asserts that nothing appears under
the child's home, and that without the variable everything lands in
``HOME/.pwnproxy`` as before.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

#: Child script: exercises the data paths and prints one JSON line with where
#: each piece of state landed. ``Path.home()`` in the child reads the env the
#: parent sets (USERPROFILE on Windows, HOME otherwise).
_CHILD_SCRIPT = """
import asyncio
import json
import os
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker


async def main() -> dict:
    from pwnproxy.ai.llm.usage import UsageRecordORM, default_ledger_engine
    from pwnproxy.shared.config_dir import config_dir
    from pwnproxy.shared.db import (
        FlowRecord,
        create_engine,
        default_traffic_db_path,
        init_db,
    )
    from pwnproxy.shared.findings.storage import FindingORM, default_scanner_db_path
    from pwnproxy.services.session.manager import SESSIONS_ROOT, SessionManager
    from pwnproxy.services.session.storage import (
        TokenStorage,
        default_sessions_db_path,
    )
    from pwnproxy.transport.rest.repeater import _save_tabs

    cfg = config_dir()

    # Traffic: default engine + one real flow.
    traffic = create_engine()
    await init_db(traffic)
    factory = sessionmaker(traffic, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        session.add(
            FlowRecord(
                method="GET",
                url="https://example.invalid/",
                request_headers={},
            )
        )
        await session.commit()
    async with factory() as session:
        flow_rows = await session.scalar(select(func.count()).select_from(FlowRecord))

    # Findings: the default scanner DB, table created.
    scanner = create_async_engine(
        f"sqlite+aiosqlite:///{default_scanner_db_path().absolute()}"
    )
    async with scanner.begin() as conn:
        await conn.run_sync(FindingORM.__table__.create, checkfirst=True)

    # Tokens: the default sessions DB.
    tokens = TokenStorage()
    await tokens.init()

    # AI usage ledger: default engine + table.
    usage = default_ledger_engine()
    async with usage.begin() as conn:
        await conn.run_sync(UsageRecordORM.__table__.create, checkfirst=True)

    # A real session first (creating a session folder makes create() refuse
    # the name later), then the Repeater tabs inside it.
    manager = SessionManager(traffic, scanner, tokens)
    await manager.create("alpha")
    _save_tabs("alpha", {1: {"id": 1, "name": "tab-one", "raw_request": "GET / HTTP/1.1"}})

    home_data = Path(os.environ["HOME"]) / ".pwnproxy"
    return {
        "config_dir": str(cfg),
        "sessions_root": str(SESSIONS_ROOT),
        "traffic_db": str(default_traffic_db_path()),
        "traffic_exists": default_traffic_db_path().exists(),
        "flow_rows": flow_rows,
        "scanner_db": str(default_scanner_db_path()),
        "scanner_exists": default_scanner_db_path().exists(),
        "tokens_db": str(default_sessions_db_path()),
        "tokens_exists": default_sessions_db_path().exists(),
        "usage_db": str(cfg / "ai_usage.db"),
        "usage_exists": (cfg / "ai_usage.db").exists(),
        "tabs": str(SESSIONS_ROOT / "alpha" / "tabs.json"),
        "tabs_exists": (SESSIONS_ROOT / "alpha" / "tabs.json").exists(),
        "session_json": (SESSIONS_ROOT / "alpha" / "session.json").exists(),
        "home_pwnproxy_exists": home_data.exists(),
    }


print(json.dumps(asyncio.run(main())))
"""


def _run_child(tmp_path: Path, *, config_dir: Path | None) -> dict:
    """Run the child in an isolated environment and parse its JSON report."""
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    script = tmp_path / "child.py"
    script.write_text(_CHILD_SCRIPT, encoding="utf-8")
    env = dict(os.environ)
    env["HOME"] = str(home)
    env["USERPROFILE"] = str(home)
    if config_dir is None:
        env.pop("PWNPROXY_CONFIG_DIR", None)
    else:
        env["PWNPROXY_CONFIG_DIR"] = str(config_dir)
    proc = subprocess.run(
        [sys.executable, "-B", str(script)],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.strip().splitlines()[-1])


def test_with_the_override_nothing_touches_home(tmp_path):
    home = tmp_path / "home"
    cfg = tmp_path / "cfg"
    home.mkdir()
    cfg.mkdir()

    report = _run_child(tmp_path, config_dir=cfg)

    assert report["home_pwnproxy_exists"] is False
    assert Path(report["config_dir"]) == cfg
    assert report["flow_rows"] == 1
    assert (
        report["traffic_exists"],
        report["scanner_exists"],
        report["tokens_exists"],
        report["usage_exists"],
        report["tabs_exists"],
        report["session_json"],
    ) == (True, True, True, True, True, True)
    # Every piece of state lives under the configured folder, never under home.
    for key in ("traffic_db", "scanner_db", "tokens_db", "usage_db", "tabs"):
        assert Path(report[key]).is_relative_to(cfg), key
    assert Path(report["sessions_root"]).is_relative_to(cfg)


def test_without_the_override_everything_lands_in_home(tmp_path):
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)

    report = _run_child(tmp_path, config_dir=None)

    expected_home_data = home / ".pwnproxy"
    assert report["home_pwnproxy_exists"] is True
    assert report["traffic_exists"] is True
    assert Path(report["config_dir"]) == expected_home_data
    assert Path(report["traffic_db"]) == expected_home_data / "traffic.db"
    assert Path(report["scanner_db"]) == expected_home_data / "scanner_results.db"
    assert Path(report["tokens_db"]) == expected_home_data / "sessions.db"
    assert Path(report["usage_db"]) == expected_home_data / "ai_usage.db"
    assert Path(report["sessions_root"]) == expected_home_data / "sessions"
    assert report["tabs_exists"] is True
    assert report["session_json"] is True
