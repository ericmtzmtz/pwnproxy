"""Item 4: activating the default session must read its saved config files.

``_use_default_session`` at boot used to point the engines at
``default/`` without ever reading ``default/scope.json`` (only the
``load()`` path did), so a saved scope rule silently vanished on a boot
that landed on the default session. These tests run against a temporary
sessions root: nothing touches ``~/.pwnproxy``.
"""

from __future__ import annotations

import asyncio
import contextlib
import json

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.session.manager import SessionManager
from pwnproxy.services.session.storage import TokenStorage


@pytest.fixture
def home(monkeypatch, tmp_path):
    """Temporary sessions root, config dir and backup folder (and HOME)."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    sessions = tmp_path / "data" / "sessions"
    sessions.mkdir(parents=True)
    config = tmp_path / ".pwnproxy"
    config.mkdir()
    backups = tmp_path / ".pwnproxy-backup"
    monkeypatch.setattr("pwnproxy.services.session.manager.SESSIONS_ROOT", sessions)
    monkeypatch.setattr(
        "pwnproxy.services.session.manager.LAST_SESSION_FILE", sessions / ".last_session"
    )
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config))
    monkeypatch.setenv("PWNPROXY_BACKUP_DIR", str(backups))
    return sessions


async def _make_manager(tmp_path) -> SessionManager:
    return SessionManager(
        traffic_engine=create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'traffic_root.db'}"),
        scanner_engine=create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'scanner_root.db'}"),
        token_storage=TokenStorage(db_path=str(tmp_path / "tokens_root.db")),
    )


async def _dispose_manager(mgr: SessionManager) -> None:
    with contextlib.suppress(asyncio.CancelledError):
        await mgr.stop()
    for engine in (
        mgr.get_traffic_engine(),
        mgr.get_scanner_engine(),
        mgr.get_crawler_engine(),
        mgr.get_cartographer_engine(),
    ):
        if engine is not None:
            await engine.dispose()
    if mgr.task_store is not None:
        await mgr.task_store.dispose()
    await mgr.get_token_storage().engine.dispose()


@pytest.mark.asyncio
async def test_default_session_reads_saved_scope_and_proxy_config(home, tmp_path):
    default = home / "default"
    default.mkdir(parents=True)
    (default / "scope.json").write_text(
        json.dumps({"enabled": True, "in_scope": ["*.example.com"], "out_of_scope": []})
    )
    (default / "proxy.json").write_text(
        json.dumps(
            {
                "ssl_insecure": False,
                "upstream": "http://127.0.0.1:9999",
                "capture_enabled": False,
            }
        )
    )
    mgr = await _make_manager(tmp_path)
    try:
        mgr.proxy_config.host = "127.0.0.1"
        mgr.proxy_config.port = 17170

        await mgr._use_default_session()

        assert mgr.active_name == "default"
        assert mgr.scope.to_dict() == {
            "enabled": True,
            "in_scope": ["*.example.com"],
            "out_of_scope": [],
            "request_headers": {},
        }
        # Saved proxy config is honoured, CLI host/port survive the reset.
        assert (
            mgr.proxy_config.host,
            mgr.proxy_config.port,
            mgr.proxy_config.ssl_insecure,
            mgr.proxy_config.upstream,
            mgr.proxy_config.capture_enabled,
        ) == ("127.0.0.1", 17170, False, "http://127.0.0.1:9999", False)
    finally:
        await _dispose_manager(mgr)


@pytest.mark.asyncio
async def test_default_session_without_files_starts_with_empty_scope(home, tmp_path):
    mgr = await _make_manager(tmp_path)
    try:
        await mgr._use_default_session()

        assert mgr.active_name == "default"
        assert mgr.scope.to_dict() == {
            "enabled": False,
            "in_scope": [],
            "out_of_scope": [],
            "request_headers": {},
        }
        assert mgr.proxy_config.upstream is None
        assert mgr.proxy_config.capture_enabled is True
    finally:
        await _dispose_manager(mgr)
