import json
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.services.proxy.proxy_process import ProxyProcess
from pwnproxy.services.session.manager import ProxyConfig, ScopeConfig, SessionManager
from pwnproxy.shared.db import Base, FlowRecord


class TestProxyProcessArgs:
    """The scope never travels on the command line any more: it is the
    first stdin line ``WorkerProcess.start`` writes (see the real-worker
    tests in ``test_rename_delete_proxy``). What's left to pin down here
    is the argument list itself."""

    def test_args_without_db_path(self):
        config = ProxyConfig({"host": "127.0.0.1", "port": 8080})
        args = ProxyProcess._build_args(config, None)
        assert args == [
            "-m",
            "pwnproxy.services.proxy.proxy_worker",
            "--listen-host",
            "127.0.0.1",
            "--listen-port",
            "8080",
            "--ssl-insecure",
            "--no-auto-scan",
        ]

    def test_args_with_db_path_and_no_tls_skipping(self):
        config = ProxyConfig({"host": "127.0.0.1", "port": 8080, "ssl_insecure": False})
        args = ProxyProcess._build_args(config, "/tmp/session/traffic.db")
        idx = args.index("--db-path")
        assert args[idx + 1] == "/tmp/session/traffic.db"
        assert "--ssl-insecure" not in args
        assert not any(arg.startswith("--scope") for arg in args)

    def test_args_include_upstream_and_disabled_capture(self):
        config = ProxyConfig(
            {
                "host": "127.0.0.1",
                "port": 8080,
                "upstream": "http://127.0.0.1:9999",
                "capture_enabled": False,
            }
        )
        args = ProxyProcess._build_args(config, None)
        idx = args.index("--upstream")
        assert args[idx + 1] == "http://127.0.0.1:9999"
        assert "--no-capture-enabled" in args

    def test_args_omit_no_capture_when_capture_enabled(self):
        config = ProxyConfig({"host": "127.0.0.1", "port": 8080, "capture_enabled": True})
        args = ProxyProcess._build_args(config, None)
        assert "--no-capture-enabled" not in args

    def test_send_capture_update_forwards_the_topic(self):
        proc = ProxyProcess()
        sent: list[tuple[str, dict]] = []

        class _FakeWorker:
            def send(self, topic, data):
                sent.append((topic, data))
                return True

        proc._worker = _FakeWorker()
        assert proc.send_capture_update(False) is True
        assert sent == [("capture.updated", {"enabled": False})]

    def test_send_capture_update_without_worker_is_false(self):
        assert ProxyProcess().send_capture_update(True) is False

    @pytest.mark.asyncio
    async def test_start_with_same_params_only_resends_the_scope(self):
        proc = ProxyProcess()
        config = ProxyConfig({"host": "127.0.0.1", "port": 8080})
        sent: list[tuple[str, dict]] = []

        class _FakeWorker:
            running = True
            alive = True

            def send(self, topic, data):
                sent.append((topic, data))
                return True

        fake = _FakeWorker()
        proc._worker = fake
        proc._last_params = ("127.0.0.1", 8080, True, None, "/db", True)
        scope_json = ScopeConfig({"enabled": True, "in_scope": ["x.com"]}).to_dict()

        await proc.start(config, db_path="/db", scope_json=json.dumps(scope_json))

        assert proc._worker is fake
        assert sent == [
            ("scope.updated", scope_json),
            ("auto_scan.updated", {"enabled": False}),
        ]

    @pytest.mark.asyncio
    async def test_restart_forwards_db_and_scope(self):
        proc = ProxyProcess()
        config = ProxyConfig({"host": "127.0.0.1", "port": 8080})
        with patch.object(proc, "_stop_locked", AsyncMock()) as mock_stop:
            with patch.object(proc, "_start_locked", AsyncMock()) as mock_start:
                await proc.restart(config, db_path="/db", scope_json='{"enabled": false}')
                mock_stop.assert_awaited_once_with(clear_last_error=False)
                mock_start.assert_awaited_once_with(
                    config, db_path="/db", scope_json='{"enabled": false}'
                )


class TestSessionManagerApplyProxyConfig:
    @pytest.fixture
    def manager(self):
        sm = SessionManager(
            traffic_engine=MagicMock(),
            scanner_engine=MagicMock(),
            token_storage=MagicMock(),
        )
        sm._proxy_engine = AsyncMock()
        sm._proxy_engine.restart = AsyncMock()
        sm._proxy_engine.running = False
        sm._proxy_engine.active = False
        sm._active_name = "test-session"
        sm._active_path = MagicMock()
        sm._active_path.__truediv__ = lambda self, other: MagicMock(
            __str__=lambda s: f"/sessions/test-session/{other}"
        )
        sm.scope = ScopeConfig()
        sm.proxy_config = ProxyConfig()
        return sm

    @pytest.mark.asyncio
    async def test_does_not_auto_start_proxy(self, manager):
        await manager._apply_proxy_config()
        manager._proxy_engine.restart.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_skips_when_no_proxy_engine(self, manager):
        manager._proxy_engine = None
        await manager._apply_proxy_config()


@pytest.mark.asyncio
class TestSessionAtoBIsolation:
    """Integration: flows stored in session A's DB are invisible to session B."""

    async def _make_engine_and_seed(self, db_path: str, flows: list[dict]) -> None:
        engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
        async with factory() as session:
            for f in flows:
                session.add(FlowRecord(**f))
            await session.commit()
        await engine.dispose()

    async def _count_flows(self, db_path: str) -> int:
        engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
        factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
        async with factory() as session:
            result = await session.execute(select(FlowRecord))
            count = len(result.scalars().all())
        await engine.dispose()
        return count

    async def test_session_a_and_b_have_separate_databases(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            db_a = str(Path(tmp) / "session_a" / "traffic.db")
            db_b = str(Path(tmp) / "session_b" / "traffic.db")
            Path(db_a).parent.mkdir(parents=True)
            Path(db_b).parent.mkdir(parents=True)

            await self._make_engine_and_seed(db_a, [
                dict(method="GET", url="http://example.com/a",
                     request_headers={"Host": "example.com"},
                     status_code=200),
            ])
            await self._make_engine_and_seed(db_b, [
                dict(method="POST", url="http://example.com/b",
                     request_headers={"Host": "example.com"},
                     status_code=201),
                dict(method="GET", url="http://other.com/",
                     request_headers={"Host": "other.com"},
                     status_code=200),
            ])

            assert await self._count_flows(db_a) == 1
            assert await self._count_flows(db_b) == 2

    async def test_switch_back_to_a_preserves_original_flows(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            db_a = str(Path(tmp) / "session_a" / "traffic.db")
            db_b = str(Path(tmp) / "session_b" / "traffic.db")
            Path(db_a).parent.mkdir(parents=True)
            Path(db_b).parent.mkdir(parents=True)

            await self._make_engine_and_seed(db_a, [
                dict(method="GET", url="http://a.com/1",
                     request_headers={"Host": "a.com"},
                     status_code=200),
                dict(method="GET", url="http://a.com/2",
                     request_headers={"Host": "a.com"},
                     status_code=200),
            ])
            assert await self._count_flows(db_a) == 2

            await self._make_engine_and_seed(db_b, [
                dict(method="GET", url="http://b.com/1",
                     request_headers={"Host": "b.com"},
                     status_code=200),
            ])
            assert await self._count_flows(db_a) == 2
            assert await self._count_flows(db_b) == 1


class TestScopeFilterCapture:
    """Integration: the scope the worker receives over stdin filters flows
    at capture time."""

    def _make_worker(self, in_scope):
        import argparse

        from pwnproxy.services.proxy.proxy_worker import ProxyWorker

        worker = ProxyWorker(argparse.Namespace(
            listen_host="127.0.0.1", listen_port=8080,
            ssl_insecure=True, upstream=None,
            capture_enabled=True, db_path=None, confdir="~/.mitmproxy",
        ))
        worker._on_parent_message("scope.updated", {
            "enabled": True, "in_scope": in_scope, "out_of_scope": [],
        })
        return worker

    def test_scope_check_passes_in_scope(self):
        worker = self._make_worker(["*://allowed.example.com/*"])
        assert worker._scope_filter("http://allowed.example.com/path") is True

    def test_scope_check_blocks_out_of_scope(self):
        worker = self._make_worker(["*://allowed.example.com/*"])
        assert worker._scope_filter("http://evil.com/") is False

    def test_scope_check_passes_when_disabled(self):
        import argparse

        from pwnproxy.services.proxy.proxy_worker import ProxyWorker

        worker = ProxyWorker(argparse.Namespace(
            listen_host="127.0.0.1", listen_port=8080,
            ssl_insecure=True, upstream=None,
            capture_enabled=True, db_path=None, confdir="~/.mitmproxy",
        ))
        worker._on_parent_message("scope.updated", {
            "enabled": False, "in_scope": [], "out_of_scope": [],
        })
        assert worker._scope_filter("http://anything.com/") is True
