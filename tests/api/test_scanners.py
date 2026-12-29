"""Contract of ``POST /api/v1/scanners/trigger`` and ``/trigger-flow``.

The contract lives in ``openspec/specs/scanner-filter``: only the requested
scanners run (on the live loader, bypassing the shared queue), an empty list
runs every enabled healthy scanner, off/broken plugins are skipped and
reported, an unknown name requests answer ``400``, an out-of-scope target or a
request where no scanner can run answers ``409`` before anything launches, and
``trigger-flow`` keeps ``status: "scanning"``.
"""

import asyncio
import importlib
import tempfile
import time
from datetime import datetime
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.plugins.core.catalog import off_reason
from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.db import Base as CoreBase
from pwnproxy.shared.db import FlowRecord
from pwnproxy.shared.hooks import HookBus
from pwnproxy.transport.rest.app import app


def _fake_source(name: str) -> str:
    return f'''
from pwnproxy.plugins.core.base import PluginMetadata, ScannerPlugin

SEEN = []


class FakeScanner(ScannerPlugin):
    metadata = PluginMetadata(
        name={name!r}, version="1.0.0", author="fixture",
        consumes=["flow"], produces=["finding"],
    )

    async def on_flow(self, flow):
        SEEN.append(flow.id)
        yield {{"scanner": self.metadata.name, "url": flow.url}}
'''


def _build_loader(hook_bus: HookBus, empty_dir: Path) -> PluginLoader:
    loader = PluginLoader(hook_bus)
    asyncio.run(loader.refresh_catalog(str(empty_dir)))
    return loader


def _install_scanners(install_fake_plugin, activation_config, tmp_path, specs):
    """Install fake scanners and return ``(modules, empty_dir)``.

    ``specs`` maps plugin name to ``"on" | "off" | "broken"``.
    """
    activation_config(
        "[plugin.activation]\n"
        + "".join(f"{name} = {'false' if state == 'off' else 'true'}\n" for name, state in specs.items())
    )
    empty = tmp_path / "no_builtins"
    empty.mkdir(exist_ok=True)
    modules = {}
    for index, (name, state) in enumerate(specs.items()):
        if state == "broken":
            install_fake_plugin(
                dist=f"pwnproxy-example-{index}",
                plugin_name=name,
                target="module_that_does_not_exist:Thing",
            )
            modules[name] = None
        else:
            fake = install_fake_plugin(
                dist=f"pwnproxy-example-{index}",
                plugin_name=name,
                class_name="FakeScanner",
                source=_fake_source(name),
            )
            modules[name] = importlib.import_module(fake.module)
    return modules, empty


def _wait_for(predicate, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline, "condition never became true"
        time.sleep(0.01)


@pytest.fixture
def test_app(api_client):
    hook_bus = HookBus()
    app.state.hook_bus = hook_bus
    app.state.bus = None

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        traffic_db = str(Path(tmp) / "traffic.db")
        scanner_db = str(Path(tmp) / "scanner_results.db")

        traffic_engine = create_async_engine(f"sqlite+aiosqlite:///{traffic_db}")
        scanner_engine = create_async_engine(f"sqlite+aiosqlite:///{scanner_db}")

        async def _init():
            async with traffic_engine.begin() as conn:
                await conn.run_sync(CoreBase.metadata.create_all)

        asyncio.run(_init())

        session_mgr = MagicMock()
        session_mgr.active_name = "default"
        session_mgr.scope = ScopeConfig({"enabled": True, "in_scope": ["example.com"]})
        session_mgr.get_traffic_engine.return_value = traffic_engine
        session_mgr.get_scanner_engine.return_value = scanner_engine
        app.state.traffic_engine = traffic_engine
        app.state.scanner_engine = scanner_engine
        app.state.session_manager = session_mgr
        loader = PluginLoader(hook_bus)
        asyncio.run(loader.refresh_catalog())
        app.state.plugin_loader = loader

        factory = sessionmaker(traffic_engine, class_=AsyncSession, expire_on_commit=False)

        async def _seed():
            async with factory() as session:
                session.add(FlowRecord(
                    method="GET", url="http://example.com/",
                    request_headers={"Host": "example.com"},
                    request_body=None, status_code=200,
                    response_headers={}, response_body=None,
                    timestamp=datetime.utcnow(),
                ))
                session.add(FlowRecord(
                    method="GET", url="http://evil.test/",
                    request_headers={"Host": "evil.test"},
                    request_body=None, status_code=200,
                    response_headers={}, response_body=None,
                    timestamp=datetime.utcnow(),
                ))
                await session.commit()

        asyncio.run(_seed())

        with api_client(app) as client:
            yield client

        asyncio.run(traffic_engine.dispose())
        asyncio.run(scanner_engine.dispose())


class TestTriggerContract:
    def test_trigger_unknown_scanner(self, test_app):
        response = test_app.post(
            "/api/v1/scanners/trigger",
            json={"flow_id": 1, "scanners": ["unknown"]},
        )
        assert (response.status_code, response.json()["detail"]) == (
            400,
            "Unknown scanner(s): ['unknown']. Available: "
            "['authorization-matrix', 'command-injection', 'cors', 'header-pollution', 'hpp', 'jwt', 'lfi', 'sqli', 'ssrf', 'xss', 'xxe']",
        )

    def test_trigger_nonexistent_flow(self, test_app):
        response = test_app.post(
            "/api/v1/scanners/trigger",
            json={"flow_id": 999, "scanners": ["sqli"]},
        )
        assert response.status_code == 404

    def test_trigger_without_plugin_loader_is_503(self, test_app):
        app.state.plugin_loader = None
        response = test_app.post(
            "/api/v1/scanners/trigger",
            json={"flow_id": 1, "scanners": ["sqli"]},
        )
        assert (response.status_code, response.json()) == (
            503,
            {"detail": "Plugin loader not available"},
        )

    def test_trigger_runs_only_requested_scanner_and_does_not_publish_topics(
        self, test_app, install_fake_plugin, activation_config, tmp_path
    ):
        modules, empty = _install_scanners(
            install_fake_plugin, activation_config, tmp_path,
            {"scanner-a": "on", "scanner-b": "on"},
        )
        loader = _build_loader(app.state.hook_bus, empty)
        app.state.plugin_loader = loader
        generic_topic = app.state.hook_bus.register("flow")
        per_scanner_topic = app.state.hook_bus.register("flow.scanner-a")

        response = test_app.post(
            "/api/v1/scanners/trigger",
            json={"flow_id": 1, "scanners": ["scanner-a"]},
        )
        _wait_for(lambda: modules["scanner-a"].SEEN == ["1"])
        time.sleep(0.05)

        assert (response.status_code, response.json()) == (
            200,
            {"status": "triggered", "flow_id": 1, "scanners": ["scanner-a"], "skipped": {}},
        )
        assert modules["scanner-b"].SEEN == []
        assert not generic_topic.has_data
        assert not per_scanner_topic.has_data

    def test_trigger_empty_list_runs_all_available_scanners(
        self, test_app, install_fake_plugin, activation_config, tmp_path
    ):
        modules, empty = _install_scanners(
            install_fake_plugin, activation_config, tmp_path,
            {"scanner-a": "on", "scanner-b": "on"},
        )
        app.state.plugin_loader = _build_loader(app.state.hook_bus, empty)

        response = test_app.post(
            "/api/v1/scanners/trigger",
            json={"flow_id": 1, "scanners": []},
        )
        _wait_for(lambda: modules["scanner-a"].SEEN == ["1"])
        _wait_for(lambda: modules["scanner-b"].SEEN == ["1"])

        assert (response.status_code, response.json()) == (
            200,
            {
                "status": "triggered",
                "flow_id": 1,
                "scanners": ["scanner-a", "scanner-b"],
                "skipped": {},
            },
        )

    def test_trigger_accepts_a_plugin_that_only_exists_in_the_catalog(
        self, test_app, install_fake_plugin, activation_config, tmp_path
    ):
        modules, empty = _install_scanners(
            install_fake_plugin, activation_config, tmp_path, {"installed-only": "on"}
        )
        app.state.plugin_loader = _build_loader(app.state.hook_bus, empty)

        response = test_app.post(
            "/api/v1/scanners/trigger",
            json={"flow_id": 1, "scanners": ["installed-only"]},
        )
        _wait_for(lambda: modules["installed-only"].SEEN == ["1"])

        assert (response.status_code, response.json()) == (
            200,
            {
                "status": "triggered",
                "flow_id": 1,
                "scanners": ["installed-only"],
                "skipped": {},
            },
        )

    def test_trigger_off_scanner_only_is_409(
        self, test_app, install_fake_plugin, activation_config, tmp_path
    ):
        modules, empty = _install_scanners(
            install_fake_plugin, activation_config, tmp_path, {"scanner-a": "off"}
        )
        app.state.plugin_loader = _build_loader(app.state.hook_bus, empty)

        response = test_app.post(
            "/api/v1/scanners/trigger",
            json={"flow_id": 1, "scanners": ["scanner-a"]},
        )
        time.sleep(0.05)

        assert (response.status_code, response.json()) == (
            409,
            {"detail": off_reason("scanner-a")},
        )
        assert modules["scanner-a"].SEEN == []

    def test_trigger_mix_on_and_off_reports_skipped(
        self, test_app, install_fake_plugin, activation_config, tmp_path
    ):
        modules, empty = _install_scanners(
            install_fake_plugin, activation_config, tmp_path,
            {"scanner-a": "on", "scanner-b": "off"},
        )
        app.state.plugin_loader = _build_loader(app.state.hook_bus, empty)

        response = test_app.post(
            "/api/v1/scanners/trigger",
            json={"flow_id": 1, "scanners": ["scanner-a", "scanner-b"]},
        )
        _wait_for(lambda: modules["scanner-a"].SEEN == ["1"])
        time.sleep(0.05)

        assert (response.status_code, response.json()) == (
            200,
            {
                "status": "triggered",
                "flow_id": 1,
                "scanners": ["scanner-a"],
                "skipped": {"scanner-b": off_reason("scanner-b")},
            },
        )
        assert modules["scanner-b"].SEEN == []

    def test_trigger_broken_plugin_is_skipped_or_409(
        self, test_app, install_fake_plugin, activation_config, tmp_path
    ):
        modules, empty = _install_scanners(
            install_fake_plugin, activation_config, tmp_path,
            {"scanner-a": "on", "broken-c": "broken"},
        )
        app.state.plugin_loader = _build_loader(app.state.hook_bus, empty)
        broken_reason = (
            "Scanner 'broken-c' failed to load: import failed "
            "(ModuleNotFoundError: No module named 'module_that_does_not_exist')"
        )

        mixed = test_app.post(
            "/api/v1/scanners/trigger",
            json={"flow_id": 1, "scanners": ["scanner-a", "broken-c"]},
        )
        _wait_for(lambda: modules["scanner-a"].SEEN == ["1"])

        only_broken = test_app.post(
            "/api/v1/scanners/trigger",
            json={"flow_id": 1, "scanners": ["broken-c"]},
        )

        assert (mixed.status_code, mixed.json()) == (
            200,
            {
                "status": "triggered",
                "flow_id": 1,
                "scanners": ["scanner-a"],
                "skipped": {"broken-c": broken_reason},
            },
        )
        assert (only_broken.status_code, only_broken.json()) == (
            409,
            {"detail": broken_reason},
        )

    def test_trigger_out_of_scope_is_409_and_launches_nothing(
        self, test_app, install_fake_plugin, activation_config, tmp_path
    ):
        modules, empty = _install_scanners(
            install_fake_plugin, activation_config, tmp_path, {"scanner-a": "on"}
        )
        app.state.plugin_loader = _build_loader(app.state.hook_bus, empty)

        response = test_app.post(
            "/api/v1/scanners/trigger",
            json={"flow_id": 2, "scanners": ["scanner-a"]},
        )
        time.sleep(0.05)

        assert (response.status_code, response.json()) == (
            409,
            {
                "detail": {
                    "reason": "out_of_scope",
                    "message": (
                        "Scan not started: out of scope: http://evil.test/. "
                        "Add them to the scope or remove them."
                    ),
                    "urls": ["http://evil.test/"],
                }
            },
        )
        assert modules["scanner-a"].SEEN == []

    def test_trigger_scope_off_is_409_and_launches_nothing(
        self, test_app, install_fake_plugin, activation_config, tmp_path
    ):
        modules, empty = _install_scanners(
            install_fake_plugin, activation_config, tmp_path, {"scanner-a": "on"}
        )
        app.state.plugin_loader = _build_loader(app.state.hook_bus, empty)
        app.state.session_manager.scope = ScopeConfig({"enabled": False, "in_scope": ["example.com"]})

        response = test_app.post(
            "/api/v1/scanners/trigger",
            json={"flow_id": 1, "scanners": ["scanner-a"]},
        )
        time.sleep(0.05)

        assert (response.status_code, response.json()) == (
            409,
            {
                "detail": {
                    "reason": "scope_off",
                    "message": (
                        "Scan not started: the scope is off. "
                        "Turn the scope on and add at least one target."
                    ),
                    "urls": [],
                }
            },
        )
        assert modules["scanner-a"].SEEN == []


class TestTriggerFlowContract:
    def test_trigger_flow_runs_all_enabled_and_skips_off(
        self, test_app, install_fake_plugin, activation_config, tmp_path
    ):
        modules, empty = _install_scanners(
            install_fake_plugin, activation_config, tmp_path,
            {"scanner-a": "on", "scanner-b": "on", "scanner-c": "off"},
        )
        app.state.plugin_loader = _build_loader(app.state.hook_bus, empty)
        generic_topic = app.state.hook_bus.register("flow")
        per_scanner_topic = app.state.hook_bus.register("flow.scanner-a")

        response = test_app.post(
            "/api/v1/scanners/trigger-flow",
            json={
                "id": "f1",
                "method": "POST",
                "url": "http://example.com/items",
                "request_headers": {"Host": "example.com"},
                "request_body": "a=1",
            },
        )
        _wait_for(lambda: modules["scanner-a"].SEEN == ["f1"])
        _wait_for(lambda: modules["scanner-b"].SEEN == ["f1"])
        time.sleep(0.05)

        assert (response.status_code, response.json()) == (
            200,
            {
                "status": "scanning",
                "flow_id": "f1",
                "scanners": ["scanner-a", "scanner-b"],
                "skipped": {"scanner-c": off_reason("scanner-c")},
            },
        )
        assert modules["scanner-c"].SEEN == []
        assert not generic_topic.has_data
        assert not per_scanner_topic.has_data

    def test_trigger_flow_out_of_scope_is_409_and_launches_nothing(
        self, test_app, install_fake_plugin, activation_config, tmp_path
    ):
        modules, empty = _install_scanners(
            install_fake_plugin, activation_config, tmp_path, {"scanner-a": "on"}
        )
        app.state.plugin_loader = _build_loader(app.state.hook_bus, empty)

        response = test_app.post(
            "/api/v1/scanners/trigger-flow",
            json={
                "id": "f2",
                "method": "GET",
                "url": "http://evil.test/",
                "request_headers": {"Host": "evil.test"},
            },
        )
        time.sleep(0.05)

        assert (response.status_code, response.json()) == (
            409,
            {
                "detail": {
                    "reason": "out_of_scope",
                    "message": (
                        "Scan not started: out of scope: http://evil.test/. "
                        "Add them to the scope or remove them."
                    ),
                    "urls": ["http://evil.test/"],
                }
            },
        )
        assert modules["scanner-a"].SEEN == []

    def test_trigger_flow_none_available_is_409(
        self, test_app, install_fake_plugin, activation_config, tmp_path
    ):
        modules, empty = _install_scanners(
            install_fake_plugin, activation_config, tmp_path, {"scanner-a": "off"}
        )
        app.state.plugin_loader = _build_loader(app.state.hook_bus, empty)

        response = test_app.post(
            "/api/v1/scanners/trigger-flow",
            json={
                "id": "f1",
                "method": "GET",
                "url": "http://example.com/",
                "request_headers": {"Host": "example.com"},
            },
        )

        assert (response.status_code, response.json()) == (
            409,
            {"detail": off_reason("scanner-a")},
        )
        assert modules["scanner-a"].SEEN == []
