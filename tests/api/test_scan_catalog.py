"""``POST /api/v1/scan`` resolves its scanners through the plugin catalog.

The endpoint used to import ``apps.terminal.cli.scan`` and build the loader from a
hardcoded dict of five scanners, so a plugin installed from a package could never
be scanned through the API. It now asks
:func:`pwnproxy.plugins.core.catalog.build_scan_loader`, which honours the
machine-wide activation: an installed plugin runs only when it is enabled, a
requested scanner that is off does not run (and fails the task when every
requested one is off), and an unknown name fails the task with a message instead
of silently scanning nothing.

``scan_target`` is patched (no network) but ``build_scan_loader`` is real, which is
the point: the loader handed to the runner is what these tests inspect.
"""

import asyncio
import importlib
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from starlette.requests import Request as StarletteRequest

from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.services.session.store import TaskStore
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.task_model import create_task_engine, init_task_db

plugins_rest = importlib.import_module("pwnproxy.transport.rest.plugins")

#: A scanner that exists only as an installed entry point.
INSTALLED_SOURCE = '''
from pwnproxy.plugins.core.base import PluginMetadata, ScannerPlugin

LOADS = []


class FakeScanner(ScannerPlugin):
    metadata = PluginMetadata(
        name="authorization-matrix", version="2.0.0", author="fixture",
        consumes=["flow"], produces=["finding"],
    )

    async def on_load(self) -> None:
        LOADS.append(self.metadata.name)

    async def on_flow(self, flow):
        if False:
            yield None
'''

#: An installed plugin whose ``on_load`` raises.
EXPLODING_SOURCE = '''
from pwnproxy.plugins.core.base import PluginMetadata, ScannerPlugin


class Exploding(ScannerPlugin):
    metadata = PluginMetadata(
        name="exploding", version="0.0.1", author="fixture",
        consumes=["flow"], produces=["finding"],
    )

    async def on_load(self) -> None:
        raise RuntimeError("boom")

    async def on_flow(self, flow):
        if False:
            yield None
'''

#: The reason an off scanner that was requested by name is reported with.
OFF_REASON = (
    "Scanner is off: turn it on in Settings, or set sqli = true under "
    "[plugin.activation] in config.toml"
)


class _CountingTarget:
    """A local HTTP server that records every request it receives."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - http.server naming
                outer.requests.append(("GET", self.path))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "_CountingTarget":
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)

    @property
    def url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}/"


async def _wait_terminal(store, task_id, timeout_s=10.0):
    deadline = asyncio.get_event_loop().time() + timeout_s
    while asyncio.get_event_loop().time() < deadline:
        task = await store.get(task_id)
        if task and task["status"] in ("completed", "failed", "cancelled"):
            return task
        await asyncio.sleep(0.02)
    raise AssertionError("scan task did not reach terminal state in time")


@pytest.fixture
def store(tmp_path):
    engine = create_task_engine(str(tmp_path / "tasks.db"))
    asyncio.run(init_task_db(engine))
    task_store = TaskStore(engine)
    asyncio.run(task_store.init())
    yield task_store
    asyncio.run(engine.dispose())


async def _launch(store, *, plugin_loader=None, stub_runner=True, **params):
    """Run the ``POST /scan`` route, returning task + the runner's ``scan_target`` mock."""
    mgr = SimpleNamespace(active_name="default", task_store=store)
    app = SimpleNamespace(
        state=SimpleNamespace(
            session_manager=mgr, task_store=store, hook_bus=None,
            plugin_loader=plugin_loader,
        )
    )
    request = StarletteRequest({"type": "http", "app": app})
    if not stub_runner:
        response = await plugins_rest.launch_scan(request=request, **params)
        return response, await _wait_terminal(store, response["task_id"]), None
    with patch("pwnproxy.services.scan.runner.scan_target", new=AsyncMock(return_value=[])) as scan_target:
        response = await plugins_rest.launch_scan(request=request, **params)
        task = await _wait_terminal(store, response["task_id"])
    return response, task, scan_target


@pytest.mark.asyncio
async def test_an_enabled_installed_plugin_runs_in_the_scan(store, install_fake_plugin, activation_config):
    fake = install_fake_plugin(source=INSTALLED_SOURCE)
    activation_config(f"[plugin.activation]\n{fake.plugin_name} = true\n")

    _, task, scan_target = await _launch(store, url="http://target.local/", scanners=fake.plugin_name)

    loader = scan_target.call_args.args[0]
    assert (task["status"], loader.list_plugins()) == ("completed", [fake.plugin_name])


@pytest.mark.asyncio
async def test_a_disabled_installed_plugin_requested_by_name_fails_the_task_with_the_reason(
    store, install_fake_plugin, activation_config
):
    fake = install_fake_plugin(source=INSTALLED_SOURCE)
    activation_config("")

    _, task, scan_target = await _launch(store, url="http://target.local/", scanners=fake.plugin_name)

    assert (task["status"], task["error"], scan_target.await_count) == (
        "failed",
        f"Scanner '{fake.plugin_name}' is off: turn it on in Settings, or set "
        f"{fake.plugin_name} = true under [plugin.activation] in config.toml",
        0,
    )


@pytest.mark.asyncio
async def test_an_unknown_scanner_fails_the_task_with_the_name(store):
    _, task, _ = await _launch(store, url="http://target.local/", scanners="nope")

    assert (task["status"], task["error"]) == ("failed", "Unknown scanner: nope")


@pytest.mark.asyncio
async def test_a_broken_installed_plugin_fails_the_task_with_the_reason(
    store, install_fake_plugin
):
    fake = install_fake_plugin(target="module_that_does_not_exist:Thing")

    _, task, _ = await _launch(store, url="http://target.local/", scanners=fake.plugin_name)

    assert (task["status"], task["error"]) == (
        "failed",
        f"Scanner '{fake.plugin_name}' failed to load: import failed "
        "(ModuleNotFoundError: No module named 'module_that_does_not_exist')",
    )


@pytest.mark.asyncio
async def test_the_builtins_are_all_available_without_a_live_loader(store):
    _, task, scan_target = await _launch(store, url="http://target.local/")

    loader = scan_target.call_args.args[0]
    assert (task["status"], sorted(loader.list_plugins())) == (
        "completed",
        ["command-injection", "lfi", "sqli", "ssrf", "xss", "xxe"],
    )


@pytest.mark.asyncio
async def test_an_enabled_and_an_off_scanner_runs_only_the_enabled_one_with_a_skip_note(
    store, activation_config
):
    activation_config("[plugin.activation]\nsqli = false\n")

    _, task, scan_target = await _launch(store, url="http://target.local/", scanners="xss,sqli")

    loader = scan_target.call_args.args[0]
    assert (
        task["status"],
        loader.list_plugins(),
        loader.collect_coverage() == {
            "sqli": {
                "scanner": "sqli",
                "status": "skipped",
                "points_total": 0,
                "points_truncated": 0,
                "requests_sent": 0,
                "requests_failed": 0,
                "points": [],
                "capped": False,
                "skip_reason": OFF_REASON,
                "error": None,
            }
        },
    ) == ("completed", ["xss"], True)


@pytest.mark.asyncio
async def test_only_an_off_scanner_fails_the_task_and_the_target_receives_no_request(
    store, activation_config
):
    activation_config("[plugin.activation]\nsqli = false\n")
    with _CountingTarget() as target:
        _, task, _ = await _launch(
            store, url=target.url, scanners="sqli", stub_runner=False
        )
        received = list(target.requests)

    assert (task["status"], task["error"], received) == (
        "failed",
        "Scanner 'sqli' is off: turn it on in Settings, or set sqli = true under "
        "[plugin.activation] in config.toml",
        [],
    )


@pytest.mark.asyncio
async def test_an_installed_plugin_enabled_participates_in_an_implicit_scan(
    store, install_fake_plugin, activation_config
):
    fake = install_fake_plugin(source=INSTALLED_SOURCE)
    activation_config(f"[plugin.activation]\n{fake.plugin_name} = true\n")

    _, task, scan_target = await _launch(store, url="http://target.local/")

    assert (task["status"], fake.plugin_name in scan_target.call_args.args[0].list_plugins()) == (
        "completed",
        True,
    )


@pytest.mark.asyncio
async def test_the_live_loader_state_decides_what_runs(store, activation_config):
    activation_config("[plugin.activation]\nsqli = false\n")
    live = PluginLoader(HookBus())
    await live.refresh_catalog()

    _, task, scan_target = await _launch(store, url="http://target.local/", plugin_loader=live)

    assert (task["status"], sorted(scan_target.call_args.args[0].list_plugins())) == (
        "completed",
        ["command-injection", "lfi", "ssrf", "xss", "xxe"],
    )
    await live.shutdown()


@pytest.mark.asyncio
async def test_a_plugin_paused_at_runtime_does_not_run(store, activation_config):
    activation_config("")
    live = PluginLoader(HookBus())
    await live.refresh_catalog()
    live.deactivate("xss")

    _, task, scan_target = await _launch(store, url="http://target.local/", plugin_loader=live)

    assert (task["status"], "xss" in scan_target.call_args.args[0].list_plugins()) == (
        "completed",
        False,
    )
    await live.shutdown()


@pytest.mark.asyncio
async def test_a_plugin_installed_after_the_process_started_does_not_run(
    store, install_fake_plugin, activation_config
):
    activation_config("")
    live = PluginLoader(HookBus())
    await live.refresh_catalog()  # the live process never saw the package below
    fake = install_fake_plugin(source=INSTALLED_SOURCE)

    _, task, scan_target = await _launch(store, url="http://target.local/", plugin_loader=live)

    assert (task["status"], fake.plugin_name in scan_target.call_args.args[0].list_plugins()) == (
        "completed",
        False,
    )
    await live.shutdown()


@pytest.mark.asyncio
async def test_an_enabled_plugin_that_is_broken_is_reported_failed_not_dropped(
    store, install_fake_plugin, activation_config
):
    fake = install_fake_plugin(
        plugin_name="exploding", class_name="Exploding", source=EXPLODING_SOURCE
    )
    activation_config(f"[plugin.activation]\n{fake.plugin_name} = true\n")
    live = PluginLoader(HookBus())
    await live.refresh_catalog()

    _, task, scan_target = await _launch(store, url="http://target.local/", plugin_loader=live)

    loader = scan_target.call_args.args[0]
    coverage = loader.collect_coverage()
    assert (
        task["status"],
        loader.list_plugins(),
        (coverage[fake.plugin_name]["status"], coverage[fake.plugin_name]["error"]),
    ) == (
        "completed",
        ["command-injection", "lfi", "sqli", "ssrf", "xss", "xxe"],
        ("failed", "Plugin failed to start (RuntimeError)"),
    )
    await live.shutdown()


@pytest.mark.asyncio
async def test_underscore_in_a_requested_name_resolves_to_the_dashed_scanner(store):
    _, task, scan_target = await _launch(
        store, url="http://target.local/", scanners="command_injection"
    )

    assert (task["status"], scan_target.call_args.args[0].list_plugins()) == (
        "completed",
        ["command-injection"],
    )
