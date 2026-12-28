"""Regression guards for the deleted ``callback_port`` plumbing (oob-public-address).

``POST /scan`` used to hand ``app.state.callback_port`` to the SSRF plugin via
``scan_config()``, and the plugin carried it into ``SSRFScanner`` — a value that
was captured and never read (both OOB stages always built their URLs from the
process-global ``HTTPCallbackServer``). The whole chain is gone; these tests pin
the new contract so the dead plumbing cannot creep back:

- ``start_api_server`` no longer accepts/stores ``callback_port``.
- ``scan_config()`` no longer accepts a callback port nor returns the key.
- ``SSRFScanner`` no longer exposes ``callback_host``/``callback_port``.
- The deprecated ``apps.terminal.cli.scan._resolve_scanner_config`` alias keeps
  its ``callback_port`` parameter for one release but ignores it (it must not
  crash out-of-tree callers that still pass it, nor forward it to
  ``scan_config``).
"""

import importlib
import inspect

import pytest
from starlette.requests import Request as StarletteRequest

from pwnproxy.plugins.core.catalog import scan_config

plugins_rest = importlib.import_module("pwnproxy.transport.rest.plugins")


def test_start_api_server_no_longer_takes_callback_port():
    from apps.api.server import start_api_server

    parameters = inspect.signature(start_api_server).parameters
    assert "callback_port" not in parameters
    assert "app.state.callback_port" not in inspect.getsource(start_api_server)


def test_run_scan_does_not_read_app_state_callback_port():
    module = importlib.import_module("pwnproxy.transport.rest.tasks")
    source = inspect.getsource(module._run_scan)
    assert "callback_port" not in source


def test_scan_config_has_no_callback_port():
    assert scan_config("deep", "aggressive") == {
        "depth": "deep",
        "evasion_level": "aggressive",
        "manual_scan": True,
    }
    assert scan_config() == {
        "depth": "fast",
        "evasion_level": "none",
        "manual_scan": True,
    }
    with pytest.raises(TypeError):
        scan_config("fast", "none", 19994)


def test_ssrf_scanner_has_no_callback_config_surface():
    from pwnproxy.plugins.scanners.ssrf.scanner import SSRFScanner

    parameters = inspect.signature(SSRFScanner.__init__).parameters
    assert "callback_host" not in parameters
    assert "callback_port" not in parameters
    assert not hasattr(SSRFScanner, "configure")
    assert not hasattr(SSRFScanner, "callback_host")
    assert not hasattr(SSRFScanner, "callback_port")


def test_deprecated_alias_keeps_its_signature_and_ignores_callback_port():
    """``_resolve_scanner_config`` must not crash callers that still pass a port.

    Regression (oob-public-address follow-up): the alias used to forward a
    third ``callback_port`` argument to ``scan_config``, which no longer takes
    one — every call raised ``TypeError``. The parameter stays for one release
    (out-of-tree callers keep working) but is ignored, never forwarded.
    """
    from apps.terminal.cli.scan import _resolve_scanner_config

    assert _resolve_scanner_config() == scan_config()
    assert _resolve_scanner_config("standard", "light", 19995) == scan_config(
        "standard", "light"
    )
    assert _resolve_scanner_config(
        "standard", "light", callback_port=19996
    ) == scan_config("standard", "light")


@pytest.mark.asyncio
async def test_scan_launches_without_app_state_callback_port(tmp_path):
    """``/scan`` must not need ``app.state.callback_port`` to complete.

    Same harness as the deleted end-to-end test (real route + TaskStore +
    loader, ``_scan_target`` faked), minus the port assertion: the scan builds
    its loader from ``scan_config()`` and finishes ``completed``.
    """
    import asyncio
    from types import SimpleNamespace
    from unittest.mock import patch

    from pwnproxy.services.session.store import TaskStore
    from pwnproxy.shared.task_model import create_task_engine, init_task_db

    engine = create_task_engine(str(tmp_path / "tasks.db"))
    await init_task_db(engine)
    store = TaskStore(engine)
    await store.init()

    mgr = SimpleNamespace(active_name="default", task_store=store)
    state = SimpleNamespace(
        session_manager=mgr,
        task_store=store,
        hook_bus=None,
        plugin_loader=None,
    )
    assert not hasattr(state, "callback_port")
    request = StarletteRequest({"type": "http", "app": SimpleNamespace(state=state)})

    captured = {}

    async def fake_scan_target(loader, url, timeout, **kwargs):
        # The loader is unloaded right after the task finishes, so inspect it
        # while it is still alive: the SSRF plugin loaded from the scan config.
        ssrf = loader.get_plugin("ssrf")
        captured["ssrf_depth"] = ssrf.context.config["depth"]
        captured["has_callback_key"] = "callback_port" in ssrf.context.config
        return []

    loop = asyncio.get_event_loop()
    try:
        with patch("pwnproxy.services.scan.runner.scan_target", new=fake_scan_target):
            resp = await plugins_rest.launch_scan(
                url="http://target.local/product?url=http://example.com",
                request=request,
                scanners="ssrf",
            )
            deadline = loop.time() + 5.0
            task = None
            while loop.time() < deadline:
                task = await store.get(resp["task_id"])
                if task and task["status"] in ("completed", "failed", "cancelled"):
                    break
                await asyncio.sleep(0.02)
            captured["task"] = task
    finally:
        await engine.dispose()

    assert captured["task"]["status"] == "completed"
    assert captured["has_callback_key"] is False
    assert captured["ssrf_depth"] == "fast"
