import tempfile
import types
from unittest.mock import MagicMock

import pytest

from pwnproxy.services.session.manager import ProxyConfig
from pwnproxy.transport.rest.app import app


@pytest.fixture
def test_app(api_client):
    # Setup temporary session manager with proxy_config
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True):
        # Mock proxy engine
        proxy_engine = MagicMock()
        proxy_engine.running = False

        # Mock session manager
        session_mgr = MagicMock()
        session_mgr.get_proxy_engine.return_value = proxy_engine
        # Simple proxy config object
        class ProxyConfig:
            def __init__(self):
                self.capture_enabled = False
                self.host = "127.0.0.1"
                self.port = 8080
                self.ssl_insecure = False
                self.upstream = None
                self.auto_scan_enabled = False
        session_mgr.proxy_config = ProxyConfig()
        session_mgr.has_active_session = False
        session_mgr.mark_unsaved = MagicMock()

        app.state.session_manager = session_mgr
        with api_client(app) as client:
            yield client
        # cleanup automatically

class TestProxyToggle:
    def test_toggle_capture_enabled(self, test_app):
        # initial state should be False
        resp = test_app.put("/api/v1/proxy/toggle")
        assert resp.status_code == 200
        json = resp.json()
        assert json["capture_enabled"] is True

        # second toggle returns to False
        resp = test_app.put("/api/v1/proxy/toggle")
        assert resp.status_code == 200
        json = resp.json()
        assert json["capture_enabled"] is False


class _FakeFlowFilter:
    def __init__(self):
        self.capture_enabled = True

    def set_capture_enabled(self, enabled):
        self.capture_enabled = enabled


class _FakeProxyEngine:
    """Subprocess-shaped engine: flow_filter + send_capture_update."""

    def __init__(self):
        self.running = True
        self.flow_filter = _FakeFlowFilter()
        self.sent_capture: list[bool] = []

    def send_capture_update(self, enabled):
        self.sent_capture.append(enabled)
        return True


class _FakeSessionManager:
    def __init__(self):
        self.proxy_config = ProxyConfig({"capture_enabled": True})
        self.flow_filter = _FakeFlowFilter()
        self.proxy_engine = _FakeProxyEngine()
        self.unsaved_calls = 0

    def get_proxy_engine(self):
        return self.proxy_engine

    def mark_unsaved(self):
        self.unsaved_calls += 1


@pytest.fixture
def toggle_app(api_client):
    manager = _FakeSessionManager()
    intercept_filter = _FakeFlowFilter()
    app.state.session_manager = manager
    app.state.interceptor_controller = types.SimpleNamespace(
        _addon=types.SimpleNamespace(_flow_filter=intercept_filter)
    )
    with api_client(app) as client:
        yield client, manager, intercept_filter


class TestProxyTogglePropagates:
    """Item 3: the toggle must reach the live filter and the worker."""

    def test_toggle_off_reaches_filter_worker_and_interceptor(self, toggle_app):
        client, manager, intercept_filter = toggle_app
        resp = client.put("/api/v1/proxy/toggle")
        assert resp.status_code == 200
        assert resp.json()["capture_enabled"] is False
        assert (
            manager.proxy_config.capture_enabled,
            manager.flow_filter.capture_enabled,
            manager.proxy_engine.flow_filter.capture_enabled,
            intercept_filter.capture_enabled,
        ) == (False, False, False, False)
        assert manager.proxy_engine.sent_capture == [False]

    def test_toggle_back_on_reenables_capture(self, toggle_app):
        client, manager, intercept_filter = toggle_app
        client.put("/api/v1/proxy/toggle")
        resp = client.put("/api/v1/proxy/toggle")
        assert resp.json()["capture_enabled"] is True
        assert (
            manager.flow_filter.capture_enabled,
            manager.proxy_engine.flow_filter.capture_enabled,
            intercept_filter.capture_enabled,
        ) == (True, True, True)
        assert manager.proxy_engine.sent_capture == [False, True]
