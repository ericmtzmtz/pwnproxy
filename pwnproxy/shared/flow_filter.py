import logging
import os
from collections.abc import Callable

from pwnproxy.services.session.manager import ScopeConfig

logger = logging.getLogger(__name__)

#: Why the automatic scan of captured traffic is not running, in words the user
#: can act on. Published verbatim by the API and shown by the Web UI, so the
#: client never recomputes the rule: it only shows this sentence.
AUTO_SCAN_BLOCKED_SWITCH_OFF = (
    "Auto-scan is off for this session. Turn it on in the Proxy page."
)


def auto_scan_enabled() -> bool:
    """Whether captured flows may be handed to the active scanners at all.

    ``PWNPROXY_AUTO_SCAN=false`` is the global kill switch: flows are still
    captured, stored and announced on ``flow_stored``/``response``, but no
    scanner receives them. Read on every call so the worker subprocess and
    the main process agree on the value they inherited at spawn/boot.

    This module is the **only** reader of that variable: every other layer
    asks :meth:`FlowFilter.allow_active_scan` or
    :meth:`FlowFilter.active_scan_blocked_reason`.
    """
    return os.environ.get("PWNPROXY_AUTO_SCAN", "true").strip().lower() != "false"


class FlowFilter:
    def __init__(
        self,
        scope_config: ScopeConfig,
        scope_provider: Callable[[], ScopeConfig] | None = None,
        auto_scan_provider: Callable[[], bool] | None = None,
    ):
        """Filter that answers the capture and the active-scan questions.

        Args:
            scope_config: Scope in force when the filter is built.
            scope_provider: Optional live source (e.g.
                ``SessionManager.get_scope``). When given, every decision
                re-reads the scope from it, because ``update_scope``/``load``
                *replace* the ``ScopeConfig`` instance and a holder created once
                would keep answering with the old rules. ``set_scope`` remains
                the explicit hot-swap for holders without a provider.
            auto_scan_provider: Optional live source of the per-session
                auto-scan switch (e.g. a lambda reading
                ``SessionManager.proxy_config.auto_scan_enabled``). When given
                it wins over ``set_auto_scan_enabled``; without one the switch
                is the local field, which starts **off** (fail closed: a
                holder nobody wired never scans a host).
        """
        self._scope = scope_config
        self._scope_provider = scope_provider
        self._auto_scan_provider = auto_scan_provider
        self._capture_enabled = True
        #: Effect-free default: only an explicit ``set_auto_scan_enabled(True)``
        #: (or a provider answering True) lets captured flows reach a scanner.
        self._auto_scan_enabled = False

    def _current_scope(self) -> ScopeConfig:
        """The scope in force right now (see ``scope_provider``)."""
        if self._scope_provider is not None:
            self._scope = self._scope_provider()
        return self._scope

    def allow(self, url: str) -> bool:
        if not self._capture_enabled:
            return False
        return self._current_scope().is_in_scope(url)

    @property
    def auto_scan_enabled(self) -> bool:
        """The per-session auto-scan switch in force right now."""
        if self._auto_scan_provider is not None:
            return bool(self._auto_scan_provider())
        return self._auto_scan_enabled

    def set_auto_scan_enabled(self, enabled: bool) -> None:
        """Set the per-session switch (ignored while a provider is wired)."""
        old = self._auto_scan_enabled
        self._auto_scan_enabled = enabled
        if old != enabled:
            logger.info(f"Auto-scan {'enabled' if enabled else 'disabled'}")

    def allow_active_scan(self, url: str) -> bool:
        """Whether ``url`` may be handed to the active scanners.

        Three conditions, all required: the ``PWNPROXY_AUTO_SCAN`` env brake
        (:func:`auto_scan_enabled`), the per-session switch
        (:attr:`auto_scan_enabled`) and the target-policy rule
        (:meth:`ScopeConfig.target_allowed` — scope on with at least one
        include rule and the URL inside it). Capture and history keep using
        :meth:`allow`, which is unchanged: with any of them off everything is
        still captured and stored, it just never reaches a plugin.

        Args:
            url: Absolute URL of the captured flow.

        Returns:
            ``True`` when the flow may be published on the ``flow``/``done``
            channels the plugins consume.
        """
        if not auto_scan_enabled():
            return False
        if not self.auto_scan_enabled:
            return False
        return self._current_scope().target_allowed(url)

    def allow_scan_gate(self, url: str) -> bool:
        """Whether an explicitly requested scan may reach the scanners.

        The crawler's ``scan_while_crawl`` uses this: the user asked for that
        scan, so the per-session auto-scan switch does **not** apply. Only the
        env brake and the target policy rule, in the same order as
        :meth:`allow_active_scan`.
        """
        if not auto_scan_enabled():
            return False
        return self._current_scope().target_allowed(url)

    def active_scan_blocked_reason(self) -> str | None:
        """Why automatic scanning is blocked, in words, or ``None``.

        First match wins: the env brake, the per-session switch, then the
        scope sentences. A URL outside the scope is reported as blocked by
        :meth:`allow_active_scan` but the scope sentences cover only the
        global gate — as in :meth:`ScopeConfig.active_scan_blocked_reason`.
        """
        if not auto_scan_enabled():
            return "Auto-scan is disabled (PWNPROXY_AUTO_SCAN=false)."
        if not self.auto_scan_enabled:
            return AUTO_SCAN_BLOCKED_SWITCH_OFF
        return self._current_scope().active_scan_blocked_reason()

    def set_scope(self, scope_config) -> None:
        """Hot-swap the scope config without rebuilding the filter.

        Used by the proxy worker on scope reload so the live relay and storage
        addons (which hold a stable reference to this instance) pick up the new
        scope immediately. Ignored while a ``scope_provider`` is wired: there the
        owner of the scope is the source of truth.
        """
        self._scope = scope_config

    @property
    def capture_enabled(self) -> bool:
        return self._capture_enabled

    def set_capture_enabled(self, enabled: bool) -> None:
        old = self._capture_enabled
        self._capture_enabled = enabled
        if old != enabled:
            logger.info(f"Capture {'enabled' if enabled else 'disabled'}")
