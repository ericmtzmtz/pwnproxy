"""The scope verdict of the stateful probes: one decision point, asked before each send.

``probe_shadow_routes`` and ``probe_ghost_fields`` replay requests the session
never sent (or with a body the session never wrote), so every one of them is
self-generated traffic and must respect the live session scope (design D0,
task 0.4). The map's category is not the rule: the scope can change after the
map was drawn, between two identities of the same route, or between a write
and its restore.

Every request of both probes asks :meth:`ScopeLedger.refusal` **right before it
is sent**, with the point the request will really use. The verdict is the live
one: :meth:`~pwnproxy.plugins.core.session_reader.SessionReader.target_blocked_reason`
drops it to ``ScopeConfig.target_blocked_reason`` on every call — with **any**
token, a person's ``full`` token included — and fails closed with
``scope_off`` when no scope can be read. No probe copies the rule: this module
is the only caller, and a refusal is a reason, never a request.

The point is judged whole: its URL and every ``Host`` header it carries (see
:meth:`ScopeLedger.refusal`). A captured flow may name a different host in
``Host`` than in the URL (a raw Repeater flow, for instance), and a server
that routes on ``Host`` would then answer for a host outside the scope while
the connection stays inside it.

Omitted requests are counted by reason in ``scope_blocked`` (also in a dry
run, where the plan is judged the same way); the scope-off case is also flagged
by ``scope_off: True`` on the result.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from pwnproxy.plugins.core.session_reader import SessionReader
from pwnproxy.shared.scan.params import InjectionPoint

#: The reason ``SessionReader.target_blocked_reason`` gives when the scope is off
#: (the same code ``ScopeConfig.target_blocked_reason`` returns).
SCOPE_OFF = "scope_off"


def _host_part(value: str) -> str:
    """The host of a ``Host``-header value, without its port, lowercased.

    Same parsing as :func:`~pwnproxy.services.session.host_judgment.host_part`
    (kept local so this plugin module does not depend on the REST-side policy
    module, whose canary exception does not apply here).
    """
    value = value.strip()
    if not value:
        return ""
    try:
        parsed = urlsplit(f"//{value}")
        if parsed.hostname:
            return parsed.hostname.lower()
    except ValueError:
        pass
    return value.lower()


def _url_host(url: str) -> str:
    """Host of *url* as ``urlsplit`` sees it, lowercased (empty when absent)."""
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


class ScopeLedger:
    """Counts the requests the scope refused, by reason, for one probe run."""

    def __init__(self, reader: SessionReader) -> None:
        self._reader = reader
        self._blocked: dict[str, int] = {}

    def refusal(self, point: InjectionPoint) -> str | None:
        """Why ``point`` may not be sent right now, or ``None`` when it may.

        The URL is judged first, always. Then every ``Host`` header of
        ``point.original_headers`` (name matched case-insensitively) is judged
        as ``<url scheme>://<Host><url path>`` with the same rule, unless its
        host (port dropped, lowercased) equals the URL's host — the same
        divergence rule as
        :func:`~pwnproxy.services.session.host_judgment.judge_host_header`,
        with no canary exception: these probes only replay what the session
        already captured.

        Args:
            point: The point the request is built from.

        Returns:
            The refusal reason (``scope_off``, ``scope_no_rules``,
            ``out_of_scope``...) of the first verdict that refused, or ``None``
            when the live scope allows the whole point.
        """
        reason = self._verdict(point.url)
        if reason is not None:
            return reason
        return self.headers_refusal(point.url, point.original_headers)

    def headers_refusal(self, url: str, headers: dict[str, str] | None) -> str | None:
        """Why a ``Host`` header of *headers* puts *url* out of scope, or ``None``.

        Args:
            url: The URL the request connects to (already judged by the caller
                or judged again here; a refusal of the URL wins first).
            headers: The headers the request will carry, or ``None``.

        Returns:
            The first refusal reason, or ``None`` when every ``Host`` header is
            either the URL's own host or in scope.
        """
        if not headers:
            return None
        scheme = urlsplit(url).scheme
        path = urlsplit(url).path
        url_host = _url_host(url)
        for name, value in headers.items():
            if name.lower() != "host" or not isinstance(value, str):
                continue
            host = _host_part(value)
            if not host or host == url_host:
                continue
            reason = self._verdict(f"{scheme}://{value.strip()}{path}")
            if reason is not None:
                return reason
        return None

    def _verdict(self, url: str) -> str | None:
        reason: object = self._reader.target_blocked_reason(url)
        if reason is None or isinstance(reason, str):
            return reason
        return SCOPE_OFF

    def counted(self, reason: str | None) -> bool:
        """Count ``reason`` when present; return whether the request may go out.

        The answer every send site asks right before sending::

            if not scope.counted(scope.refusal(point)):
                continue

        Args:
            reason: Verdict of :meth:`refusal` for this request.

        Returns:
            ``True`` when the request may be sent, ``False`` when it was refused
            (the refusal was already counted under its reason).
        """
        if reason is not None:
            self._blocked[reason] = self._blocked.get(reason, 0) + 1
            return False
        return True

    @property
    def total(self) -> int:
        """How many requests the scope refused."""
        return sum(self._blocked.values())

    @property
    def scope_off(self) -> bool:
        """Whether anything was refused because the scope is off."""
        return SCOPE_OFF in self._blocked

    def as_dict(self) -> dict[str, int]:
        """``{reason: count}`` for the reasons that refused at least one request."""
        return dict(sorted(self._blocked.items()))

    def scope_fields(self) -> dict[str, object]:
        """The result fields an omitted-requests surface adds when non-empty.

        ``scope_blocked`` carries the per-reason counts and ``scope_off: True``
        flags the case where the scope could not be read; a run with no
        refusal adds neither key.
        """
        fields: dict[str, object] = {}
        if self.total:
            fields["scope_blocked"] = self.as_dict()
        if self.scope_off:
            fields["scope_off"] = True
        return fields
