"""Live scope verdicts on the stateful probes and on the refresh URL (tasks 0.4 and 0.5).

Two halves, both over the real code:

* **The two stateful actions** (``probe_shadow_routes``, ``probe_ghost_fields``)
  run here through the real ``SessionReader`` (reading two in-memory SQLite
  engines: the real cartographer and traffic stores) and a real live
  ``ScopeConfig`` read on every call, against the **real loopback lab** that
  counts every request it receives: a refusal is proven with zero requests at
  the lab. A ``FakeSessionManager``-like stand-in exposes only ``get_scope``
  and the engine getters; ``update_scope`` replaces the scope mid-sequence,
  exactly as ``SessionManager.update_scope`` does.
* **The refresh URL** (``refresh_identity``) is judged with the same verdict by
  the identity liveness recovery, reached only from the matrix cell path
  (``on_flow`` / scan) — never from an action.

Expected values come from the contract (0.4/0.5) and are written out literally.
"""

from __future__ import annotations

import json

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from pwnproxy.plugins.core.base import PluginContext
from pwnproxy.plugins.core.session_reader import (
    SessionReader,
)
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity
from pwnproxy.plugins.scanners.authorization_matrix.identities.store import IdentityStore
from pwnproxy.plugins.scanners.authorization_matrix.plugin import AuthorizationMatrixPlugin
from pwnproxy.plugins.scanners.authorization_matrix.replay.identity_replayer import IdentityReplayer
from pwnproxy.plugins.scanners.authorization_matrix.stateful_ghost_fields import probe_ghost_fields
from pwnproxy.plugins.scanners.authorization_matrix.stateful_shadow_routes import probe_shadow_routes
from pwnproxy.services.cartographer.schemas import (
    CartographerRunSummary,
    EndpointEntry,
    GhostFieldEntry,
)
from pwnproxy.services.cartographer.storage import CartographerStorage
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.db import FlowRecord, init_db

from ._matrix_lab import Lab, Reply

pytestmark = pytest.mark.asyncio

#: The host the lab lives on; the scope admits it as a host pattern (port stripped).
LAB_HOST = "127.0.0.1"
WRITE_PATH = "/api/orders"
READ_PATH = "/api/orders/42"
SHADOW_PATH = "/api/thing"


def _flow_url(lab: Lab, path: str) -> str:
    return lab.url(path)


class LiveScopeSession:
    """A session manager whose live scope is replaced between two sends.

    Only the surface the real ``SessionReader`` reads: the properties, the
    engine getters (real in-memory SQLite engines, seeded per test), and
    ``get_scope`` returning the scope **in force** each call (``update_scope``
    replaces it, exactly as ``SessionManager.update_scope`` does).
    """

    def __init__(self, scope: ScopeConfig, *, cartographer_engine, traffic_engine) -> None:
        self._scope = scope
        self._cartographer_engine = cartographer_engine
        self._traffic_engine = traffic_engine

    def update_scope(self, scope: ScopeConfig) -> None:
        self._scope = scope

    def get_scope(self) -> ScopeConfig:
        return self._scope

    def get_cartographer_engine(self):
        return self._cartographer_engine

    def get_traffic_engine(self):
        return self._traffic_engine

    @property
    def has_active_session(self) -> bool:
        return True

    @property
    def active_name(self) -> str | None:
        return "test-session"

    @property
    def active_session_name(self) -> str | None:
        return self.active_name


async def _make_cartographer_engine(endpoints=(), ghost_fields=()):
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    storage = CartographerStorage(engine)
    await storage.create_table()
    await storage.save_run(
        CartographerRunSummary(
            run_id="run-1",
            session_id="test-session",
            status="completed",
            started_at="2026-12-23T10:00:00+00:00",
        ),
        endpoints=list(endpoints),
        ghost_fields=list(ghost_fields),
    )
    return engine


async def _make_traffic_engine(flows=(), *, extra_headers: dict[str, str] | None = None):
    """``flows``: ``(method, url, body_or_None)`` tuples, in id order.

    ``extra_headers`` (optional) is added to every flow's captured headers —
    how a test gives the captured flows a ``Host`` header that differs from
    the URL's host (a raw Repeater capture, for instance).
    """
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    await init_db(engine)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        async with session.begin():
            for method, url, body in flows:
                headers = {"content-type": "application/json"} if body else {}
                headers.update(extra_headers or {})
                session.add(
                    FlowRecord(
                        method=method,
                        url=url,
                        request_headers=headers,
                        request_body=body.encode("utf-8") if body is not None else None,
                        status_code=200,
                        response_headers={"content-type": "application/json"},
                        response_body=b"{}",
                        tls=False,
                    )
                )
    return engine


def _scope(*, in_scope=(), out_of_scope=(), enabled=True) -> ScopeConfig:
    return ScopeConfig({"in_scope": list(in_scope), "out_of_scope": list(out_of_scope), "enabled": enabled})


def _endpoint(host: str = LAB_HOST, path_template: str = SHADOW_PATH, risk: str = "high") -> EndpointEntry:
    return EndpointEntry(kind="shadow", method="GET", host=host, path_template=path_template, risk=risk)


def _ghost(
    write_host: str = LAB_HOST, read_host: str = LAB_HOST, field_key: str = "note"
) -> GhostFieldEntry:
    return GhostFieldEntry(
        direction="unsent_entity_field",
        entity_family="order",
        write_method="POST",
        write_host=write_host,
        write_path_template=WRITE_PATH,
        read_host=read_host,
        read_path_template=READ_PATH,
        field_key=field_key,
        inferred_value_type="string",
        classification="high",
        sample_write_flow_id=1,
        sample_read_flow_id=2,
    )


def _identity(host: str = LAB_HOST, label: str = "ana") -> TestIdentity:
    return TestIdentity(
        label=label, hosts=(host,), credential_headers={"Cookie": f"session={label}-SECRET"}
    )


def _attackers(host: str) -> list[TestIdentity]:
    """The attackers a real session's store hands the probes: anonymous + ``ana``."""
    from pwnproxy.plugins.scanners.authorization_matrix.identities.models import anonymous_identity

    return [anonymous_identity(), _identity(host)]


class _CountingReplayer:
    """Records every send and answers from a callable (a lab-backed target)."""

    def __init__(self, responder):
        self.responder = responder
        self.calls: list = []

    async def replay(self, point, payload: str = "", timeout: float = 5.0, evasion_level: str = "none"):
        self.calls.append(point)
        return self.responder(point)


# ---------------------------------------------------------------------------
# probe_shadow_routes under the live scope, with a counting lab
# ---------------------------------------------------------------------------


class _LabShadowTarget:
    """Sends the real request to the lab through the core's ``IdentityReplayer``."""

    def __init__(self, lab: Lab) -> None:
        self._lab = lab
        self.calls: list = []
        self._replayer = IdentityReplayer()

    async def replay(self, point, payload: str = "", timeout: float = 5.0, evasion_level: str = "none"):
        self.calls.append(point)
        response = await self._replayer.replay(point, payload)
        return response

    async def close(self) -> None:
        await self._replayer.close()


async def _shadow_session(lab: Lab, scope: ScopeConfig):
    """A real ``SessionReader`` over one shadow route of the lab, and its engines."""
    cart = await _make_cartographer_engine(endpoints=[_endpoint(LAB_HOST, SHADOW_PATH, "high")])
    traffic = await _make_traffic_engine([("GET", lab.url(SHADOW_PATH), None)])
    session = LiveScopeSession(scope, cartographer_engine=cart, traffic_engine=traffic)
    return session, SessionReader(session), cart, traffic


async def _run_shadow(lab: Lab, scope: ScopeConfig, *, dry_run: bool = False, replayer=None):
    session, reader, cart, traffic = await _shadow_session(lab, scope)
    rplayer = replayer or _LabShadowTarget(lab)
    emitted: list = []
    try:
        result = await probe_shadow_routes(
            reader,
            _attackers(lab.host),
            rplayer,
            lambda finding: emitted.append(finding) or True,
            dry_run=dry_run,
        )
    finally:
        if hasattr(rplayer, "close"):
            await rplayer.close()
        await cart.dispose()
        await traffic.dispose()
    return result, emitted


async def test_shadow_routes_in_scope_sends_and_confirms_as_before(lab: Lab):
    lab.route("GET", SHADOW_PATH, Reply(200, '{"ok": true}'))
    result, emitted = await _run_shadow(lab, _scope(in_scope=[LAB_HOST]))
    assert (result, lab.count("GET", SHADOW_PATH), len(emitted)) == (
        {
            "dry_run": False,
            "routes_probed": 1,
            "requests_sent": 2,
            "findings_emitted": 1,
            "skipped_out_of_scope": 0,
        },
        2,
        1,
    )


async def test_shadow_routes_host_excluded_after_mapping_sends_nothing(lab: Lab):
    """The host left the scope after the map was drawn: zero requests at the lab."""
    lab.route("GET", SHADOW_PATH, Reply(200, '{"ok": true}'))
    result, emitted = await _run_shadow(lab, _scope(in_scope=["other.example.test"]))
    assert (result, lab.seen, emitted) == (
        {
            "dry_run": False,
            "routes_probed": 1,
            "requests_sent": 0,
            "findings_emitted": 0,
            "skipped_out_of_scope": 0,
            "scope_blocked": {"out_of_scope": 2},
        },
        [],
        [],
    )


async def test_shadow_routes_scope_off_sends_nothing_and_says_so(lab: Lab):
    lab.route("GET", SHADOW_PATH, Reply(200, '{"ok": true}'))
    result, emitted = await _run_shadow(lab, _scope(in_scope=[LAB_HOST], enabled=False))
    assert (result, lab.seen, emitted) == (
        {
            "dry_run": False,
            "routes_probed": 1,
            "requests_sent": 0,
            "findings_emitted": 0,
            "skipped_out_of_scope": 0,
            "scope_blocked": {"scope_off": 2},
            "scope_off": True,
        },
        [],
        [],
    )


async def test_shadow_routes_no_include_rules_sends_nothing(lab: Lab):
    lab.route("GET", SHADOW_PATH, Reply(200, '{"ok": true}'))
    result, emitted = await _run_shadow(lab, _scope(in_scope=[]))
    assert (result, lab.seen, emitted) == (
        {
            "dry_run": False,
            "routes_probed": 1,
            "requests_sent": 0,
            "findings_emitted": 0,
            "skipped_out_of_scope": 0,
            "scope_blocked": {"scope_no_rules": 2},
        },
        [],
        [],
    )


async def test_shadow_routes_dry_run_counts_the_omissions_by_reason(lab: Lab):
    result, emitted = await _run_shadow(lab, _scope(in_scope=["other.example.test"]), dry_run=True)
    assert (result, lab.seen, emitted) == (
        {
            "dry_run": True,
            "planned_routes": 0,
            "planned_requests": 0,
            "hosts": [],
            "scope_blocked": {"out_of_scope": 2},
        },
        [],
        [],
    )


async def test_shadow_routes_scope_changed_mid_sequence_blocks_the_rest(lab: Lab):
    """The scope changes after the first identity of a route: the second send is blocked."""
    lab.route("GET", SHADOW_PATH, Reply(200, '{"ok": true}'))
    session, reader, cart, traffic = await _shadow_session(lab, _scope(in_scope=[LAB_HOST]))
    base = _LabShadowTarget(lab)

    class ChangingReplayer:
        def __init__(self) -> None:
            self.calls: list = []

        async def replay(self, point, payload: str = "", timeout: float = 5.0, evasion_level: str = "none"):
            self.calls.append(point)
            value = await base.replay(point, payload)
            if len(self.calls) == 1:
                session.update_scope(_scope(in_scope=["other.example.test"]))
            return value

        async def close(self) -> None:
            await base.close()

    replayer = ChangingReplayer()
    emitted: list = []
    try:
        result = await probe_shadow_routes(reader, _attackers(lab.host), replayer, lambda finding: None)
    finally:
        await cart.dispose()
        await traffic.dispose()
    assert (result, len(replayer.calls), [p.method for p in replayer.calls], lab.count("GET", SHADOW_PATH), emitted) == (
        {
            "dry_run": False,
            "routes_probed": 1,
            "requests_sent": 1,
            "findings_emitted": 0,
            "skipped_out_of_scope": 0,
            "scope_blocked": {"out_of_scope": 1},
        },
        1,
        ["GET"],
        1,
        [],
    )


# ---------------------------------------------------------------------------
# probe_ghost_fields under the live scope, with a counting lab
# ---------------------------------------------------------------------------


class _GhostLabTarget:
    """Persists the POST body on the lab (GET reflects it), through the real replayer."""

    def __init__(self, lab: Lab, before: dict) -> None:
        self._lab = lab
        self.store = dict(before)
        self.calls: list = []
        self._replayer = IdentityReplayer()

    async def replay(self, point, payload: str = "", timeout: float = 5.0, evasion_level: str = "none"):

        self.calls.append(point)
        if point.method.upper() == "POST" and point.original_body:
            self.store.update(json.loads(point.original_body))
        return await self._replayer.replay(point, payload)

    async def close(self) -> None:
        await self._replayer.close()


async def _ghost_session(lab: Lab, scope: ScopeConfig, ghost_field=None, *, headers=None):
    ghosts = [ghost_field or _ghost()]
    cart = await _make_cartographer_engine(ghost_fields=ghosts)
    traffic = await _make_traffic_engine(
        [
            ("POST", lab.url(WRITE_PATH), '{"id": 42}'),
            ("GET", lab.url(READ_PATH), None),
        ],
        extra_headers=headers,
    )
    session = LiveScopeSession(scope, cartographer_engine=cart, traffic_engine=traffic)
    return session, SessionReader(session), cart, traffic


async def _run_ghost(lab: Lab, scope: ScopeConfig, *, dry_run: bool = False, replayer=None, headers=None):
    session, reader, cart, traffic = await _ghost_session(lab, scope, headers=headers)
    rplayer = replayer or _GhostLabTarget(lab, {"id": 42, "note": "old"})
    emitted: list = []
    try:
        result = await probe_ghost_fields(
            reader,
            _attackers(lab.host),
            rplayer,
            lambda finding: emitted.append(finding) or True,
            dry_run=dry_run,
        )
    finally:
        if hasattr(rplayer, "close"):
            await rplayer.close()
        await cart.dispose()
        await traffic.dispose()
    return result, emitted


async def test_ghost_fields_in_scope_runs_the_four_requests(lab: Lab):
    lab.route("GET", READ_PATH, Reply(200, '{"id": 42, "note": "old"}'))
    lab.route("POST", WRITE_PATH, Reply(200, '{"ok": true}'))
    result, emitted = await _run_ghost(lab, _scope(in_scope=[LAB_HOST]))
    assert (result, [m for m, _, _ in lab.seen], lab.count("GET", READ_PATH), lab.count("POST", WRITE_PATH)) == (
        {"dry_run": False, "fields_probed": 1, "requests_sent": 4, "findings_emitted": 0},
        ["GET", "POST", "GET", "POST"],
        2,
        2,
    )


async def test_ghost_fields_host_excluded_sends_nothing(lab: Lab):
    lab.route("GET", READ_PATH, Reply(200, '{"id": 42, "note": "old"}'))
    lab.route("POST", WRITE_PATH, Reply(200, '{"ok": true}'))
    result, emitted = await _run_ghost(lab, _scope(in_scope=["other.example.test"]))
    assert (result, lab.seen, emitted) == (
        {
            "dry_run": False,
            "fields_probed": 0,
            "requests_sent": 0,
            "findings_emitted": 0,
            "scope_blocked": {"out_of_scope": 1},
        },
        [],
        [],
    )


async def test_ghost_fields_scope_off_sends_nothing(lab: Lab):
    lab.route("GET", READ_PATH, Reply(200, '{"id": 42, "note": "old"}'))
    lab.route("POST", WRITE_PATH, Reply(200, '{"ok": true}'))
    result, emitted = await _run_ghost(lab, _scope(in_scope=[LAB_HOST], enabled=False))
    assert (result, lab.seen, emitted) == (
        {
            "dry_run": False,
            "fields_probed": 0,
            "requests_sent": 0,
            "findings_emitted": 0,
            "scope_blocked": {"scope_off": 1},
            "scope_off": True,
        },
        [],
        [],
    )


async def test_ghost_fields_dry_run_counts_the_omissions_by_reason(lab: Lab):
    result, emitted = await _run_ghost(lab, _scope(in_scope=["other.example.test"]), dry_run=True)
    assert (result, lab.seen, emitted) == (
        {
            "dry_run": True,
            "planned_fields": 0,
            "hosts": [LAB_HOST],
            "scope_blocked": {"out_of_scope": 3},
        },
        [],
        [],
    )


async def test_ghost_fields_scope_change_between_write_and_restore_leaves_it_unreverted(lab: Lab):
    """After the write, the scope closes: the read-after and the restore do not go out,
    no finding is emitted from incomplete data, and the unreverted change is stated."""
    lab.route("GET", READ_PATH, Reply(200, '{"id": 42, "note": "old"}'))
    lab.route("POST", WRITE_PATH, Reply(200, '{"ok": true}'))
    session, reader, cart, traffic = await _ghost_session(lab, _scope(in_scope=[LAB_HOST]))
    base = _GhostLabTarget(lab, {"id": 42, "note": "old"})
    written = False

    class CloseAfterWrite:
        def __init__(self) -> None:
            self.calls: list = []

        async def replay(self, point, payload: str = "", timeout: float = 5.0, evasion_level: str = "none"):
            nonlocal written
            self.calls.append(point)
            value = await base.replay(point, payload)
            if point.method.upper() == "POST":
                written = True
                session.update_scope(_scope(in_scope=["other.example.test"]))
            return value

        async def close(self) -> None:
            await base.close()

    replayer = CloseAfterWrite()
    emitted: list = []
    try:
        result = await probe_ghost_fields(
            reader,
            _attackers(lab.host),
            replayer,
            lambda finding: emitted.append(finding) or True,
            dry_run=False,
        )
    finally:
        await cart.dispose()
        await traffic.dispose()
    assert (result, [p.method for p in replayer.calls], emitted, written) == (
        {
            "dry_run": False,
            "fields_probed": 1,
            "requests_sent": 2,
            "findings_emitted": 0,
            "unreverted": ["note"],
            "unreverted_scope_blocked": ["note"],
            "scope_blocked": {"out_of_scope": 2},
        },
        ["GET", "POST"],
        [],
        True,
    )


async def test_ghost_fields_foreign_host_header_is_refused_and_sends_nothing(lab: Lab):
    """The URL is in scope, but the captured ``Host`` header names another host
    (``other.example.test``): a server routing on ``Host`` would answer for a
    host the scope never admitted, so the request is refused and nothing leaves."""
    lab.route("GET", READ_PATH, Reply(200, '{"id": 42, "note": "old"}'))
    lab.route("POST", WRITE_PATH, Reply(200, '{"ok": true}'))
    result, emitted = await _run_ghost(
        lab,
        _scope(in_scope=[LAB_HOST]),
        headers={"Host": "other.example.test"},
    )
    assert (result, lab.seen, emitted) == (
        {
            "dry_run": False,
            "fields_probed": 0,
            "requests_sent": 0,
            "findings_emitted": 0,
            "scope_blocked": {"out_of_scope": 1},
        },
        [],
        [],
    )


async def test_ghost_fields_foreign_host_header_is_refused_in_dry_run_too(lab: Lab):
    """A dry run judges the ``Host`` header of every planned leg the same way:
    three legs refused, nothing planned, counts by reason."""
    result, emitted = await _run_ghost(
        lab,
        _scope(in_scope=[LAB_HOST]),
        dry_run=True,
        headers={"host": "other.example.test"},
    )
    assert (result, lab.seen, emitted) == (
        {
            "dry_run": True,
            "planned_fields": 0,
            "hosts": [LAB_HOST],
            "scope_blocked": {"out_of_scope": 3},
        },
        [],
        [],
    )


async def test_ghost_fields_host_header_equal_to_url_host_is_not_refused(lab: Lab):
    """The same host in the URL and in ``Host`` (port dropped, lowercased) is
    not a divergence: a normal captured flow keeps running exactly as before."""
    lab.route("GET", READ_PATH, Reply(200, '{"id": 42, "note": "old"}'))
    lab.route("POST", WRITE_PATH, Reply(200, '{"ok": true}'))
    result, emitted = await _run_ghost(
        lab,
        _scope(in_scope=[LAB_HOST]),
        headers={"Host": lab.host},
    )
    assert (result, [m for m, _, _ in lab.seen], lab.count("GET", READ_PATH), lab.count("POST", WRITE_PATH)) == (
        {"dry_run": False, "fields_probed": 1, "requests_sent": 4, "findings_emitted": 0},
        ["GET", "POST", "GET", "POST"],
        2,
        2,
    )


async def test_ghost_fields_other_host_header_that_is_in_scope_is_sent(lab: Lab):
    """The ``Host`` header names another host that is itself in scope by a
    wildcard include: it is judged as its own URL, so the scope admits it and
    the probe runs as before — the rule is the scope's, not "different = bad"."""
    lab.route("GET", READ_PATH, Reply(200, '{"id": 42, "note": "old"}'))
    lab.route("POST", WRITE_PATH, Reply(200, '{"ok": true}'))
    result, emitted = await _run_ghost(
        lab,
        _scope(in_scope=[LAB_HOST, "other.example.test"]),
        headers={"Host": "other.example.test"},
    )
    assert (result, [m for m, _, _ in lab.seen], lab.count("GET", READ_PATH), lab.count("POST", WRITE_PATH)) == (
        {"dry_run": False, "fields_probed": 1, "requests_sent": 4, "findings_emitted": 0},
        ["GET", "POST", "GET", "POST"],
        2,
        2,
    )


# ---------------------------------------------------------------------------
# 0.5 — refresh_identity judged with the same verdict (matrix cell path only)
# ---------------------------------------------------------------------------

ANA_COOKIE = "session=ana-SECRET-COOKIE"
BIA_TOKEN = "Bearer bia-SECRET-JWT"


async def _matrix_refresh(lab: Lab, *, isolated_home, scope: ScopeConfig):
    """Run the real plugin's ``on_flow`` with a refreshing attacker and a live scope."""
    cart = await _make_cartographer_engine()
    traffic = await _make_traffic_engine()
    session = LiveScopeSession(scope, cartographer_engine=cart, traffic_engine=traffic)
    reader = SessionReader(session)
    store = IdentityStore(isolated_home / "identities.db")
    try:
        store.add(
            TestIdentity(
                label="ana",
                hosts=(lab.host,),
                credential_headers={"Cookie": ANA_COOKIE},
                seeded_markers=("MARKER",),
            )
        )
        store.add(
            TestIdentity(
                label="bia",
                hosts=(lab.host,),
                credential_headers={"Authorization": BIA_TOKEN},
                refresh_recipe={"method": "POST", "url": lab.url("/token"), "extract": "token"},
            )
        )
    finally:
        store.close()
    plugin = AuthorizationMatrixPlugin(context=PluginContext(config={}, session_reader=reader))
    await plugin.on_load()
    from pwnproxy.shared.models import Flow

    def orders(headers: dict[str, str]) -> Reply:
        # Refused until the refreshed credential is in place (the lab sees the
        # Authorization header the identity replayer sends).
        if "fresh" in headers.get("authorization", ""):
            return Reply(200, '{"order": "MARKER"}')
        return Reply(401, '{"detail": "stale"}')

    try:
        lab.route("POST", "/token", Reply(200, '{"token": "fresh-SECRET"}'))
        lab.route("GET", "/api/orders/8812", orders)
        flow = Flow(
            id="1",
            method="GET",
            url=lab.url("/api/orders/8812"),
            request_headers={"cookie": ANA_COOKIE},
            request_body=None,
            status_code=200,
            response_headers={"content-type": "application/json"},
            response_body=b'{"order": "MARKER"}',
            tls=False,
            session_id="test-session",
        )
        findings = [finding async for finding in plugin.on_flow(flow)]
        summary = plugin.runner.summary.as_dict()
        return findings, summary
    finally:
        await plugin.on_unload()
        await cart.dispose()
        await traffic.dispose()


async def test_refresh_to_a_scoped_out_host_is_not_sent_and_is_not_an_expiry(lab: Lab, isolated_home):
    findings, summary = await _matrix_refresh(
        lab,
        isolated_home=isolated_home,
        scope=_scope(in_scope=[LAB_HOST], out_of_scope=[lab.url("/token")]),
    )
    assert (
        findings,
        [method for method, _, _ in lab.seen],
        summary["expired"],
        summary["refresh_failures"],
        summary["by_verdict"],
    ) == (
        [],
        # Only the two cell replays (anonymous, then bia): the refresh never left.
        ["GET", "GET"],
        [],
        0,
        {"inconclusive": 1, "protected": 1},
    )


async def test_refresh_in_scope_still_runs_as_before(lab: Lab, isolated_home):
    findings, summary = await _matrix_refresh(lab, isolated_home=isolated_home, scope=_scope(in_scope=[LAB_HOST]))
    assert (
        [f.extra["pro"]["verdict"] for f in findings],
        [method for method, _, _ in lab.seen],
        summary["expired"],
        summary["refresh_failures"],
        summary["by_verdict"],
    ) == (
        # The refreshed credential gets through: the leak is confirmed from the retry.
        ["leak"],
        ["GET", "GET", "POST", "GET"],
        [],
        0,
        {"leak": 1, "protected": 1},
    )


async def test_liveness_recovery_reports_a_scope_refusal_not_an_expiry(lab: Lab, isolated_home):
    """``IdentityLiveness.recover`` refuses the refresh URL with the same rule, sends nothing
    and leaves the identity out of the expired set (it is unverified, not dead)."""
    from pwnproxy.plugins.scanners.authorization_matrix.liveness import SCOPE_BLOCKED, IdentityLiveness
    from pwnproxy.plugins.scanners.authorization_matrix.replay.identity_replayer import IdentityReplayer

    store = IdentityStore(isolated_home / "identities.db")
    try:
        bia = TestIdentity(
            label="bia",
            hosts=(lab.host,),
            credential_headers={"Authorization": BIA_TOKEN},
            refresh_recipe={"method": "POST", "url": lab.url("/token"), "extract": "token"},
        )
        store.add(bia)
        liveness = IdentityLiveness(store=store)
        replayer = IdentityReplayer()
        try:
            recovery = await liveness.recover(
                bia, replayer, timeout=5.0, refusal=lambda url: "out_of_scope"
            )
        finally:
            await replayer.close()
    finally:
        store.close()
    assert (recovery.reason, recovery.blocked, recovery.identity, lab.seen, liveness.expired_labels) == (
        SCOPE_BLOCKED,
        "out_of_scope",
        None,
        [],
        set(),
    )


async def test_refresh_scope_refusal_is_inconclusive_and_not_expired(lab: Lab, isolated_home):
    """One cell whose attacker gets 401 and whose refresh URL is out of scope: the cell is
    inconclusive with kind ``refresh-scope-blocked``, nothing of the refresh is sent, and
    the identity is not expired in the store or in the session summary."""
    from pwnproxy.plugins.scanners.authorization_matrix.cells import evaluate_cell
    from pwnproxy.plugins.scanners.authorization_matrix.liveness import IdentityLiveness
    from pwnproxy.plugins.scanners.authorization_matrix.replay.identity_replayer import IdentityReplayer
    from pwnproxy.plugins.scanners.authorization_matrix.snapshots import captured_snapshot
    from pwnproxy.shared.models import Flow

    store = IdentityStore(isolated_home / "identities.db")
    try:
        ana = TestIdentity(
            label="ana", hosts=(lab.host,), credential_headers={"Cookie": ANA_COOKIE},
            seeded_markers=("MARKER",),
        )
        bia = TestIdentity(
            label="bia", hosts=(lab.host,), credential_headers={"Authorization": BIA_TOKEN},
            refresh_recipe={"method": "POST", "url": lab.url("/token"), "extract": "token"},
        )
        store.add(ana)
        store.add(bia)
        lab.route("GET", "/api/orders/8812", Reply(401, '{"detail": "stale"}'))
        lab.route("POST", "/token", Reply(200, '{"token": "fresh-SECRET"}'))
        flow = Flow(
            id="1", method="GET", url=lab.url("/api/orders/8812"),
            request_headers={"cookie": ANA_COOKIE}, request_body=None, status_code=200,
            response_headers={"content-type": "application/json"},
            response_body=b'{"order": "MARKER"}', tls=False, session_id="test-session",
        )
        liveness = IdentityLiveness(store=store)
        replayer = IdentityReplayer()
        try:
            outcome = await evaluate_cell(
                flow=flow,
                baseline=captured_snapshot(flow),
                origin=ana,
                attacker=bia,
                replayer=replayer,
                liveness=liveness,
                timeout=5.0,
                refresh_timeout=5.0,
                refusal=lambda url: "out_of_scope" if url.endswith("/token") else None,
            )
        finally:
            await replayer.close()
            stored_state = store.get("bia").state
    finally:
        store.close()
    assert (
        outcome.verdict.verdict,
        outcome.verdict.kind,
        outcome.refresh,
        lab.count("POST", "/token"),
        liveness.expired_labels,
        stored_state,
    ) == ("inconclusive", "refresh-scope-blocked", "none", 0, set(), "active")
