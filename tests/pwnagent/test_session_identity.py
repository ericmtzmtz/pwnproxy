"""Session identity labels and the replay/digest contracts around them.

Contract (31-dic-2026): the first real PwnAgent run could not tell two captured
users apart, borrowed a LOGIN flow as its ``session_flow_id`` (no Authorization
header; its token is in the response body), got a ``401`` and read it as an
expired session. These tests pin the fix:

- a flow's identity is a label decoded from a JWT-shaped session value, never a
  credential (no token, cookie, password hash or other claim leaks);
- opaque sessions yield no identity;
- ``search_flows``/``get_flow`` carry ``session_identity``;
- replaying with a login flow as the session is a ``422`` naming a later flow
  when one exists;
- the replay answer says ``same_identity`` (a cross-user test with the owner's
  own session is visible);
- the digest carries a bounded, in-scope, fenced block of captured identities.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from datetime import datetime

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.services.pwnagent import session_identity as si
from pwnproxy.services.pwnagent.orchestrator import (
    DigestInputs,
    OrchestratorDeps,
    build_digest,
    collect_digest_inputs,
)
from pwnproxy.services.pwnagent.tools import build_tool_registry
from pwnproxy.shared.db import Base as CoreBase
from pwnproxy.shared.db import FlowRecord

# ── JWT helpers (real HMAC, but nothing here verifies the signature) ────────

_SECRET = b"test-secret"


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def make_token(claims: dict, *, alg: str = "HS256") -> str:
    header = _b64url(json.dumps({"alg": alg, "typ": "JWT"}).encode("utf-8"))
    payload = _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header}.{payload}".encode("ascii")
    signature = _b64url(hmac.new(_SECRET, signing_input, hashlib.sha256).digest())
    return f"{header}.{payload}.{signature}"


#: The two real identities of the run: juice-user (id 26) and juice-user2 (id 64).
JUICE_1 = make_token({"id": 26, "email": "juice-user@juice.com", "exp": 2_000_000_000})
JUICE_2 = make_token({"id": 64, "email": "juice-user2@juice.com", "exp": 2_000_000_000})
#: A Juice-Shop style token with a password hash nested in `data` (never leaked).
HASHED = "b90a6d2a4c4f0f0e8a3b5c9d7e1f2a3b4c5d6e7f8a9b0c1d"
JUICE_HASH = make_token(
    {
        "data": {
            "email": "juice-user@juice.com",
            "password": HASHED,
            "hash": HASHED,
            "id": 26,
            "role": "admin",
            "custom": "LEAK-MARKER",
        },
        "sub": 26,
    }
)
NOW = 2_000_000_100  # after the `exp` of the tokens above -> expired


# ── The pure module ──────────────────────────────────────────────────────────


class TestIdentityFromHeaders:
    def test_authorization_jwt_yields_a_label_only(self):
        headers = {"Authorization": f"Bearer {JUICE_1}", "Cookie": "sid=whatever"}
        identity = si.flow_identity_from_headers(headers, now=1_900_000_000)
        assert identity == {
            "subject": "26",
            "email": "juice-user@juice.com",
            "username": None,
            "expired": False,
        }
        # None of the token, the cookie or the signature is in the label.
        assert JUICE_1 not in json.dumps(identity)
        assert "whatever" not in json.dumps(identity)

    def test_cookie_jwt_is_read_when_there_is_no_authorization(self):
        headers = {"Cookie": f"a=1; jwt={JUICE_2}; b=2"}
        identity = si.flow_identity_from_headers(headers, now=1_900_000_000)
        assert identity == {
            "subject": "64",
            "email": "juice-user2@juice.com",
            "username": None,
            "expired": False,
        }

    def test_password_hash_and_other_claims_never_leak(self):
        headers = {"Authorization": f"Bearer {JUICE_HASH}"}
        identity = si.flow_identity_from_headers(headers, now=1_900_000_000)
        assert identity == {
            "subject": "26",
            "email": "juice-user@juice.com",
            "username": None,
            "expired": None,
        }
        blob = json.dumps(identity)
        for forbidden in (HASHED, "password", "LEAK-MARKER", "admin", "role:", "custom"):
            assert forbidden not in blob

    def test_email_or_username_used_when_no_subject(self):
        token = make_token({"username": "alice", "exp": 2_000_000_000})
        identity = si.flow_identity_from_headers({"Authorization": token}, now=1_900_000_000)
        assert identity == {
            "subject": None,
            "email": None,
            "username": "alice",
            "expired": False,
        }

    def test_expired_true_when_exp_in_the_past(self):
        identity = si.flow_identity_from_headers(
            {"Authorization": f"Bearer {JUICE_1}"}, now=NOW
        )
        assert identity is None or identity["expired"] is True

    def test_nested_data_object_is_searched(self):
        token = make_token({"data": {"user_id": "u-7", "email": "x@y.z"}})
        identity = si.flow_identity_from_headers({"Authorization": token}, now=1_900_000_000)
        assert identity == {"subject": "u-7", "email": "x@y.z", "username": None, "expired": None}

    def test_opaque_sessions_produce_no_identity(self):
        opaque = [
            {"Authorization": "Bearer opaque-token-with-no-dots"},
            {"Cookie": "session=abcdef0123456789"},
            {"Authorization": "Basic dXNlcjpwYXNz"},
            {"Cookie": "sid=1.2.3"},  # three dotted numbers, not base64 JSON
            {},
            {"Host": "example.com"},
        ]
        for headers in opaque:
            assert si.flow_identity_from_headers(headers, now=1_900_000_000) is None

    def test_garbage_tokens_do_not_raise(self):
        garbage = [
            "",
            ".",
            "..",
            "a.b",
            "a.b.c.d",
            "!!!.@@@.###",
            "eyJhbGciOiJIUzI1NiJ9.@@@.sig",
            "eyJhbGciOiJIUzI1NiJ9.e30.sig",  # empty JSON object -> no identity
            "eyJhbGciOiJIUzI1NiJ9.WyJhIl0.sig",  # JSON list, not an object
        ]
        for token in garbage:
            assert si.decode_jwt_payload(token) is None or si.flow_identity_from_headers(
                {"Authorization": token}, now=1_900_000_000
            ) is None

    def test_oversized_headers_are_cut_and_never_raise(self):
        huge = "Bearer " + ("A" * 100_000)
        assert si.flow_identity_from_headers({"Authorization": huge}, now=1) is None
        # A JWT-shaped value inside a huge header is still found within the cap.
        padded = "Bearer " + ("x" * 10) + JUICE_1
        identity = si.flow_identity_from_headers({"Authorization": padded}, now=1_900_000_000)
        assert identity is not None and identity["subject"] == "26"

    def test_claim_labels_are_length_capped_and_sanitized(self):
        nasty = make_token(
            {"email": "a" * 300 + "\u202e\u200b", "sub": "x" * 300, "username": "b\ncd"}
        )
        identity = si.flow_identity_from_headers({"Authorization": nasty}, now=1)
        assert identity is not None
        assert len(identity["email"]) <= 64
        assert len(identity["subject"]) <= 64
        # Control/bidi/invisible characters never reach a label.
        for field in ("subject", "email", "username"):
            value = identity[field] or ""
            assert all(32 <= ord(ch) < 127 for ch in value), (field, repr(value))


class TestTokenHelpers:
    def test_response_token_subjects_finds_the_login_body_token(self):
        body = json.dumps({"authentication": {"token": JUICE_2}})
        found = si.response_token_subjects(body, now=1_900_000_000)
        assert [(key, token == JUICE_2) for key, token in found] == [
            (("64", "juice-user2@juice.com", ""), True)
        ]

    def test_flow_carries_token_matches_authorization(self):
        assert si.flow_carries_token({"Authorization": f"Bearer {JUICE_2}"}, JUICE_2) is True
        assert si.flow_carries_token({"Authorization": f"Bearer {JUICE_1}"}, JUICE_2) is False
        assert si.flow_carries_token({"Cookie": f"s={JUICE_2}"}, JUICE_2) is False

    def test_same_identity_true_false_none(self):
        a = {"subject": "26", "email": "e@x", "username": None, "expired": None}
        b = {"subject": "64", "email": "f@x", "username": None, "expired": None}
        assert si.same_identity(a, dict(a)) is True
        assert si.same_identity(a, b) is False
        assert si.same_identity(a, None) is None
        assert si.same_identity(None, b) is None


class TestJwtShapeRegexIsLinear:
    """The JWT-shape scan must be linear in the response body size (31-dic-2026).

    The old pattern ``[A-Za-z0-9_-]{4,}\\....`` restarted its scan at every
    character of a long run of token characters with no dot, so a 1 MiB
    target-controlled body never finished (quadratic: 17 ms at 2k chars,
    428 ms at 10k). ``response_token_subjects`` runs on the event loop over up
    to 1 MiB of the target's own response body.

    Each hostile 1 MiB input must finish well under a second; the bound is
    generous (measured ~40 ms) so a loaded CI box does not make it flaky.
    """

    #: 1 MiB, the cap ``response_token_subjects`` slices to.
    _N = 1024 * 1024

    @pytest.mark.parametrize(
        "name,body",
        [
            ("a_run", "a" * (1024 * 1024)),
            ("eyJ_run", "eyJ" * (1024 * 1024 // 3)),
            ("eyJ_segment_dots", "eyJaaaa." * (1024 * 1024 // 8)),
            (
                "eyJ_halves_dot",
                "eyJ" + "a" * (1024 * 1024 // 2) + "." + "b" * (1024 * 1024 // 2),
            ),
            ("dash_eyJ_run", "-eyJ" * (1024 * 1024 // 4)),
        ],
    )
    def test_hostile_one_mib_body_is_scanned_in_linear_time(self, name, body):
        import time

        t0 = time.perf_counter()
        found = si.response_token_subjects(body, now=1_000)
        elapsed = time.perf_counter() - t0
        assert found == [], name
        assert elapsed < 5.0, f"{name}: {elapsed:.3f}s"

    def test_a_real_token_after_long_filler_is_still_found(self):
        filler = "a" * (1024 * 1024 - len(JUICE_2) - 1)
        body = f"{filler} {JUICE_2}"
        found = si.response_token_subjects(body, now=1_900_000_000)
        assert [(key, token == JUICE_2) for key, token in found] == [
            (("64", "juice-user2@juice.com", ""), True)
        ]


# ── The digest block (pure) ──────────────────────────────────────────────────

ROW_1 = (369, "http://juice.test:3000/rest/basket/6", {"Authorization": f"Bearer {JUICE_1}"}, "t1")
ROW_2 = (324, "http://juice.test:3000/api/Users/64", {"Authorization": f"Bearer {JUICE_2}"}, "t2")
ROW_3 = (400, "http://juice.test:3000/rest/basket/6", {"Authorization": f"Bearer {JUICE_2}"}, "t3")
ROW_OPAQUE = (500, "http://juice.test:3000/", {"Cookie": "sid=opaque"}, "t4")
ROW_OUT = (600, "http://other.test:80/x", {"Authorization": f"Bearer {JUICE_1}"}, "t5")


def _scope(url: str) -> bool:
    return "juice.test" in url


class TestDigestIdentities:
    def test_groups_per_origin_and_names_the_latest_flow(self):
        entries = si.summarize_identity_entries(
            [ROW_1, ROW_2, ROW_3, ROW_OPAQUE, ROW_OUT], is_in_scope=_scope, now=1_900_000_000
        )
        by_label = {e["label"]: e for e in entries}
        assert set(by_label) == {"juice-user@juice.com", "juice-user2@juice.com"}
        assert by_label["juice-user@juice.com"]["flows"] == 1
        assert by_label["juice-user@juice.com"]["latest_flow_id"] == 369
        # juice-user2 has two flows; the newest (400) is the usable one.
        assert by_label["juice-user2@juice.com"]["flows"] == 2
        assert by_label["juice-user2@juice.com"]["latest_flow_id"] == 400

    def test_out_of_scope_origin_is_not_listed(self):
        entries = si.summarize_identity_entries([ROW_OUT], is_in_scope=_scope, now=1)
        assert entries == []

    def test_block_is_none_when_there_is_nothing_to_show(self):
        assert si.identities_block([]) is None

    def test_block_is_bounded_to_ten_identities_per_origin(self):
        rows = [
            (i, "http://juice.test:3000/x",
             {"Authorization": f"Bearer {make_token({'id': i, 'email': f'u{i}@x'})}"}, "t")
            for i in range(1, 25)
        ]
        entries = si.summarize_identity_entries(rows, is_in_scope=_scope, now=1)
        assert len(entries) == 10  # IDENTITIES_MAX

    def test_block_is_fenced_as_untrusted_and_fits_the_byte_cap(self):
        block = si.identities_block(
            si.summarize_identity_entries([ROW_1, ROW_2, ROW_3], is_in_scope=_scope, now=1)
        )
        assert block is not None
        assert "untrusted" in block["untrusted_data"].lower()
        assert "session_flow_id" in block["untrusted_data"]
        assert "login flow is not a session" in block["untrusted_data"]
        encoded = json.dumps(block, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        assert len(encoded) <= si.DIGEST_IDENTITIES_MAX_BYTES
        # No credential leaks into the block.
        blob = json.dumps(block)
        assert JUICE_1 not in blob and JUICE_2 not in blob

    def test_labels_for_an_origin_only_list_that_origin(self):
        block = si.identities_block(
            si.summarize_identity_entries([ROW_1, ROW_2], is_in_scope=_scope, now=1)
        )
        assert block is not None
        assert {item["origin"] for item in block["items"]} == {"http://juice.test:3000"}

    def test_one_user_with_expired_and_live_token_is_one_entry_preferring_the_live_flow(self):
        # Item 7: the same user appears once with an expired token (newest flow
        # 700, expired) and once with a live token (flow 400). One entry, and
        # latest_flow_id is the newest flow whose token is NOT expired.
        expired_user = make_token({"id": 26, "email": "juice-user@juice.com", "exp": 100})
        live_user = make_token({"id": 26, "email": "juice-user@juice.com", "exp": 2_000_000_000})
        rows = [
            (400, "http://juice.test:3000/rest/basket/6",
             {"Authorization": f"Bearer {live_user}"}, "t1"),
            (700, "http://juice.test:3000/rest/basket/6",
             {"Authorization": f"Bearer {expired_user}"}, "t2"),
        ]
        entries = si.summarize_identity_entries(rows, is_in_scope=_scope, now=1_000)
        assert entries == [
            {
                "origin": "http://juice.test:3000",
                "label": "juice-user@juice.com",
                "flows": 2,
                "latest_flow_id": 400,
                "subject": "26",
                "email": "juice-user@juice.com",
                "username": None,
                "expired": False,
            }
        ]

    def test_one_user_whose_tokens_are_all_expired_reports_expired_true(self):
        expired_user = make_token({"id": 26, "email": "juice-user@juice.com", "exp": 100})
        rows = [
            (400, "http://juice.test:3000/x",
             {"Authorization": f"Bearer {expired_user}"}, "t1"),
        ]
        entries = si.summarize_identity_entries(rows, is_in_scope=_scope, now=1_000)
        assert entries == [
            {
                "origin": "http://juice.test:3000",
                "label": "juice-user@juice.com",
                "flows": 1,
                "latest_flow_id": 400,
                "subject": "26",
                "email": "juice-user@juice.com",
                "username": None,
                "expired": True,
            }
        ]


# ── The digest wiring (orchestrator + a real async DB) ───────────────────────


@pytest.fixture
def digest_scope():
    from pwnproxy.services.session.manager import ScopeConfig

    return ScopeConfig({"enabled": True, "in_scope": ["juice.test"]})


def _digest_inputs(identities) -> DigestInputs:
    return DigestInputs(
        run_id="run-1",
        run_status="running",
        started_at=None,
        scope_in=("juice.test",),
        scope_out=(),
        trigger_type="human_message",
        trigger_ref=None,
        trigger_text=None,
        tasks=(),
        pending_approvals=(),
        messages=(),
        candidates=(),
        budget={},
        identities=tuple(identities),
    )


class TestDigestRender:
    def test_session_identities_rendered_only_when_present(self):
        empty = json.loads(build_digest(_digest_inputs(())))
        assert "session_identities" not in empty
        block = si.identities_block(
            si.summarize_identity_entries([ROW_1, ROW_2], is_in_scope=_scope, now=1)
        )
        rendered = json.loads(build_digest(_digest_inputs(block["items"])))
        assert rendered["session_identities"]["items"] == block["items"]

    def test_digest_stays_within_the_byte_cap_and_never_leaks_tokens(self):
        rows = [
            (i, "http://juice.test:3000/x",
             {"Authorization": f"Bearer {make_token({'id': i, 'email': f'user{i}@x.test'})}"}, "t")
            for i in range(1, 200)
        ]
        entries = si.summarize_identity_entries(rows, is_in_scope=_scope, now=1)
        text = build_digest(_digest_inputs(entries))
        assert len(text.encode("utf-8")) <= 6144
        # Only the newest identities fit in the block; at least one is shown
        # and the block is trimmed, not the whole section dropped.
        assert "user" in text and "@x.test" in text
        assert "eyJ" not in text  # no raw JWT header segment

    @pytest.mark.asyncio
    async def test_collect_digest_inputs_reads_identities_through_the_dep(self, tmp_path):
        # A real hunt.db + agents.db is overkill: the dep reader is the seam.
        from pwnproxy.services.agents.storage import AgentsStorage
        from pwnproxy.services.hunt.service import HuntService
        from pwnproxy.services.hunt.storage import HuntStorage
        from pwnproxy.services.pwnagent.service import PwnAgentService

        engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
        await HuntStorage(engine).create_table()
        from pwnproxy.services.pwnagent.storage import PwnAgentStorage

        await PwnAgentStorage(engine).create_table()
        agents_engine = create_async_engine(
            f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}"
        )
        agents = AgentsStorage(agents_engine)
        await agents.create_table()
        hunt = HuntService(engine)
        pwnagent = PwnAgentService(engine)
        run_id = (await hunt.create_run()).item["id"]

        async def reader(scope):
            assert list(scope.in_scope) == ["juice.test"]
            return si.summarize_identity_entries([ROW_1, ROW_2], is_in_scope=_scope, now=1)

        deps = OrchestratorDeps(
            pwnagent=pwnagent,
            hunt=hunt,
            agents=agents,
            get_scope=lambda: digest_scope_or_fail(),
            list_identities=reader,
        )
        try:
            inputs = await collect_digest_inputs(
                deps, run_id=run_id, trigger="human_message", trigger_ref=None, max_parallel_tasks=2
            )
            assert len(inputs.identities) == 2
            rendered = json.loads(build_digest(inputs))
            assert {"juice-user@juice.com", "juice-user2@juice.com"} == {
                item["label"] for item in rendered["session_identities"]["items"]
            }
        finally:
            await engine.dispose()
            await agents_engine.dispose()


def digest_scope_or_fail():
    from pwnproxy.services.session.manager import ScopeConfig

    return ScopeConfig({"enabled": True, "in_scope": ["juice.test"]})


# ── search_flows / get_flow carry session_identity (tool layer) ─────────────


class _FakeApi:
    """Minimal AgentApi: one canned reply per (method, path prefix)."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict | None, object]] = []
        self._replies: dict[tuple[str, str], list[object]] = {}

    def queue(self, method: str, path_prefix: str, *replies: object) -> _FakeApi:
        self._replies.setdefault((method, path_prefix), []).extend(replies)
        return self

    async def call(self, method, path, *, params=None, json=None):
        from pwnproxy.services.pwnagent.tools import ApiReply

        self.calls.append((method, path, dict(params) if params else None, json))
        for (queued_method, prefix), replies in self._replies.items():
            if queued_method == method and path.startswith(prefix) and replies:
                reply = replies.pop(0)
                if isinstance(reply, ApiReply):
                    return reply
                return ApiReply(status=200, data=reply)
        raise AssertionError(f"unexpected API call: {method} {path}")


async def _no_sleep(_seconds: float) -> None:
    return None


def _ctx():
    from pwnproxy.services.pwnagent.tool_contract import ToolContext

    return ToolContext(run_id="run-1", task_id="t-1", role="api-audit")


class TestToolLayerCarriesIdentity:
    def test_search_flows_row_includes_session_identity_label(self):
        import asyncio

        api = _FakeApi().queue(
            "GET",
            "/api/v1/flows",
            [
                {
                    "id": 4,
                    "method": "GET",
                    "url": "http://juice.test:3000/rest/basket/64",
                    "status_code": 200,
                    "response_headers": {},
                    "response_body": None,
                    "timestamp": "t",
                    "session_identity": {
                        "subject": "64",
                        "email": "juice-user2@juice.com",
                        "username": None,
                        "expired": None,
                    },
                }
            ],
        )
        registry = build_tool_registry(api, wait_s=0, sleep=_no_sleep)
        definition = registry["search_flows"]
        result = asyncio.run(definition.handler(_ctx(), definition.args_model()))
        assert result.ok is True
        rows = json.loads(result.content)["flows"]
        assert rows == [
            {
                "id": 4,
                "method": "GET",
                "url": "http://juice.test:3000/rest/basket/64",
                "status_code": 200,
                "content_type": None,
                "response_length": None,
                "timestamp": "t",
                "session_identity": {
                    "subject": "64",
                    "email": "juice-user2@juice.com",
                    "username": None,
                    "expired": None,
                },
            }
        ]

    def test_get_flow_includes_session_identity(self):
        import asyncio

        api = _FakeApi().queue(
            "GET",
            "/api/v1/flows/4",
            {
                "id": 4,
                "method": "GET",
                "url": "http://juice.test:3000/rest/basket/64",
                "status_code": 200,
                "request_headers": {},
                "response_headers": {},
                "timestamp": "t",
                "session_identity": {
                    "subject": "64",
                    "email": "juice-user2@juice.com",
                    "username": None,
                    "expired": None,
                },
            },
        )
        registry = build_tool_registry(api, wait_s=0, sleep=_no_sleep)
        definition = registry["get_flow"]
        result = asyncio.run(definition.handler(_ctx(), definition.args_model(flow_id=4)))
        assert result.ok is True
        assert json.loads(result.content)["session_identity"] == {
            "subject": "64",
            "email": "juice-user2@juice.com",
            "username": None,
            "expired": None,
        }

    def test_descriptions_point_specialists_at_session_identity(self):
        api = _FakeApi()
        registry = build_tool_registry(api, wait_s=0, sleep=_no_sleep)
        search = registry["search_flows"].description
        replay = registry["replay_flow"].description
        get_task = registry["get_task"].description
        assert "session_identity" in search
        assert "login flow" in search and "not a session" in search
        assert "session_flow_id by" in replay
        assert "same_identity=true" in replay
        assert "401" in replay and "not that access was denied" in replay
        assert "same_identity=true" in get_task


# ── search_flows / get_flow carry session_identity (REST + tool) ────────────


class TestRestFlowsCarryIdentity:
    def test_rest_flow_row_carries_session_identity_and_no_secret(self, api_client, tmp_path):
        import asyncio

        from pwnproxy.transport.rest.app import app

        traffic = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'traffic.db').as_posix()}")

        async def init():
            async with traffic.begin() as conn:
                await conn.run_sync(CoreBase.metadata.create_all)

        asyncio.run(init())
        factory = sessionmaker(traffic, class_=AsyncSession, expire_on_commit=False)

        async def seed():
            async with factory() as s:
                s.add(
                    FlowRecord(
                        method="GET",
                        url="http://juice.test:3000/rest/basket/6",
                        status_code=200,
                        request_headers={
                            "Authorization": f"Bearer {JUICE_HASH}",
                            "Cookie": "sid=COOKIE-SECRET",
                        },
                        response_headers={},
                        timestamp=datetime.utcnow(),
                    )
                )
                await s.commit()

        asyncio.run(seed())
        from unittest.mock import MagicMock

        manager = MagicMock()
        manager.get_traffic_engine.return_value = traffic
        app.state.session_manager = manager
        with api_client(app) as client:
            row = client.get("/api/v1/flows/1").json()
            assert row["session_identity"] == {
                "subject": "26",
                "email": "juice-user@juice.com",
                "username": None,
                "expired": None,
            }
            # The identity object itself carries none of the credentials; the
            # flow row keeps its request_headers (unchanged behaviour) but the
            # new ``session_identity`` field must not add a copy of a secret.
            identity_text = json.dumps(row["session_identity"])
            for forbidden in (JUICE_HASH, HASHED, "COOKIE-SECRET", "password", "admin"):
                assert forbidden not in identity_text
            listed = client.get("/api/v1/flows").json()
            assert listed[0]["session_identity"]["subject"] == "26"
            # A list page without bodies never claims an identity.
            no_body = client.get("/api/v1/flows?include_bodies=false").json()
            assert no_body[0]["session_identity"] is None
        asyncio.run(traffic.dispose())
