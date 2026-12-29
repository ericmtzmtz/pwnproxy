"""Contract tests for the per-host LLM node-label pass.

Expected values come from the node-label contract of the cartographer design:

- schema/cache: own ``NODE_LABEL_PROMPT_VERSION`` (never the slice cache's),
  a cache-first ``NodeLabel`` carrying no ``category`` so a branch keeps its
  label when its category changes between runs.
- pass: one manifest per host with EVERY trie-level ``path_prefix``
  (byte-for-byte the key ``tree.py`` publishes), secret redaction, chunked at
  ``MAX_PATHS_PER_LABEL_REQUEST``, capped per run at
  ``MAX_LABEL_REQUESTS_PER_RUN``; in-scope hosts are labeled first, confirmed
  discards are never sent, and a failing host never aborts the pass; a downed
  provider stops the pass after three consecutive client errors.
- tree: attaches ``llm_label`` additively (``label`` untouched), ``None``
  until a run labels the branch; reads never call the provider.

Provider doubles: ``FakeLLMClient`` (scripted queue, the repo standard) for
the failure/answer shapes, and a small echo client that answers whatever
manifest it was sent — the contract the real provider is asked to honour.
"""

from __future__ import annotations

import inspect
import json
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.ai.llm.errors import LLMUnavailable
from pwnproxy.ai.llm.models import LLMResponse
from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.cartographer.discards import DiscardSet, LiveDiscard
from pwnproxy.services.cartographer.merge import MergeRecord
from pwnproxy.services.cartographer.node_labels import (
    MAX_CONSECUTIVE_CLIENT_ERRORS,
    MAX_LABEL_REQUESTS_PER_RUN,
    MAX_PATHS_PER_LABEL_REQUEST,
    NodeLabelBatch,
    NodeLabelItem,
    label_nodes_with_llm,
)
from pwnproxy.services.cartographer.schemas import (
    CART_RULES_VERSION,
    LLM_PROMPT_VERSION,
    NODE_LABEL_PROMPT_VERSION,
    CartographerRunSummary,
    EndpointEntry,
    NodeLabel,
)
from pwnproxy.services.cartographer.storage import (
    CartographerStorage,
    NodeLabelORM,
    _current_node_label_model_id,
)
from pwnproxy.services.cartographer.tree import (
    build_tree_level,
    canonical_segments,
    encode_node_id,
    parse_node_id,
    prefix_from_segments,
)

HOST = "app.acme.example"
MODEL = "test-model"


def _make_storage(tmp_path) -> tuple[Any, CartographerStorage]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'cartographer.db').as_posix()}")
    return engine, CartographerStorage(engine)


async def _storage(tmp_path) -> tuple[Any, CartographerStorage]:
    engine, storage = _make_storage(tmp_path)
    await storage.create_table()
    return engine, storage


def _endpoint(host: str, path: str, **overrides) -> EndpointEntry:
    data: dict[str, Any] = {
        "kind": "observed",
        "method": "GET",
        "host": host,
        "path_template": path,
        "risk": "low",
        "observed_statuses": [200],
        "hit_count": 3,
        "category": "in_scope",
        "evidence": "confirmed",
    }
    data.update(overrides)
    return EndpointEntry(**data)  # type: ignore[arg-type]


class _EchoLabelClient:
    """Provider double answering every manifest prefix with a derived label."""

    model = "echo-1"

    def __init__(self) -> None:
        self.structured_calls: list[tuple[Any, type]] = []
        self.calls: list[Any] = []

    async def generate(self, request):  # noqa: ANN001, ANN201 - provider double
        self.calls.append(request)
        raise AssertionError("echo client: plain generate must not be used")

    async def generate_structured(self, request, schema):  # noqa: ANN001, ANN201
        self.structured_calls.append((request, schema))
        manifest = json.loads(request.messages[-1].content.split("Path prefixes:\n", 1)[1])
        items = [
            {
                "path_prefix": entry["path_prefix"],
                "label": (
                    "host label"
                    if entry["path_prefix"] == ""
                    else f"label:{entry['path_prefix']}"
                ),
            }
            for entry in manifest
        ]
        return schema.model_validate({"labels": items}), LLMResponse(
            text="{}", provider="fake", model=self.model
        )

    def manifests(self) -> list[list[str]]:
        """The ``path_prefix`` list of every structured call, in order."""
        out: list[list[str]] = []
        for request, _schema in self.structured_calls:
            manifest = json.loads(request.messages[-1].content.split("Path prefixes:\n", 1)[1])
            out.append([entry["path_prefix"] for entry in manifest])
        return out


# ── schema ─────────────────────────────────────────────────────────────────────


class TestNodeLabelSchema:
    def test_roundtrip_defaults_and_unknown_keys(self):
        label = NodeLabel(path_prefix="/api", label="api surface")
        assert label.to_dict() == {
            "path_prefix": "/api",
            "label": "api surface",
            "rationale": None,
        }
        assert NodeLabel.from_dict(label.to_dict()) == label
        # Old payloads (no rationale yet) and foreign keys never break it.
        assert NodeLabel.from_dict({"path_prefix": "/x", "label": "x"}) == NodeLabel(
            path_prefix="/x", label="x", rationale=None
        )
        assert NodeLabel.from_dict(
            {"path_prefix": "/x", "label": "x", "rationale": "because", "category": "in_scope"}
        ) == NodeLabel(path_prefix="/x", label="x", rationale="because")

    def test_prompt_version_is_independent_of_the_slice_cache(self):
        assert NODE_LABEL_PROMPT_VERSION == "1.0"
        assert LLM_PROMPT_VERSION == "1.0"
        # Both storage methods default to the LABEL version, not the slice one.
        for method in (CartographerStorage.get_cached_node_labels, CartographerStorage.put_node_labels):
            default = inspect.signature(method).parameters["prompt_version"].default
            assert default == NODE_LABEL_PROMPT_VERSION


# ── cache table ────────────────────────────────────────────────────────────────


class TestNodeLabelCache:
    @pytest.mark.asyncio
    async def test_put_get_roundtrip_isolated_by_host_and_model(self, tmp_path):
        engine, storage = await _storage(tmp_path)
        await storage.put_node_labels(
            HOST,
            MODEL,
            [NodeLabel("", "the whole app"), NodeLabel("/api", "api surface")],
        )
        assert await storage.get_cached_node_labels(HOST, MODEL) == {
            "": NodeLabel("", "the whole app"),
            "/api": NodeLabel("/api", "api surface"),
        }
        assert await storage.get_cached_node_labels("other.example.com", MODEL) == {}
        assert await storage.get_cached_node_labels(HOST, "another-model") == {}
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_upsert_replaces_one_key_and_never_deletes_siblings(self, tmp_path):
        engine, storage = await _storage(tmp_path)
        await storage.put_node_labels("other.example.com", MODEL, [NodeLabel("/keep", "kept")])
        await storage.put_node_labels(HOST, MODEL, [NodeLabel("/api", "first")])
        await storage.put_node_labels(
            HOST, MODEL, [NodeLabel("/api", "second"), NodeLabel("/api/v1", "versioned")]
        )
        assert await storage.get_cached_node_labels(HOST, MODEL) == {
            "/api": NodeLabel("/api", "second"),
            "/api/v1": NodeLabel("/api/v1", "versioned"),
        }
        assert await storage.get_cached_node_labels("other.example.com", MODEL) == {
            "/keep": NodeLabel("/keep", "kept")
        }
        await storage.put_node_labels(HOST, MODEL, [])
        assert await storage.get_cached_node_labels(HOST, MODEL) == {
            "/api": NodeLabel("/api", "second"),
            "/api/v1": NodeLabel("/api/v1", "versioned"),
        }
        await engine.dispose()

    def test_table_key_carries_no_category(self):
        columns = NodeLabelORM.__table__.columns
        assert {column.name for column in columns} == {
            "host",
            "path_prefix",
            "prompt_version",
            "model_id",
            "label",
            "rationale",
            "created_at",
        }
        assert [column.name for column in NodeLabelORM.__table__.primary_key] == [
            "host",
            "path_prefix",
            "prompt_version",
            "model_id",
        ]
        assert NodeLabelORM.__tablename__ == "cartographer_node_labels"


# ── the per-host labeling pass ─────────────────────────────────────────────────


class TestLabelPass:
    @pytest.mark.asyncio
    async def test_use_llm_false_never_touches_the_provider(self, tmp_path):
        engine, storage = await _storage(tmp_path)
        client = FakeLLMClient()  # empty queue: any call would raise
        result = await label_nodes_with_llm(
            [_endpoint(HOST, "/api/users")],
            storage=storage,
            use_llm=False,
            llm_client=client,  # type: ignore[arg-type]
            model_id=MODEL,
        )
        assert result.llm_status == "skipped"
        assert result.requests_made == 0
        assert client.calls == []
        assert client.structured_calls == []
        assert await storage.get_cached_node_labels(HOST, MODEL) == {}
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_labels_every_trie_level_including_the_host_node(self, tmp_path):
        engine, storage = await _storage(tmp_path)
        client = _EchoLabelClient()
        endpoints = [
            _endpoint(HOST, "/api/v1/users/{id}"),
            _endpoint(HOST, "/api/v1/orders"),
            _endpoint(HOST, "/public/health"),
        ]
        result = await label_nodes_with_llm(
            endpoints,
            storage=storage,
            use_llm=True,
            llm_client=client,  # type: ignore[arg-type]
            model_id=MODEL,
        )
        expected_prefixes = [
            "",
            "/api",
            "/api/v1",
            "/api/v1/orders",
            "/api/v1/users",
            "/api/v1/users/{id}",
            "/public",
            "/public/health",
        ]
        assert client.manifests() == [expected_prefixes]
        assert result.llm_status == "ok"
        assert result.hosts_considered == 1
        assert result.hosts_labeled == 1
        assert result.hosts_failed == 0
        assert result.requests_made == 1
        assert result.labels_stored == 8
        cached = await storage.get_cached_node_labels(HOST, MODEL)
        assert cached == {
            prefix: NodeLabel(
                prefix, "host label" if prefix == "" else f"label:{prefix}"
            )
            for prefix in expected_prefixes
        }
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_host_with_nothing_to_label_makes_no_calls(self, tmp_path):
        engine, storage = await _storage(tmp_path)
        await storage.put_node_labels(
            HOST,
            MODEL,
            [NodeLabel("", "old host"), NodeLabel("/api", "old api"), NodeLabel("/api/users", "old users")],
        )
        client = _EchoLabelClient()
        result = await label_nodes_with_llm(
            [_endpoint(HOST, "/api/users")],
            storage=storage,
            use_llm=True,
            llm_client=client,  # type: ignore[arg-type]
            model_id=MODEL,
        )
        assert result.requests_made == 0
        assert result.labels_stored == 0
        assert client.structured_calls == []
        assert client.calls == []
        # The pre-existing labels are served untouched.
        assert (await storage.get_cached_node_labels(HOST, MODEL))["/api"] == NodeLabel(
            "/api", "old api"
        )
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_category_change_between_runs_still_serves_from_cache(self, tmp_path):
        engine, storage = await _storage(tmp_path)
        first = _EchoLabelClient()
        await label_nodes_with_llm(
            [_endpoint(HOST, "/api/users", category="in_scope")],
            storage=storage,
            use_llm=True,
            llm_client=first,  # type: ignore[arg-type]
            model_id=MODEL,
        )
        assert len(first.structured_calls) == 1
        # Same branch, new category: the category-free key still hits.
        second = _EchoLabelClient()
        result = await label_nodes_with_llm(
            [_endpoint(HOST, "/api/users", category="related")],
            storage=storage,
            use_llm=True,
            llm_client=second,  # type: ignore[arg-type]
            model_id=MODEL,
        )
        assert result.requests_made == 0
        assert second.structured_calls == []
        assert (await storage.get_cached_node_labels(HOST, MODEL))["/api/users"] == NodeLabel(
            "/api/users", "label:/api/users"
        )
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_failing_host_does_not_abort_the_run(self, tmp_path):
        engine, storage = await _storage(tmp_path)
        client = FakeLLMClient(
            [
                LLMUnavailable("provider down"),
                NodeLabelBatch(
                    labels=[
                        NodeLabelItem(path_prefix="", label="the store"),
                        NodeLabelItem(path_prefix="/pay", label="payments"),
                    ]
                ),
            ]
        )
        result = await label_nodes_with_llm(
            [_endpoint("aaa.example.com", "/api"), _endpoint("bbb.example.com", "/pay")],
            storage=storage,
            use_llm=True,
            llm_client=client,  # type: ignore[arg-type]
            model_id=MODEL,
        )
        assert result.hosts_failed == 1
        assert result.hosts_labeled == 1
        assert result.labels_stored == 2
        assert await storage.get_cached_node_labels("aaa.example.com", MODEL) == {}
        assert await storage.get_cached_node_labels("bbb.example.com", MODEL) == {
            "": NodeLabel("", "the store"),
            "/pay": NodeLabel("/pay", "payments"),
        }
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_invalid_answer_skips_the_host_and_keeps_the_others(self, tmp_path):
        engine, storage = await _storage(tmp_path)
        client = FakeLLMClient(
            [
                "this is not json",
                NodeLabelBatch(labels=[NodeLabelItem(path_prefix="/ok", label="fine")]),
            ]
        )
        result = await label_nodes_with_llm(
            [_endpoint("aaa.example.com", "/broken"), _endpoint("bbb.example.com", "/ok")],
            storage=storage,
            use_llm=True,
            llm_client=client,  # type: ignore[arg-type]
            model_id=MODEL,
        )
        assert result.llm_status == "degraded"
        assert result.hosts_failed == 1
        assert result.hosts_labeled == 1
        assert await storage.get_cached_node_labels("aaa.example.com", MODEL) == {}
        assert (await storage.get_cached_node_labels("bbb.example.com", MODEL))["/ok"] == NodeLabel(
            "/ok", "fine"
        )
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_unknown_duplicate_and_empty_answers_are_dropped(self, tmp_path):
        engine, storage = await _storage(tmp_path)
        client = FakeLLMClient(
            [
                NodeLabelBatch(
                    labels=[
                        NodeLabelItem(path_prefix="/api", label="api"),
                        NodeLabelItem(path_prefix="/invented", label="nope"),
                        NodeLabelItem(path_prefix="/api", label="duplicate"),
                        NodeLabelItem(path_prefix="", label="   "),
                        NodeLabelItem(path_prefix="/api/v1", label="  versioned  "),
                    ]
                )
            ]
        )
        result = await label_nodes_with_llm(
            [_endpoint(HOST, "/api/v1/users")],
            storage=storage,
            use_llm=True,
            llm_client=client,  # type: ignore[arg-type]
            model_id=MODEL,
        )
        assert result.labels_stored == 2
        assert await storage.get_cached_node_labels(HOST, MODEL) == {
            "/api": NodeLabel("/api", "api"),
            "/api/v1": NodeLabel("/api/v1", "versioned"),
        }
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_manifest_is_redacted_and_labels_map_back_to_originals(self, tmp_path):
        engine, storage = await _storage(tmp_path)
        client = _EchoLabelClient()
        result = await label_nodes_with_llm(
            [_endpoint(HOST, "/users/john.doe@example.com/profile")],
            storage=storage,
            use_llm=True,
            llm_client=client,  # type: ignore[arg-type]
            model_id=MODEL,
        )
        assert result.labels_stored == 4
        sent = client.structured_calls[0][0].messages[-1].content
        assert "@example.com" not in sent
        assert "[REDACTED_EMAIL]" in sent
        cached = await storage.get_cached_node_labels(HOST, MODEL)
        assert set(cached) == {
            "",
            "/users",
            "/users/john.doe@example.com",
            "/users/john.doe@example.com/profile",
        }
        assert cached["/users/john.doe@example.com"].label == "label:/users/[REDACTED_EMAIL]"
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_per_run_request_cap_defers_the_overflow_hosts(self, tmp_path):
        engine, storage = await _storage(tmp_path)
        client = _EchoLabelClient()
        endpoints = [
            _endpoint(f"h{index:02d}.example.com", "/x") for index in range(45)
        ]
        result = await label_nodes_with_llm(
            endpoints,
            storage=storage,
            use_llm=True,
            llm_client=client,  # type: ignore[arg-type]
            model_id=MODEL,
        )
        assert MAX_LABEL_REQUESTS_PER_RUN == 40
        assert result.requests_made == 40
        assert len(client.structured_calls) == 40
        assert await storage.get_cached_node_labels("h39.example.com", MODEL) != {}
        assert await storage.get_cached_node_labels("h40.example.com", MODEL) == {}
        assert await storage.get_cached_node_labels("h44.example.com", MODEL) == {}
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_long_manifest_is_chunked_at_the_request_cap(self, tmp_path):
        engine, storage = await _storage(tmp_path)
        client = _EchoLabelClient()
        endpoints = [_endpoint(HOST, f"/p{index:03d}") for index in range(130)]
        result = await label_nodes_with_llm(
            endpoints,
            storage=storage,
            use_llm=True,
            llm_client=client,  # type: ignore[arg-type]
            model_id=MODEL,
        )
        assert MAX_PATHS_PER_LABEL_REQUEST == 60
        assert [len(manifest) for manifest in client.manifests()] == [60, 60, 11]
        assert result.requests_made == 3
        assert result.labels_stored == 131
        cached = await storage.get_cached_node_labels(HOST, MODEL)
        assert cached[""] == NodeLabel("", "host label")
        assert cached["/p129"] == NodeLabel("/p129", "label:/p129")
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_no_endpoints_and_no_client_degrade_without_calls(self, tmp_path):
        engine, storage = await _storage(tmp_path)
        client = _EchoLabelClient()
        empty = await label_nodes_with_llm(
            [],
            storage=storage,
            use_llm=True,
            llm_client=client,  # type: ignore[arg-type]
            model_id=MODEL,
        )
        assert empty.llm_status == "ok"
        assert empty.requests_made == 0
        assert client.structured_calls == []

        unconfigured = await label_nodes_with_llm(
            [_endpoint(HOST, "/api")],
            storage=storage,
            use_llm=True,
            llm_client=None,
            allow_config_fallback=False,
            model_id=MODEL,
        )
        assert unconfigured.llm_status == "degraded"
        assert unconfigured.requests_made == 0
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_in_scope_hosts_are_labeled_before_related_and_third_parties(self, tmp_path):
        engine, storage = await _storage(tmp_path)
        client = _EchoLabelClient()
        endpoints = [
            _endpoint(f"a{index:02d}.vendor.test", "/x", category="third_party")
            for index in range(40)
        ]
        endpoints += [
            _endpoint("z.scope.test", "/api", category="in_scope"),
            _endpoint("m.partner.test", "/app", category="related"),
        ]
        result = await label_nodes_with_llm(
            endpoints,
            storage=storage,
            use_llm=True,
            llm_client=client,  # type: ignore[arg-type]
            model_id=MODEL,
        )
        hosts_called = [
            request.messages[-1].content.split("Host: ", 1)[1].split("\n", 1)[0]
            for request, _schema in client.structured_calls
        ]
        assert {
            "requests_made": result.requests_made,
            "hosts_called": hosts_called,
            "scope_labeled": bool(await storage.get_cached_node_labels("z.scope.test", MODEL)),
            "related_labeled": bool(await storage.get_cached_node_labels("m.partner.test", MODEL)),
            "third_party_first_labeled": bool(
                await storage.get_cached_node_labels("a00.vendor.test", MODEL)
            ),
            "overflow_deferred": [
                bool(await storage.get_cached_node_labels(f"a{i:02d}.vendor.test", MODEL))
                for i in (37, 38, 39)
            ],
        } == {
            "requests_made": 40,
            "hosts_called": ["z.scope.test", "m.partner.test"]
            + [f"a{index:02d}.vendor.test" for index in range(38)],
            "scope_labeled": True,
            "related_labeled": True,
            "third_party_first_labeled": True,
            "overflow_deferred": [True, False, False],
        }
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_confirmed_discarded_branches_are_never_sent(self, tmp_path):
        engine, storage = await _storage(tmp_path)
        discards = DiscardSet(
            [
                LiveDiscard(1, HOST, "/api/secret", "active", "static_content"),
                LiveDiscard(2, HOST, "/api/proposed", "proposed", "dead_code"),
                LiveDiscard(3, "gone.example.com", "", "active", "telemetry"),
            ]
        )
        client = _EchoLabelClient()
        result = await label_nodes_with_llm(
            [
                _endpoint(HOST, "/api/secret/tokens"),
                _endpoint(HOST, "/api/proposed/jobs"),
                _endpoint(HOST, "/api/open/health"),
                _endpoint("gone.example.com", "/anything"),
            ],
            storage=storage,
            use_llm=True,
            llm_client=client,  # type: ignore[arg-type]
            model_id=MODEL,
            is_discarded=lambda entry: discards.covers_endpoint(
                entry.host, entry.path_template
            ),
        )
        sent = client.structured_calls[0][0].messages[-1].content
        assert {
            "manifests": client.manifests(),
            "requests_made": result.requests_made,
            "secret_in_payload": "secret" in sent,
            "gone_host_labels": await storage.get_cached_node_labels("gone.example.com", MODEL),
        } == {
            "manifests": [
                [
                    "",
                    "/api",
                    "/api/open",
                    "/api/open/health",
                    "/api/proposed",
                    "/api/proposed/jobs",
                ]
            ],
            "requests_made": 1,
            "secret_in_payload": False,
            "gone_host_labels": {},
        }
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_provider_outage_stops_after_consecutive_client_errors(self, tmp_path):
        engine, storage = await _storage(tmp_path)
        endpoints = [_endpoint(f"h{index:02d}.example.com", "/x") for index in range(10)]
        client = FakeLLMClient([LLMUnavailable("provider down") for _ in range(10)])
        result = await label_nodes_with_llm(
            endpoints,
            storage=storage,
            use_llm=True,
            llm_client=client,  # type: ignore[arg-type]
            model_id=MODEL,
        )
        hosts_called = [
            request.messages[-1].content.split("Host: ", 1)[1].split("\n", 1)[0]
            for request, _schema in client.structured_calls
        ]
        assert {
            "constants": MAX_CONSECUTIVE_CLIENT_ERRORS,
            "calls": len(client.structured_calls),
            "requests_made": result.requests_made,
            "hosts_called": hosts_called,
            "llm_status": result.llm_status,
            "hosts_labeled": result.hosts_labeled,
            "hosts_failed": result.hosts_failed,
            "note_mentions_stop": "stopped" in result.llm_note,
        } == {
            "constants": 3,
            "calls": 3,
            "requests_made": 3,
            "hosts_called": ["h00.example.com", "h01.example.com", "h02.example.com"],
            "llm_status": "degraded",
            "hosts_labeled": 0,
            "hosts_failed": 3,
            "note_mentions_stop": True,
        }
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_invalid_answer_does_not_count_as_a_provider_outage(self, tmp_path):
        engine, storage = await _storage(tmp_path)
        endpoints = [_endpoint(f"h{index:02d}.example.com", "/x") for index in range(8)]
        client = FakeLLMClient(
            [
                LLMUnavailable("provider down"),
                LLMUnavailable("provider down"),
                "this is not json",
                LLMUnavailable("provider down"),
                LLMUnavailable("provider down"),
                LLMUnavailable("provider down"),
                NodeLabelBatch(labels=[NodeLabelItem(path_prefix="/x", label="never")]),
            ]
        )
        result = await label_nodes_with_llm(
            endpoints,
            storage=storage,
            use_llm=True,
            llm_client=client,  # type: ignore[arg-type]
            model_id=MODEL,
        )
        hosts_called = [
            request.messages[-1].content.split("Host: ", 1)[1].split("\n", 1)[0]
            for request, _schema in client.structured_calls
        ]
        assert {
            "calls": len(client.structured_calls),
            "hosts_called": hosts_called,
            "llm_status": result.llm_status,
            "hosts_failed": result.hosts_failed,
            "hosts_labeled": result.hosts_labeled,
        } == {
            "calls": 6,
            "hosts_called": [f"h{index:02d}.example.com" for index in range(6)],
            "llm_status": "degraded",
            "hosts_failed": 6,
            "hosts_labeled": 0,
        }
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_stored_label_is_short_one_line_and_control_free(self, tmp_path):
        engine, storage = await _storage(tmp_path)
        raw = "  Admin\t\u202ePanel\n\x00line2  " + "a" * 100
        client = FakeLLMClient(
            [NodeLabelBatch(labels=[NodeLabelItem(path_prefix="", label=raw)])]
        )
        await label_nodes_with_llm(
            [_endpoint(HOST, "/admin")],
            storage=storage,
            use_llm=True,
            llm_client=client,  # type: ignore[arg-type]
            model_id=MODEL,
        )
        label = (await storage.get_cached_node_labels(HOST, MODEL))[""].label
        assert {
            "label": label,
            "length": len(label),
            "printable": all(ch.isprintable() for ch in label),
            "single_line": "\n" not in label and "\r" not in label,
        } == {
            "label": "Admin Panel line2 " + "a" * 42,
            "length": 60,
            "printable": True,
            "single_line": True,
        }
        await engine.dispose()


# ── tree attachment (pure builders) ────────────────────────────────────────────


def _row(row_id: int, *, host: str = HOST, path: str, method: str = "GET") -> MergeRecord:
    data: dict[str, Any] = {
        "kind": "shadow",
        "method": method,
        "host": host,
        "path_template": path,
        "operation_key": "",
        "source_asset": "",
        "risk": "medium",
        "body_keys": [],
        "query_keys": [],
        "required_gates": [],
        "sink_tags": [],
        "observed_statuses": [200],
        "hit_count": 1,
        "slice_snippet": "",
        "semantic_notes": "",
        "category": "in_scope",
        "host_source": "literal",
        "bundle_offset": 0,
        "candidate_hosts": [host] if host else [],
        "can_target": True,
    }
    return MergeRecord(data=data, row_id=row_id, run_ordinal=0, run_rules_version="2.0")


class TestTreeAttachment:
    @pytest.mark.asyncio
    async def test_real_node_key_roundtrip_through_the_cache(self, tmp_path):
        """The cache key is byte-for-byte the prefix the tree publishes."""
        engine, storage = await _storage(tmp_path)
        rows = [
            _row(1, path="/api/v1/users/12345"),
            _row(2, path="/api/v1/users/67890", method="POST"),
        ]
        segments = canonical_segments("/api/v1/users/12345")
        assert segments == ("api", "v1", "users", "{id}")
        prefix = prefix_from_segments(segments)
        node_id = encode_node_id("in_scope", HOST, prefix)
        parsed = parse_node_id(node_id)
        assert parsed.path_prefix == "/api/v1/users/{id}"

        await storage.put_node_labels(
            HOST, MODEL, [NodeLabel(path_prefix=parsed.path_prefix, label="user accounts")]
        )
        cached = await storage.get_cached_node_labels(HOST, MODEL)
        assert cached == {"/api/v1/users/{id}": NodeLabel("/api/v1/users/{id}", "user accounts")}

        level = build_tree_level(
            rows,
            node=parsed,
            node_labels={HOST: {parsed.path_prefix: "user accounts"}},
        )
        node_payload = level["node"]
        assert node_payload["id"] == node_id
        assert node_payload["path_prefix"] == "/api/v1/users/{id}"
        assert node_payload["label"] == "/api/v1/users/{id}"  # syntactic, untouched
        assert node_payload["llm_label"] == "user accounts"
        await engine.dispose()

    def test_category_and_host_levels_carry_their_labels(self):
        rows = [
            _row(1, path="/api/x"),
            _row(2, path="/api/y"),
            _row(3, host="b.acme.example", path="/only"),
        ]
        labels = {HOST: {"": "app a"}, "b.acme.example": {"": "app b"}}
        root = build_tree_level(rows, node=None, node_labels=labels)
        assert [(c["label"], c["llm_label"]) for c in root["children"]] == [("in_scope", None)]

        category = build_tree_level(rows, node=parse_node_id("in_scope"), node_labels=labels)
        assert category["node"]["llm_label"] is None
        assert {c["host"]: (c["label"], c["llm_label"]) for c in category["children"]} == {
            HOST: (HOST, "app a"),
            "b.acme.example": ("b.acme.example", "app b"),
        }

    def test_path_levels_carry_labels_and_absent_stays_none(self):
        rows = [
            _row(1, path="/api/v1/users"),
            _row(2, path="/api/v1/orders"),
            _row(3, path="/api/v2/items"),
            _row(4, path="/api/v2/tags"),
        ]
        labels = {HOST: {"/api": "api surface", "/api/v1": "version one"}}
        host_level = build_tree_level(
            rows, node=parse_node_id(encode_node_id("in_scope", HOST)), node_labels=labels
        )
        assert host_level["node"]["llm_label"] is None  # no "" label stored
        assert [(c["label"], c["llm_label"]) for c in host_level["children"]] == [
            ("/api", "api surface")
        ]

        api_level = build_tree_level(
            rows,
            node=parse_node_id(encode_node_id("in_scope", HOST, "/api")),
            node_labels=labels,
        )
        assert {c["label"]: c["llm_label"] for c in api_level["children"]} == {
            "/api/v1": "version one",
            "/api/v2": None,
        }

    def test_without_labels_every_payload_paints_unchanged(self):
        rows = [_row(1, path="/api/x"), _row(2, path="/api/y")]
        category = build_tree_level(rows, node=parse_node_id("in_scope"))
        assert category["node"]["llm_label"] is None
        assert [c["llm_label"] for c in category["children"]] == [None]
        assert category["children"][0]["label"] == HOST


# ── storage.get_tree integration ───────────────────────────────────────────────


async def _seed_label_scenario(storage: CartographerStorage) -> None:
    await storage.save_run(
        CartographerRunSummary(
            run_id="run-1",
            session_id="sess-a",
            status="completed",
            rules_version=CART_RULES_VERSION,
        ),
        endpoints=[
            _endpoint(HOST, "/api/v1/users/{id}", kind="shadow"),
            _endpoint(HOST, "/api/v1/users/{id}", kind="shadow", method="POST"),
            _endpoint(HOST, "/api/v1/orders", kind="shadow"),
        ],
    )


class TestStorageTreeLabels:
    @pytest.mark.asyncio
    async def test_get_tree_attaches_labels_at_every_level(self, tmp_path):
        engine, storage = await _storage(tmp_path)
        await _seed_label_scenario(storage)
        model_id = _current_node_label_model_id()
        await storage.put_node_labels(
            HOST,
            model_id,
            [
                NodeLabel("", "the app"),
                NodeLabel("/api/v1", "versioned api"),
                NodeLabel("/api/v1/users/{id}", "one user"),
            ],
        )

        root = await storage.get_tree()
        assert [(c["label"], c["llm_label"]) for c in root["children"]] == [("in_scope", None)]

        category = await storage.get_tree(node="in_scope")
        assert [(c["label"], c["llm_label"]) for c in category["children"]] == [
            (HOST, "the app")
        ]

        host_level = await storage.get_tree(node=category["children"][0]["id"])
        assert host_level["node"]["llm_label"] == "the app"
        assert [(c["label"], c["llm_label"]) for c in host_level["children"]] == [
            ("/api/v1", "versioned api")
        ]

        v1_level = await storage.get_tree(node=host_level["children"][0]["id"])
        assert v1_level["node"]["label"] == "/api/v1"
        assert v1_level["node"]["llm_label"] == "versioned api"
        assert [(c["label"], c["llm_label"]) for c in v1_level["children"]] == [
            ("/api/v1/users/{id}", "one user")
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_get_tree_without_any_label_serves_none(self, tmp_path):
        engine, storage = await _storage(tmp_path)
        await _seed_label_scenario(storage)
        category = await storage.get_tree(node="in_scope")
        assert [c["llm_label"] for c in category["children"]] == [None]
        host_level = await storage.get_tree(node=category["children"][0]["id"])
        assert host_level["node"]["llm_label"] is None
        assert [c["llm_label"] for c in host_level["children"]] == [None]
        await engine.dispose()
