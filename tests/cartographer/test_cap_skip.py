"""Cap-skip contract (Bug B) at the cartographer layer + Eric's re-run scenario.

A slice whose provider answer terminated at the output cap is an EXPLICIT SKIP:
zero schema retries for that slice in this run, a negative-cache entry under
the same ``(slice_sha1, prompt version, model#effort)`` key family so future
runs never burn tokens on it again, previous annotations kept (read-side
monotonicity), and an honest state in the run summary. The end-to-end classes
reproduce Eric's field report (session example-session): run 1 enriched with good LLM
notes, run 2 degraded or cap-skipped — the default map view must still show
run-1 data with run-2's honest status.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.ai.llm.errors import LLMOutputTruncated, LLMTimeout
from pwnproxy.ai.llm.models import LLMResponse
from pwnproxy.ai.llm.testing import FakeLLMClient
from pwnproxy.services.cartographer.enhancement_cache import LEN_SKIP_MARKER, len_skip_payload
from pwnproxy.services.cartographer.js_slicer import SliceRecord
from pwnproxy.services.cartographer.schemas import BoundaryEntry, EndpointEntry
from pwnproxy.services.cartographer.semantic import (
    SliceSemanticAnnotation,
    enrich_with_llm,
)
from pwnproxy.services.cartographer.service import CartographerRunConfig, CartographerService
from pwnproxy.services.cartographer.storage import CartographerStorage
from pwnproxy.shared.db import Base, FlowRecord

SLICE_TEXT = 'fetch("/api/admin/panel", {method: "POST", headers: {"X-Role": "admin"}})'


def _make_storage(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'cartographer.db').as_posix()}")
    return engine, CartographerStorage(engine)


def _slice(sha1: str = "sha1-a", score: int = 10, text: str = SLICE_TEXT) -> SliceRecord:
    # D8 positional gating: the slice window must actually cover the fixture
    # entry (``bundle_offset=100`` in ``_endpoint``) or nothing is annotated.
    return SliceRecord(
        slice_sha1=sha1,
        score=score,
        text=text,
        source_asset="app.js",
        start_offset=0,
        end_offset=1000,
    )


def _endpoint(**overrides) -> EndpointEntry:
    data = {
        "kind": "shadow",
        "method": "POST",
        "host": "",
        "path_template": "/api/admin/panel",
        "source_asset": "app.js",
        "risk": "medium",
        "body_keys": ["role"],
        "slice_snippet": SLICE_TEXT,
        "bundle_offset": 100,
    }
    data.update(overrides)
    return EndpointEntry(**data)


def _boundary(**overrides) -> BoundaryEntry:
    data = {
        "boundary_type": "postmessage",
        "source_asset": "app.js",
        "offset": 0,
        "risk": "medium",
        "slice_snippet": SLICE_TEXT,
    }
    data.update(overrides)
    return BoundaryEntry(**data)


class CapSkippingClient:
    """Duck-typed stand-in for UnifiedLLMClient under an output-cap provider.

    Mirrors the real client contract established in ``client.py``: a capped
    answer raises ``LLMOutputTruncated`` instead of returning or retrying.
    """

    def __init__(self, model: str = "cap-model"):
        self.model = model
        self.calls: list = []

    async def generate_structured(self, request, schema):  # noqa: ANN001, ANN201
        self.calls.append(request)
        raise LLMOutputTruncated(
            message=f"output hit the token cap ({request.max_tokens}/{request.max_tokens} tokens)"
        )


class TestCapSkip:
    @pytest.mark.asyncio
    async def test_cap_termination_is_an_explicit_skip_not_a_degradation(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        endpoint = _endpoint()
        boundary = _boundary()
        client = CapSkippingClient()

        result = await enrich_with_llm(
            [_slice()],
            endpoints=[endpoint],
            boundaries=[boundary],
            storage=storage,
            use_llm=True,
            llm_client=client,
        )

        assert result.llm_status == "ok"  # a skip is not a provider failure
        assert result.slices_len_skipped == 1
        assert result.slices_queried == 0
        assert len(client.calls) == 1  # zero schema retries for this slice
        assert "cap" in result.llm_note  # honest, visible state
        assert endpoint.semantic_notes == ""  # nothing fabricated
        assert boundary.semantic_notes == ""
        cached = await storage.get_cached_slice_annotation("sha1-a", "cap-model")
        assert cached == len_skip_payload() == {LEN_SKIP_MARKER: True}
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_second_run_never_queries_the_provider_for_a_skipped_slice(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        first = CapSkippingClient()
        await enrich_with_llm(
            [_slice()],
            endpoints=[_endpoint()],
            boundaries=[_boundary()],
            storage=storage,
            use_llm=True,
            llm_client=first,
        )

        # Empty queue: ANY provider contact would raise and degrade the run.
        second = FakeLLMClient()
        second.model = "cap-model"  # same cache-key family as the first run
        result = await enrich_with_llm(
            [_slice()],
            endpoints=[_endpoint()],
            boundaries=[_boundary()],
            storage=storage,
            use_llm=True,
            llm_client=second,
        )

        assert result.llm_status == "ok"
        assert result.slices_len_skipped == 1
        assert result.slices_from_cache == 0
        assert second.calls == []
        assert second.structured_calls == []
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_mixed_run_caps_only_the_bad_slice_and_keeps_the_good_one(self, tmp_path):
        engine, storage = _make_storage(tmp_path)
        await storage.create_table()
        good = SliceSemanticAnnotation(
            inferred_gates=["admin"],
            sink_tags=[],
            contract_note="Hidden admin mutation contract",
            risk_upgrade="high",
        )
        await storage.put_cached_slice_annotation("sha1-a", "cap-model", good.model_dump())

        endpoint = _endpoint()
        client = CapSkippingClient()  # only sha1-b reaches the provider (it caps)
        result = await enrich_with_llm(
            [_slice("sha1-a"), _slice("sha1-b")],
            endpoints=[endpoint],
            boundaries=[_boundary()],
            storage=storage,
            use_llm=True,
            llm_client=client,
        )

        assert result.slices_from_cache == 1  # the good slice was reused
        assert result.slices_len_skipped == 1  # only the bad one skipped
        assert result.llm_status == "ok"
        assert len(client.calls) == 1  # provider touched once: sha1-b only
        assert "Hidden admin mutation contract" in endpoint.semantic_notes
        assert "admin" in endpoint.required_gates
        await engine.dispose()


# ── End-to-end: Eric's field report (session example-session) ────────────────────────

JS_BUNDLE = """\
async function loadAdminPanel() {
  const res = await fetch("/api/admin/panel", {method: "POST", headers: {"X-Role": "admin"}});
  return res.json();
}
"""


def _make_traffic_engine(db_path: Path):
    return create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}")


async def _init_db(engine) -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def _seed_bundle(engine) -> None:
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        session.add(
            FlowRecord(
                method="GET",
                url="https://app.example.com/static/app.js",
                request_headers={},
                status_code=200,
                response_headers={"Content-Type": "application/javascript"},
                response_body=JS_BUNDLE.encode(),
                response_body_truncated=False,
            )
        )
        await session.commit()


class GoodSemanticClient:
    model = "good-model"

    async def generate_structured(self, request, schema):  # noqa: ANN001, ANN201
        annotation = SliceSemanticAnnotation(
            inferred_gates=["admin"],
            sink_tags=[],
            contract_note="Hidden admin mutation contract",
            risk_upgrade="high",
        )
        return annotation, LLMResponse(text="{}", provider="fake", model=self.model)


class BrokenSemanticClient:
    """Provider outage: every structured call times out (degraded run 2)."""

    model = "broken-model"

    async def generate_structured(self, request, schema):  # noqa: ANN001, ANN201
        raise LLMTimeout("provider timed out")


class CappedSemanticClient:
    """Output-cap provider: every structured call dies at max_tokens."""

    model = "cap-model"

    async def generate_structured(self, request, schema):  # noqa: ANN001, ANN201
        raise LLMOutputTruncated(
            message=f"output hit the token cap ({request.max_tokens}/{request.max_tokens} tokens)"
        )


async def _run_once(tmp_path, engine_cartographer, client):
    traffic_engine = _make_traffic_engine(tmp_path / "traffic.db")
    await _init_db(traffic_engine)
    await _seed_bundle(traffic_engine)
    storage = CartographerStorage(engine_cartographer)
    service = CartographerService(
        traffic_engine,
        storage,
        "demo-session",
        session_path=tmp_path,
        llm_client=client,
    )
    summary = await service.run(CartographerRunConfig(use_llm=True))
    await traffic_engine.dispose()
    return storage, summary


def _panel_endpoint(map_result: dict) -> dict:
    matches = [e for e in map_result["endpoints"] if e["path_template"] == "/api/admin/panel"]
    assert len(matches) == 1, f"expected exactly one panel endpoint, got {matches}"
    return matches[0]


class TestRerunAfterDegradedOrCappedRun:
    @pytest.mark.asyncio
    async def test_degraded_rerun_keeps_run1_annotations_and_reports_run2_honestly(
        self, tmp_path
    ):
        cartographer_engine = _make_traffic_engine(tmp_path / "cartographer.db")
        storage, first = await _run_once(tmp_path, cartographer_engine, GoodSemanticClient())
        assert first.llm_status == "ok"
        anchored = await storage.get_map(run_id=first.run_id)
        assert "Hidden admin mutation contract" in _panel_endpoint(anchored)["semantic_notes"]

        _, second = await _run_once(tmp_path, cartographer_engine, BrokenSemanticClient())
        assert second.llm_status == "degraded"

        merged = await storage.get_map(session_id="demo-session")
        assert merged["run_id"] == second.run_id  # latest run anchors the view
        assert merged["summary"]["llm_status"] == "degraded"  # honest state
        endpoint = _panel_endpoint(merged)
        assert "Hidden admin mutation contract" in endpoint["semantic_notes"]
        assert endpoint["risk"] == "high"
        assert "admin" in endpoint["required_gates"]
        await cartographer_engine.dispose()

    @pytest.mark.asyncio
    async def test_capped_rerun_keeps_data_and_marks_skips_in_the_summary(self, tmp_path):
        cartographer_engine = _make_traffic_engine(tmp_path / "cartographer.db")
        storage, first = await _run_once(tmp_path, cartographer_engine, GoodSemanticClient())
        assert first.llm_status == "ok"

        _, second = await _run_once(tmp_path, cartographer_engine, CappedSemanticClient())
        assert second.llm_status == "ok"  # skips are not a degradation
        assert "cap" in second.llm_note.lower()

        merged = await storage.get_map(session_id="demo-session")
        assert merged["run_id"] == second.run_id
        endpoint = _panel_endpoint(merged)
        assert "Hidden admin mutation contract" in endpoint["semantic_notes"]
        assert endpoint["risk"] == "high"
        await cartographer_engine.dispose()
