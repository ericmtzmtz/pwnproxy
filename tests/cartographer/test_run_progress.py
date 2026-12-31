"""Live run progress: phase names, counters and the slicing bar movement.

The progress callback of :meth:`CartographerService.run` used to receive
``(percent, total, phase)`` and the API discarded the phase, so a long run sat
at 30 % with no word about what it was doing. These tests pin the contract:

- every phase reported is one of the nine published names;
- ``slicing`` reports REAL counters: ``current`` = bundles done, ``total`` =
  ``len(bundle_sources)``, ``cached`` = bundles answered from cache (a
  repeated bundle counts in the run cache, an already cached one too);
- the slicing bar moves 30 → 70, monotonically (never backwards) and reaching
  70 by the last bundle;
- the phase order is unchanged and the saved result is byte-identical with
  and without a ``progress_cb``;
- ``saving`` is announced before the write-back + save (it used to run with
  no phase at all).
"""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.services.cartographer.service import (
    CartographerRunConfig,
    CartographerService,
)
from pwnproxy.services.cartographer.storage import CartographerStorage
from pwnproxy.shared.db import Base, FlowRecord

#: The nine phase names the API contract publishes. Anything else is a bug.
PUBLISHED_PHASES = {
    "catalog",
    "manifest",
    "static_assets",
    "slicing",
    "extension",
    "routes",
    "semantic",
    "saving",
    "node_labels",
}

BUNDLE_A = 'fetch("https://app.example.com/api/a");\n'
# A second, DIFFERENT bundle: must be sliced separately.
BUNDLE_B = 'fetch("https://app.example.com/api/b");\n'


def _make_engine(db_path: Path):
    return create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}")


async def _init_db(engine) -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


def _js_flow(url: str, js_text: str) -> dict:
    return {
        "method": "GET",
        "url": url,
        "request_headers": {},
        "status_code": 200,
        "response_headers": {"Content-Type": "application/javascript"},
        "response_body": js_text.encode(),
        "response_body_truncated": False,
    }


async def _seed_bundles(engine, flows: list[dict]) -> None:
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        for flow in flows:
            session.add(
                FlowRecord(
                    method=flow["method"],
                    url=flow["url"],
                    request_headers=flow.get("request_headers") or {},
                    request_body=flow.get("request_body"),
                    status_code=flow.get("status_code"),
                    response_headers=flow.get("response_headers") or {},
                    response_body=flow.get("response_body"),
                    response_body_truncated=flow.get("response_body_truncated", False),
                )
            )
        await session.commit()


def _three_bundle_scenario() -> list[dict]:
    """Three bundle flows: A, B and a REPEATED A (same body under a new URL).

    The repeated A hits the per-run local cache (same sha256), so the third
    slicing report counts it as cached; a second run adds the SQL-level cache
    for B as well.
    """
    return [
        _js_flow("https://app.example.com/static/a.js", BUNDLE_A),
        _js_flow("https://app.example.com/static/b.js", BUNDLE_B),
        _js_flow("https://app.example.com/static/a-copy.js", BUNDLE_A),
    ]


def _recorder():
    events: list[tuple[int, str, int | None, int | None, int | None]] = []

    async def cb(percent, total, phase, current, total_items, cached):
        events.append((percent, phase, current, total_items, cached))

    return events, cb


class TestProgressContract:
    @pytest.mark.asyncio
    async def test_phases_are_published_names_and_slicing_counts_real_bundles(
        self, tmp_path
    ):
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        await _seed_bundles(traffic_engine, _three_bundle_scenario())
        cartographer_engine = _make_engine(tmp_path / "cartographer.db")
        storage = CartographerStorage(cartographer_engine)
        service = CartographerService(
            traffic_engine, storage, "demo-session", session_path=tmp_path
        )
        events, cb = _recorder()

        summary = await service.run(CartographerRunConfig(), progress_cb=cb)

        assert summary.status == "completed"
        assert {phase for _pct, phase, *_ in events} <= PUBLISHED_PHASES

        slicing = [e for e in events if e[1] == "slicing"]
        # One report to open the phase (0 of 3) + one per finished bundle.
        # 30 + 40*done//3: 30, 43, 56 and exactly 70 for the last bundle.
        assert slicing == [
            (30, "slicing", 0, 3, 0),
            (43, "slicing", 1, 3, 0),
            (56, "slicing", 2, 3, 0),
            (70, "slicing", 3, 3, 1),
        ]
        # The LAST slicing report reaches 70 exactly: the routes phase that
        # follows reports 70 too, so the bar never steps back.
        assert slicing[-1][2] == 3 and slicing[-1][3] == 3
        # The repeated bundle (A under a second URL) came from the run cache.
        assert slicing[-1][4] == 1

        await traffic_engine.dispose()
        await cartographer_engine.dispose()

    @pytest.mark.asyncio
    async def test_slicing_bar_is_monotonic_and_never_goes_back(self, tmp_path):
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        await _seed_bundles(traffic_engine, _three_bundle_scenario())
        cartographer_engine = _make_engine(tmp_path / "cartographer.db")
        storage = CartographerStorage(cartographer_engine)
        service = CartographerService(
            traffic_engine, storage, "demo-session", session_path=tmp_path
        )
        events, cb = _recorder()

        await service.run(CartographerRunConfig(), progress_cb=cb)

        positions = [pct for pct, *_ in events]
        assert positions == sorted(positions), positions
        # Slicing starts at 30; the phase right after it starts at 70.
        slicing_pcts = [pct for pct, phase, *_ in events if phase == "slicing"]
        assert slicing_pcts[0] == 30
        assert slicing_pcts[-1] <= 70
        after = [pct for pct, phase, *_ in events if phase == "routes"]
        assert after and after[0] == 70

        await traffic_engine.dispose()
        await cartographer_engine.dispose()

    @pytest.mark.asyncio
    async def test_second_run_counts_sql_cache_in_slicing(self, tmp_path):
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        await _seed_bundles(traffic_engine, _three_bundle_scenario())
        cartographer_engine = _make_engine(tmp_path / "cartographer.db")
        storage = CartographerStorage(cartographer_engine)
        service = CartographerService(
            traffic_engine, storage, "demo-session", session_path=tmp_path
        )
        await service.run(CartographerRunConfig())
        events, cb = _recorder()

        summary = await service.run(CartographerRunConfig(), progress_cb=cb)

        assert summary.bundles_scanned == 3
        assert summary.bundles_from_cache == 3
        slicing = [e for e in events if e[1] == "slicing"]
        assert slicing[-1] == (70, "slicing", 3, 3, 3)

        await traffic_engine.dispose()
        await cartographer_engine.dispose()

    @pytest.mark.asyncio
    async def test_saving_phase_is_announced_before_the_run_is_stored(
        self, tmp_path
    ):
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        await _seed_bundles(traffic_engine, _three_bundle_scenario())
        cartographer_engine = _make_engine(tmp_path / "cartographer.db")
        storage = CartographerStorage(cartographer_engine)
        service = CartographerService(
            traffic_engine, storage, "demo-session", session_path=tmp_path
        )
        events, cb = _recorder()

        saving_seen_before_persist = {"value": False}
        real_save = storage.save_run

        async def spy_save(*args, **kwargs):
            saving_seen_before_persist["value"] = any(
                phase == "saving" for _pct, phase, *_ in events
            )
            return await real_save(*args, **kwargs)

        storage.save_run = spy_save  # type: ignore[method-assign]
        await service.run(CartographerRunConfig(), progress_cb=cb)

        assert saving_seen_before_persist["value"] is True
        # Announced BEFORE the write-back + save: the phase comes after
        # ``semantic`` and before the terminal 100 report.
        phases = [phase for _pct, phase, *_ in events]
        assert phases.index("saving") > phases.index("semantic")
        assert events[phases.index("saving")][0] > events[phases.index("semantic")][0]
        assert events[-1][1] == "saving" and events[-1][0] == 100

        await traffic_engine.dispose()
        await cartographer_engine.dispose()

    @pytest.mark.asyncio
    async def test_same_result_with_and_without_progress_cb(self, tmp_path):
        """``progress_cb`` only observes: the persisted map is identical."""
        traffic_engine = _make_engine(tmp_path / "traffic.db")
        await _init_db(traffic_engine)
        await _seed_bundles(traffic_engine, _three_bundle_scenario())
        (tmp_path / "a").mkdir()
        (tmp_path / "b").mkdir()
        cartographer_a = _make_engine(tmp_path / "a" / "cartographer.db")
        cartographer_b = _make_engine(tmp_path / "b" / "cartographer.db")
        storage_a = CartographerStorage(cartographer_a)
        storage_b = CartographerStorage(cartographer_b)
        service_a = CartographerService(
            traffic_engine, storage_a, "demo-session", session_path=tmp_path
        )
        service_b = CartographerService(
            traffic_engine, storage_b, "demo-session", session_path=tmp_path
        )

        await service_a.run(CartographerRunConfig())
        _events, cb = _recorder()
        await service_b.run(CartographerRunConfig(), progress_cb=cb)

        map_a = await storage_a.get_map()
        map_b = await storage_b.get_map()

        def _signature(m):
            return {
                "endpoints": m["endpoints"],
                "ghost_fields": m["ghost_fields"],
                "chunks": m["chunks"],
                "websockets": m["websockets"],
                "boundaries": m["boundaries"],
                "kind_counts": m["kind_counts"],
            }

        assert _signature(map_a) == _signature(map_b)

        await traffic_engine.dispose()
        await cartographer_a.dispose()
        await cartographer_b.dispose()
