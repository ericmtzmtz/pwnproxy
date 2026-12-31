"""Read-side retirement of older-rules shadow rows and the origin across a
GET -> POST correction (rules 2.1, requirements C.2 and C.5).

The case: a rules-2.0 run stored a JS-only ``shadow`` row whose method came
from the merged anchor window; a rules-2.1 run re-analysed the SAME bundle and
now knows the call is a POST. In the merged view (no migration, no delete):

- the old shadow row WITHOUT traffic evidence of that bundle does not appear
  (its source asset was analysed by a current-rules run);
- a row with traffic evidence (observed/blocked/404 hits), a row whose asset
  the 2.1 run did not re-analyse, and a 2.1 shadow row of the same asset all
  stay;
- the corrected POST route keeps the ORIGIN of the old GET route (its
  ``first_run_id``), so a discard decided before the 2.1 run does not read the
  route as new, while a route that really is new still counts as new;
- an explicit ``run_id`` read of the 2.0 run is raw history: nothing retired.

Synthetic fixtures only (``app.acme.example``, invented paths).
"""

from __future__ import annotations

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.cartographer.discard_store import DiscardStore
from pwnproxy.services.cartographer.schemas import CartographerRunSummary, EndpointEntry
from pwnproxy.services.cartographer.storage import CartographerStorage

ASSET_A = "https://app.acme.example/static/app.js"
ASSET_B = "https://app.acme.example/static/legacy.js"


def _engine(tmp_path):
    return create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'cartographer.db').as_posix()}")


def _summary(run_id: str, rules_version: str, *, observed: int, day: int) -> CartographerRunSummary:
    return CartographerRunSummary(
        run_id=run_id,
        session_id="sess-a",
        status="completed",
        llm_status="ok",
        started_at=f"2026-12-{day:02d}T10:00:00+00:00",
        finished_at=f"2026-12-{day:02d}T10:05:00+00:00",
        observed_endpoints_count=observed,
        rules_version=rules_version,
    )


def _entry(
    path: str,
    *,
    method: str = "GET",
    kind: str = "shadow",
    source_asset: str = "",
    evidence: str = "none",
    in_js: bool = True,
    observed_statuses: list[int] | None = None,
    hit_count: int = 0,
) -> EndpointEntry:
    return EndpointEntry(
        kind=kind,  # type: ignore[arg-type]
        method=method,
        host="app.acme.example",
        path_template=path,
        source_asset=source_asset,
        risk="medium",
        observed_statuses=list(observed_statuses or []),
        hit_count=hit_count,
        category="unknown",
        evidence=evidence,  # type: ignore[arg-type]
        in_js=in_js,
    )


def _projection(map_: dict) -> list[tuple]:
    return sorted(
        (
            row["method"],
            row["path_template"],
            row["kind"],
            row["evidence"],
            row["in_js"],
            tuple(row["observed_statuses"]),
            row["hit_count"],
        )
        for row in map_["endpoints"]
    )


class TestStaleShadowRetirement:
    @pytest.mark.asyncio
    async def test_only_the_older_shadow_row_of_the_reanalysed_asset_disappears(self, tmp_path):
        engine = _engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _summary("run-1", "2.0", observed=4, day=22),
            endpoints=[
                # Stale: JS-only shadow row of asset A, no traffic evidence.
                _entry("/api/v1/items", source_asset=ASSET_A),
                # Its asset was NOT re-analysed by the 2.1 run: stays.
                _entry("/api/v1/other", source_asset=ASSET_B),
                # Traffic evidence (404 hits): never retired.
                _entry(
                    "/api/v1/hit404",
                    source_asset=ASSET_A,
                    evidence="not_found",
                    observed_statuses=[404],
                    hit_count=2,
                ),
                # Observed traffic row without the JS mark.
                _entry(
                    "/api/v1/users",
                    kind="observed",
                    evidence="confirmed",
                    in_js=False,
                    observed_statuses=[200],
                    hit_count=3,
                ),
            ],
        )
        await storage.save_run(
            _summary("run-2", "2.1", observed=3, day=23),
            endpoints=[
                # The corrected call: POST on the same path and asset.
                _entry("/api/v1/items", method="POST", source_asset=ASSET_A),
                _entry(
                    "/api/v1/hit404",
                    source_asset=ASSET_A,
                    evidence="not_found",
                    observed_statuses=[404],
                    hit_count=2,
                ),
                _entry(
                    "/api/v1/users",
                    kind="observed",
                    evidence="confirmed",
                    in_js=False,
                    observed_statuses=[200],
                    hit_count=3,
                ),
            ],
        )

        merged = await storage.get_map(session_id="sess-a", include_hidden=True)
        assert _projection(merged) == [
            ("GET", "/api/v1/hit404", "shadow", "not_found", True, (404,), 2),
            ("GET", "/api/v1/other", "shadow", "none", True, (), 0),
            ("GET", "/api/v1/users", "observed", "confirmed", False, (200,), 3),
            ("POST", "/api/v1/items", "shadow", "none", True, (), 0),
        ]
        # Counts read the same view: the retired row is not counted.
        assert merged["kind_counts"] == {"shadow": 3, "blocked": 0, "observed": 1}
        assert len(merged["endpoints"]) == 4

        # Read-side only: both stored rows are still in the database and an
        # explicit read of the 2.0 run shows it exactly as stored.
        async with engine.connect() as conn:
            stored = (
                await conn.execute(
                    text(
                        "SELECT run_id, method FROM cartographer_endpoints"
                        " WHERE path_template = '/api/v1/items' ORDER BY id"
                    )
                )
            ).all()
        assert [tuple(row) for row in stored] == [("run-1", "GET"), ("run-2", "POST")]
        explicit = await storage.get_map(
            run_id="run-1", session_id="sess-a", include_hidden=True
        )
        assert _projection(explicit) == [
            ("GET", "/api/v1/hit404", "shadow", "not_found", True, (404,), 2),
            ("GET", "/api/v1/items", "shadow", "none", True, (), 0),
            ("GET", "/api/v1/other", "shadow", "none", True, (), 0),
            ("GET", "/api/v1/users", "observed", "confirmed", False, (200,), 3),
        ]
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_current_rules_shadow_row_of_a_reanalysed_asset_stays(self, tmp_path):
        engine = _engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _summary("run-2", "2.1", observed=1, day=23),
            endpoints=[_entry("/api/v1/stays", source_asset=ASSET_A)],
        )
        # A 2.1 run re-analyses the same asset: 2.1 rows are trustworthy, so
        # the older 2.1 mention is NOT retired (the fused view's guarantee).
        await storage.save_run(
            _summary("run-3", "2.1", observed=1, day=24),
            endpoints=[_entry("/api/v1/other21", method="POST", source_asset=ASSET_A)],
        )
        merged = await storage.get_map(session_id="sess-a", include_hidden=True)
        assert _projection(merged) == [
            ("GET", "/api/v1/stays", "shadow", "none", True, (), 0),
            ("POST", "/api/v1/other21", "shadow", "none", True, (), 0),
        ]
        await engine.dispose()


class TestGetToPostKeepsOriginUnderDiscard:
    @pytest.mark.asyncio
    async def test_corrected_route_is_not_new_but_a_really_new_one_is(self, tmp_path):
        engine = _engine(tmp_path)
        storage = CartographerStorage(engine)
        await storage.create_table()
        await storage.save_run(
            _summary("run-1", "2.0", observed=1, day=22),
            endpoints=[_entry("/api/v1/orders", source_asset=ASSET_A)],
        )
        store = DiscardStore(storage, session_id="sess-a")
        await store.create(
            host="app.acme.example",
            path_prefix="/api/v1",
            reason="static_content",
            detail="",
            scope="full",
        )
        await storage.save_run(
            _summary("run-2", "2.1", observed=3, day=23),
            endpoints=[
                # Same path, corrected method: the origin is run-1.
                _entry("/api/v1/orders", method="POST", source_asset=ASSET_A),
                # A route that did not exist at the decision: really new.
                _entry("/api/v1/orders-extra", method="POST", source_asset=ASSET_A),
                # Outside the discarded prefix.
                _entry(
                    "/healthz",
                    method="POST",
                    kind="observed",
                    evidence="confirmed",
                    in_js=False,
                    observed_statuses=[200],
                    hit_count=1,
                ),
            ],
        )
        async with engine.connect() as conn:
            origins = (
                await conn.execute(
                    text(
                        "SELECT path_template, first_run_id FROM cartographer_endpoints"
                        " WHERE run_id = 'run-2' ORDER BY path_template"
                    )
                )
            ).all()
        assert [tuple(row) for row in origins] == [
            ("/api/v1/orders", "run-1"),
            ("/api/v1/orders-extra", "run-2"),
            ("/healthz", "run-2"),
        ]
        merged = await storage.get_map(session_id="sess-a")
        assert (merged["discarded_count"], merged["discarded_new_count"]) == (2, 1)
        assert _projection(merged) == [
            ("POST", "/healthz", "observed", "confirmed", False, (200,), 1),
        ]
        shown = await storage.get_map(
            session_id="sess-a", include_discarded=True
        )
        assert _projection(shown) == [
            ("POST", "/api/v1/orders", "shadow", "none", True, (), 0),
            ("POST", "/api/v1/orders-extra", "shadow", "none", True, (), 0),
            ("POST", "/healthz", "observed", "confirmed", False, (200,), 1),
        ]
        listed = await store.list(status=None, limit=10, offset=0, scope="full")
        assert listed["items"][0]["new_since_count"] == 1
        await engine.dispose()
