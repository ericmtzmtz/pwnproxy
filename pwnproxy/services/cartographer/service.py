"""Orchestration of one JS-application-cartographer run.

The service wires the deterministic pipeline (traffic catalog -> chunk
manifest -> optional static-asset harvest -> per-bundle slicing -> traffic
route rows -> optional LLM semantic pass -> optional per-host LLM node
labels, after persisting) into a single ``run()`` coroutine:

- CPU-bound lexing/slicing never blocks the event loop: every bundle is
  processed through :func:`asyncio.to_thread`, with a cooperative
  cancellation check and an explicit ``await asyncio.sleep(0)`` yield
  between bundles, so ``GET /api/v1/health`` and the WebSockets keep
  answering while a large map is built.
- Re-runs are incremental: parsed bundles are cached in
  ``cartographer_bundle_cache`` keyed by ``(sha256, SLICER_VERSION)``, so a
  second run over the same traffic pays no lexing CPU at all.
- Everything is persisted in ONE atomic ``save_run`` write, and the terminal
  ``cartographer.completed`` event is published to the HookBus with a
  JSON-safe summary.
"""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import logging
import tempfile
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine

from pwnproxy.ai.llm.client import LLMClient
from pwnproxy.services.cartographer.asset_fetcher import (
    ALLOWED_EXTENSIONS,
    StaticAssetFetcher,
    StaticAssetPolicyError,
    StaticAssetScopeRefused,
    StaticRequestBudgetExceeded,
)
from pwnproxy.services.cartographer.boundary_slicer import slice_boundaries
from pwnproxy.services.cartographer.chunk_manifest import extract_manifest_entries
from pwnproxy.services.cartographer.classification import (
    ClassificationContext,
    build_classification_context,
    classify_endpoint,
)
from pwnproxy.services.cartographer.extension_scanner import scan_extension_dir
from pwnproxy.services.cartographer.host_resolver import (
    resolve_asset_hosts,
    resolve_hosts,
    resolve_page_hosts,
)
from pwnproxy.services.cartographer.js_lexer import index_bundle
from pwnproxy.services.cartographer.js_slicer import SliceRecord, slice_js_bundle
from pwnproxy.services.cartographer.node_labels import label_nodes_with_llm
from pwnproxy.services.cartographer.route_evidence import confirmed_or_in_js
from pwnproxy.services.cartographer.schemas import (
    CART_RULES_VERSION,
    SLICER_VERSION,
    BoundaryEntry,
    CartographerRunSummary,
    ChunkManifestEntry,
    EndpointEntry,
    GhostFieldEntry,
    WebSocketRouteEntry,
    is_visible_category,
)
from pwnproxy.services.cartographer.semantic import enrich_with_llm
from pwnproxy.services.cartographer.storage import (
    CartographerStorage,
    EndpointRewrite,
    SessionEndpointRow,
)
from pwnproxy.services.cartographer.traffic_diff import (
    TrafficCatalog,
    compute_ghost_fields,
    load_traffic_catalog_from_engine,
)
from pwnproxy.services.cartographer.traffic_routes import TrafficRoutes, build_traffic_routes
from pwnproxy.services.session.target_policy import (
    TARGET_SCOPE_OFF,
    build_target_blocked_message,
)
from pwnproxy.shared.bus.topics import CARTOGRAPHER_COMPLETED
from pwnproxy.shared.db import FlowRecord

logger = logging.getLogger(__name__)

#: Safe cap for captured response bodies read for mapping (matches the
#: static-asset fetcher's ``max_bytes``).
_MAX_BODY_BYTES = 15_000_000

_JS_CONTENT_MARKERS = ("javascript", "ecmascript")
_JS_PATH_SUFFIXES = (".js", ".mjs")


def _is_fetchable_asset(url: str) -> bool:
    """True when the cleaned URL path ends in a fetcher-allowed extension.

    Keeps manifest rows that are not fetchable bundles — ``.css`` chunks and
    truncated ``/api/...`` JSON responses without extension — away from
    ``fetcher.get()``, where ``validate_asset_url`` would refuse them and log
    a pointless "static asset refused" warning.
    """
    return urlsplit(url).path.lower().endswith(ALLOWED_EXTENSIONS)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _decompress_body(raw: bytes | None) -> bytes | None:
    """Gunzip captured bodies with a hard size cap (zip-bomb safe)."""
    if raw is None:
        return None
    if raw[:2] != b"\x1f\x8b":
        return raw if len(raw) <= _MAX_BODY_BYTES else raw[:_MAX_BODY_BYTES]
    try:
        decompressed = gzip.decompress(raw)
    except (OSError, ValueError, EOFError):
        logger.debug("cartographer: corrupt gzip body dropped")
        return b""
    if len(decompressed) > _MAX_BODY_BYTES:
        return b""
    return decompressed


def _content_type_of(headers: Any) -> str:
    if not isinstance(headers, dict):
        return ""
    for key, value in headers.items():
        if str(key).lower() == "content-type":
            return str(value).lower()
    return ""


#: Bodies that can feed the chunk manifest or a bundle queue are the ONLY
#: ones ever gunzipped: decompressing every captured body (images, fonts,
#: API JSON) burned seconds of event-loop time on real sessions, and the
#: pipeline never reads the others.
_MANIFEST_CONTENT_MARKERS = ("javascript", "ecmascript", "html")
_MANIFEST_PATH_SUFFIXES = (".js", ".mjs", ".html", ".htm")


def _is_manifest_candidate(content_type: str, url: str) -> bool:
    """True when a flow's body can feed the manifest or the bundle queue."""
    if any(marker in content_type for marker in _MANIFEST_CONTENT_MARKERS):
        return True
    return urlsplit(url).path.lower().endswith(_MANIFEST_PATH_SUFFIXES)


@dataclass
class CapturedFlow:
    """One traffic flow reduced to what the cartographer reads.

    Field names mirror ``FlowRecord``/the manifest contract on purpose:
    :func:`extract_manifest_entries` reads ``url``, ``response_body`` and
    ``response_body_truncated`` off whatever it is given.
    """

    url: str
    method: str
    status_code: int | None
    content_type: str
    response_body: bytes | None
    response_body_truncated: bool

    @property
    def is_js(self) -> bool:
        if any(marker in self.content_type for marker in _JS_CONTENT_MARKERS):
            return True
        path = urlsplit(self.url).path.lower()
        return path.endswith(_JS_PATH_SUFFIXES)


def _build_flows_cpu(rows: Sequence[Any]) -> list[CapturedFlow]:
    """CPU half of :meth:`CartographerService._load_flows` (runs in a thread).

    Gunzip + header scan + dataclass construction for every captured flow;
    kept off the event loop because on a real session it is seconds of work.
    Only JS/HTML manifest candidates are decompressed — the pipeline never
    reads any other body. A URL ``urlsplit`` cannot split (bad IPv6 brackets,
    NFKC-invalid netloc) drops THIS request only: the ONE guard every
    downstream ``urlsplit`` site trusts (``is_js``, ``_is_manifest_candidate``,
    ``_is_fetchable_asset``, the static fetcher's origin list), so one weird
    URL never takes the run down.
    """
    flows: list[CapturedFlow] = []
    for row in rows:
        url = row.url or ""
        try:
            urlsplit(url)
        except ValueError:
            continue  # unparsable URL: request out, the rest of the session goes on
        content_type = _content_type_of(row.response_headers)
        body: bytes | None = None
        if _is_manifest_candidate(content_type, url):
            body = _decompress_body(row.response_body)
        flows.append(
            CapturedFlow(
                url=url,
                method=(row.method or "").upper(),
                status_code=row.status_code,
                content_type=content_type,
                response_body=body,
                response_body_truncated=bool(row.response_body_truncated),
            )
        )
    return flows


def _manifest_and_bundles_cpu(
    flows: list[CapturedFlow], loaded_urls: list[str]
) -> tuple[list[ChunkManifestEntry], list[ChunkManifestEntry], list[tuple[str, str]]]:
    """CPU half of the manifest phase (runs inside ``asyncio.to_thread``).

    Walks every JS/HTML body for chunk references and decodes the JS bodies
    that become the bundle queue — seconds of regex work on a large session,
    never on the event loop.
    """
    manifest = extract_manifest_entries(flows, loaded_urls=loaded_urls)
    hidden_chunks = [
        e
        for e in manifest
        if not e.loaded_in_traffic and e.chunk_url and not e.chunk_url.lower().endswith(".map")
    ]
    bundle_sources: list[tuple[str, str]] = [
        (flow.response_body.decode("utf-8", errors="replace"), flow.url)
        for flow in flows
        if flow.response_body and flow.is_js
    ]
    return manifest, hidden_chunks, bundle_sources


def _resolve_and_route_cpu(
    endpoints: Sequence[EndpointEntry],
    traffic_catalog: TrafficCatalog,
    chunk_manifest: Sequence[ChunkManifestEntry],
    scope_config: Any,
) -> tuple[TrafficRoutes, list[EndpointEntry], list[GhostFieldEntry], ClassificationContext]:
    """CPU half of the run pipeline: host chain, route rows, classification.

    Order: (i) provisional context (traffic templates +
    endpoints) and steps 1-3 of the host chain; (ii) ``asset`` step with the
    context rebuilt from the page-resolved endpoints; (iii) ``build_traffic_routes``
    over the resolved mentions — EVERY catalog group becomes one row with its
    own evidence, kind and base risk, and a mention that joined nothing stays a
    shadow row; (iv) ghost-field pairing over the SAME catalog (same logic the
    retired diff engine had); (v) final context from the NEW rows and one
    classification of ALL of them (a ``blocked`` third-party row is
    ``third_party``, not ``unknown``). Pure and CPU-bound: the caller runs it
    inside ``asyncio.to_thread`` so the API event loop stays responsive.
    """
    provisional = build_classification_context(scope_config, traffic_catalog, endpoints)
    page_resolved = resolve_page_hosts(
        endpoints,
        traffic_catalog=traffic_catalog,
        chunk_manifest=chunk_manifest,
        context=provisional,
    )
    asset_context = build_classification_context(scope_config, traffic_catalog, page_resolved)
    resolved = resolve_asset_hosts(page_resolved, context=asset_context)

    routes = build_traffic_routes(traffic_catalog, resolved)
    ghost_fields = compute_ghost_fields(traffic_catalog)

    final_context = build_classification_context(scope_config, traffic_catalog, routes.rows)
    classified = [
        replace(
            entry,
            category=classify_endpoint(
                entry.host, entry.path_template, entry.operation_key, final_context
            ),
        )
        for entry in routes.rows
    ]
    return routes, classified, ghost_fields, final_context


def _build_endpoint_rewrites_cpu(
    rows: Sequence[SessionEndpointRow],
    *,
    context: ClassificationContext,
    traffic_catalog: TrafficCatalog | None = None,
    chunk_manifest: Sequence[ChunkManifestEntry] | None = None,
) -> list[EndpointRewrite]:
    """CPU half of the write-back: resolve host + classify every row.

    Deduplicated before the expensive work: ~40k persisted rows share ~3.5k
    ``(host, path_template, operation_key)`` keys and a few hundred assets, so
    the host chain runs once per distinct ``(host, host_source, source_asset)``
    and the classification once per ``(host, path_template)`` (the context
    memo). The SQL guards in ``save_run`` still decide what is written: this
    only computes the candidate rewrite per row.
    """
    unique: dict[tuple[str, str, str], EndpointEntry] = {}
    row_refs: list[tuple[int, tuple[str, str, str], str, str]] = []
    for row in rows:
        entry = row.entry
        key = (entry.host or "", entry.host_source or "", entry.source_asset or "")
        if key not in unique:
            unique[key] = EndpointEntry(
                kind=entry.kind,
                method=entry.method,
                host=key[0],
                path_template="/",
                host_source=key[1],
                source_asset=key[2],
            )
        row_refs.append((row.row_id, key, entry.path_template or "", entry.operation_key or ""))

    resolved_list = resolve_hosts(
        list(unique.values()),
        traffic_catalog=traffic_catalog,
        chunk_manifest=chunk_manifest,
        context=context,
    )
    resolved_by_key = dict(zip(unique.keys(), resolved_list, strict=True))

    rewrites: list[EndpointRewrite] = []
    for row_id, key, path_template, operation_key in row_refs:
        resolved = resolved_by_key[key]
        category = classify_endpoint(resolved.host, path_template, operation_key, context)
        rewrites.append(
            EndpointRewrite(
                row_id=row_id,
                category=category,
                host=resolved.host,
                host_source=resolved.host_source,
            )
        )
    return rewrites


#: Progress callback of :meth:`CartographerService.run`: ``(percent, total,
#: phase, current, total_items, cached)``. ``percent`` is the overall bar
#: position; ``current``/``total_items``/``cached`` are what the CURRENT phase
#: can really count (``None`` when it counts nothing — never fabricated).
ProgressCallback = Callable[
    [int, int, str, "int | None", "int | None", "int | None"], Awaitable[None]
]


@dataclass
class CartographerRunConfig:
    """Per-run knobs of :meth:`CartographerService.run` (all opt-in).

    ``enforce_scope`` is the server-set mark of task 0.6 of
    ``pwnagent-framework-gaps``: a run requested with a non-``full`` token
    sets it to ``True`` (the runner reads it with ``is True``), and the
    static-asset harvest then downloads only URLs the LIVE scope admits.
    """

    fetch_static_assets: bool = False
    use_llm: bool = False
    max_llm_slices: int = 40
    max_static_requests: int = 35
    extension_dir: str | None = None
    enforce_scope: bool = False


def _dedupe_slices(slices: Sequence[SliceRecord]) -> list[SliceRecord]:
    """Globally dedupe slices by SHA-1, keeping the highest score."""
    by_sha1: dict[str, SliceRecord] = {}
    for slice_record in slices:
        existing = by_sha1.get(slice_record.slice_sha1)
        if existing is None or slice_record.score > existing.score:
            by_sha1[slice_record.slice_sha1] = slice_record
    return list(by_sha1.values())


class CartographerService:
    """Runs the cartographer pipeline over one session's captured traffic."""

    def __init__(
        self,
        traffic_engine: AsyncEngine,
        storage: CartographerStorage,
        session_id: str,
        *,
        session_path: Path | None = None,
        scope: Any = None,
        scope_provider: Callable[[], Any] | None = None,
        llm_client: LLMClient | None = None,
        hook_bus: Any = None,
        http_client: httpx.AsyncClient | None = None,
        allow_llm_config_fallback: bool = True,
    ) -> None:
        self._traffic_engine = traffic_engine
        self._storage = storage
        self._session_id = session_id
        self._session_path = Path(session_path) if session_path is not None else None
        self._scope = scope
        #: Live scope reader for the strict static-asset harvest (task 0.6):
        #: called per asset so a host excluded mid-run stops being fetched.
        self._scope_provider = scope_provider
        self._llm_client = llm_client
        self._hook_bus = hook_bus
        self._http_client = http_client
        self._allow_llm_config_fallback = allow_llm_config_fallback
        #: Strict-harvest omissions of the last run, by target-policy reason.
        #: ``None`` unless the run was strict and asked for static assets.
        self.last_static_skipped: dict[str, int] | None = None

    # -- phases -----------------------------------------------------------------

    async def _load_flows(self) -> list[CapturedFlow]:
        """Read captured flows (explicit columns) with gunzipped bodies.

        The DB read stays on the event loop; every CPU-bound step (gunzip,
        header scan, ``CapturedFlow`` construction) runs inside
        ``asyncio.to_thread`` so a session with MB-sized bodies never blocks
        the heartbeat. Only JS/HTML manifest candidates are decompressed.
        """
        statement = (
            select(
                FlowRecord.id,
                FlowRecord.method,
                FlowRecord.url,
                FlowRecord.status_code,
                FlowRecord.response_headers,
                FlowRecord.response_body,
                FlowRecord.response_body_truncated,
            )
            .order_by(FlowRecord.id)
        )
        async with self._traffic_engine.connect() as connection:
            result = await connection.execute(statement)
            rows = result.all()
        return await asyncio.to_thread(_build_flows_cpu, rows)

    async def _fetch_static_assets(
        self,
        manifest: list[ChunkManifestEntry],
        bundle_sources: list[tuple[str, str]],
        config: CartographerRunConfig,
        flows: Sequence[CapturedFlow],
    ) -> tuple[int, list[tuple[str, str]]]:
        """Opt-in harvest: truncated bundles first, then hidden lazy chunks
        by priority, then source maps. Returns (fetched count, bundle queue).

        A truncated capture that was fetched whole REPLACES its partial body
        in the queue; the partial slice is never produced.

        With ``config.enforce_scope is True`` the fetcher runs in strict mode
        against the LIVE scope (task 0.6): a URL outside the current scope is
        not downloaded, the CDN exception does not apply, and the omissions
        are counted per reason in ``self.last_static_skipped``. The run itself
        still completes — turning the scope off mid-run only stops the rest.
        """
        strict = config.enforce_scope is True
        gate = self._scope.target_gate_code() if self._scope is not None else TARGET_SCOPE_OFF
        if not strict and (self._scope is None or gate is not None):
            # Non-strict (``full`` token): the historical pre-flight refusal
            # stays. In strict mode the harvest does NOT abort here: the gate
            # is judged per URL against the live scope, so a scope that went
            # off after launch (or a session without one) fails closed as
            # ``scope_off`` without sending anything, and the run completes
            # with the omissions counted.
            raise StaticAssetPolicyError(
                build_target_blocked_message(gate or TARGET_SCOPE_OFF, job="Cartographer")
            )

        if self._session_path is not None:
            cache_dir = self._session_path / "cartographer_cache"
        else:
            cache_dir = Path(tempfile.mkdtemp(prefix="cartographer_cache_"))

        http_origins = sorted(
            {
                f"{urlsplit(flow.url).scheme}://{urlsplit(flow.url).netloc}"
                for flow in flows
                if urlsplit(flow.url).scheme == "http"
            }
        )
        referenced = [flow.url for flow in flows if flow.url]
        referenced += [entry.chunk_url for entry in manifest if entry.chunk_url]

        max_requests = max(1, min(int(config.max_static_requests), 100))
        fetcher = StaticAssetFetcher(
            str(cache_dir),
            scope=self._scope,
            client=self._http_client,
            allowed_http_origins=http_origins,
            referenced_urls=referenced,
            strict_scope=strict,
            scope_provider=self._scope_provider,
            max_requests=max_requests,
        )
        self.last_static_skipped = None
        fetched = 0
        replaced_urls: set[str] = set()
        # Whole bodies fetched during the loop: kept OUT of ``bundle_sources``
        # until after the ``replaced_urls`` filter, which drops the partial
        # bodies they replace. Appending inside the loop let the filter
        # remove the fresh bodies too (same asset URL), so nothing fetched
        # ever reached the slicer.
        fetched_bundles: list[tuple[str, str]] = []
        try:
            truncated = [
                e
                for e in manifest
                if e.truncated_in_traffic and e.chunk_url and _is_fetchable_asset(e.chunk_url)
            ]
            lazy_hidden = sorted(
                (
                    e
                    for e in manifest
                    if not e.loaded_in_traffic
                    and e.chunk_url
                    and not e.chunk_url.lower().endswith(".map")
                    and _is_fetchable_asset(e.chunk_url)
                ),
                key=lambda e: -e.priority_score,
            )
            source_maps = [
                e
                for e in manifest
                if e.chunk_url.lower().endswith(".map") and e.sourcemap_status == "remote"
            ]
            for entry in (*truncated, *lazy_hidden, *source_maps):
                is_map = entry.chunk_url.lower().endswith(".map")
                try:
                    result = await fetcher.get(entry.chunk_url)
                except StaticRequestBudgetExceeded:
                    break  # hard cap reached: keep what we have, never fail the run
                except StaticAssetScopeRefused as exc:
                    # Strict mode counted it per reason; the run goes on.
                    logger.warning("cartographer static asset refused by scope: %s", exc)
                    continue
                except StaticAssetPolicyError as exc:
                    logger.warning("cartographer static asset refused: %s", exc)
                    continue
                if result.error or result.status_code != 200 or result.body is None:
                    if is_map:
                        # 403/302/closed source maps continue without failing.
                        entry.sourcemap_status = "unavailable"
                    continue
                fetched += 1
                if is_map:
                    entry.sourcemap_status = "fetched"
                    continue
                entry.fetched = True
                replaced_urls.add(entry.chunk_url)
                fetched_bundles.append(
                    (result.body.decode("utf-8", errors="replace"), entry.chunk_url)
                )
        finally:
            await fetcher.aclose()

        if strict:
            self.last_static_skipped = dict(fetcher.stats.skipped_by_reason)
        if replaced_urls:
            bundle_sources = [
                (text, asset) for (text, asset) in bundle_sources if asset not in replaced_urls
            ]
        bundle_sources.extend(fetched_bundles)
        return fetched, bundle_sources

    def _slice_bundle_cpu(self, source: str, source_asset: str) -> dict[str, Any]:
        """CPU-bound parse of one bundle (runs inside ``asyncio.to_thread``)."""
        index = index_bundle(source)
        result = slice_js_bundle(source, source_asset, bundle_index=index)
        boundary_entries = slice_boundaries(source, source_asset, bundle_index=index)
        return {
            "endpoints": [entry.to_dict() for entry in result.endpoints],
            "websockets": [route.to_dict() for route in result.websockets],
            "boundaries": [entry.to_dict() for entry in boundary_entries],
            "slices": [asdict(slice_record) for slice_record in result.slices],
        }

    async def _slice_bundles(
        self,
        bundle_sources: list[tuple[str, str]],
        is_cancelled: Callable[[], bool] | None,
        on_bundle_done: Callable[[int, int, int], Awaitable[None]] | None = None,
    ) -> tuple[
        list[EndpointEntry],
        list[WebSocketRouteEntry],
        list[BoundaryEntry],
        list[SliceRecord],
        int,
        int,
    ]:
        """Slice every bundle: cache first, ``to_thread`` on miss.

        Cooperative cancellation is checked before every bundle and the event
        loop is yielded between bundles, so concurrent coroutines (health
        checks, WebSocket relays, task runners) keep making progress.

        ``on_bundle_done(bundles_done, bundles_total, bundles_from_cache)`` is
        awaited after EVERY bundle (cached or sliced): the caller turns those
        counters into the 30 → 70 bar movement. It never changes what the
        slicing produces.
        """
        endpoints: list[EndpointEntry] = []
        websockets: list[WebSocketRouteEntry] = []
        boundaries: list[BoundaryEntry] = []
        slices: list[SliceRecord] = []
        bundles_scanned = 0
        bundles_from_cache = 0
        bundles_total = len(bundle_sources)
        local_cache: dict[str, dict[str, Any]] = {}

        for source_text, source_asset in bundle_sources:
            if is_cancelled is not None and is_cancelled():
                raise asyncio.CancelledError()
            await asyncio.sleep(0)  # yield the event loop between bundles

            bundle_sha256 = hashlib.sha256(source_text.encode("utf-8")).hexdigest()
            bundles_scanned += 1

            payload = local_cache.get(bundle_sha256)
            if payload is None:
                payload = await self._storage.get_cached_bundle(bundle_sha256, SLICER_VERSION)
            if payload is not None:
                bundles_from_cache += 1
            else:
                payload = await asyncio.to_thread(self._slice_bundle_cpu, source_text, source_asset)
                await self._storage.put_cached_bundle(bundle_sha256, payload, SLICER_VERSION)
            local_cache[bundle_sha256] = payload

            # Relink every occurrence to its CURRENT asset URL: the sha256
            # cache (and the per-run local cache) stores the payload with the
            # source_asset of the first occurrence, and two identical bundles
            # under different URLs must not inherit the old one. Applies to
            # all four cached sections (endpoints, websockets, boundaries and
            # slices).
            for raw in payload.get("endpoints", []):
                endpoints.append(
                    EndpointEntry.from_dict({**raw, "source_asset": source_asset})
                )
            for raw in payload.get("websockets", []):
                websockets.append(
                    WebSocketRouteEntry.from_dict({**raw, "source_asset": source_asset})
                )
            for raw in payload.get("boundaries", []):
                boundaries.append(
                    BoundaryEntry.from_dict({**raw, "source_asset": source_asset})
                )
            for raw in payload.get("slices", []):
                slices.append(
                    SliceRecord(
                        slice_sha1=raw["slice_sha1"],
                        score=int(raw.get("score", 0)),
                        text=raw.get("text", ""),
                        source_asset=source_asset,
                        start_offset=int(raw.get("start_offset", 0)),
                        end_offset=int(raw.get("end_offset", 0)),
                    )
                )
            if on_bundle_done is not None:
                await on_bundle_done(bundles_scanned, bundles_total, bundles_from_cache)

        return endpoints, websockets, boundaries, slices, bundles_scanned, bundles_from_cache

    @staticmethod
    async def _progress(
        progress_cb: ProgressCallback | None,
        value: int,
        phase: str,
        current: int | None = None,
        total: int | None = None,
        cached: int | None = None,
    ) -> None:
        if progress_cb is not None:
            await progress_cb(value, 100, phase, current, total, cached)

    # -- public API ---------------------------------------------------------------

    async def run(
        self,
        config: CartographerRunConfig | None = None,
        *,
        task_id: str | None = None,
        progress_cb: ProgressCallback | None = None,
        is_cancelled: Callable[[], bool] | None = None,
    ) -> CartographerRunSummary:
        """Execute one full run and persist it atomically.

        Raises:
            asyncio.CancelledError: when cooperative cancellation fires
                (mid-slicing or before persisting) — an incomplete run is
                NEVER saved as ``"completed"``.
            StaticAssetPolicyError: when ``fetch_static_assets`` is on and the
                session scope gate is closed.
        """
        config = config or CartographerRunConfig()
        run_id = uuid.uuid4().hex
        started_at = _utc_now_iso()

        await self._storage.create_table()
        await self._progress(progress_cb, 5, "catalog")

        flows = await self._load_flows()
        catalog = await load_traffic_catalog_from_engine(self._traffic_engine)
        await self._progress(progress_cb, 15, "manifest")

        loaded_urls = [flow.url for flow in flows if flow.url]
        manifest, hidden_chunks, bundle_sources = await asyncio.to_thread(
            _manifest_and_bundles_cpu, flows, loaded_urls
        )
        truncated_count = sum(1 for e in manifest if e.truncated_in_traffic)

        static_fetched = 0
        static_skipped: dict[str, int] | None = None
        if config.fetch_static_assets:
            await self._progress(progress_cb, 22, "static_assets")
            static_fetched, bundle_sources = await self._fetch_static_assets(
                manifest, bundle_sources, config, flows
            )
            # Present only for a strict run that asked for static assets; a
            # non-strict run keeps ``None`` and the key is omitted from the
            # serialized summary.
            static_skipped = (
                dict(self.last_static_skipped)
                if self.last_static_skipped is not None
                else None
            )

        await self._progress(
            progress_cb, 30, "slicing", current=0, total=len(bundle_sources), cached=0
        )

        # The slicing bar position moves 30 → 70 as bundles finish, strictly
        # monotonic: floor(30 + 40 * done / total). With done == total the
        # floor is exactly 70 (the value ``routes`` reports right after), so
        # the bar never steps back. ``cached`` is the count of bundles answered
        # from cache (per-run local cache included), never fabricated.
        async def _on_bundle_done(done: int, total: int, cached: int) -> None:
            if total <= 0:
                return
            position = 30 + (40 * done) // total
            await self._progress(
                progress_cb, position, "slicing", current=done, total=total, cached=cached
            )

        endpoints, websockets, boundaries, slices, bundles_scanned, bundles_from_cache = (
            await self._slice_bundles(bundle_sources, is_cancelled, _on_bundle_done)
        )

        if config.extension_dir:
            # Optional step between slicing and routing: it stays at the bar
            # position slicing already reached (70) so the bar never steps
            # back before ``routes`` reports its own 70.
            await self._progress(progress_cb, 70, "extension")
            scan_result = await asyncio.to_thread(scan_extension_dir, config.extension_dir)
            endpoints.extend(scan_result.endpoints)
            websockets.extend(scan_result.websockets)
            boundaries.extend(scan_result.boundaries)
            slices.extend(scan_result.slices)

        await self._progress(progress_cb, 70, "routes")
        routes, map_endpoints, ghost_fields, final_context = await asyncio.to_thread(
            _resolve_and_route_cpu,
            endpoints,
            catalog,
            manifest,
            self._scope,
        )

        await self._progress(progress_cb, 80, "semantic")
        # Active branch discards demote slices whose own endpoints are all
        # discarded (or hidden). Read once, and only when the LLM pass runs.
        is_discarded: Callable[[EndpointEntry], bool] | None = None
        if config.use_llm:
            discards = await self._storage.load_discards()
            if discards.has_active:

                def is_discarded_entry(entry: EndpointEntry) -> bool:
                    return discards.covers_endpoint(entry.host, entry.path_template)

                is_discarded = is_discarded_entry
        deduped_slices = _dedupe_slices(slices)
        # The LLM sees ONLY the signal rows — ``shadow`` + ``blocked``,
        # hidden categories included — and they ARE the same objects that get
        # saved below, so its notes and risk upgrades land on the stored rows.
        llm_targets = [entry for entry in map_endpoints if entry.kind in ("shadow", "blocked")]
        semantic = await enrich_with_llm(
            deduped_slices,
            endpoints=llm_targets,
            boundaries=boundaries,
            storage=self._storage,
            use_llm=config.use_llm,
            max_llm_slices=config.max_llm_slices,
            llm_client=self._llm_client,
            allow_config_fallback=self._allow_llm_config_fallback,
            is_cancelled=is_cancelled,
            is_discarded=is_discarded,
        )

        # Cooperative cancellation checkpoint: an interrupted run is never
        # persisted, so the map never claims a run that did not finish.
        if is_cancelled is not None and is_cancelled():
            raise asyncio.CancelledError()

        # ``saving`` covers everything from here to the persisted run: the
        # write-back of the session rows and ``save_run`` itself (which used
        # to run with no phase announced). Reported BEFORE rewriting starts.
        await self._progress(progress_cb, 85, "saving")

        # Write-back: resolve host + classify EVERY persisted endpoint row
        # of the session with this run's context. CPU-bound (thousands of
        # rows), so it runs off the event loop and is deduplicated inside.
        session_rows = await self._storage.read_session_endpoints(session_id=self._session_id)
        endpoint_rewrites = await asyncio.to_thread(
            _build_endpoint_rewrites_cpu,
            session_rows,
            context=final_context,
            traffic_catalog=catalog,
            chunk_manifest=manifest,
        )

        # Counts: four NON-OVERLAPPING buckets that sum the stored rows.
        # ``unconfirmed`` = visible category, evidence != confirmed and no JS
        # mention; every other row counts by its kind (hidden categories
        # included). ``traffic_rows_dropped`` travels apart.
        counts = {"shadow": 0, "blocked": 0, "observed": 0, "unconfirmed": 0}
        for entry in map_endpoints:
            if is_visible_category(entry.category) and not confirmed_or_in_js(
                entry.evidence, entry.in_js
            ):
                counts["unconfirmed"] += 1
            else:
                counts[entry.kind] += 1

        summary = CartographerRunSummary(
            run_id=run_id,
            session_id=self._session_id,
            status="completed",
            llm_status=semantic.llm_status,
            llm_note=semantic.llm_note,
            started_at=started_at,
            finished_at=_utc_now_iso(),
            bundles_scanned=bundles_scanned,
            bundles_from_cache=bundles_from_cache,
            bundles_truncated=truncated_count,
            static_assets_fetched=static_fetched,
            # Strict harvest omissions (task 0.6): only present when the run
            # was strict and asked for static assets, so the result of every
            # other run is byte-for-byte what it was.
            static_assets_skipped=static_skipped,
            slices_total=len(deduped_slices),
            slices_per_asset_capped=semantic.slices_per_asset_capped,
            link_table_slices_demoted=semantic.link_table_slices_demoted,
            shadow_endpoints_count=counts["shadow"],
            blocked_endpoints_count=counts["blocked"],
            observed_endpoints_count=counts["observed"],
            unconfirmed_endpoints_count=counts["unconfirmed"],
            traffic_rows_dropped=routes.dropped,
            unsent_ghost_fields_count=sum(
                1 for g in ghost_fields if g.direction == "unsent_entity_field"
            ),
            blind_write_fields_count=sum(
                1 for g in ghost_fields if g.direction == "blind_write_field"
            ),
            lazy_chunks_hidden_count=len(hidden_chunks),
            websockets_count=len(websockets),
            high_risk_boundaries_count=sum(1 for b in boundaries if b.risk == "high"),
            rules_version=CART_RULES_VERSION,
        )
        await self._storage.save_run(
            summary,
            endpoints=map_endpoints,
            ghost_fields=ghost_fields,
            chunks=manifest,
            websockets=websockets,
            boundaries=boundaries,
            endpoint_rewrites=endpoint_rewrites,
        )

        # Per-host LLM branch labels run only AFTER the run is persisted,
        # outside the save transaction — a provider failure here can never
        # risk the run itself. Same ``use_llm`` switch as the slice pass;
        # failures degrade to unlabeled branches, retried next run, and
        # confirmed discards are never sent.
        if config.use_llm:
            await self._progress(progress_cb, 90, "node_labels")
            try:
                await label_nodes_with_llm(
                    map_endpoints,
                    storage=self._storage,
                    use_llm=True,
                    llm_client=self._llm_client,
                    allow_config_fallback=self._allow_llm_config_fallback,
                    is_cancelled=is_cancelled,
                    is_discarded=is_discarded,
                )
            except Exception:  # post-save best effort: the run is already stored
                logger.warning(
                    "cartographer node-label pass failed; persisted run kept",
                    exc_info=True,
                )
        # The run is stored: the last report keeps the phase vocabulary
        # (``saving`` is the step that just finished; there is no ``persisted``
        # phase value — the task row itself moves to ``completed`` right after).
        await self._progress(progress_cb, 100, "saving")

        if self._hook_bus is not None:
            self._hook_bus.publish(
                CARTOGRAPHER_COMPLETED,
                {
                    "task_id": task_id,
                    "session_id": self._session_id,
                    "run_id": summary.run_id,
                    "summary": summary.to_dict(),
                    "timestamp": summary.finished_at,
                },
            )
        return summary