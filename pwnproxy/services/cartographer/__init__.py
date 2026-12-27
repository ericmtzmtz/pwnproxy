"""JS application cartographer — maps a web app's hidden surface from its bundles.

Foundation: data contracts (:mod:`.schemas`), SQLite persistence
(:mod:`.storage`), a pure-Python structural lexer for minified bundles
(:mod:`.js_lexer`), lazy-chunk/source-map manifest extraction
(:mod:`.chunk_manifest`) and a strictly guarded static-asset harvester
(:mod:`.asset_fetcher`).

Pipeline: structural slicing (:mod:`.js_slicer`), trust-boundary detection
(:mod:`.boundary_slicer`), contained local-extension scanning
(:mod:`.extension_scanner`), the traffic diff with ghost fields
(:mod:`.traffic_diff`), the opt-in LLM semantic pass (:mod:`.semantic`) and
the run orchestrator (:mod:`.service`).
"""

from pwnproxy.services.cartographer.asset_fetcher import (
    AssetTooLarge,
    StaticAssetFetcher,
    StaticAssetPolicyError,
    StaticRequestBudgetExceeded,
)
from pwnproxy.services.cartographer.boundary_slicer import slice_boundaries
from pwnproxy.services.cartographer.chunk_manifest import extract_manifest_entries
from pwnproxy.services.cartographer.extension_scanner import (
    ExtensionScanError,
    ExtensionScanResult,
    scan_extension_dir,
)
from pwnproxy.services.cartographer.js_lexer import (
    BundleBindingIndex,
    Span,
    balanced_window,
    index_bundle,
    resolve_callback_hops,
)
from pwnproxy.services.cartographer.js_slicer import (
    BundleSliceResult,
    SliceRecord,
    slice_js_bundle,
)
from pwnproxy.services.cartographer.route_match import (
    ConcreteRoute,
    RoutePattern,
    match_routes,
)
from pwnproxy.services.cartographer.run_merge import MergedRows, merge_session_rows
from pwnproxy.services.cartographer.schemas import (
    LLM_PROMPT_VERSION,
    SLICER_VERSION,
    BoundaryEntry,
    CartographerRunSummary,
    ChunkManifestEntry,
    EndpointEntry,
    GhostFieldEntry,
    WebSocketRouteEntry,
)
from pwnproxy.services.cartographer.semantic import (
    SemanticPassResult,
    SliceSemanticAnnotation,
    enrich_with_llm,
)
from pwnproxy.services.cartographer.service import (
    CartographerRunConfig,
    CartographerService,
)
from pwnproxy.services.cartographer.storage import CartographerStorage
from pwnproxy.services.cartographer.traffic_diff import (
    CatalogFlow,
    TrafficCatalog,
    TrafficDiffResult,
    compute_traffic_diff,
    load_traffic_catalog_from_engine,
    load_traffic_catalog_from_sqlite,
    normalize_path_template,
)
from pwnproxy.services.cartographer.traffic_routes import (
    MAX_NAMES_PER_ROW,
    MAX_TRAFFIC_ROWS,
    MIN_BLOCK_PAGE_ROUTES,
    TrafficRoutes,
    build_traffic_routes,
)

__all__ = [
    "AssetTooLarge",
    "BoundaryEntry",
    "BundleBindingIndex",
    "BundleSliceResult",
    "CartographerRunConfig",
    "CartographerRunSummary",
    "CartographerService",
    "CartographerStorage",
    "CatalogFlow",
    "ChunkManifestEntry",
    "ConcreteRoute",
    "EndpointEntry",
    "ExtensionScanError",
    "ExtensionScanResult",
    "GhostFieldEntry",
    "LLM_PROMPT_VERSION",
    "MAX_NAMES_PER_ROW",
    "MAX_TRAFFIC_ROWS",
    "MIN_BLOCK_PAGE_ROUTES",
    "MergedRows",
    "RoutePattern",
    "SLICER_VERSION",
    "SemanticPassResult",
    "SliceRecord",
    "SliceSemanticAnnotation",
    "Span",
    "StaticAssetFetcher",
    "StaticAssetPolicyError",
    "StaticRequestBudgetExceeded",
    "TrafficCatalog",
    "TrafficDiffResult",
    "TrafficRoutes",
    "WebSocketRouteEntry",
    "balanced_window",
    "build_traffic_routes",
    "compute_traffic_diff",
    "enrich_with_llm",
    "extract_manifest_entries",
    "index_bundle",
    "load_traffic_catalog_from_engine",
    "load_traffic_catalog_from_sqlite",
    "match_routes",
    "merge_session_rows",
    "normalize_path_template",
    "resolve_callback_hops",
    "scan_extension_dir",
    "slice_boundaries",
    "slice_js_bundle",
]
