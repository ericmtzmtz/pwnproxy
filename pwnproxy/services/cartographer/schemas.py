"""Data contracts for the JS application cartographer service.

Everything here is JSON-safe by construction: every field is a string, int,
bool, ``None`` or a list of those primitives, so ``to_dict`` output can go
straight to the Web UI and ``json.dumps`` without converters. The SQLite
layer (:mod:`pwnproxy.services.cartographer.storage`) serializes list fields
into JSON text columns and rebuilds these dataclasses on read.

Versioning contract:

- ``SLICER_VERSION`` bumps whenever the slicing/indexing pipeline changes its
  output shape; the bundle parse cache keys on it (a stale parse is a miss).
- ``LLM_PROMPT_VERSION`` bumps whenever the annotation prompt changes; the LLM
  slice cache keys on it together with the model id.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Any, Literal

#: Parser/cache version — bump when slice output changes shape.
#: "2.0" landed together with the extraction change (task B1): the extraction
#: rejects XML namespace values and source-map comment fragments, normalizes
#: the literal host and records ``bundle_offset``/``host_source``.
#: "2.1" is the per-call attribution change: every route literal takes its
#: method/body/query/op/gates/sink tags from the call that carries it, so the
#: cached payload of "2.0" must not be served. The bundle cache keys on
#: ``(sha256, SLICER_VERSION)``, so the bump invalidates every cached bundle
#: payload (the LLM slice cache keys on ``slice_sha1`` and survives). Never
#: bump it before the extraction change that justifies it.
SLICER_VERSION = "2.1"

#: Prompt/cache version — bump when the annotation prompt changes.
LLM_PROMPT_VERSION = "1.0"

#: Prompt/cache version of the per-host node-label pass — bump when the
#: labeling prompt changes. Independent of ``LLM_PROMPT_VERSION`` on purpose:
#: raising that one would invalidate the whole slice-annotation cache for a
#: prompt change that does not touch it.
NODE_LABEL_PROMPT_VERSION = "1.0"

#: View-classification rules version. The service writes it to
#: ``cartographer_runs.rules_version`` (and the summary gains the field) in
#: task F2, together with the additive column; the merged view uses it to
#: decide whether legacy rows keep their LLM notes/risk upgrades
#: (see ``merge_sections`` / ``storage``). "2.1" adds the read-side retirement
#: of old shadow rows whose ``source_asset`` a current-rules run re-analysed.
CART_RULES_VERSION = "2.1"

#: Maximum endpoint entries that receive one slice annotation (deterministic
#: selection: hit_count desc, bundle_offset asc, endpoint key).
MAX_ENTRIES_PER_SLICE = 3

#: Maximum LLM slices per ``source_asset`` within the run's slice budget
#: (documented and confirmed cap; keeps one giant bundle from eating the pass).
MAX_SLICES_PER_ASSET = 4

# ── Vocabulary ───────────────────────────────────────────────────────────────

#: Type of an endpoint row, in the order of the kind table: ``shadow``
#: (the JS mentions it and no response confirms it), ``blocked`` (a 401/403
#: and nothing below 400) and ``observed`` (the rest of what traffic saw).
EndpointKind = Literal["shadow", "blocked", "observed"]

#: What the captured traffic proves about one method+route, strongest
#: first. ``confirmed`` means some response other than 404/410/429/502/503/504;
#: ``generic_block`` a repeated block page — response bodies are its only
#: source, so only the run rules produce it; the view derives the remaining
#: values from ``observed_statuses`` (``evidence_from_statuses``).
EndpointEvidence = Literal["confirmed", "generic_block", "not_found", "inconclusive", "none"]

GhostFieldDirection = Literal["unsent_entity_field", "blind_write_field"]
RiskLevel = Literal["high", "medium", "low"]
InferredValueType = Literal["boolean", "number", "string", "array", "object", "null", "unknown"]
LLMStatus = Literal["skipped", "ok", "degraded"]
BoundaryType = Literal["postmessage", "chrome_runtime_on_message", "shared_worker", "ipc_bridge", "custom_event_bridge"]

#: Exhaustive, mutually-exclusive view category of one endpoint.
EndpointCategory = Literal[
    "in_scope",
    "related",
    "unknown",
    "third_party",
    "static",
    "noise",
    "out_of_scope",
    "unconfirmed",
]

#: Categories hidden from the default map response (counted in
#: ``category_counts``, never deleted). ``unconfirmed`` is view-only: a
#: visible row nobody confirmed that no script mentions; the classifier never
#: returns it and it is never persisted.
HIDDEN_CATEGORIES = frozenset(
    {"third_party", "static", "noise", "out_of_scope", "unconfirmed"}
)

#: Categories shown by default.
VISIBLE_CATEGORIES = frozenset({"in_scope", "related", "unknown"})


def is_visible_category(category: Any) -> bool:
    """Visible unless it is one of the hidden vocabulary categories."""
    value = category if isinstance(category, str) and category else "unknown"
    return value not in HIDDEN_CATEGORIES

#: Which step of the host-resolution chain produced a host.
HostSource = Literal["literal", "config", "page", "asset", ""]

#: Host-resolution precedence, strongest first (first source with a host wins).
HOST_SOURCE_PRECEDENCE: tuple[str, ...] = ("literal", "config", "page", "asset", "")

#: Single server-side list of interest words (lowercase substrings matched over
#: ``path_template + host + operation_key``) used to rank signals by rarity.
INTEREST_WORDS: tuple[str, ...] = (
    "admin",
    "internal",
    "oauth",
    "token",
    "mcp",
    "export",
    "debug",
    "sandbox",
    "webhook",
)

#: Extensions (no leading dot, lowercase) classified ``static`` by path.
#: ``.json``, ``.xml`` and ``.html`` are deliberately NOT static: they can be
#: API schema/route signal (``.md`` is not static either for the same reason).
#: Source files (``ts``, ``tsx``, ``jsx``, ``vue``, ``svelte``, ``scss``,
#: ``sass``, ``less``) belong here too: bundles embed build-machine paths to
#: them (``/__w/repo/…/src/app/app.tsx``) that are not routes.
STATIC_EXTENSIONS: frozenset[str] = frozenset(
    {
        # styles
        "css",
        "scss",
        "sass",
        "less",
        # fonts
        "woff",
        "woff2",
        "ttf",
        "otf",
        "eot",
        # images
        "png",
        "jpg",
        "jpeg",
        "gif",
        "svg",
        "webp",
        "avif",
        "ico",
        "bmp",
        "tiff",
        # media
        "mp4",
        "webm",
        "mkv",
        "mov",
        "avi",
        "mp3",
        "wav",
        "ogg",
        "m4a",
        "flac",
        # scripts / maps / sources
        "js",
        "mjs",
        "cjs",
        "map",
        "ts",
        "tsx",
        "jsx",
        "vue",
        "svelte",
    }
)

#: File suffixes that can never be an RPC method name: ``STATIC_EXTENSIONS``
#: plus the non-static ones (data/markup, installers, archives, documents).
#: Single definition shared by the traffic operation-key extractor and the
#: slicer's RPC-suffix heuristic. The ``static`` category keeps using ONLY
#: ``STATIC_EXTENSIONS``: ``json``/``xml``/``html``/``md``/archives stay
#: VISIBLE endpoints, they just get no ``operation_key``.
NON_RPC_SUFFIXES: frozenset[str] = STATIC_EXTENSIONS | frozenset(
    {
        # data / markup / documents
        "json",
        "xml",
        "html",
        "htm",
        "txt",
        "md",
        "pdf",
        # installers
        "exe",
        "msi",
        "dmg",
        "pkg",
        "deb",
        "rpm",
        "apk",
        # archives
        "zip",
        "gz",
    }
)


# ── Helpers ──────────────────────────────────────────────────────────────────


def _known_fields(cls: type) -> dict[str, dataclasses.Field]:
    """Return the dataclass fields keyed by name (used by ``from_dict``)."""
    return {f.name: f for f in dataclasses.fields(cls)}


# ── Entries ──────────────────────────────────────────────────────────────────


@dataclass
class EndpointEntry:
    """One discovered HTTP endpoint (route shape + evidence)."""

    kind: EndpointKind
    method: str
    host: str
    path_template: str
    operation_key: str = ""
    source_asset: str = ""
    risk: RiskLevel = "medium"
    body_keys: list[str] = field(default_factory=list)
    query_keys: list[str] = field(default_factory=list)
    required_gates: list[str] = field(default_factory=list)
    sink_tags: list[str] = field(default_factory=list)
    observed_statuses: list[int] = field(default_factory=list)
    hit_count: int = 0
    slice_snippet: str = ""
    semantic_notes: str = ""
    category: str = "unknown"
    host_source: str = ""
    bundle_offset: int = -1
    evidence: EndpointEvidence = "none"
    in_js: bool = False

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EndpointEntry:
        known = _known_fields(cls)
        return cls(**{name: data[name] for name in known if name in data})


@dataclass
class GhostFieldEntry:
    """An entity field written by one endpoint but never sent by another
    (``unsent_entity_field``), or blindly written — accepted then ignored
    (``blind_write_field``)."""

    direction: GhostFieldDirection
    entity_family: str
    write_method: str
    write_host: str
    write_path_template: str
    read_host: str
    read_path_template: str
    field_key: str
    operation_key: str = ""
    inferred_value_type: InferredValueType = "unknown"
    classification: RiskLevel = "medium"
    sample_write_flow_id: int | None = None
    sample_read_flow_id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> GhostFieldEntry:
        known = _known_fields(cls)
        return cls(**{name: data[name] for name in known if name in data})


@dataclass
class ChunkManifestEntry:
    """One candidate JS asset (lazy chunk or source map) discovered in a bundle."""

    chunk_url: str
    from_asset: str
    chunk_label: str = ""
    priority_score: int = 0
    loaded_in_traffic: bool = False
    fetched: bool = False
    truncated_in_traffic: bool = False
    sourcemap_status: str = "none"

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ChunkManifestEntry:
        known = _known_fields(cls)
        return cls(**{name: data[name] for name in known if name in data})


@dataclass
class WebSocketRouteEntry:
    """One WebSocket route discovered in a bundle (URL shape + inband actions)."""

    scheme: Literal["ws", "wss"]
    url_template: str
    source_asset: str
    inband_actions: list[str] = field(default_factory=list)
    auth_mode: str = ""
    slice_snippet: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> WebSocketRouteEntry:
        known = _known_fields(cls)
        return cls(**{name: data[name] for name in known if name in data})


@dataclass
class BoundaryEntry:
    """One client/server trust-boundary crossing (postMessage, IPC bridge, ...)."""

    boundary_type: BoundaryType
    source_asset: str
    offset: int
    callback_name: str = ""
    callback_resolved_hops: int = 0
    war_exposed: bool = False
    checks_origin: bool = False
    forwards_to_ipc: bool = False
    nullable_strict_equality_risk: bool = False
    risk: RiskLevel = "medium"
    slice_snippet: str = ""
    semantic_notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BoundaryEntry:
        known = _known_fields(cls)
        return cls(**{name: data[name] for name in known if name in data})


@dataclass
class CartographerRunSummary:
    """Aggregate counters + lifecycle of one cartographer run."""

    run_id: str
    session_id: str
    status: Literal["running", "completed", "failed"]
    llm_status: LLMStatus = "skipped"
    llm_note: str = ""
    started_at: str = ""
    finished_at: str | None = None
    bundles_scanned: int = 0
    bundles_from_cache: int = 0
    bundles_truncated: int = 0
    static_assets_fetched: int = 0
    slices_total: int = 0
    #: Semantic-pass counters (additive columns in ``cartographer_runs``):
    #: candidate slices dropped because their asset had already spent its
    #: ``MAX_SLICES_PER_ASSET`` slots, and link-table slices detected and
    #: demoted behind the normal ones. ``0`` on runs without an LLM pass.
    slices_per_asset_capped: int = 0
    link_table_slices_demoted: int = 0
    shadow_endpoints_count: int = 0
    blocked_endpoints_count: int = 0
    unsent_ghost_fields_count: int = 0
    blind_write_fields_count: int = 0
    lazy_chunks_hidden_count: int = 0
    websockets_count: int = 0
    high_risk_boundaries_count: int = 0
    #: View-rules version of the run: ``""`` on legacy rows, the service
    #: writes ``CART_RULES_VERSION``. Persisted in the additive column
    #: ``cartographer_runs.rules_version`` (task F2).
    rules_version: str = ""
    #: run totals, persisted in the additive columns
    #: ``cartographer_runs.observed_endpoints_count`` /
    #: ``unconfirmed_endpoints_count`` / ``traffic_rows_dropped``. ``None``
    #: marks an old-format run (every run written before the new format):
    #: readers decide the view path by THIS field, never by ``rules_version``.
    observed_endpoints_count: int | None = None
    unconfirmed_endpoints_count: int | None = None
    traffic_rows_dropped: int | None = None

    #: Strict static-asset harvest (task 0.6 of ``pwnagent-framework-gaps``):
    #: URLs the LIVE scope refused, counted per target-policy reason. ``None``
    #: for every run that was not strict (or did not ask for static assets) —
    #: in that case the key is OMITTED from :meth:`to_dict`, so the result of
    #: every non-strict run is byte-for-byte what it was. Present for a strict
    #: run that asked for static assets: the dict itself (``{}`` when nothing
    #: was omitted) — the shape of ``blocked_redirect`` from task 0.2.
    #:
    #: No migration: the count lives in the task result, never in a column.
    #: ``static_assets_skipped`` is not a column of ``RunORM`` — ``save_run``
    #: strips it before building the row.
    static_assets_skipped: dict[str, int] | None = None

    def to_dict(self) -> dict[str, Any]:
        data = dataclasses.asdict(self)
        if data["static_assets_skipped"] is None:
            data.pop("static_assets_skipped")
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CartographerRunSummary:
        # A summary read back from ``cartographer_runs`` has no column for
        # ``static_assets_skipped`` (a task-result counter, never a DB
        # column), so a stored row gives it the empty default.
        known = _known_fields(cls)
        return cls(**{name: data[name] for name in known if name in data})


@dataclass
class NodeLabel:
    """One LLM label of a tree branch.

    ``path_prefix`` is the exact canonical prefix the tree publishes for the
    branch (``""`` for the host node itself): it is the cache key, byte for
    byte, never free text. ``rationale`` stays ``None`` in this generation
    (the labeling schema asks only for ``{path_prefix, label}``); the column
    exists for a future tooltip.
    """

    path_prefix: str
    label: str
    rationale: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> NodeLabel:
        known = _known_fields(cls)
        return cls(**{name: data[name] for name in known if name in data})