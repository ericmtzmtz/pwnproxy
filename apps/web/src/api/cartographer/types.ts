/**
 * Types for the JS-application cartographer (`/api/v1/cartographer/*`).
 * Mirrors `pwnproxy/services/cartographer/schemas.py` and
 * `pwnproxy/transport/rest/cartographer.py` — keep field names in sync.
 */

export type CartographerSection =
  | "all"
  | "summary"
  | "endpoints"
  | "ghost_fields"
  | "chunks"
  | "websockets"
  | "boundaries";

export type CartographerRisk = "high" | "medium" | "low";

/**
 * Exhaustive, mutually-exclusive view category of one endpoint (mirrors
 * `EndpointCategory` in `schemas.py`). Visible by default: `in_scope`,
 * `related`, `unknown`; hidden by default and counted in `category_counts`:
 * `third_party`, `static`, `noise`, `out_of_scope`.
 */
export type CartographerCategory =
  | "in_scope"
  | "related"
  | "unknown"
  | "third_party"
  | "static"
  | "noise"
  | "out_of_scope";

/** The seven per-category endpoint counts of the server's `category_counts`. */
export type CartographerCategoryCounts = Record<string, number>;

export interface CartographerRunRequest {
  fetch_static_assets?: boolean;
  use_llm?: boolean;
  max_llm_slices?: number;
  max_static_requests?: number;
  extension_dir?: string | null;
}

export interface CartographerRunResponse {
  task_id: string;
  status: string;
}

export interface CartographerRunSummary {
  run_id: string;
  session_id: string;
  status: string;
  llm_status: "skipped" | "ok" | "degraded" | string;
  llm_note: string;
  started_at: string;
  finished_at: string | null;
  bundles_scanned: number;
  bundles_from_cache: number;
  bundles_truncated: number;
  static_assets_fetched: number;
  slices_total: number;
  shadow_endpoints_count: number;
  blocked_endpoints_count: number;
  unsent_ghost_fields_count: number;
  blind_write_fields_count: number;
  lazy_chunks_hidden_count: number;
  websockets_count: number;
  high_risk_boundaries_count: number;
}

export interface EndpointEntry {
  kind: "shadow" | "blocked" | string;
  method: string;
  host: string;
  path_template: string;
  operation_key: string;
  source_asset: string;
  risk: CartographerRisk | string;
  body_keys: string[];
  query_keys: string[];
  required_gates: string[];
  sink_tags: string[];
  observed_statuses: number[];
  hit_count: number;
  slice_snippet: string;
  semantic_notes: string;
  /** New contract fields; optional so an older server response still renders. */
  category?: CartographerCategory | string;
  host_source?: string;
  /** Hosts of the inferred-host group, best candidate first (never null). */
  candidate_hosts?: string[];
  /** Server rule: true only for a concrete host (no placeholder) a URL can be built for. */
  can_target?: boolean;
}

export interface GhostFieldEntry {
  direction: "unsent_entity_field" | "blind_write_field" | string;
  entity_family: string;
  write_method: string;
  write_host: string;
  write_path_template: string;
  read_host: string;
  read_path_template: string;
  field_key: string;
  operation_key: string;
  inferred_value_type:
    | "boolean"
    | "number"
    | "string"
    | "array"
    | "object"
    | "null"
    | "unknown"
    | string;
  classification: CartographerRisk | string;
  sample_write_flow_id: number | null;
  sample_read_flow_id: number | null;
}

export interface BoundaryEntry {
  boundary_type: string;
  source_asset: string;
  offset: number;
  callback_name: string;
  callback_resolved_hops: number;
  war_exposed: boolean;
  checks_origin: boolean;
  forwards_to_ipc: boolean;
  nullable_strict_equality_risk: boolean;
  risk: CartographerRisk | string;
  slice_snippet: string;
  semantic_notes: string;
}

export interface WebSocketRouteEntry {
  scheme: string;
  url_template: string;
  source_asset: string;
  inband_actions: string[];
  auth_mode: string;
  slice_snippet: string;
}

export interface ChunkManifestEntry {
  chunk_url: string;
  from_asset: string;
  chunk_label: string;
  priority_score: number;
  loaded_in_traffic: boolean;
  fetched: boolean;
  truncated_in_traffic: boolean;
  sourcemap_status: string;
}

export interface CartographerMapResponse {
  has_run: boolean;
  run_id: string | null;
  summary: CartographerRunSummary | null;
  endpoints: EndpointEntry[];
  ghost_fields: GhostFieldEntry[];
  chunks: ChunkManifestEntry[];
  websockets: WebSocketRouteEntry[];
  boundaries: BoundaryEntry[];
  /**
   * Seven endpoint category counts (after grouping, respecting host/kind/risk,
   * ignoring category/include_hidden/limit/offset). `null` when the server has
   * no data for the section and absent on older servers.
   */
  category_counts?: CartographerCategoryCounts | null;
}