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
 * `third_party`, `static`, `noise`, `out_of_scope` and `unconfirmed` (a
 * visible row nobody confirmed that no script mentions).
 */
export type CartographerCategory =
  | "in_scope"
  | "related"
  | "unknown"
  | "third_party"
  | "static"
  | "noise"
  | "out_of_scope"
  | "unconfirmed";

/** The eight per-category endpoint counts of the server's `category_counts`. */
export type CartographerCategoryCounts = Record<string, number>;

/** Per-kind endpoint counts (the server's `kind_counts`): `shadow`, `blocked`,
 *  `observed`. The three sum to the total of the same request without `kind`. */
export type CartographerKindCounts = Record<string, number>;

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
  /** Run totals; null on old-format runs (every run stored before the new format). */
  observed_endpoints_count: number | null;
  unconfirmed_endpoints_count: number | null;
  traffic_rows_dropped: number | null;
}

export interface EndpointEntry {
  kind: "shadow" | "blocked" | "observed" | string;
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
  /** What the traffic proves (`confirmed`, `generic_block`, `not_found`, `inconclusive`, `none`). */
  evidence?: string;
  /** A script bundle mentions the route. */
  in_js?: boolean;
  /** An `observed` route sometimes answers 401/403 and sometimes succeeds. */
  access_varies?: boolean;
  host_source?: string;
  /** Hosts of the inferred-host group, best candidate first (never null). */
  candidate_hosts?: string[];
  /** Server rule: true only for a concrete host (no placeholder) a URL can be built for. */
  can_target?: boolean;
  /** True when the default view (without `include_discarded`) hides this row. */
  discarded?: boolean;
  /** Whether the row was tested: null when never tested. Optional until
   *  the field arrives; never a fake false. */
  tested?: CartographerTestedInfo | null;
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
  /** True when the write side falls in an active discarded branch. */
  discarded?: boolean;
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
   * Eight endpoint category counts (after grouping, respecting host/kind/risk,
   * ignoring category/include_hidden/limit/offset). `null` when the server has
   * no data for the section and absent on older servers.
   */
  category_counts?: CartographerCategoryCounts | null;
  /**
   * Per-kind counts of the SAME request without `kind`, before pagination.
   * `null` when the read has no endpoint data; absent on older servers.
   */
  kind_counts?: CartographerKindCounts | null;
  /**
   * Endpoint rows the request filters mark as discarded (the same with or
   * without `include_discarded`). `null` when the read has no endpoint data;
   * absent on older servers.
   */
  discarded_count?: number | null;
  /**
   * Of `discarded_count`, the rows first seen after the decision.
   * `null` means unknown (never a false 0); absent on older servers.
   */
  discarded_new_count?: number | null;
  /** Ghost fields hidden by an active discard; `null` with no ghost-field data. */
  discarded_ghost_fields_count?: number | null;
  /** Tested-row count of the same request without the `tested` filter,
   *  before pagination. `null` when the read carries no endpoint rows;
   *  optional and never a fake 0 until it arrives. */
  tested_count?: number | null;
  /** When the session started tracking tested routes (written once, when
   *  the tables are created); `null` when the read carries none. */
  tested_since?: string | null;
  /** True when the session cap of recorded routes was reached and new
   *  routes stopped entering; `null` when the read carries none. */
  tested_truncated?: boolean | null;
}

/** Tally of the session's discards by status (`proposed|active|rejected|revoked`). */
export type CartographerDiscardCounts = Record<string, number>;

/** One item of `GET /cartographer/discards`. */
export interface CartographerDiscardItem {
  id: number;
  host: string;
  /** Empty string means the whole host. */
  path_prefix: string;
  /** Opaque tree id of the branch, or `null` when no row belongs to it today. */
  node: string | null;
  reason: string;
  reason_label: string;
  detail: string;
  status: string;
  created_by: string;
  created_at: string;
  decided_by: string | null;
  decided_at: string | null;
  rows_at_decision: number | null;
  endpoint_count: number;
  shared_count: number;
  risk_counts: Record<string, number>;
  new_since_count: number | null;
  can_confirm: boolean;
  can_reject: boolean;
  can_revoke: boolean;
}

export interface CartographerDiscardReason {
  key: string;
  label: string;
  requires_detail: boolean;
}

/** Body of `POST /cartographer/discards`: the branch to discard (its opaque
 *  tree node id), the published reason key and — required by the `other`
 *  reason and forbidden elsewhere with content — the optional detail. */
export interface CartographerDiscardCreateRequest {
  node: string;
  reason: string;
  detail?: string;
}

/** Envelope of `GET /cartographer/discards`. */
export interface CartographerDiscardListResponse {
  reasons: CartographerDiscardReason[];
  /** Four-status tally of the whole session (`status` filter not applied). */
  counts: CartographerDiscardCounts;
  /** Rows passing `status`, before pagination. */
  total: number;
  items: CartographerDiscardItem[];
}

/** The tested-route signal of one endpoint row: null when the row was never
 *  tested, otherwise the accumulated record. `tools` goes in the order
 *  `scan`, `repeater`, `intruder`; `count` sums; `last_status` and `last_at`
 *  are from the most recent send. */
export interface CartographerTestedInfo {
  tools: string[];
  count: number;
  last_status: number;
  last_at: string;
}

/** Discard annotation of a tree node or endpoint row: `{id, status, reason, node}`. */
export interface CartographerTreeDiscard {
  id: number;
  /** `proposed` | `active` | `rejected` | `revoked`. */
  status: string;
  reason: string;
  /** Opaque tree id of the discard's branch. */
  node: string;
}

/** One node of `GET /cartographer/tree` (mirrors `_node_payload` in tree.py). */
export interface CartographerTreeNode {
  /** Opaque id: never built or interpreted by the client. */
  id: string;
  /** Server level: `category` | `host` | `path`. */
  level: string;
  label: string;
  /** Short one-line LLM name of the branch, next to `label` which it never
   *  replaces. `null` until an LLM run labels the branch; optional so older
   *  payloads and fixtures stay valid. */
  llm_label?: string | null;
  category: string;
  host: string;
  path_prefix: string;
  endpoint_count: number;
  not_found_only_count: number;
  kind_counts: Record<string, number>;
  risk_counts: Record<string, number>;
  expandable: boolean;
  discard: CartographerTreeDiscard | null;
  /** Tested-route count of the node: rows of the same request without the
   *  `tested` filter, before pagination. `null` when the read carries none;
   *  optional and never a fake 0 until it arrives. */
  tested_count?: number | null;
}

/** One compact endpoint row of `GET /cartographer/tree` (mirrors `_compact_endpoint`). */
export interface CartographerTreeEndpoint {
  kind: string;
  risk: string;
  category: string;
  evidence: string;
  in_js: boolean;
  access_varies: boolean;
  method: string;
  host: string;
  path_template: string;
  operation_key: string;
  observed_statuses: number[];
  hit_count: number;
  can_target: boolean;
  source_asset: string;
  candidate_hosts: string[];
  discarded: boolean;
  discard: CartographerTreeDiscard | null;
  /** Opaque id of the branch the row belongs to (null for the opened node's
   *  own rows or rows without a branch). */
  node: string | null;
  /** Whether the row was tested: null when never tested. Optional until
   *  the field arrives; never a fake false. */
  tested?: CartographerTestedInfo | null;
}

/**
 * One complete endpoint row of `GET /cartographer/tree?full=true`: the
 * endpoint-map row shape (parameters, permissions, snippet, notes) plus the
 * tree annotations `discard` and `node`. The server builds it from the same
 * view row the endpoint table renders, so a complete row can be handed to
 * the table actions unchanged.
 */
export interface CartographerTreeEndpointFull extends EndpointEntry {
  /** Discard annotation of the row, or null (see `CartographerTreeDiscard`). */
  discard: CartographerTreeDiscard | null;
  /** Opaque id of the branch the row belongs to (null for the opened node's
   *  own rows). */
  node: string | null;
}

/** One side (write or read) of a ghost-field entity connection. */
export interface CartographerConnectionSide {
  /** Write sides only. */
  method?: string;
  host: string;
  path_template: string;
  /** Trail of the deepest node holding that route with these filters, or
   *  null when it is not in the view. Arrives with the trail work. */
  trail?: string[] | null;
}

/** `connections` of a `GET /cartographer/tree` level (host/path nodes). */
export interface CartographerTreeConnections {
  source_assets: Array<{
    asset: string;
    loaded_from: string | null;
    endpoint_count: number;
  }>;
  entities: Array<{
    entity_family: string;
    field_key: string;
    direction: string;
    write: CartographerConnectionSide;
    read: CartographerConnectionSide;
  }>;
  shared_id_keys: Array<{
    key: string;
    inside_count: number;
    outside: Array<{
      host: string;
      path_template: string;
      /** Trail of the deepest node holding that route, or null. */
      trail?: string[] | null;
    }>;
  }>;
  totals: { source_assets: number; entities: number; shared_id_keys: number };
}

/** Envelope of `GET /cartographer/tree`: ONE level per call. Mirrors the
 *  return of `storage.get_tree` and `empty_tree_envelope`. */
export interface CartographerTreeLevel {
  has_run: boolean;
  run_id: string | null;
  category_counts: Record<string, number> | null;
  kind_counts: Record<string, number> | null;
  /** The requested node; `null` for the root. */
  node: CartographerTreeNode | null;
  /** One page of the node's children (server-sorted). */
  children: CartographerTreeNode[];
  /** Pre-pagination count of the children. */
  total_children: number;
  /** One page of the node's own endpoint rows. */
  endpoints: CartographerTreeEndpoint[];
  /** Pre-pagination count of the endpoint rows. */
  total_endpoints: number;
  connections: CartographerTreeConnections;
  discarded_count: number | null;
  discarded_new_count: number | null;
  /** Opaque ids from the group down to this node; empty for the root. */
  trail?: string[];
  /** Tested-row count of the same request without the `tested` filter,
   *  before pagination. `null` when the read carries no endpoint rows;
   *  optional and never a fake 0 until it arrives. */
  tested_count?: number | null;
  /** When the session started tracking tested routes (written once, when
   *  the tables are created); `null` when the read carries none. */
  tested_since?: string | null;
  /** True when the session cap of recorded routes was reached and new
   *  routes stopped entering; `null` when the read carries none. */
  tested_truncated?: boolean | null;
}

/** Envelope of `GET /cartographer/tree?full=true`: same level summary, with
 *  complete endpoint rows instead of compact ones. */
export interface CartographerTreeFullLevel extends Omit<CartographerTreeLevel, "endpoints"> {
  endpoints: CartographerTreeEndpointFull[];
}

/** Query parameters of `GET /cartographer/tree`. */
export interface CartographerTreeParams {
  /** Opaque node id; absent = root. */
  node?: string;
  category?: string;
  includeHidden?: boolean;
  includeDiscarded?: boolean;
  /** Probe-record filter: `true` = tested routes, `false` = not tested yet.
   *  A falsy-check here would swallow `false`, the main filter value. */
  tested?: boolean;
  /** Ask for complete endpoint rows instead of compact ones. */
  full?: boolean;
  risk?: string;
  kind?: string;
  host?: string;
  limit?: number;
  offset?: number;
  runId?: string;
}

/** Answer of `GET /cartographer/capture-session`: the most recent captured
 *  flow of the EXACT same origin (scheme, host, port) that carries `Cookie`
 *  or `Authorization`. Header NAMES only — the values never reach the
 *  browser; the server copies them when the capture asks for them. */
export interface CartographerCaptureSessionResponse {
  available: boolean;
  flow_id: number | null;
  captured_at: string | null;
  header_names: string[];
}

/** Body of `POST /cartographer/capture`. The route row is named by the row
 *  identity the map publishes (its method, host, path template and operation
 *  key) — the published map rows carry no database id. */
export interface CartographerCaptureRequest {
  row_method: string;
  row_host: string;
  row_path_template: string;
  row_operation_key: string;
  method: string;
  url: string;
  headers: Record<string, string>;
  body: string | null;
  use_captured_session: boolean;
}

/** Answer of `POST /cartographer/capture`: the stored flow and the route's
 *  recomputed evidence/kind. */
export interface CartographerCaptureResponse {
  flow_id: number;
  status_code: number;
  elapsed_ms: number;
  kind: string;
  evidence: string;
  observed_statuses: number[];
  used_session: boolean;
  route_updated: boolean;
}