/** A header line as the server sends it: original case, wire order, duplicates kept. */
export type HeaderPair = [name: string, value: string];

/** Which half of the exchange is being held right now. */
export type InterceptPhase = "request" | "response";

export interface PendingFlow {
  id: string;
  phase: InterceptPhase;
  method: string;
  url: string;
  status_code: number | null;
  timestamp: string | null;
}

export interface PendingFlowDetail {
  id: string;
  phase: InterceptPhase;
  method: string;
  url: string;
  status_code: number | null;
  request_headers: HeaderPair[];
  request_body: string | null;
  response_headers: HeaderPair[] | null;
  response_body: string | null;
  body_editable: boolean;
  body_size: number;
  body_truncated: boolean;
}

/**
 * Body of `POST /interceptor/forward/{id}/edited`: an absent field leaves the
 * flow untouched, `""` is an empty body. Only fields of `phase` are accepted.
 */
export interface ForwardEditedBody {
  phase: InterceptPhase;
  method?: string;
  url?: string;
  request_headers?: HeaderPair[];
  request_body?: string;
  status_code?: number;
  response_headers?: HeaderPair[];
  response_body?: string;
}

export interface InterceptStatus {
  enabled: boolean;
  pending_count: number;
}
