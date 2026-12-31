/**
 * A flow as the list endpoints return it: the table columns only.
 *
 * `request_headers`, `response_headers`, `request_body` and `response_body`
 * are `null` — meaning **not loaded**, never "empty". The full flow
 * (`FlowRecord`) comes from `getFlow(id)`; anything that needs headers or a
 * body (detail, cURL, Repeater, Intruder, Scanner) must fetch it first. The
 * two types are deliberately incompatible so TypeScript refuses to hand a
 * list row to an action that would send an incomplete request.
 */

/** The part of a flow the list shows: never any headers or bodies. */
export interface FlowSummary {
  id: number;
  method: string;
  url: string;
  status_code: number | null;
  /** Always `null` in a summary: the list does not read headers. */
  request_headers: null;
  /** Always `null` in a summary: the list does not read headers. */
  response_headers: null;
  /** Always `null` in a summary: the list does not read bodies. */
  request_body: null;
  /** Always `null` in a summary: the list does not read bodies. */
  response_body: null;
  timestamp: string;
  duration_ms: number;
  tls: boolean;
  error: string | null;
  comment_count?: number;
}

/** A complete flow: everything `GET /flows/{id}` returns. */
export interface FlowRecord {
  id: number;
  method: string;
  url: string;
  status_code: number | null;
  request_headers: Record<string, string>;
  response_headers: Record<string, string> | null;
  request_body: string | null;
  response_body: string | null;
  timestamp: string;
  duration_ms: number;
  tls: boolean;
  error: string | null;
  comment_count?: number;
}
