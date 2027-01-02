import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";

export interface WorkersResponse {
  tasks: {
    id: string;
    type: string;
    status: string;
    progress: number;
    total: number;
    created_at: string | null;
  }[];
  crawler_jobs: { id: unknown; type: string; status: string; created_at: string | null }[];
  autoscan: {
    running: boolean;
    active: { batch_id: string | null; flows: number; findings: number; duration_ms: number } | null;
    last: { batch_id: string | null; flows: number; findings: number; duration_ms: number } | null;
  };
  proxy: { running: boolean; port: number | null; capture_enabled: boolean };
  /**
   * Cumulative flows that never reached a scanner because its bounded queue
   * was full, per scanner (`{ scanner: count }`). An absent scanner dropped
   * none. Server-owned count of the auto-scan traffic that was skipped.
   */
  dropped_flows: Record<string, number>;
  /**
   * Same verdict as `GET /sessions/scope`: `false` means the auto-scan is
   * paused (scope off or no include rules) and `active_scan_blocked_reason`
   * carries the sentence to show. Server-owned; never derived here.
   */
  active_scan_allowed: boolean;
  active_scan_blocked_reason: string | null;
  /**
   * The auto-scan switch as the server keeps it: `false` means captured
   * flows are kept, not scanned, and `auto_scan_allowed` /
   * `auto_scan_blocked_reason` publish whether the scope would let a scan
   * run right now. Older servers send none of these three fields.
   */
  auto_scan_enabled?: boolean;
  auto_scan_allowed?: boolean;
  auto_scan_blocked_reason?: string | null;
  /**
   * Target policy for crawl/bruteforce starts: `false` disables the «Start»
   * buttons on those pages and `crawl_blocked_reason` carries the server's
   * sentence (verbatim). Per-URL verdicts still arrive per-request as a
   * structured `detail` on 409/422.
   */
  crawl_allowed: boolean;
  crawl_blocked_reason: string | null;
}

export async function getWorkers(): Promise<WorkersResponse> {
  const res = await apiFetch(`${API_BASE}/workers`);
  if (!res.ok) throw new Error(`Failed to get workers status: ${res.statusText}`);
  return res.json();
}
