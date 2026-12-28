export interface ScanStartedEvent {
  type: "scan.started";
  task_id: string;
  scanners: string;
  target: string;
  timestamp: string;
}

export interface ScanCompletedEvent {
  type: "scan.completed";
  task_id: string;
  /** Name of the session whose scan finished; absent on older servers. */
  session_id?: string;
  findings_count: number;
  duration_ms: number;
  timestamp: string;
}

/** A scanner batch finished while pages are browsing (no session in the event). */
export interface AutoscanCompletedEvent {
  type: "autoscan.completed";
  batch_id: string;
  flows: number;
  findings: number;
  duration_ms: number;
}

export type WebSocketEvent =
  | { type: "flow"; id: string; method: string; url: string; status_code: number }
  | { type: "finding"; scanner: string; url: string; severity: string; confidence: string }
  | ScanStartedEvent
  | ScanCompletedEvent
  | AutoscanCompletedEvent;
