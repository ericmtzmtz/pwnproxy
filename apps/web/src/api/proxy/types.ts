export interface ProxyStatus {
  capture_enabled: boolean;
  running: boolean;
  /** True while the proxy is launched but not yet accepting connections.
   *  An older server does not send it; absent reads as not starting. */
  starting?: boolean;
  /** Why the last start failed, as a sentence for people. Older servers
   *  do not send it; absent or null reads as no stored reason. */
  last_error?: string | null;
  host: string;
  port: number;
  ssl_insecure: boolean;
  upstream: string | null;
  /**
   * The auto-scan switch as the server keeps it. Older servers send none of
   * these three fields — absent is never read as off, because those servers
   * do scan: absent reads as an unknown state the switch cannot be used in.
   */
  auto_scan_enabled?: boolean;
  /** Whether the server would scan a captured flow right now (scope open). */
  auto_scan_allowed?: boolean;
  /** The server's own sentence for why it is allowed or paused, verbatim. */
  auto_scan_blocked_reason?: string | null;
}

/** The server's answer to a change of the auto-scan switch. */
export interface AutoScanResult {
  enabled: boolean;
  allowed: boolean;
  blocked_reason: string | null;
}
