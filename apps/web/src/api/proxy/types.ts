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
}
