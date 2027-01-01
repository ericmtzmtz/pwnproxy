/**
 * Shapes of the external tools routes (`docs/api.md`, section
 * "External tools" — `external` class: `web_search` and `mcp.*`).
 *
 * `GET /api/v1/pwnagent/external-tools` reads what is in memory; there is no
 * route that creates or edits a server (servers live only in `config.toml`).
 * `POST /api/v1/pwnagent/external-tools/accept` accepts one fingerprint.
 *
 * `description` and the server `name` come from a third-party MCP server:
 * they are shown as plain text, never as HTML.
 */

/** `status` of one MCP tool: accepted, new, or changed since acceptance. */
export const EXTERNAL_TOOL_STATUSES = ["accepted", "new", "changed"] as const;
export type ExternalToolStatus = (typeof EXTERNAL_TOOL_STATUSES)[number];

/** Ceiling of a tool: `ask` (asks every time) or `allow` (can run without asking). */
export const EXTERNAL_TOOL_MODES = ["ask", "allow"] as const;
export type ExternalToolMaxMode = (typeof EXTERNAL_TOOL_MODES)[number];

/** The `web_search` block of the `GET` answer. */
export interface WebSearchState {
  configured: boolean;
  /** `"searxng" | "brave" | ""`; `null` when no provider is set. */
  provider: string | null;
  /** Why it is not offered; never includes a key. */
  reason: string | null;
}

/** One MCP tool of a server. */
export interface ExternalTool {
  /** Dotted internal name (`mcp.files.read`). */
  tool: string;
  /** Third-party text: shown as plain text, never HTML. */
  description: string;
  /** SHA-256 of `(name, description, schema)` as the listing reports it. */
  fingerprint: string;
  status: ExternalToolStatus;
  max_mode: ExternalToolMaxMode;
}

/** One MCP server declared in `config.toml`, as the manager sees it now. */
export interface ExternalServer {
  name: string;
  available: boolean;
  /** `"starting"` while it boots, or why it is unavailable. */
  reason: string | null;
  trusted: boolean;
  tools: ExternalTool[];
}

/** Answer of `GET /api/v1/pwnagent/external-tools` (any token). */
export interface ExternalToolsResponse {
  web_search: WebSearchState;
  servers: ExternalServer[];
  max_calls_per_task: number;
}

/** Body of `POST /api/v1/pwnagent/external-tools/accept` (full token). */
export interface ExternalToolAcceptBody {
  tool: string;
  fingerprint: string;
}
