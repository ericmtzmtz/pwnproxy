/**
 * Shapes of `GET /api/v1/agents/*` (verified against
 * `pwnproxy/transport/rest/agents.py`). The catalog is global — no session.
 *
 * Note: `tools` is the storage's `tool -> mode` map
 * (`AgentsStorage.list_tools` returns `dict[str, str]`), both in the
 * detail shape and in the `PUT /{key}/tools` answer.
 */

export type AgentToolMode = "allow" | "ask" | "deny";

export interface AgentSummary {
  key: string;
  name: string;
  enabled: boolean;
  model: string | null;
  version: number;
  tools_count: number;
}

export interface AgentListResponse {
  data: AgentSummary[];
}

export interface AgentSkill {
  id: number;
  agent_key: string;
  name: string;
  content: string;
  enabled: boolean;
  position: number;
}

export interface AgentDetail {
  key: string;
  name: string;
  description: string;
  system_prompt: string;
  model: string | null;
  enabled: boolean;
  version: number;
  updated_at: string;
  skills: AgentSkill[];
  tools: Record<string, AgentToolMode>;
}

export interface AgentVersionItem {
  version: number;
  created_at: string;
  created_by: string;
}

export interface AgentVersionsResponse {
  data: AgentVersionItem[];
}

export interface AgentCreateRequest {
  /** Slug: lowercase letters, digits and hyphens, starting with a letter. */
  key: string;
  name: string;
  description?: string;
  system_prompt?: string;
  /** Empty means no pin; otherwise `provider/model[#effort]`. */
  model?: string;
}

export interface AgentUpdateRequest {
  name?: string;
  description?: string;
  system_prompt?: string;
  /** `""` clears the pin; otherwise `provider/model[#effort]`. */
  model?: string;
  enabled?: boolean;
}

export interface AgentSkillCreateRequest {
  name: string;
  content: string;
  position?: number;
}

export interface AgentSkillUpdateRequest {
  name?: string;
  content?: string;
  enabled?: boolean;
  position?: number;
}

export interface AgentToolGrant {
  tool: string;
  mode: AgentToolMode;
}

export interface AgentToolsResponse {
  key: string;
  tools: Record<string, AgentToolMode>;
}

/**
 * `GET /api/v1/pwnagent/tools` (contract `tools-catalog-api.md`): the tool
 * catalog the server builds from its real registry. `modes`, `effects`,
 * `groups` and `tools` arrive in presentation order.
 */
export interface PwnToolModeOption {
  id: string;
  label: string;
  description: string;
}

export interface PwnToolEffectOption {
  id: string;
  label: string;
  description: string;
}

export interface PwnToolGroup {
  id: string;
  label: string;
}

export interface PwnTool {
  name: string;
  label: string;
  description: string;
  group: string;
  effect: string;
  configurable: boolean;
}

export interface PwnToolsCatalog {
  default_mode: string;
  modes: PwnToolModeOption[];
  effects: PwnToolEffectOption[];
  groups: PwnToolGroup[];
  tools: PwnTool[];
}
