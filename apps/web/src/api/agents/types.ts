/**
 * Shapes of `GET /api/v1/agents/*` (verified against
 * `pwnproxy/transport/rest/agents.py`). The catalog is global — no session.
 *
 * Note: `tools` is the storage's `tool -> mode` map
 * (`AgentsStorage.list_tools` returns `dict[str, str]`), both in the
 * detail shape and in the `PUT /{key}/tools` answer.
 *
 * The model fields (`llm`, `legacy_pin`, `model_route`) come from contract
 * `openspec/changes/pwnagent-framework-gaps/contracts/role-models-api.md`.
 */

import type { LlmSettings, ModelRoute } from "@/api/ai/types";

export type AgentToolMode = "allow" | "ask" | "deny";

export interface AgentSummary {
  key: string;
  name: string;
  enabled: boolean;
  /**
   * Legacy text pin (`provider/model#effort`). Kept for the transition; the
   * new role UI reads `llm` and `model_route` and never writes this field.
   */
  model: string | null;
  version: number;
  tools_count: number;
  /**
   * What the role itself has saved. `null` only on a server without the
   * model routes (they do not exist yet) — the panel then says so.
   */
  llm?: LlmSettings | null;
  /** Original text of a pin that could not be translated; ask for another. */
  legacy_pin?: string | null;
  /** What will really be used. Painted as-is; never recomputed here. */
  model_route?: ModelRoute | null;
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
  llm?: LlmSettings | null;
  legacy_pin?: string | null;
  model_route?: ModelRoute | null;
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
  /**
   * The role's model, effort and thinking. All four fields travel; omitted is
   * the same as all four `null`. The legacy `model` text field is never sent
   * by the new UI (sending both answers `422 conflicting_fields`).
   */
  llm?: LlmSettings;
}

export interface AgentUpdateRequest {
  name?: string;
  description?: string;
  system_prompt?: string;
  /**
   * All four fields or omitted. Omitted, nothing about the model changes —
   * which is how saving the description of a role with a `legacy_pin` keeps
   * the pin.
   */
  llm?: LlmSettings;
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
