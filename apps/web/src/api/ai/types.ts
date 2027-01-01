/**
 * Shapes of the role-model routes (`/api/v1/ai/*` and the `llm` block of
 * `/api/v1/agents/*`). Source of truth:
 * `openspec/changes/pwnagent-framework-gaps/contracts/role-models-api.md`.
 *
 * Rule of the contract: the server decides and the Web paints. No list of
 * providers, models, efforts or compatibilities lives here; every option the
 * UI offers comes from a response.
 */

export type AiProviderId = "openai" | "anthropic" | "ollama";

export type LlmEffort = "none" | "minimal" | "low" | "medium" | "high" | "xhigh";

export type LlmThinking = "on" | "off";

/**
 * The one `llm` object sent to the API, for a role or for the PwnAgent
 * defaults: `null` in every field is how "use the default" is said, and
 * `"none"` is a real choice (zero effort).
 */
export interface LlmSettings {
  provider: AiProviderId | null;
  model: string | null;
  effort: LlmEffort | null;
  thinking: LlmThinking | null;
}

/** How a capability is declared by the provider. */
export type CapabilitySupport = "yes" | "no" | "unknown";

/** One capability (`effort` or `thinking`) of one model. */
export interface CapabilityValues {
  support: CapabilitySupport;
  values: string[];
}

// --- GET /api/v1/ai/providers ---------------------------------------------

export interface AiProvider {
  id: AiProviderId;
  label: string;
  /** Host and port only; never a full URL, credentials or keys. */
  service: string;
  configured: boolean;
  /** Why it cannot be used, ready to show. `null` when configured. */
  reason: string | null;
}

export interface AiProvidersResponse {
  providers: AiProvider[];
}

// --- GET /api/v1/ai/providers/{provider}/models ---------------------------

export interface AiModel {
  id: string;
  name: string;
  effort: CapabilityValues;
  thinking: CapabilityValues;
}

export type ModelListErrorReason =
  | "not_configured"
  | "unauthorized"
  | "unreachable"
  | "unsupported"
  | "invalid_response";

export interface ModelListError {
  reason: ModelListErrorReason;
  /** Ready to show. */
  message: string;
}

/**
 * Answer of the model list. Always `200` for a known provider: a failing
 * provider still answers here, with `error` and either the last known list
 * (`stale: true`) or `models: []`.
 */
export interface AiModelsResponse {
  provider: AiProviderId;
  /** Sorted by `id`, complete and unpaginated; the Web searches it locally. */
  models: AiModel[];
  fetched_at: string | null;
  stale: boolean;
  error: ModelListError | null;
  /** Capabilities assumed for a model id typed by hand. Always present. */
  manual_capabilities: {
    effort: CapabilityValues;
    thinking: CapabilityValues;
  };
}

// --- model_route (section 3 of the contract) -----------------------------

export type ModelSource = "role" | "agent_default" | "ai_config" | "none";

export interface ModelRouteSources {
  model: ModelSource;
  effort: ModelSource;
  thinking: ModelSource;
}

/** An inherited value the final model does not take, so it will not be sent. */
export interface IgnoredRouteValue {
  field: "effort" | "thinking";
  value: string;
  reason: string;
}

/**
 * What will really be used for the role. Painted on the card and in the
 * notices; never recomputed here.
 */
export interface ModelRoute {
  provider: AiProviderId;
  model: string;
  effort: LlmEffort | null;
  thinking: LlmThinking | null;
  sources: ModelRouteSources;
  usable: boolean;
  /** Ready to show when `usable` is false. */
  reason: string | null;
  /** Whether the model is in the last cached list; `null` when there is none. */
  listed: boolean | null;
  ignored: IgnoredRouteValue[];
}

// --- GET/PUT /api/v1/ai/agent-defaults -----------------------------------

export interface AgentDefaultsResponse {
  /** What was saved from the UI. `null` in a field = use `[ai]` of config.toml. */
  llm: LlmSettings;
  /** What a role with everything on Default inherits. `null` = provider decides. */
  effective: {
    provider: AiProviderId | null;
    model: string | null;
    effort: LlmEffort | null;
    thinking: LlmThinking | null;
  };
  sources: ModelRouteSources;
  usable: boolean;
  reason: string | null;
}
