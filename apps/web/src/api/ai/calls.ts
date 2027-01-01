import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import { llmErrorFromResponse } from "./errorDetail";
import type {
  AgentDefaultsResponse,
  AiModelsResponse,
  AiProviderId,
  AiProvidersResponse,
  LlmSettings,
} from "./types";

/**
 * Routes of the role models (contract `role-models-api.md`, sections 1, 2, 4).
 *
 * Reads take any token; the `PUT` of the defaults needs `full` and answers
 * `403` otherwise. Every failure throws {@link LlmRequestError} carrying the
 * status and, for the contract's `422`, the field it names.
 */

async function getJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await apiFetch(`${API_BASE}${path}`, init);
  if (!res.ok) throw await llmErrorFromResponse(res);
  return res.json() as Promise<T>;
}

/** The three providers, always in the server's order. Never goes to the network. */
export function listAiProviders(): Promise<AiProvidersResponse> {
  return getJson<AiProvidersResponse>("/ai/providers");
}

/**
 * The provider's complete model list (sorted by id, no pagination). A failing
 * provider still answers `200` with `error` and `stale`/`models: []`.
 * `refresh` skips the 10 minute server cache (minimum 10 s between real reads).
 */
export function listAiModels(
  provider: AiProviderId,
  refresh = false,
  signal?: AbortSignal,
): Promise<AiModelsResponse> {
  const query = refresh ? "?refresh=true" : "";
  return getJson<AiModelsResponse>(
    `/ai/providers/${encodeURIComponent(provider)}/models${query}`,
    signal ? { signal } : undefined,
  );
}

/** PwnAgent role defaults. `effective` is what a role on Default inherits. */
export function getAgentDefaults(): Promise<AgentDefaultsResponse> {
  return getJson<AgentDefaultsResponse>("/ai/agent-defaults");
}

/** Writes the four fields for the PwnAgent role defaults (`full` token only). */
export async function putAgentDefaults(llm: LlmSettings): Promise<AgentDefaultsResponse> {
  const res = await apiFetch(`${API_BASE}/ai/agent-defaults`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(llm),
  });
  if (!res.ok) throw await llmErrorFromResponse(res);
  return res.json() as Promise<AgentDefaultsResponse>;
}
