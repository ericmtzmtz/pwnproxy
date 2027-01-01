import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import { llmErrorFromResponse } from "@/api/ai/errorDetail";
import type {
  AgentCreateRequest,
  AgentDetail,
  AgentListResponse,
  AgentRestoreResponse,
  AgentSkill,
  AgentSkillCreateRequest,
  AgentSkillUpdateRequest,
  AgentToolGrant,
  AgentToolsResponse,
  AgentUpdateRequest,
  AgentVersionDiff,
  AgentVersionsResponse,
  PwnToolsCatalog,
} from "./types";

/**
 * Failure of an agent route. Carries the HTTP status, and the field a `422`
 * names (contract section 3: `{reason, field, message}`), so the panel can put
 * the message next to its field. The three `detail` shapes are read by
 * `@/api/ai/errorDetail` — shared with the model routes.
 */
async function getJson<T>(path: string): Promise<T> {
  const res = await apiFetch(`${API_BASE}${path}`);
  if (!res.ok) throw await llmErrorFromResponse(res);
  return res.json() as Promise<T>;
}

async function sendJson<T>(path: string, init: RequestInit): Promise<T> {
  const res = await apiFetch(`${API_BASE}${path}`, init);
  if (!res.ok) throw await llmErrorFromResponse(res);
  return res.json() as Promise<T>;
}

function jsonInit(method: string, body: unknown): RequestInit {
  return {
    method,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  };
}

export async function listAgents(): Promise<AgentListResponse> {
  return getJson<AgentListResponse>("/agents");
}

export async function getAgent(key: string): Promise<AgentDetail> {
  return getJson<AgentDetail>(`/agents/${encodeURIComponent(key)}`);
}

export async function listAgentVersions(key: string): Promise<AgentVersionsResponse> {
  return getJson<AgentVersionsResponse>(`/agents/${encodeURIComponent(key)}/versions`);
}

/**
 * Compare one version of a role against the role as stored now
 * (`GET /agents/{key}/versions/diff?from=N&to=current`; contract
 * `role-versions-api.md` v2 §1). Any token reads.
 */
export async function diffAgentVersion(
  key: string,
  fromVersion: number,
  to: number | "current" = "current",
): Promise<AgentVersionDiff> {
  const query = new URLSearchParams({ from: String(fromVersion), to: String(to) });
  return getJson<AgentVersionDiff>(
    `/agents/${encodeURIComponent(key)}/versions/diff?${query.toString()}`,
  );
}

/**
 * Restore a role to a version (`POST /agents/{key}/versions/{version}/restore`,
 * token `full`; contract §2). `expectedState` is the opaque `state` the last
 * compare returned, sent verbatim: if the role moved on, the server answers
 * `409 role_changed` and writes nothing.
 */
export async function restoreAgentVersion(
  key: string,
  version: number,
  expectedState: string,
): Promise<AgentRestoreResponse> {
  return sendJson<AgentRestoreResponse>(
    `/agents/${encodeURIComponent(key)}/versions/${version}/restore`,
    jsonInit("POST", { expected_state: expectedState }),
  );
}

export async function createAgent(body: AgentCreateRequest): Promise<AgentDetail> {
  return sendJson<AgentDetail>("/agents", jsonInit("POST", body));
}

export async function updateAgent(
  key: string,
  body: AgentUpdateRequest,
): Promise<AgentDetail> {
  return sendJson<AgentDetail>(
    `/agents/${encodeURIComponent(key)}`,
    jsonInit("PUT", body),
  );
}

export async function createAgentSkill(
  key: string,
  body: AgentSkillCreateRequest,
): Promise<AgentSkill> {
  return sendJson<AgentSkill>(
    `/agents/${encodeURIComponent(key)}/skills`,
    jsonInit("POST", body),
  );
}

export async function updateAgentSkill(
  key: string,
  skillId: number,
  body: AgentSkillUpdateRequest,
): Promise<AgentSkill> {
  return sendJson<AgentSkill>(
    `/agents/${encodeURIComponent(key)}/skills/${skillId}`,
    jsonInit("PUT", body),
  );
}

export async function deleteAgentSkill(key: string, skillId: number): Promise<void> {
  const res = await apiFetch(
    `${API_BASE}/agents/${encodeURIComponent(key)}/skills/${skillId}`,
    { method: "DELETE" },
  );
  if (!res.ok && res.status !== 204) throw await llmErrorFromResponse(res);
}

export async function setAgentTools(
  key: string,
  grants: AgentToolGrant[],
): Promise<AgentToolsResponse> {
  return sendJson<AgentToolsResponse>(
    `/agents/${encodeURIComponent(key)}/tools`,
    jsonInit("PUT", grants),
  );
}

/**
 * The PwnAgent tool catalog (`GET /pwnagent/tools`, contract
 * `tools-catalog-api.md`): every tool with its label, description, group,
 * effect and whether a role's mode controls it, plus the modes with their
 * descriptions. Any token; no session needed.
 */
export async function getPwnTools(): Promise<PwnToolsCatalog> {
  return getJson<PwnToolsCatalog>("/pwnagent/tools");
}
