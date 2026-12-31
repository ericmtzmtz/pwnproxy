import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import type {
  AgentCreateRequest,
  AgentDetail,
  AgentListResponse,
  AgentSkill,
  AgentSkillCreateRequest,
  AgentSkillUpdateRequest,
  AgentToolGrant,
  AgentToolsResponse,
  AgentUpdateRequest,
  AgentVersionsResponse,
  PwnToolsCatalog,
} from "./types";

async function errorDetail(res: Response): Promise<string> {
  const err = (await res.json().catch(() => null)) as { detail?: unknown } | null;
  const detail = err?.detail;
  if (typeof detail === "string" && detail) return detail;
  if (Array.isArray(detail)) {
    const msgs = detail
      .map((item) =>
        item && typeof item === "object" && "msg" in item ? String(item.msg) : "",
      )
      .filter(Boolean);
    if (msgs.length > 0) return msgs.join("; ");
  }
  return `Request failed (${res.status})`;
}

async function getJson<T>(path: string): Promise<T> {
  const res = await apiFetch(`${API_BASE}${path}`);
  if (!res.ok) throw new Error(await errorDetail(res));
  return res.json() as Promise<T>;
}

async function sendJson<T>(path: string, init: RequestInit): Promise<T> {
  const res = await apiFetch(`${API_BASE}${path}`, init);
  if (!res.ok) throw new Error(await errorDetail(res));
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
  if (!res.ok && res.status !== 204) throw new Error(await errorDetail(res));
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
