/**
 * Lesson memory routes (`/api/v1/pwnagent/lessons`, docs/api.md "Lesson memory
 * (`memory.db`)").
 *
 * Reads accept any token and writes need `full`: the page reads the token
 * scope from `whoAmI()` and does not offer buttons it cannot use. Every
 * failure carries the HTTP status in an `ApiRequestError`, because the page
 * tells a `422` refusal (a secret, a host of the scope: the server's sentence
 * goes next to the lesson) from any other failure by status, never by text.
 */
import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import { ApiRequestError } from "@/api/requestError";
import type {
  Lesson,
  LessonEditRequest,
  LessonListQuery,
  LessonListResponse,
} from "./types";

async function errorDetail(res: Response): Promise<string> {
  const err = (await res.json().catch(() => null)) as { detail?: unknown } | null;
  const detail = err?.detail;
  if (typeof detail === "string" && detail) return detail;
  if (Array.isArray(detail)) {
    const msgs = detail
      .map((item) => {
        if (item && typeof item === "object") {
          const record = item as Record<string, unknown>;
          if (typeof record["msg"] === "string") return record["msg"];
          const nested = record["detail"];
          if (nested && typeof nested === "object") {
            const message = (nested as Record<string, unknown>)["message"];
            if (typeof message === "string" && message) return message;
          }
        }
        return "";
      })
      .filter(Boolean);
    if (msgs.length > 0) return msgs.join("; ");
  }
  return `Request failed (${res.status})`;
}

async function getJson<T>(path: string): Promise<T> {
  const res = await apiFetch(`${API_BASE}${path}`);
  if (!res.ok) throw new ApiRequestError(res.status, await errorDetail(res));
  return res.json() as Promise<T>;
}

async function sendJson<T>(path: string, method: string, body?: unknown): Promise<T> {
  const init: RequestInit = {
    method,
    headers: { "Content-Type": "application/json" },
  };
  if (body !== undefined) init.body = JSON.stringify(body);
  const res = await apiFetch(`${API_BASE}${path}`, init);
  if (!res.ok) throw new ApiRequestError(res.status, await errorDetail(res));
  return res.json() as Promise<T>;
}

/** `GET /lessons` with the filters the page built (`lessonsModel.listParams`). */
export async function listLessons(
  params: Record<string, string>,
): Promise<LessonListResponse> {
  const qs = new URLSearchParams(params).toString();
  return getJson<LessonListResponse>(`/pwnagent/lessons${qs === "" ? "" : `?${qs}`}`);
}

export async function getLesson(id: number): Promise<Lesson> {
  return getJson<Lesson>(`/pwnagent/lessons/${id}`);
}

/** `PATCH /lessons/{id}`: re-validated by the server before writing (`full`). */
export async function editLesson(id: number, body: LessonEditRequest): Promise<Lesson> {
  return sendJson<Lesson>(`/pwnagent/lessons/${id}`, "PATCH", body);
}

/** `POST /lessons/{id}/activate`: approve (or restore) a lesson (`full`). */
export async function activateLesson(id: number): Promise<Lesson> {
  return sendJson<Lesson>(`/pwnagent/lessons/${id}/activate`, "POST");
}

/** `POST /lessons/{id}/archive`: it leaves recall for good (`full`). */
export async function archiveLesson(id: number): Promise<Lesson> {
  return sendJson<Lesson>(`/pwnagent/lessons/${id}/archive`, "POST");
}

/** `DELETE /lessons/{id}`: removes the row and its uses (`full`, `204`). */
export async function deleteLesson(id: number): Promise<void> {
  const res = await apiFetch(`${API_BASE}/pwnagent/lessons/${id}`, { method: "DELETE" });
  if (!res.ok && res.status !== 204) {
    throw new ApiRequestError(res.status, await errorDetail(res));
  }
}
