import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import type { TaskListDetailResponse, TaskListResponse, TaskStatus } from "./types";

/**
 * Error of a task call that keeps the HTTP status: the run feedback needs to
 * tell a 404 (the task is gone for good) from a dropped connection (retry).
 */
export class TaskHttpError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "TaskHttpError";
    this.status = status;
  }
}

export async function pollTask(taskId: string): Promise<TaskStatus> {
  const res = await apiFetch(`${API_BASE}/tasks/${taskId}`);
  if (!res.ok) {
    // The server's own `detail` when there is one: the run feedback shows it
    // verbatim for a 403/4xx instead of a made-up "not found".
    let detail = "";
    try {
      const body = (await res.json()) as { detail?: unknown };
      if (typeof body.detail === "string") detail = body.detail.trim();
    } catch {
      detail = "";
    }
    throw new TaskHttpError(res.status, detail || `Task ${taskId} not found`);
  }
  return res.json();
}

export interface ListTasksOptions {
  type?: string;
  limit?: number;
  /** Inline each task's `config`/`result` (one request for the whole list). */
  detail?: boolean;
}

/** One request for the whole list, each item carrying its config and result. */
export function listTasks(options: { type?: string; limit?: number; detail: true }): Promise<TaskListDetailResponse>;
export function listTasks(options?: { type?: string; limit?: number; detail?: false }): Promise<TaskListResponse>;
export function listTasks(type?: string, limit?: number): Promise<TaskListResponse>;
export async function listTasks(
  typeOrOptions?: string | ListTasksOptions,
  limit = 50,
): Promise<TaskListResponse | TaskListDetailResponse> {
  const opts: ListTasksOptions =
    typeof typeOrOptions === "string" || typeOrOptions === undefined
      ? { type: typeOrOptions, limit }
      : typeOrOptions;
  const params = new URLSearchParams();
  if (opts.type) params.set("type", opts.type);
  params.set("limit", String(opts.limit ?? 50));
  if (opts.detail) params.set("detail", "true");
  const res = await apiFetch(`${API_BASE}/tasks?${params}`);
  if (!res.ok) throw new Error("Failed to list tasks");
  return res.json();
}

export async function cancelTask(taskId: string): Promise<void> {
  const res = await apiFetch(`${API_BASE}/tasks/${taskId}/cancel`, { method: "POST" });
  if (!res.ok) throw new Error(`Failed to cancel task ${taskId}`);
}

export async function deleteTask(taskId: string): Promise<void> {
  const res = await apiFetch(`${API_BASE}/tasks/${taskId}`, { method: "DELETE" });
  if (!res.ok && res.status !== 204) throw new Error(`Failed to delete task ${taskId}`);
}
