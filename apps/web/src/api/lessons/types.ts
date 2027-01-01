/**
 * Shapes of `/api/v1/pwnagent/lessons/*` (docs/api.md, "Lesson memory
 * (`memory.db`)"; verified against `pwnproxy/transport/rest/pwnagent_lessons.py`
 * and `lesson_from_row` in `pwnproxy/services/pwnagent/memory.py`).
 *
 * The store is global: there is no session gate on the routes and the session
 * of a `target_fact` is the active one the server holds, never a field here.
 */

export type LessonKind = "technique" | "false_positive" | "target_fact" | "preference";

export type LessonStatus = "proposed" | "active" | "archived";

/** Filter value for `GET /lessons?status=`: `all` omits the parameter (every status). */
export type LessonStatusFilter = LessonStatus | "all";

/** One lesson as `GET /lessons` and `GET /lessons/{id}` answer it. */
export interface Lesson {
  id: number;
  kind: LessonKind;
  text: string;
  tags: string[];
  session: string | null;
  host: string | null;
  source_run: string | null;
  source_task: string | null;
  status: LessonStatus;
  author: string;
  created_at: string;
  updated_at: string;
  approved_by: string | null;
  approved_at: string | null;
  use_count: number | null;
  last_used_at: string | null;
  /** Present on a single lesson answer; the listing omits it on some servers. */
  uses?: unknown[];
}

export interface LessonListResponse {
  data: Lesson[];
}

/** Body of `PATCH /lessons/{id}`: every field optional, at least one present. */
export interface LessonEditRequest {
  text?: string;
  tags?: string[];
  kind?: LessonKind;
  host?: string;
}

/** Filters of `GET /lessons`. */
export interface LessonListQuery {
  status?: LessonStatus;
  kind?: LessonKind;
  host?: string;
  query?: string;
  limit?: number;
  offset?: number;
}
