/**
 * Pure model of the lesson review page (`/agents/lessons`).
 *
 * Contract: `docs/api.md`, "Lesson memory (`memory.db`)" (eight routes under
 * `/api/v1/pwnagent/lessons`). The store is global (no session gate on the
 * routes); the session of a lesson is whatever the server says it is. Only
 * `active` lessons are recalled by the agents; a proposed one waits for a
 * person to approve it here.
 *
 * Everything in this file is pure and dependency-free so `node --test` can run
 * it (no `.tsx`, no styles, no network). The server decides statuses, the
 * 1000-character text cap and whether a page is full — nothing here recomputes
 * them beyond what the list response itself shows (`data.length`).
 */

import type {
  Lesson,
  LessonEditRequest,
  LessonKind,
  LessonStatus,
  LessonStatusFilter,
} from "../../api/lessons/types.ts";

/** Characters the server accepts in a lesson text (`MAX_TEXT_CHARS`). */
export const MAX_TEXT_CHARS = 1000;

/** Query parameter for "no status filter": the server lists every status. */
export const ALL_STATUSES: LessonStatusFilter = "all";

export function isLessonStatusFilter(value: string): value is LessonStatusFilter {
  return value === "proposed" || value === "active" || value === "archived" || value === ALL_STATUSES;
}

export function isLessonKind(value: string): value is LessonKind {
  return (
    value === "technique" ||
    value === "false_positive" ||
    value === "target_fact" ||
    value === "preference"
  );
}

/** The kind in words (the raw value is what the query carries, never the label). */
export function kindLabel(kind: LessonKind): string {
  switch (kind) {
    case "technique":
      return "Technique";
    case "false_positive":
      return "False positive";
    case "target_fact":
      return "Target fact";
    case "preference":
      return "Preference";
  }
}

/** The status in words. */
export function statusLabel(status: LessonStatus): string {
  switch (status) {
    case "proposed":
      return "Proposed";
    case "active":
      return "Active";
    case "archived":
      return "Archived";
  }
}

/** One sentence under the title: only approved lessons reach the agents. */
export const INTRO_SENTENCE =
  "Agents propose lessons and a person reviews them here; only the approved (Active) lessons are recalled by the agents.";

/** Read-only note when the token is not a `full` one (it cannot approve, edit or delete). */
export const READ_ONLY_NOTE =
  "This token can only read: approving, editing, archiving and deleting a lesson need a full-scope token.";

export type LessonAction = "activate" | "archive" | "delete" | "edit";

/** The actions a lesson offers in its status, or none when the token cannot write. */
export function actionsFor(status: LessonStatus, editable: boolean): LessonAction[] {
  if (!editable) return [];
  switch (status) {
    case "proposed":
      return ["activate", "archive", "edit", "delete"];
    case "active":
      return ["archive", "edit", "delete"];
    case "archived":
      return ["activate", "edit", "delete"];
  }
}

/** The status-changing button a row leads with: Approve, Archive or Restore. */
export type PrimaryAction = "activate" | "archive";

/** The single status-changing button a row shows (approve / archive / restore). */
export function primaryActionFor(status: LessonStatus): PrimaryAction {
  switch (status) {
    case "proposed":
      return "activate";
    case "active":
      return "archive";
    case "archived":
      return "activate";
  }
}

/** Label for the status-changing buttons, per action and status. */
export function actionLabel(action: PrimaryAction, status: LessonStatus): string {
  if (action === "activate") return status === "archived" ? "Restore" : "Approve";
  return "Archive";
}

/** The `host` field only exists on a `target_fact` lesson (the server refuses it elsewhere). */
export function hostAllowed(kind: LessonKind): boolean {
  return kind === "target_fact";
}

export interface LessonFilters {
  status: LessonStatusFilter;
  kind: LessonKind | "";
  query: string;
}

export const DEFAULT_FILTERS: LessonFilters = { status: "proposed", kind: "", query: "" };

/** The query parameters of `GET /lessons` for these filters. */
export function listParams(
  filters: LessonFilters,
  limit: number,
  offset: number,
): Record<string, string> {
  const params: Record<string, string> = {
    limit: String(limit),
    offset: String(offset),
  };
  if (filters.status !== ALL_STATUSES) params.status = filters.status;
  if (filters.kind !== "") params.kind = filters.kind;
  const query = filters.query.trim();
  if (query !== "") params.query = query;
  return params;
}

/** A page is full when it holds as many rows as were asked for: "Load more" may exist. */
export function pageFull(received: number, limit: number): boolean {
  return received >= limit;
}

/**
 * Append a page of lessons, dropping an id that is already visible (the listing
 * is not a snapshot: a row inserted between two pages can repeat).
 */
export function appendLessons(current: Lesson[], page: Lesson[]): Lesson[] {
  if (current.length === 0) return [...page];
  const seen = new Set(current.map((lesson) => lesson.id));
  const next = page.filter((lesson) => !seen.has(lesson.id));
  return next.length === 0 ? current : [...current, ...next];
}

/** Where an edit lands: a lesson with this id, when still in the list. */
export function indexOfLesson(list: Lesson[], id: number): number {
  return list.findIndex((lesson) => lesson.id === id);
}

/** The edit draft of the editor (text, tags as typed, kind, host). */
export interface EditDraft {
  text: string;
  tags: string;
  kind: LessonKind;
  host: string;
}

export function draftFromLesson(lesson: Lesson): EditDraft {
  return {
    text: lesson.text,
    tags: lesson.tags.join(", "),
    kind: lesson.kind,
    host: lesson.host ?? "",
  };
}

/** Split the typed tags into the list the server stores (commas and spaces separate). */
export function tagsFromInput(value: string): string[] {
  return value
    .replace(/,/g, " ")
    .split(/\s+/)
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
}

/**
 * The body of `PATCH /lessons/{id}`, or a message for the person when the
 * draft cannot be sent as it stands. Only the fields that changed travel; the
 * host is sent only for a `target_fact` (the server drops it for any other
 * kind, so sending it would silently lose what the person typed).
 */
export function editRequest(
  original: Lesson,
  draft: EditDraft,
): { body: LessonEditRequest; problem: null } | { body: null; problem: string } {
  const text = draft.text.trim();
  if (text === "") return { body: null, problem: "The lesson text cannot be empty." };
  if (text.length > MAX_TEXT_CHARS) {
    return {
      body: null,
      problem: `The lesson text is ${text.length} characters; the limit is ${MAX_TEXT_CHARS}.`,
    };
  }
  const host = draft.host.trim();
  if (hostAllowed(draft.kind) && host === "") {
    return { body: null, problem: "A target fact needs a host." };
  }
  const tags = tagsFromInput(draft.tags);
  const body: LessonEditRequest = {};
  if (text !== original.text) body.text = text;
  if (tags.join(" ") !== original.tags.join(" ")) body.tags = tags;
  if (draft.kind !== original.kind) body.kind = draft.kind;
  const originalHost = original.host ?? "";
  if (hostAllowed(draft.kind) && host !== originalHost) body.host = host;
  if (Object.keys(body).length === 0) {
    return { body: null, problem: "Nothing changed." };
  }
  return { body, problem: null };
}

/** The `422` sentence the server wrote, or `null` when the failure was another kind. */
export function refusalText(error: unknown): string | null {
  if (!(error instanceof Error)) return null;
  const status = (error as Error & { status?: unknown }).status;
  if (status !== 422) return null;
  const message = error.message.trim();
  return message === "" ? "The server refused the lesson." : message;
}

/** Message for a failed call, without inventing a cause. */
export function failureText(error: unknown, fallback: string): string {
  if (error instanceof Error && error.message.trim() !== "") return error.message;
  return fallback;
}

/**
 * Who proposed the lesson, in words.
 *
 * The server stores the role key of the loop's own context (`author = ctx.role`,
 * `propose_lesson` in `pwnagent/tools.py`) or the literal `human` when a person
 * wrote it; the REST `POST /` accepts any short text. A UUID (a run or a task
 * that leaked into the field) is never painted.
 */
export function authorLabel(author: string | null | undefined): string | null {
  const value = (author ?? "").trim();
  if (value === "") return null;
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)) return null;
  const lower = value.toLowerCase();
  if (lower === "human" || lower === "person" || lower === "operator") return "A person";
  if (lower === "system") return "The system";
  if (lower === "orchestrator") return "The orchestrator";
  return value;
}

/** A lesson row's facts that are optional: the empty ones are not painted. */
export function factsOf(lesson: Lesson): {
  host: string | null;
  session: string | null;
  author: string | null;
  tags: string[];
  uses: string;
} {
  const uses =
    lesson.use_count === null || lesson.use_count === undefined
      ? "No data"
      : lesson.use_count === 1
        ? "Used once"
        : `Used ${lesson.use_count} times`;
  return {
    host: lesson.host && lesson.host.trim() !== "" ? lesson.host : null,
    session: lesson.session && lesson.session.trim() !== "" ? lesson.session : null,
    author: authorLabel(lesson.author),
    tags: Array.isArray(lesson.tags) ? lesson.tags.filter((tag) => tag.trim() !== "") : [],
    uses,
  };
}

/**
 * Whether a lesson still belongs in the list after an action or an edit.
 *
 * A status filter and a kind filter are what the server applied to the query;
 * a row that no longer matches one of them is dropped from the visible list
 * (the next "Load more" counts rows, so a kept row would shift the offset).
 * The query and host filters are left to the server: they are not re-checked
 * here, so a text change keeps the row.
 */
export function matchesFilters(lesson: Lesson, filters: LessonFilters): boolean {
  if (filters.status !== ALL_STATUSES && lesson.status !== filters.status) return false;
  if (filters.kind !== "" && lesson.kind !== filters.kind) return false;
  return true;
}

/** Whether a late row answer still belongs to the list on screen. */
export function rowStillListed(list: Lesson[], id: number): boolean {
  return list.some((lesson) => lesson.id === id);
}

/** Empty-state wording: the four filters do not mean the same thing. */
export function emptyState(
  filters: LessonFilters,
  readOnly: boolean,
): { title: string; hint: string } {
  const narrowed = filters.kind !== "" || filters.query.trim() !== "";
  if (narrowed) {
    return {
      title: "No lessons match these filters.",
      hint: "Try another type or clear the search.",
    };
  }
  switch (filters.status) {
    case "proposed":
      return {
        title: readOnly
          ? "No proposed lessons to show."
          : "No lessons are waiting for review.",
        hint: readOnly
          ? "This token only sees the approved lessons visible to the active session."
          : "When an agent proposes a lesson to remember it lands here for you to review.",
      };
    case "active":
      return {
        title: "No approved lessons yet.",
        hint: "Approve a proposed lesson and it becomes visible to the agents in recall.",
      };
    case "archived":
      return {
        title: "No archived lessons.",
        hint: "Archiving a lesson removes it from recall; it stays here and can be restored.",
      };
    case "all":
      return {
        title: "No lessons in memory yet.",
        hint: "Agents propose lessons as they work; a proposed lesson shows up here.",
      };
  }
}
