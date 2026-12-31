/**
 * State machine of the Interceptor editor.
 *
 * Every decision about what the editor shows is taken here, synchronously,
 * from the newest state: a selection, an edit (typing) or a poll answer all
 * go through one of these methods, and each method updates the state
 * immediately (never in a later effect). Async work (loading a detail,
 * polling the queue) takes a *ticket* -- the selection generation and flow id
 * it was started for -- before awaiting, and its answer is discarded when, by
 * the time it arrives, the generation moved (another selection, a send, a
 * drop or a clear) or the row is no longer the selected one. That invariant
 * is what the page relies on: what is sent is always the flow that is
 * selected and shown, and a poll answer never overwrites typed text.
 *
 * `editorModel.ts` keeps the pure field rules (what a draft means, what
 * counts as a change); this file owns the flow: selection, generation,
 * queue reconciliation and the phase notice.
 */
import type { InterceptPhase, PendingFlow, PendingFlowDetail } from "@/api/interceptor/types";
import { draftFromDetail, isChanged, type EditorDraft } from "./editorModel.ts";

export interface EditorState {
  selectedId: string | null;
  detail: PendingFlowDetail | null;
  draft: EditorDraft | null;
  /** True when the draft differs from `detail` (kept in step on every edit). */
  dirty: boolean;
  /** The selected flow left the queue while the person had unsent edits. */
  gone: boolean;
  detailError: string | null;
  /** Bumped by every selection, send, drop or clear: older answers are stale. */
  generation: number;
  /**
   * Phase a poll saw for the selected flow while an edit was unsent (point
   * D): the row says Response but this editor is still on the Request the
   * edits were made against. Cleared on select, reset and a fresh detail.
   */
  movedPhase: InterceptPhase | null;
}

/** What a pending async answer was started for: the flow and the selection generation. */
export interface Ticket {
  id: string;
  generation: number;
}

/** Async work a state change asks the page to start. */
export type EditorEffect = { type: "loadDetail"; id: string } | null;

export interface EditorApi {
  getDetail(id: string): Promise<PendingFlowDetail>;
}

export interface EditorMachine {
  getState(): EditorState;
  /** Be told when the state object changed; returns the unsubscribe. */
  subscribe(listener: () => void): () => void;
  /** The person picked a row: bump the generation and wait for its detail. */
  select(id: string): Ticket;
  /**
   * Forget the selection (after forwarding, dropping or turning interception
   * off). With *sentId*, only when that flow is still the selected one: a
   * row picked while the request was in flight keeps its selection.
   */
  clear(sentId?: string): void;
  /** Typing in any field: applied now, so `dirty` is right before any await. */
  edit(patch: Partial<EditorDraft>): void;
  /** Back to the loaded detail. */
  reset(): void;
  /** A ticket for the current selection, or null when nothing is selected. */
  currentTicket(): Ticket | null;
  /** A ticket to tag the queue read a poll is about to do (before awaiting). */
  rowsTicket(): Ticket | null;
  /** The detail of the selected flow arrived (select or effect). */
  detailLoaded(ticket: Ticket, detail: PendingFlowDetail): boolean;
  /** Loading the selected flow's detail failed. */
  detailFailed(ticket: Ticket, message: string): void;
  /** A poll's fresh detail of the selected flow arrived. */
  pollDetail(ticket: Ticket, detail: PendingFlowDetail): boolean;
  /** The queue rows were read: decides gone / next flow / nothing. */
  rowsUpdated(ticket: Ticket | null, rows: PendingFlow[]): EditorEffect;
}

export function emptyEditorState(): EditorState {
  return {
    selectedId: null,
    detail: null,
    draft: null,
    dirty: false,
    gone: false,
    detailError: null,
    generation: 0,
    movedPhase: null,
  };
}

function sameHeaders(a: [string, string][] | null, b: [string, string][] | null): boolean {
  if (a === b) return true;
  if (a === null || b === null || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i][0] !== b[i][0] || a[i][1] !== b[i][1]) return false;
  }
  return true;
}

/** Field-by-field equality of two details: an unchanged detail is not re-applied. */
export function sameDetail(a: PendingFlowDetail, b: PendingFlowDetail): boolean {
  return (
    a.id === b.id &&
    a.phase === b.phase &&
    a.method === b.method &&
    a.url === b.url &&
    a.status_code === b.status_code &&
    sameHeaders(a.request_headers, b.request_headers) &&
    a.request_body === b.request_body &&
    sameHeaders(a.response_headers, b.response_headers) &&
    a.response_body === b.response_body &&
    a.body_editable === b.body_editable &&
    a.body_size === b.body_size &&
    a.body_truncated === b.body_truncated
  );
}

const SELECTED_NOTHING: Pick<
  EditorState,
  "selectedId" | "detail" | "draft" | "dirty" | "gone" | "detailError" | "movedPhase"
> = {
  selectedId: null,
  detail: null,
  draft: null,
  dirty: false,
  gone: false,
  detailError: null,
  movedPhase: null,
};

function withDraft(state: EditorState, draft: EditorDraft | null): EditorState {
  const dirty = state.detail !== null && draft !== null && isChanged(draft, state.detail);
  return { ...state, draft, dirty };
}

export function createEditorMachine(): EditorMachine {
  let state = emptyEditorState();
  const listeners = new Set<() => void>();

  /** Swap the state object (and tell listeners) only when it really changed. */
  const commit = (next: EditorState): boolean => {
    if (next === state) return false;
    state = next;
    for (const listener of listeners) listener();
    return true;
  };

  const pickNext = (rows: PendingFlow[]): EditorEffect => {
    const next = rows.length > 0 ? rows[0].id : null;
    const generation = state.generation + 1;
    if (next === null) {
      commit({ ...state, ...SELECTED_NOTHING, generation });
      return null;
    }
    commit({ ...state, ...SELECTED_NOTHING, generation, selectedId: next });
    return { type: "loadDetail", id: next };
  };

  const isCurrent = (ticket: Ticket): boolean =>
    ticket.generation === state.generation && ticket.id === state.selectedId;

  return {
    getState: () => state,

    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },

    select(id) {
      const generation = state.generation + 1;
      commit({ ...state, ...SELECTED_NOTHING, generation, selectedId: id });
      return { id, generation };
    },

    clear(sentId) {
      if (sentId !== undefined && state.selectedId !== sentId) return;
      commit({ ...state, ...SELECTED_NOTHING, generation: state.generation + 1 });
    },

    edit(patch) {
      if (state.selectedId === null || state.draft === null) return;
      commit(withDraft(state, { ...state.draft, ...patch }));
    },

    reset() {
      if (state.detail === null) return;
      commit(withDraft({ ...state, movedPhase: null }, draftFromDetail(state.detail)));
    },

    currentTicket() {
      return state.selectedId === null ? null : { id: state.selectedId, generation: state.generation };
    },

    rowsTicket() {
      // The generation is the only part a queue read needs; the id is filled
      // by the selection it happens to find, so a ticket is only stale when a
      // selection/send/drop happened since it was taken.
      return { id: state.selectedId ?? "", generation: state.generation };
    },

    detailLoaded(ticket, detail) {
      if (!isCurrent(ticket) || detail.id !== ticket.id) return false;
      commit(
        withDraft(
          { ...state, detail, gone: false, detailError: null, movedPhase: null },
          draftFromDetail(detail),
        ),
      );
      return true;
    },

    detailFailed(ticket, message) {
      if (!isCurrent(ticket)) return;
      commit(state.detailError === message ? state : { ...state, detailError: message });
    },

    pollDetail(ticket, detail) {
      if (!isCurrent(ticket) || detail.id !== ticket.id) return false;
      if (state.dirty) {
        // Never overwrite typed text: only note the flow moved to another
        // phase so the page can offer loading it.
        const moved =
          state.detail !== null && detail.phase !== state.detail.phase ? detail.phase : state.movedPhase;
        if (moved !== state.movedPhase) commit({ ...state, movedPhase: moved });
        return false;
      }
      if (state.detail !== null && sameDetail(state.detail, detail)) return false;
      commit(
        withDraft(
          { ...state, detail, gone: false, detailError: null, movedPhase: null },
          draftFromDetail(detail),
        ),
      );
      return true;
    },

    rowsUpdated(ticket, rows) {
      if (ticket !== null && ticket.generation !== state.generation) return null;
      const selected = state.selectedId;
      if (selected !== null) {
        const found = rows.find((row) => row.id === selected);
        if (found !== undefined) {
          // The row is the queue's view of the flow: when it names another
          // phase than the one these edits were made against, say so (the
          // words stay; loading the current phase is one click).
          const moved = state.detail !== null && found.phase !== state.detail.phase ? found.phase : null;
          if (state.gone || moved !== state.movedPhase) {
            commit({ ...state, gone: false, movedPhase: moved });
          }
          return null;
        }
        if (state.dirty) {
          // Edits in progress: keep the words, say the flow left the queue.
          if (!state.gone) commit({ ...state, gone: true });
          return null;
        }
        return pickNext(rows);
      }
      return pickNext(rows);
    },
  };
}

function errorText(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback;
}

/**
 * Whether the selected flow may be forwarded right now, whatever the page
 * does with it (button state and the send path both read this one rule):
 * it needs a loaded detail and draft, must not have left the queue (`gone`),
 * and must not have moved to another phase under unsent edits
 * (`movedPhase`): edits made against the request cannot be forwarded once
 * the response is held. Loading the current phase clears the block.
 */
export function canSendFlow(state: EditorState): boolean {
  return state.detail !== null && state.draft !== null && !state.gone && state.movedPhase === null;
}

/**
 * Load *ticket*'s detail and hand it to the machine. The ticket was taken
 * before awaiting, so a slower answer from an earlier row (or of a flow the
 * person already moved away from) is ignored by the machine.
 */
export async function loadTicket(machine: EditorMachine, ticket: Ticket, api: EditorApi): Promise<void> {
  try {
    machine.detailLoaded(ticket, await api.getDetail(ticket.id));
  } catch (err) {
    machine.detailFailed(ticket, errorText(err, "Failed to load the held flow"));
  }
}

/** Select a row and load its detail (the user's click). */
export async function selectFlow(machine: EditorMachine, id: string, api: EditorApi): Promise<void> {
  await loadTicket(machine, machine.select(id), api);
}

/**
 * The editor's part of one poll round: `rows` are the queue rows the poll
 * just read (tagged with the ticket taken before awaiting). Decides what the
 * rows mean for the selection, loads the next flow when the machine asks for
 * it, and refreshes the selected flow's detail only while the draft is clean.
 */
export async function applyPollRows(
  machine: EditorMachine,
  ticket: Ticket | null,
  rows: PendingFlow[],
  api: EditorApi,
): Promise<void> {
  if (ticket === null) return;
  const effect = machine.rowsUpdated(ticket, rows);
  if (effect !== null) {
    const next = machine.currentTicket();
    if (next !== null) await loadTicket(machine, next, api);
    return;
  }
  const state = machine.getState();
  if (state.selectedId === null || state.detail === null || state.dirty) return;
  const current = machine.currentTicket();
  if (current === null) return;
  try {
    machine.pollDetail(current, await api.getDetail(current.id));
  } catch {
    // The flow may have just left the queue; the next poll clears it.
  }
}
