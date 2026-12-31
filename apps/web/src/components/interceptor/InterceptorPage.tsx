/** @jsxImportSource preact */
/**
 * The Interceptor page: the queue of held flows on the left, the editor of
 * the selected flow on the right.
 *
 * The person sees the whole held message (headers as pairs, body decoded),
 * edits the current phase and forwards it: "Forward" when nothing changed,
 * "Forward edited" when it did. A 1 s poll refreshes the queue and the
 * selected flow's detail, but never overwrites text the person is typing and
 * never lands on another flow: every decision about the editor's state is
 * taken by `editorMachine.ts`, synchronously, and every in-flight answer is
 * dropped when its ticket (selection generation + flow id) is no longer the
 * current one.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import {
  dropAll,
  dropFlow,
  forwardAll,
  forwardEdited,
  forwardFlow,
  getPending,
  getPendingDetail,
  getStatus,
  toggleIntercept,
} from "@/api/interceptor/calls";
import { createTab } from "@/api/repeater/calls";
import type { InterceptStatus, PendingFlow } from "@/api/interceptor/types";
import { applyBadge, interceptorPendingLabel, scannersBadgeText } from "@/navigation/nav";
import { interceptorEmptyText } from "@/components/emptyStateModel";
import { ConfirmDialog } from "@/components/proxy/ConfirmDialog";
import { EmptyState } from "@/components/EmptyState";
import { formatTimestamp } from "@/utils/formatTimestamp";
import {
  buildEditBody,
  formatBodySize,
  isChanged,
  phaseLabel,
  rawRequestFromDraft,
  splitUrl,
  type EditorDraft,
} from "./editorModel";
import {
  applyPollRows,
  canSendFlow,
  createEditorMachine,
  selectFlow,
  type EditorMachine,
  type EditorState,
} from "./editorMachine";

function toast(title: string, severity: string, message = "") {
  window.dispatchEvent(new CustomEvent("pwnproxy-toast", {
    detail: { title, message, severity },
  }));
}

const INPUT =
  "w-full rounded-md border border-neutral-700 bg-neutral-900 px-2.5 py-1.5 text-xs text-neutral-200 " +
  "placeholder:text-muted-600 focus:border-primary-500 focus:outline-none focus-visible:outline-2 " +
  "focus-visible:outline-offset-2 focus-visible:outline-primary-400 disabled:opacity-50";

const LABEL = "block text-[11px] font-medium uppercase tracking-wider text-muted-500";

const BUTTON =
  "cursor-pointer rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors " +
  "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 disabled:cursor-not-allowed disabled:opacity-40";

const SUBTLE = `border border-neutral-700 bg-neutral-800 text-neutral-300 hover:bg-neutral-700 ${BUTTON}`;

type DialogKind = "forwardAll" | "dropAll" | "toggleOff" | null;

export function InterceptorPage() {
  const [status, setStatus] = useState<InterceptStatus>({ enabled: false, pending_count: 0 });
  const [statusKnown, setStatusKnown] = useState(false);
  const [rows, setRows] = useState<PendingFlow[]>([]);
  const [lastUpdated, setLastUpdated] = useState<string>("");
  const [pollError, setPollError] = useState<string | null>(null);

  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // A ref mirrors `busy` synchronously: three clicks in the same tick all see
  // the stale `false` state and would send the flow three times.
  const busyRef = useRef(false);
  const [dialog, setDialog] = useState<DialogKind>(null);

  // The editor's state lives in the machine, not in React state: every edit,
  // selection and poll answer goes through it synchronously, so an await in
  // the poll can never decide with a stale copy of the selection or draft.
  const [machine] = useState<EditorMachine>(() => createEditorMachine());
  const [editor, setEditor] = useState<EditorState>(() => machine.getState());
  useEffect(() => {
    const unsubscribe = machine.subscribe(() => setEditor(machine.getState()));
    setEditor(machine.getState());
    return () => unsubscribe();
  }, [machine]);

  const { selectedId, detail, draft, dirty, gone, detailError, movedPhase } = editor;

  const api = useMemo(() => ({ getDetail: getPendingDetail }), []);

  // One poll at a time: a slow round must finish before the next starts.
  const pollInFlightRef = useRef(false);

  /** One poll round: queue + status, then the editor's part of the same read. */
  const poll = useCallback(async () => {
    if (pollInFlightRef.current) return;
    pollInFlightRef.current = true;
    try {
      const ticket = machine.rowsTicket();
      let pending: PendingFlow[];
      let nextStatus: InterceptStatus;
      try {
        [nextStatus, pending] = await Promise.all([getStatus(), getPending()]);
      } catch {
        setPollError("Could not reach the server. Showing the queue as it was last read.");
        return;
      }
      setPollError(null);
      setStatus(nextStatus);
      setStatusKnown(true);
      const sidebarBadge = document.getElementById("sidebar-interceptor-badge");
      if (sidebarBadge) applyBadge(sidebarBadge, nextStatus.pending_count, interceptorPendingLabel, scannersBadgeText);
      setRows(pending);
      setLastUpdated(new Date().toISOString());
      await applyPollRows(machine, ticket, pending, api);
    } finally {
      pollInFlightRef.current = false;
    }
  }, [machine, api]);

  useEffect(() => {
    void poll();
    const timer = setInterval(() => void poll(), 1000);
    return () => clearInterval(timer);
  }, [poll]);

  const select = useCallback(async (id: string) => {
    setActionError(null);
    await selectFlow(machine, id, api);
  }, [machine, api]);

  const changed = dirty;
  const headerError = useMemo(() => {
    if (!detail || !draft) return null;
    const built = buildEditBody(detail, draft);
    return built.error;
  }, [detail, draft]);

  // The one rule is `canSendFlow` (machine): also blocks a flow that moved to
  // another phase under unsent edits. Here only the page's own conditions add.
  const canSend = canSendFlow(editor) && !busy && headerError === null;

  const beginBusy = () => {
    if (busyRef.current) return false;
    busyRef.current = true;
    setBusy(true);
    return true;
  };
  const endBusy = () => {
    busyRef.current = false;
    setBusy(false);
  };

  async function send() {
    // Read the machine right now: what is sent is the flow that is selected
    // and shown at this moment, never one an answer changed meanwhile.
    const current = machine.getState();
    const shown = current.detail;
    const shownDraft = current.draft;
    if (!shown || !shownDraft || !canSendFlow(current) || !beginBusy()) return;
    const built = buildEditBody(shown, shownDraft);
    if (built.error) {
      setActionError(built.error);
      endBusy();
      return;
    }
    const changedNow = isChanged(shownDraft, shown);
    setActionError(null);
    try {
      if (changedNow) {
        await forwardEdited(shown.id, built.body!);
        toast("Forwarded with edits", "success");
      } else {
        await forwardFlow(shown.id);
        toast("Forwarded", "success");
      }
      machine.clear(shown.id);
      await poll();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to forward");
    } finally {
      endBusy();
    }
  }

  async function drop(id: string) {
    if (!beginBusy()) return;
    setActionError(null);
    try {
      await dropFlow(id);
      toast("Dropped", "info");
      machine.clear(id);
      await poll();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to drop");
    } finally {
      endBusy();
    }
  }

  async function sendToRepeater() {
    const current = machine.getState();
    const shown = current.detail;
    const shownDraft = current.draft;
    if (!shown || !shownDraft) return;
    const built = rawRequestFromDraft(shown, shownDraft);
    if (built.error || built.raw === null) {
      setActionError(built.error ?? "This request cannot be sent to Repeater");
      return;
    }
    try {
      const tab = await createTab({
        name: `${built.method} ${splitUrl(built.url).path || "/"}`,
        raw_request: built.raw,
      });
      toast("Done", "success", `Tab #${tab.id} created in Repeater. The flow is still held here.`);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to send to Repeater");
    }
  }

  async function confirmToggleOff() {
    setDialog(null);
    if (!beginBusy()) return;
    try {
      const next = await toggleIntercept();
      setStatus(next);
      toast(next.enabled ? "Interceptor enabled" : "Interceptor disabled", "info");
      machine.clear();
      await poll();
    } catch (err) {
      toast("Failed to toggle interceptor", "error", err instanceof Error ? err.message : "");
    } finally {
      endBusy();
    }
  }

  async function toggle() {
    if (status.enabled && dirty) {
      setDialog("toggleOff");
      return;
    }
    if (status.enabled) {
      await confirmToggleOff();
      return;
    }
    try {
      const next = await toggleIntercept();
      setStatus(next);
      toast("Interceptor enabled", "info");
      await poll();
    } catch (err) {
      toast("Failed to toggle interceptor", "error", err instanceof Error ? err.message : "");
    }
  }

  async function confirmForwardAll() {
    setDialog(null);
    if (!beginBusy()) return;
    try {
      const { count } = await forwardAll();
      toast(`Forwarded all ${count} requests`, "success");
      machine.clear();
      await poll();
    } catch (err) {
      toast("Failed to forward all", "error", err instanceof Error ? err.message : "");
    } finally {
      endBusy();
    }
  }

  async function confirmDropAll() {
    setDialog(null);
    if (!beginBusy()) return;
    try {
      const { count } = await dropAll();
      toast(`Dropped all ${count} requests`, "info");
      machine.clear();
      await poll();
    } catch (err) {
      toast("Failed to drop all", "error", err instanceof Error ? err.message : "");
    } finally {
      endBusy();
    }
  }

  const selectRow = (id: string) => {
    // Clicking the selected row is a no-op only while its detail is shown;
    // with the detail missing (a failed load) the click is the retry.
    if (id === selectedId && detail !== null) return;
    void select(id);
  };

  const rowPhase = selectedId === null ? null : rows.find((row) => row.id === selectedId)?.phase ?? null;
  const showMovedPhase = movedPhase !== null || (rowPhase !== null && detail !== null && rowPhase !== detail.phase);

  const statusDot = status.enabled ? "bg-success-500" : "bg-neutral-600";
  const statusText = statusKnown ? (status.enabled ? "Intercepting" : "Paused") : "Checking…";

  return (
    <div>
      {/* Status bar */}
      <div class="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-neutral-800 bg-neutral-950 p-3">
        <div class="flex items-center gap-3">
          <span class={`inline-flex h-2.5 w-2.5 rounded-full ${statusDot}`} aria-hidden="true" />
          <span class="text-sm font-medium text-neutral-300" role="status">{statusText}</span>
          {rows.length > 0 && (
            <span class="rounded-full bg-neutral-800 px-2 py-0.5 text-xs text-neutral-300">
              {rows.length} pending
            </span>
          )}
        </div>
        <div class="flex flex-wrap items-center gap-2">
          {rows.length > 0 && (
            <>
              <button
                type="button"
                class={`${SUBTLE} hover:border-success-800 hover:bg-success-900/20 hover:text-success-400`}
                onClick={() => setDialog("forwardAll")}
                disabled={busy}
              >
                Forward all
              </button>
              <button
                type="button"
                class={`${SUBTLE} hover:border-red-800 hover:bg-red-900/20 hover:text-red-400`}
                onClick={() => setDialog("dropAll")}
                disabled={busy}
              >
                Drop all
              </button>
            </>
          )}
          <button
            type="button"
            class={
              status.enabled
                ? `border border-success-800 bg-success-900/20 text-success-400 hover:bg-success-900/40 ${BUTTON}`
                : SUBTLE
            }
            onClick={() => void toggle()}
          >
            {statusKnown ? (status.enabled ? "Stop intercepting" : "Start intercepting") : "Loading…"}
          </button>
        </div>
      </div>

      {pollError && (
        <div role="alert" class="mb-4 rounded-md border border-warning-800 bg-warning-900/20 px-3 py-2 text-xs text-warning-300">
          {pollError}
          {lastUpdated && <span class="ml-1 text-muted-500">Last updated {formatTimestamp(lastUpdated)}</span>}
        </div>
      )}

      <div class="grid gap-4 lg:grid-cols-[minmax(320px,380px)_1fr]">
        {/* Queue */}
        <section aria-label="Held flows" class="min-w-0">
          {rows.length === 0 ? (
            <EmptyState
              title="No intercepted requests"
              hint={statusKnown ? interceptorEmptyText(status.enabled) : "Checking the interceptor state."}
            />
          ) : (
            <ul class="space-y-1.5">
              {rows.map((row) => {
                const active = row.id === selectedId;
                const { host, path } = splitUrl(row.url);
                return (
                  <li key={row.id}>
                    <button
                      type="button"
                      onClick={() => selectRow(row.id)}
                      aria-current={active ? "true" : undefined}
                      class={`w-full cursor-pointer rounded-lg border px-3 py-2 text-left transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 ${
                        active
                          ? "border-primary-700 bg-primary-900/20"
                          : "border-neutral-800 bg-neutral-950 hover:bg-neutral-900"
                      }`}
                    >
                      <span class="flex items-center gap-2">
                        <span
                          class={`inline-flex shrink-0 rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider ${
                            row.phase === "request"
                              ? "bg-primary-900/40 text-primary-300"
                              : "bg-neutral-800 text-neutral-300"
                          }`}
                        >
                          {phaseLabel(row.phase, row.status_code)}
                        </span>
                        <span class="font-mono text-xs font-bold uppercase text-neutral-200">{row.method}</span>
                        <span class="min-w-0 flex-1 truncate text-xs text-neutral-400" title={row.url}>
                          {path || "/"}
                        </span>
                      </span>
                      <span class="mt-0.5 block truncate text-[11px] text-muted-500">{host}</span>
                      {row.timestamp && (
                        <span class="mt-0.5 block text-[11px] text-muted-600">{formatTimestamp(row.timestamp)}</span>
                      )}
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        {/* Editor */}
        <section aria-label="Held flow editor" class="min-w-0">
          {detailError && (
            <div role="alert" class="mb-3 flex flex-wrap items-center gap-2 rounded-md border border-danger-800 bg-danger-900/20 px-3 py-2 text-xs text-danger-300">
              <span class="min-w-0 flex-1">{detailError}</span>
              <button
                type="button"
                class={SUBTLE}
                onClick={() => selectedId !== null && void select(selectedId)}
                disabled={busy || selectedId === null}
              >
                Retry
              </button>
            </div>
          )}
          {!detail || !draft ? (
            selectedId === null ? (
              <EmptyState title="Select a held flow" hint="Pick a request or response on the left to see and edit it." />
            ) : (
              !detailError && (
                <EmptyState title="Loading…" hint="Reading the held flow from the server." />
              )
            )
          ) : (
            <div class="space-y-3 rounded-lg border border-neutral-800 bg-neutral-950 p-4">
              {gone && (
                <div role="alert" class="rounded-md border border-warning-800 bg-warning-900/20 px-3 py-2 text-xs text-warning-300">
                  {changed
                    ? "This flow is no longer held (it was forwarded, dropped, or interception turned off). Your edits are kept here, but sending is disabled."
                    : "This flow is no longer held (it was forwarded, dropped, or interception turned off)."}
                </div>
              )}
              {showMovedPhase && (
                <div role="alert" class="flex flex-wrap items-center gap-2 rounded-md border border-warning-800 bg-warning-900/20 px-3 py-2 text-xs text-warning-300">
                  <span>
                    This flow has moved on: the queue now shows it as{" "}
                    <span class="font-semibold">{phaseLabel(movedPhase ?? rowPhase ?? detail.phase, null)}</span>
                    {detail.phase === "request" ? " (the request was forwarded and its response is held now)." : "."}{" "}
                    Your edits below are still against the {phaseLabel(detail.phase, detail.status_code)} and cannot be
                    forwarded as they are.
                  </span>
                  <button
                    type="button"
                    class={SUBTLE}
                    onClick={() => selectedId !== null && void select(selectedId)}
                    disabled={busy}
                  >
                    Load current phase
                  </button>
                </div>
              )}
              {actionError && (
                <div role="alert" class="rounded-md border border-danger-800 bg-danger-900/20 px-3 py-2 text-xs text-danger-300">
                  {actionError}
                </div>
              )}

              <div class="flex flex-wrap items-center gap-2">
                <span
                  class={`inline-flex rounded px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider ${
                    detail.phase === "request"
                      ? "bg-primary-900/40 text-primary-300"
                      : "bg-neutral-800 text-neutral-300"
                  }`}
                >
                  {phaseLabel(detail.phase, detail.status_code)}
                </span>
                {changed && (
                  <span class="text-[11px] text-warning-300">Unsaved changes</span>
                )}
              </div>

              {detail.phase === "request" ? (
                <div class="grid gap-2 sm:grid-cols-[120px_1fr]">
                  <div>
                    <label class={LABEL} for="int-method">Method</label>
                    <input
                      id="int-method"
                      class={`${INPUT} font-mono uppercase`}
                      value={draft.method}
                      disabled={gone}
                      onInput={(e) => machine.edit({ method: (e.currentTarget as HTMLInputElement).value })}
                    />
                  </div>
                  <div>
                    <label class={LABEL} for="int-url">URL</label>
                    <input
                      id="int-url"
                      class={`${INPUT} font-mono`}
                      value={draft.url}
                      disabled={gone}
                      onInput={(e) => machine.edit({ url: (e.currentTarget as HTMLInputElement).value })}
                    />
                  </div>
                </div>
              ) : (
                <div class="grid gap-2 sm:grid-cols-[140px_1fr]">
                  <div>
                    <label class={LABEL} for="int-status">Status code</label>
                    <input
                      id="int-status"
                      type="number"
                      inputmode="numeric"
                      class={`${INPUT} font-mono`}
                      value={draft.statusCode}
                      disabled={gone}
                      onInput={(e) => machine.edit({ statusCode: (e.currentTarget as HTMLInputElement).value })}
                    />
                  </div>
                  <div class="flex items-end">
                    <p class="text-[11px] text-muted-500">
                      Request: <span class="font-mono text-neutral-400">{detail.method}</span>{" "}
                      <span class="break-all font-mono text-neutral-400">{detail.url}</span>{" "}
                      (read-only on a held response)
                    </p>
                  </div>
                </div>
              )}

              <div>
                <label class={LABEL} for="int-headers">Headers</label>
                <textarea
                  id="int-headers"
                  rows={6}
                  spellcheck={false}
                  class={`${INPUT} font-mono leading-5`}
                  value={draft.headers}
                  disabled={gone}
                  onInput={(e) => machine.edit({ headers: (e.currentTarget as HTMLTextAreaElement).value })}
                />
                <p class="mt-1 text-[11px] text-muted-500">One header per line as Name: value. Repeated headers stay as separate lines.</p>
                {headerError && (
                  <p role="alert" class="mt-1 text-[11px] text-danger-300">{headerError}</p>
                )}
              </div>

              <div>
                <label class={LABEL} for="int-body">Body</label>
                {detail.body_editable ? (
                  <textarea
                    id="int-body"
                    rows={8}
                    spellcheck={false}
                    class={`${INPUT} font-mono leading-5`}
                    value={draft.body}
                    disabled={gone}
                    onInput={(e) => machine.edit({ body: (e.currentTarget as HTMLTextAreaElement).value })}
                  />
                ) : (
                  <p class="rounded-md border border-neutral-800 bg-neutral-900 px-3 py-2 text-xs text-muted-500">
                    This body cannot be edited: {detail.body_truncated
                      ? "it is larger than the 1 MiB limit"
                      : "it is binary, not complete, or not UTF-8 text"}{" "}
                    ({formatBodySize(detail.body_size)}). Headers, method and URL can still be changed.
                  </p>
                )}
              </div>

              <div class="flex flex-wrap items-center gap-2 border-t border-neutral-800 pt-3">
                <button
                  type="button"
                  class={`bg-solid text-on-solid hover:bg-solid-hover ${BUTTON}`}
                  onClick={() => void send()}
                  disabled={!canSend}
                >
                  {changed ? "Forward edited" : "Forward"}
                </button>
                <button
                  type="button"
                  class={SUBTLE}
                  onClick={() => machine.reset()}
                  disabled={!changed || busy}
                >
                  Reset changes
                </button>
                <button
                  type="button"
                  class={`${SUBTLE} hover:border-red-800 hover:bg-red-900/20 hover:text-red-400`}
                  onClick={() => void drop(detail.id)}
                  disabled={busy}
                >
                  Drop
                </button>
                <button type="button" class={SUBTLE} onClick={() => void sendToRepeater()} disabled={busy}>
                  Send to Repeater
                </button>
              </div>
            </div>
          )}
        </section>
      </div>

      {dialog === "forwardAll" && (
        <ConfirmDialog
          title="Forward all held flows?"
          message={
            dirty
              ? `This forwards all ${rows.length} held ${rows.length === 1 ? "flow" : "flows"} unchanged. Your unsaved edit is discarded.`
              : `This forwards all ${rows.length} held ${rows.length === 1 ? "flow" : "flows"} unchanged.`
          }
          confirmLabel="Forward all"
          onConfirm={() => void confirmForwardAll()}
          onCancel={() => setDialog(null)}
        />
      )}
      {dialog === "dropAll" && (
        <ConfirmDialog
          title="Drop all held flows?"
          message={
            dirty
              ? "This drops every held flow. Your unsaved edit will be lost."
              : `This drops all ${rows.length} held ${rows.length === 1 ? "flow" : "flows"}; they will not reach the target.`
          }
          confirmLabel="Drop all"
          danger
          onConfirm={() => void confirmDropAll()}
          onCancel={() => setDialog(null)}
        />
      )}
      {dialog === "toggleOff" && (
        <ConfirmDialog
          title="Stop intercepting?"
          message="Turning interception off releases the held flows unchanged. Your unsaved edit will be lost."
          confirmLabel="Stop intercepting"
          danger
          onConfirm={() => void confirmToggleOff()}
          onCancel={() => setDialog(null)}
        />
      )}
    </div>
  );
}
