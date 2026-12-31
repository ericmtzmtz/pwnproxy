/** @jsxImportSource preact */
/**
 * The Interceptor page: the queue of held flows on the left, the editor of
 * the selected flow on the right.
 *
 * The person sees the whole held message (headers as pairs, body decoded),
 * edits the current phase and forwards it: "Forward" when nothing changed,
 * "Forward edited" when it did. A 1 s poll refreshes the queue and the
 * selected flow's detail, but never overwrites text the person is typing:
 * the draft is only replaced when it is clean (see `reconcilePoll`).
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
import type { InterceptStatus, PendingFlow, PendingFlowDetail } from "@/api/interceptor/types";
import { applyBadge, interceptorPendingLabel, scannersBadgeText } from "@/navigation/nav";
import { interceptorEmptyText } from "@/components/emptyStateModel";
import { ConfirmDialog } from "@/components/proxy/ConfirmDialog";
import { EmptyState } from "@/components/EmptyState";
import { formatTimestamp } from "@/utils/formatTimestamp";
import {
  buildEditBody,
  draftFromDetail,
  formatBodySize,
  isChanged,
  phaseLabel,
  rawRequestFromDraft,
  reconcilePoll,
  splitUrl,
  type EditorDraft,
} from "./editorModel";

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

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<PendingFlowDetail | null>(null);
  const [draft, setDraft] = useState<EditorDraft | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [gone, setGone] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // A ref mirrors `busy` synchronously: three clicks in the same tick all see
  // the stale `false` state and would send the flow three times.
  const busyRef = useRef(false);
  const [dialog, setDialog] = useState<DialogKind>(null);

  // A ref mirrors the state the async poll needs: the poll runs every second
  // and must see the newest selection and draft without being re-created.
  const stateRef = useRef({ selectedId, detail, draft, dirty: false });
  const dirty = detail !== null && draft !== null && isChanged(draft, detail);
  stateRef.current.dirty = dirty;

  const setSelection = useCallback((id: string | null, d: PendingFlowDetail | null) => {
    setSelectedId(id);
    setDetail(d);
    setDraft(d ? draftFromDetail(d) : null);
    setDetailError(null);
    setGone(false);
  }, []);

  /** One poll round: queue + status, and the selected flow's detail if clean. */
  const poll = useCallback(async () => {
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

    const current = stateRef.current;
    let fresh: PendingFlowDetail | null = null;
    const candidate = current.selectedId ?? (pending.length > 0 ? pending[0].id : null);
    if (candidate !== null && pending.some((r) => r.id === candidate)) {
      if (current.selectedId !== candidate || !current.dirty) {
        try {
          fresh = await getPendingDetail(candidate);
        } catch {
          fresh = null;
        }
      }
    }
    const outcome = reconcilePoll(
      pending,
      { selectedId: current.selectedId, detail: current.detail, dirty: current.dirty },
      fresh,
    );
    if (outcome.gone) {
      setGone(true);
      return;
    }
    if (outcome.selectedId !== current.selectedId) {
      setSelection(outcome.selectedId, outcome.detail);
      return;
    }
    if (!outcome.keepDraft && outcome.detail !== current.detail) {
      setDetail(outcome.detail);
      setDraft(outcome.detail ? draftFromDetail(outcome.detail) : null);
    }
    stateRef.current = { ...stateRef.current, selectedId: outcome.selectedId, detail: outcome.detail };
  }, [setSelection]);

  useEffect(() => {
    void poll();
    const timer = setInterval(() => void poll(), 1000);
    return () => clearInterval(timer);
  }, [poll]);

  // Keep the ref in sync after every render so the next poll sees fresh state.
  useEffect(() => {
    stateRef.current = { selectedId, detail, draft, dirty };
  });

  const select = useCallback(async (id: string) => {
    setActionError(null);
    setSelection(id, null);
    try {
      const d = await getPendingDetail(id);
      setDetail(d);
      setDraft(draftFromDetail(d));
      setDetailError(null);
      setGone(false);
    } catch (err) {
      setDetailError(err instanceof Error ? err.message : "Failed to load the held flow");
    }
  }, [setSelection]);

  const changed = dirty;
  const headerError = useMemo(() => {
    if (!detail || !draft) return null;
    const built = buildEditBody(detail, draft);
    return built.error;
  }, [detail, draft]);

  const canSend = detail !== null && draft !== null && !gone && !busy && headerError === null;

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
    if (!detail || !draft || !beginBusy()) return;
    const built = buildEditBody(detail, draft);
    if (built.error || !built.body) {
      setActionError(built.error ?? "Nothing to send");
      endBusy();
      return;
    }
    setActionError(null);
    try {
      if (isChanged(draft, detail)) {
        await forwardEdited(detail.id, built.body);
        toast("Forwarded with edits", "success");
      } else {
        await forwardFlow(detail.id);
        toast("Forwarded", "success");
      }
      setSelection(null, null);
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
      if (selectedId === id) setSelection(null, null);
      await poll();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to drop");
    } finally {
      endBusy();
    }
  }

  async function sendToRepeater() {
    if (!detail || !draft) return;
    const raw = rawRequestFromDraft(detail, draft);
    try {
      const tab = await createTab({ name: `${detail.method} ${splitUrl(draft.url || detail.url).path || "/"}`, raw_request: raw });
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
      setSelection(null, null);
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
      setSelection(null, null);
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
      setSelection(null, null);
      await poll();
    } catch (err) {
      toast("Failed to drop all", "error", err instanceof Error ? err.message : "");
    } finally {
      endBusy();
    }
  }

  const selectRow = (id: string) => {
    if (id === selectedId) return;
    void select(id);
  };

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
            <div role="alert" class="mb-3 rounded-md border border-danger-800 bg-danger-900/20 px-3 py-2 text-xs text-danger-300">
              {detailError}
            </div>
          )}
          {!detail || !draft ? (
            <EmptyState title="Select a held flow" hint="Pick a request or response on the left to see and edit it." />
          ) : (
            <div class="space-y-3 rounded-lg border border-neutral-800 bg-neutral-950 p-4">
              {gone && (
                <div role="alert" class="rounded-md border border-warning-800 bg-warning-900/20 px-3 py-2 text-xs text-warning-300">
                  This flow is no longer held (it was forwarded, dropped, or interception turned off). Your edits
                  are kept here, but sending is disabled.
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
                      onInput={(e) => setDraft({ ...draft, method: (e.currentTarget as HTMLInputElement).value })}
                    />
                  </div>
                  <div>
                    <label class={LABEL} for="int-url">URL</label>
                    <input
                      id="int-url"
                      class={`${INPUT} font-mono`}
                      value={draft.url}
                      disabled={gone}
                      onInput={(e) => setDraft({ ...draft, url: (e.currentTarget as HTMLInputElement).value })}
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
                      onInput={(e) => setDraft({ ...draft, statusCode: (e.currentTarget as HTMLInputElement).value })}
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
                  onInput={(e) => setDraft({ ...draft, headers: (e.currentTarget as HTMLTextAreaElement).value })}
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
                    onInput={(e) => setDraft({ ...draft, body: (e.currentTarget as HTMLTextAreaElement).value })}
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
                  onClick={() => detail && setDraft(draftFromDetail(detail))}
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
