/** @jsxImportSource preact */
import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { getFlow } from "@/api/traffic/calls";
import type { FlowRecord } from "@/api/traffic/types";
import type { Finding } from "@/api/findings/types";
import { listComments, createComment, updateComment, deleteComment } from "@/api/comments/calls";
import type { Comment } from "@/api/comments/types";
import { ApiRequestError } from "@/api/requestError";
import {
  BODY_PREVIEW_CHARS,
  MAX_MARKS,
  bodyView,
  countMatches,
  matchLabel,
  stepMatch,
} from "./bodySearch";
import { findingsForFlow } from "./flowFindings";
import { outscopeMessage } from "./flowActions";
import { ConfirmDialog } from "./ConfirmDialog";
import { ActionMenu, type MenuItem } from "./Menu";
import { useFlowActions } from "./useFlowActions";
import { SafeHtmlFrame } from "@/components/shared/SafeHtmlFrame";
import { headerValue, renderModes, type RenderMode } from "@/components/shared/safeHtml";

interface FlowDetailProps {
  flowId: number;
  /** Findings seen in the session; the panel filters the ones of this flow. */
  findings: readonly Finding[];
  onClose: () => void;
  /** A flow deleted from the panel: the list must drop its row too. */
  onDeleted: (flow: { id: number }) => void;
}

type Side = "request" | "response";

function toast(severity: "success" | "error", message: string) {
  const title = severity === "success" ? "Done" : "Error";
  window.dispatchEvent(new CustomEvent("pwnproxy-toast", { detail: { title, message, severity } }));
}

function HeadersTable({ headers }: { headers: Record<string, string> | null }) {
  if (!headers || Object.keys(headers).length === 0) {
    return <p class="text-xs text-muted-500">(empty)</p>;
  }
  return (
    <table class="w-full text-xs">
      <tbody class="divide-y divide-neutral-800">
        {Object.entries(headers).map(([key, val]) => (
          <tr key={key}>
            <td class="w-1/3 truncate py-1 pr-2 align-top font-semibold text-neutral-400">{key}</td>
            <td class="py-1 break-all text-neutral-200">{val}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/**
 * Pretty prints a JSON body with indentation (one JSON.stringify round-trip).
 * Everything else, and any body that does not parse, stays exactly as
 * received: HTML is already legible, and inventing a formatter for it would
 * change what the target sent.
 */
function prettyJson(body: string, contentType: string): string {
  if (!contentType.toLowerCase().includes("json")) return body;
  try {
    return JSON.stringify(JSON.parse(body), null, 2);
  } catch {
    return body;
  }
}

/**
 * A body rendered as text nodes only — never raw HTML: captured content is
 * hostile.
 *
 * With a search term the rendered slice is a window centred on the active
 * occurrence (see `bodyView`), with the character ranges of at most MAX_MARKS
 * occurrences inside it wrapped in `<mark>` by Preact. The count in the header
 * is over the whole body. The active mark is scrolled into view.
 */
function BodyView({
  body,
  term,
  activeMatch,
  count,
}: {
  body: string | null;
  term: string;
  activeMatch: number;
  count: number;
}) {
  const [expanded, setExpanded] = useState(false);
  const activeRef = useRef<HTMLElement>(null);
  /** Index and offset of the occurrence shown last, so a step to the next one
   *  resumes the scan there instead of re-reading the body from the top. */
  const anchorRef = useRef<{ term: string; body: string; index: number; offset: number } | null>(null);

  const shownBody = body ?? "";

  const view = useMemo(() => {
    const text = shownBody;
    const prev = anchorRef.current;
    const anchor =
      prev && prev.term === term && prev.body === text && prev.index === activeMatch - 1
        ? { index: prev.index, offset: prev.offset }
        : undefined;
    const v = bodyView(
      text,
      term,
      activeMatch,
      expanded ? Number.MAX_SAFE_INTEGER : BODY_PREVIEW_CHARS,
      undefined,
      count,
      anchor,
    );
    const activeMark = v.marks[v.activeMark];
    if (activeMark) {
      anchorRef.current = { term, body: text, index: activeMatch, offset: v.start + activeMark.start };
    }
    return v;
  }, [shownBody, term, activeMatch, expanded, count]);
  const searchActive = term !== "";

  useEffect(() => {
    if (searchActive) activeRef.current?.scrollIntoView({ block: "center" });
  }, [searchActive, view.activeMark, view.start, view.text]);

  if (!body) return <p class="text-xs text-muted-500">(empty)</p>;

  // Build the text nodes: gaps between marks are plain strings, each mark a
  // <mark> with its text child. The number of nodes is at most MAX_MARKS*2+1.
  const nodes: preact.ComponentChildren[] = [];
  if (view.marks.length === 0) {
    nodes.push(view.text);
  } else {
    let cursor = 0;
    view.marks.forEach((mark, index) => {
      if (mark.start > cursor) nodes.push(view.text.slice(cursor, mark.start));
      const isActive = index === view.activeMark;
      nodes.push(
        <mark
          key={index}
          ref={isActive ? activeRef : undefined}
          class={
            isActive
              ? "rounded bg-warning-solid px-0.5 text-on-solid"
              : "rounded bg-warning-900/60 px-0.5 text-warning-100"
          }
        >
          {view.text.slice(mark.start, mark.end)}
        </mark>,
      );
      cursor = mark.end;
    });
    if (cursor < view.text.length) nodes.push(view.text.slice(cursor));
  }

  return (
    <div class="space-y-1">
      <pre class="max-h-[520px] overflow-auto whitespace-pre-wrap break-all rounded bg-neutral-950 p-3 font-mono text-[11px] leading-relaxed text-neutral-200">
        {nodes}
      </pre>
      {view.clipped && (
        <div class="flex items-center justify-between gap-2 text-[11px] text-muted-500">
          <span>
            {searchActive
              ? `Showing characters ${(view.start + 1).toLocaleString()}–${(view.start + view.text.length).toLocaleString()} of ${body.length.toLocaleString()}`
              : `${view.hidden.toLocaleString()} more characters not shown`}
          </span>
          {!expanded && (
            <button
              type="button"
              onClick={() => setExpanded(true)}
              class="cursor-pointer rounded border border-neutral-700 px-2 py-0.5 text-[11px] text-neutral-200 hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
            >
              Show all ({body.length.toLocaleString()} chars)
            </button>
          )}
        </div>
      )}
      {searchActive && view.marks.length >= MAX_MARKS && (
        <p class="text-[11px] text-muted-500">
          Only the first {MAX_MARKS} matches in this window are highlighted; the match count covers the whole body.
        </p>
      )}
    </div>
  );
}

const kindColors: Record<string, string> = {
  note: "bg-neutral-800 text-neutral-300",
  flag: "bg-danger-900/40 text-danger-300",
  todo: "bg-warning-900/40 text-warning-300",
};

function CommentsPanel({ flowId }: { flowId: number }) {
  const [comments, setComments] = useState<Comment[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [body, setBody] = useState("");
  const [kind, setKind] = useState<"note" | "flag" | "todo">("note");
  const [submitting, setSubmitting] = useState(false);

  const refresh = useCallback(async () => {
    try {
      const list = await listComments(flowId);
      setComments(list);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not load comments");
    } finally {
      setLoading(false);
    }
  }, [flowId]);

  useEffect(() => {
    setLoading(true);
    setComments([]);
    void refresh();
  }, [refresh]);

  const handleCreate = async () => {
    if (!body.trim()) return;
    setSubmitting(true);
    try {
      await createComment(flowId, { body: body.trim(), kind });
      setBody("");
      await refresh();
      toast("success", "Comment added");
    } catch (e) {
      toast("error", e instanceof Error ? e.message : "Could not add comment");
    } finally {
      setSubmitting(false);
    }
  };

  const handleToggleResolved = async (c: Comment) => {
    try {
      await updateComment(flowId, c.id, { resolved: !c.resolved });
      await refresh();
    } catch (e) {
      toast("error", e instanceof Error ? e.message : "Could not update comment");
    }
  };

  const handleDelete = async (id: number) => {
    try {
      await deleteComment(flowId, id);
      await refresh();
      toast("success", "Comment deleted");
    } catch (e) {
      toast("error", e instanceof Error ? e.message : "Could not delete comment");
    }
  };

  return (
    <div class="rounded border border-neutral-800 bg-neutral-900/50 p-3">
      <h4 class="mb-2 text-xs font-semibold uppercase tracking-wider text-neutral-400">
        Comments ({comments.length})
      </h4>
      {loading ? (
        <p class="text-xs text-muted-500">Loading…</p>
      ) : error ? (
        <p role="alert" class="text-xs text-danger-300">
          {error}{" "}
          <button type="button" onClick={() => void refresh()} class="cursor-pointer underline">
            Retry
          </button>
        </p>
      ) : comments.length === 0 ? (
        <p class="text-xs text-muted-500">No comments yet</p>
      ) : (
        <ul class="mb-3 space-y-2">
          {comments.map((c) => (
            <li key={c.id} class={`flex items-start justify-between gap-2 rounded bg-neutral-950 p-2 text-xs ${c.resolved ? "opacity-60" : ""}`}>
              <div class="min-w-0 flex-1">
                <div class="mb-1 flex items-center gap-2">
                  <span class={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${kindColors[c.kind] ?? kindColors.note}`}>{c.kind}</span>
                  {c.resolved && <span class="rounded bg-success-900/40 px-1.5 py-0.5 text-[10px] font-semibold text-success-300">resolved</span>}
                </div>
                <p class="whitespace-pre-wrap break-words text-neutral-200">{c.body}</p>
              </div>
              <span class="flex flex-none gap-1">
                <button onClick={() => handleToggleResolved(c)} class="cursor-pointer rounded bg-neutral-800 px-1.5 py-0.5 text-[11px] text-neutral-200 hover:bg-neutral-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400">
                  {c.resolved ? "Unresolve" : "Resolve"}
                </button>
                <button onClick={() => handleDelete(c.id)} class="cursor-pointer rounded bg-danger-900/30 px-1.5 py-0.5 text-[11px] text-danger-300 hover:bg-danger-900/50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400">
                  Delete
                </button>
              </span>
            </li>
          ))}
        </ul>
      )}
      <div class="flex gap-2">
        <select
          value={kind}
          aria-label="Comment kind"
          onChange={(e) => setKind((e.target as HTMLSelectElement).value as "note" | "flag" | "todo")}
          class="rounded border border-neutral-800 bg-neutral-950 px-2 py-1.5 text-xs text-neutral-200"
        >
          <option value="note">note</option>
          <option value="flag">flag</option>
          <option value="todo">todo</option>
        </select>
        <input
          value={body}
          id="flow-comment-input"
          aria-label="New comment"
          onInput={(e) => setBody((e.target as HTMLInputElement).value)}
          placeholder="Add a comment…"
          class="min-w-0 flex-1 rounded border border-neutral-800 bg-neutral-950 px-2 py-1.5 text-xs text-neutral-200 placeholder-muted-600"
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) {
              e.preventDefault();
              void handleCreate();
            }
          }}
        />
        <button
          onClick={() => void handleCreate()}
          disabled={submitting || !body.trim()}
          class="cursor-pointer rounded bg-solid px-3 py-1.5 text-xs font-medium text-on-solid hover:bg-solid-hover disabled:opacity-50"
        >
          {submitting ? "…" : "Add"}
        </button>
      </div>
    </div>
  );
}

/** Findings of this flow, from the session's list — a badge row, not a fetch. */
function FindingsList({ findings }: { findings: Finding[] }) {
  if (findings.length === 0) {
    return <p class="text-xs text-muted-500">No findings for this flow.</p>;
  }
  const sevClass = (sev: string) =>
    sev === "critical" || sev === "high"
      ? "bg-danger-900/40 text-danger-300"
      : sev === "medium"
        ? "bg-warning-900/40 text-warning-300"
        : "bg-neutral-800 text-neutral-300";
  return (
    <ul class="space-y-1">
      {findings.map((f) => (
        <li key={`${f.id}-${f.scanner}`} class="flex items-center gap-2 rounded bg-neutral-950 px-2 py-1 text-xs">
          <span class={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${sevClass(f.severity)}`}>{f.severity}</span>
          <span class="text-neutral-200">{f.scanner}</span>
          <span class="truncate text-muted-500" title={f.evidence ?? ""}>
            {f.param_name ? `${f.param_name}${f.param_location ? ` (${f.param_location})` : ""}` : f.technique}
          </span>
        </li>
      ))}
    </ul>
  );
}

export function FlowDetail({ flowId, findings, onClose, onDeleted }: FlowDetailProps) {
  const [flow, setFlow] = useState<FlowRecord | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [missing, setMissing] = useState(false);
  const [side, setSide] = useState<Side>("response");
  const [term, setTerm] = useState("");
  const [activeMatch, setActiveMatch] = useState(0);
  const [responseMode, setResponseMode] = useState<RenderMode>("pretty");
  const [busy, setBusy] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<"outscope" | "delete" | null>(null);
  const [menu, setMenu] = useState<{ x: number; y: number } | null>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  const requestSeqRef = useRef(0);
  const tabRefs = useRef<Record<Side, HTMLButtonElement | null>>({ request: null, response: null });

  const load = useCallback(() => {
    const seq = ++requestSeqRef.current;
    setLoading(true);
    setError(null);
    setMissing(false);
    setFlow(null);
    getFlow(flowId)
      .then((f) => {
        if (seq !== requestSeqRef.current) return;
        setFlow(f);
      })
      .catch((e) => {
        if (seq !== requestSeqRef.current) return;
        if (e instanceof ApiRequestError && e.status === 404) setMissing(true);
        else setError(e instanceof Error ? e.message : "Could not load the flow");
      })
      .finally(() => {
        if (seq === requestSeqRef.current) setLoading(false);
      });
  }, [flowId]);

  useEffect(() => {
    setTerm("");
    setActiveMatch(0);
    setResponseMode("pretty");
    load();
    return () => {
      // Any answer in flight belongs to the flow we just left.
      requestSeqRef.current += 1;
    };
  }, [load]);

  // Move focus into the panel when a flow has just loaded — once per flow,
  // never because a menu or dialog closed (those return focus to their own
  // opener) and never while the person is typing in a text field.
  const focusedFlowRef = useRef<number | null>(null);
  useEffect(() => {
    if (!flow || loading) return;
    if (focusedFlowRef.current === flowId) return;
    focusedFlowRef.current = flowId;
    const active = document.activeElement;
    if (active instanceof HTMLElement) {
      const tag = active.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || active.isContentEditable) return;
    }
    panelRef.current?.focus();
  }, [flow, loading, flowId]);

  // The panel already holds the complete flow (`getFlow`): the actions get it
  // from here instead of refetching it. A flow that is not the loaded one
  // (there is only one panel, so this cannot happen) is fetched as usual.
  const loadedFlow = flow;
  const resolveFull = useCallback(
    (id: number) => (loadedFlow && loadedFlow.id === id ? Promise.resolve(loadedFlow) : getFlow(id)),
    [loadedFlow],
  );
  const actions = useFlowActions(
    {
      onDeleted: (flow) => onDeleted(flow),
      onOutscoped: () => {
        // Kept in the list: the flow is still stored.
      },
    },
    (id) => setBusy(id === null ? null : "row"),
    resolveFull,
  );

  const rawBodyText = side === "request" ? flow?.request_body ?? "" : flow?.response_body ?? "";
  const flowContentType = flow ? headerValue(flow.response_headers, "content-type") : "";
  // Search runs over what is on screen: Pretty indents JSON, Raw and the
  // request side show the body as received.
  const prettyActive = side === "response" && responseMode === "pretty";
  const bodyText = useMemo(
    () => (prettyActive ? prettyJson(rawBodyText, flowContentType) : rawBodyText),
    [prettyActive, rawBodyText, flowContentType],
  );
  const found = useMemo(() => (flow ? findingsForFlow(findings, flow) : []), [findings, flow]);

  // Count over the whole body once per body+term (one regex pass, no
  // segments). Stepping through matches must not re-count 2 MB on every
  // press: the window is centred on the active occurrence with the known
  // count, and the scan resumes from the previous occurrence.
  const count = useMemo(() => (term === "" || bodyText === "" ? 0 : countMatches(bodyText, term)), [bodyText, term]);
  const active = count === 0 ? 0 : Math.min(Math.max(0, activeMatch), count - 1);

  const onSearchKey = (event: KeyboardEvent) => {
    if (event.key === "Enter") {
      event.preventDefault();
      if (count > 0) setActiveMatch(stepMatch(active, count, event.shiftKey ? -1 : 1));
    }
  };

  const onTabKey = (event: KeyboardEvent) => {
    if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
    event.preventDefault();
    const next: Side = side === "request" ? "response" : "request";
    setSide(next);
    setActiveMatch(0);
    tabRefs.current[next]?.focus();
  };

  const doConfirm = async () => {
    if (!flow || !confirm) return;
    const kind = confirm;
    setConfirm(null);
    if (kind === "outscope") await actions.outscope(flow);
    else await actions.remove(flow);
  };

  if (loading) {
    return (
      <aside aria-label="Flow detail" class="flex w-full flex-col rounded-lg border border-neutral-800 bg-neutral-900 p-4">
        <p class="text-xs text-muted-500">Loading flow {flowId}…</p>
      </aside>
    );
  }

  if (missing) {
    return (
      <aside aria-label="Flow detail" class="flex w-full flex-col rounded-lg border border-neutral-800 bg-neutral-900 p-4">
        <div class="flex items-start justify-between gap-2">
          <div>
            <p class="text-sm font-medium text-neutral-100">Flow {flowId} no longer exists</p>
            <p class="mt-1 text-xs text-muted-500">It was deleted or cleared from this session.</p>
          </div>
          <button
            type="button"
            onClick={onClose}
            class="cursor-pointer rounded border border-neutral-700 px-2 py-1 text-xs text-neutral-200 hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
          >
            Close
          </button>
        </div>
      </aside>
    );
  }

  if (error || !flow) {
    return (
      <aside aria-label="Flow detail" class="flex w-full flex-col rounded-lg border border-neutral-800 bg-neutral-900 p-4">
        <p role="alert" class="text-xs text-danger-300">
          {error ?? "Could not load the flow"}
        </p>
        <div class="mt-2 flex gap-2">
          <button
            type="button"
            onClick={load}
            class="cursor-pointer rounded-md bg-solid px-3 py-1 text-xs font-medium text-on-solid hover:bg-solid-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
          >
            Retry
          </button>
          <button
            type="button"
            onClick={onClose}
            class="cursor-pointer rounded border border-neutral-700 px-2 py-1 text-xs text-neutral-200 hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
          >
            Close
          </button>
        </div>
      </aside>
    );
  }

  const url = flow.url;
  // Only the actions that are NOT already a visible button: Repeater,
  // Intruder and Scanner sit in the toolbar, so repeating them here would
  // be a second copy of the same control.
  const menuItems: MenuItem[] = [
    { id: "copy-url", label: "Copy URL", onSelect: () => void actions.copyUrl(flow) },
    { id: "copy-curl", label: "Copy as cURL (bash)", onSelect: () => void actions.copyCurl(flow) },
    { id: "outscope", label: "Outscope", onSelect: () => setConfirm("outscope") },
    { id: "delete", label: "Delete", danger: true, onSelect: () => setConfirm("delete") },
  ];

  return (
    <aside
      ref={panelRef}
      tabIndex={-1}
      aria-label={`Flow ${flow.id} detail`}
      onKeyDown={(event) => {
        // Only close the panel when no dialog or menu is open above it: the
        // dialog's own Escape must not also close the detail.
        if (event.key === "Escape" && !confirm && !menu) {
          event.stopPropagation();
          onClose();
        }
      }}
      class="flex min-h-0 w-full flex-col gap-3 overflow-y-auto rounded-lg border border-neutral-800 bg-neutral-900 p-4 outline-none"
    >
      <header class="flex items-start justify-between gap-3">
        <div class="min-w-0">
          <div class="flex items-center gap-2">
            <span class="rounded bg-neutral-800 px-1.5 py-0.5 text-[11px] font-semibold text-neutral-200">{flow.method}</span>
            <span class={`text-xs font-semibold tabular-nums ${flow.status_code && flow.status_code >= 400 ? "text-danger-300" : flow.status_code === null ? "text-muted-500" : "text-success-300"}`}>
              {flow.status_code ?? "no response"}
            </span>
            <span class="text-[11px] text-muted-500">#{flow.id}</span>
          </div>
          <p class="mt-1 break-all font-mono text-xs text-neutral-200">{url}</p>
          <p class="mt-1 text-[11px] text-muted-500">
            {flow.duration_ms != null && `${Math.round(flow.duration_ms)} ms · `}
            {flow.tls && "TLS · "}
            {flow.timestamp}
          </p>
          {flow.error && <p class="mt-1 text-xs text-danger-300">⚠ {flow.error}</p>}
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close detail"
          class="cursor-pointer rounded border border-neutral-700 px-2 py-1 text-xs text-neutral-200 hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
        >
          Close
        </button>
      </header>

      <div class="flex flex-wrap gap-2">
        <button
          type="button"
          onClick={() => void actions.sendToRepeater(flow)}
          disabled={busy !== null}
          class="cursor-pointer rounded border border-neutral-700 bg-neutral-800 px-2 py-1 text-[11px] font-medium text-neutral-100 hover:bg-neutral-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 disabled:opacity-50"
        >
          Repeater
        </button>
        <button
          type="button"
          onClick={() => void actions.sendToIntruder(flow)}
          disabled={busy !== null}
          class="cursor-pointer rounded border border-neutral-700 bg-neutral-800 px-2 py-1 text-[11px] font-medium text-neutral-100 hover:bg-neutral-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 disabled:opacity-50"
        >
          Intruder
        </button>
        <button
          type="button"
          onClick={() => void actions.sendToScanner(flow)}
          class="cursor-pointer rounded border border-neutral-700 bg-neutral-800 px-2 py-1 text-[11px] font-medium text-neutral-100 hover:bg-neutral-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
        >
          Scanner
        </button>
        <button
          type="button"
          aria-label="More actions"
          aria-haspopup="menu"
          onClick={(e) => {
            const rect = (e.currentTarget as HTMLButtonElement).getBoundingClientRect();
            setMenu({ x: rect.left, y: rect.bottom + 4 });
          }}
          class="cursor-pointer rounded border border-neutral-700 bg-neutral-800 px-2 py-1 text-[11px] font-medium text-neutral-100 hover:bg-neutral-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
        >
          ⋯
        </button>
      </div>

      <section aria-label="Findings">
        <div class="mb-1 flex items-center gap-2">
          <h3 class="text-xs font-semibold uppercase tracking-wider text-neutral-400">
            Findings {found.length > 0 && <span class="rounded-full bg-danger-900/40 px-1.5 py-0.5 text-[10px] text-danger-300">🛡 {found.length}</span>}
          </h3>
        </div>
        <FindingsList findings={found} />
      </section>

      <div class="flex items-center gap-2">
        <div role="tablist" aria-label="Request or response" class="flex gap-1" onKeyDown={onTabKey}>
          {(["request", "response"] as Side[]).map((s) => (
            <button
              key={s}
              ref={(el) => {
                tabRefs.current[s] = el;
              }}
              role="tab"
              id={`flow-tab-${s}`}
              type="button"
              aria-selected={side === s}
              aria-controls={`flow-panel-${s}`}
              tabIndex={side === s ? 0 : -1}
              onClick={() => {
                setSide(s);
                setActiveMatch(0);
              }}
              class={`cursor-pointer rounded-md px-2.5 py-1 text-xs font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 ${
                side === s ? "bg-solid text-on-solid" : "bg-neutral-800 text-neutral-300 hover:bg-neutral-700"
              }`}
            >
              {s === "request" ? "Request" : "Response"}
            </button>
          ))}
        </div>
        <div class="ml-auto flex items-center gap-1">
          <input
            type="search"
            value={term}
            id="flow-body-search"
            aria-label={`Search in ${side} body`}
            placeholder="Find in body"
            onInput={(e) => {
              setTerm((e.target as HTMLInputElement).value);
              setActiveMatch(0);
            }}
            onKeyDown={onSearchKey}
            class="w-40 rounded border border-neutral-800 bg-neutral-950 px-2 py-1 text-xs text-neutral-200 placeholder-muted-600"
          />
          {term !== "" && (
            <>
              <span class="min-w-[92px] text-right text-[11px] tabular-nums text-muted-500">{matchLabel(count, active)}</span>
              <button
                type="button"
                aria-label="Previous match"
                disabled={count === 0}
                onClick={() => setActiveMatch(stepMatch(active, count, -1))}
                class="cursor-pointer rounded border border-neutral-700 px-1.5 py-0.5 text-xs text-neutral-200 hover:bg-neutral-800 disabled:opacity-40"
              >
                ↑
              </button>
              <button
                type="button"
                aria-label="Next match"
                disabled={count === 0}
                onClick={() => setActiveMatch(stepMatch(active, count, 1))}
                class="cursor-pointer rounded border border-neutral-700 px-1.5 py-0.5 text-xs text-neutral-200 hover:bg-neutral-800 disabled:opacity-40"
              >
                ↓
              </button>
            </>
          )}
        </div>
      </div>

      <div
        role="tabpanel"
        id={`flow-panel-${side}`}
        aria-labelledby={`flow-tab-${side}`}
        class="space-y-3"
      >
        <section aria-label="Headers">
          <h3 class="mb-1 text-xs font-semibold uppercase tracking-wider text-neutral-400">
            {side === "request" ? "Request headers" : "Response headers"}
          </h3>
          <HeadersTable headers={side === "request" ? flow.request_headers : flow.response_headers} />
        </section>

        <section aria-label="Body">
          <div class="mb-1 flex items-center gap-2">
            <h3 class="text-xs font-semibold uppercase tracking-wider text-neutral-400">
              {side === "request" ? "Request body" : "Response body"}
            </h3>
            {side === "response" && (
              <div role="tablist" aria-label="Response body view" class="ml-auto flex gap-0.5">
                {renderModes(flowContentType).map((m) => (
                  <button
                    key={m}
                    type="button"
                    role="tab"
                    aria-selected={responseMode === m}
                    onClick={() => setResponseMode(m)}
                    class={`cursor-pointer rounded px-2 py-0.5 text-[11px] font-medium capitalize transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 ${
                      responseMode === m
                        ? "bg-neutral-700 text-neutral-200"
                        : "text-muted-500 hover:text-neutral-300"
                    }`}
                  >
                    {m === "pretty" ? "Pretty" : m === "raw" ? "Raw" : "Render"}
                  </button>
                ))}
              </div>
            )}
          </div>
          {side === "response" && responseMode === "render" ? (
            <SafeHtmlFrame
              key={flow.id}
              body={flow.response_body ?? ""}
              contentType={flowContentType}
              baseUrl={flow.url}
              title={`Rendered response for flow ${flow.id}`}
              class="h-[420px] rounded border border-neutral-800 bg-white"
            />
          ) : (
            <BodyView
              key={`${flow.id}-${side}-${side === "response" ? responseMode : "plain"}`}
              body={bodyText}
              term={term}
              activeMatch={active}
              count={count}
            />
          )}
        </section>
      </div>

      <CommentsPanel flowId={flowId} />

      {menu && (
        <ActionMenu
          x={menu.x}
          y={menu.y}
          label={`Actions for flow ${flowId}`}
          items={menuItems}
          onClose={() => setMenu(null)}
        />
      )}

      {confirm && (
        <ConfirmDialog
          title={`${confirm === "outscope" ? "Outscope" : "Delete"} flow ${flowId}?`}
          message={
            confirm === "outscope"
              ? outscopeMessage(url)
              : "The flow and its comments are removed from this session. This cannot be undone."
          }
          confirmLabel={confirm === "outscope" ? "Outscope" : "Delete"}
          danger={confirm === "delete"}
          busy={busy !== null}
          onConfirm={() => void doConfirm()}
          onCancel={() => setConfirm(null)}
        />
      )}
    </aside>
  );
}
