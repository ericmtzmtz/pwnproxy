/** @jsxImportSource preact */
import { useEffect, useRef, useState } from "preact/hooks";
import { acceptExternalTool, getExternalTools } from "@/api/externalTools/calls";
import type {
  ExternalServer,
  ExternalTool,
  ExternalToolsResponse,
} from "@/api/externalTools/types";
import { whoAmI } from "@/api/auth/calls";
import { BTN, BTN_PRIMARY, CHIP_CLS, PANEL_CLS } from "@/components/agents/agentsUi";
import {
  MODE_LABELS,
  STATUS_LABELS,
  acceptBody,
  acceptOutcome,
  anyStarting,
  canAccept,
  isStarting,
  maxCallsText,
  needsReview,
  orderTools,
  outcomeNeedsReread,
  pendingReviewCount,
  serverPendingCount,
  serverStatusText,
  webSearchView,
  type AcceptOutcome,
} from "./externalToolsModel";

/**
 * "External tools" in Settings: review and accept the tools of the MCP
 * servers declared in `config.toml`. Contract: `docs/api.md`, "External
 * tools" (`external` class: `web_search` and `mcp.*`).
 *
 * Read with any token; `POST /accept` needs `full` (a `403` disables Accept
 * and says why). Nothing here computes availability or status: `available`,
 * `reason`, `status`, `max_mode` and `max_calls_per_task` come from the
 * server. A tool `name` and `description` are third-party text and are always
 * rendered as text nodes — never HTML, never a link.
 *
 * A `409` means the listing moved while it was looked at: the server's text is
 * shown, the listing is read again, and the accept is NOT repeated on its own.
 * Accepting gives NO role any permission — that is chosen on Agent roles.
 *
 * While a server reads `starting`, the listing is re-read every 5 s only while
 * the page is visible, and the poll stops as soon as no server is starting.
 */

type Scope = "full" | "agent" | null;

const POLL_MS = 5000;

function errorText(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback;
}

export function ExternalToolsSection() {
  const [data, setData] = useState<ExternalToolsResponse | null>(null);
  const [scope, setScope] = useState<Scope>(null);
  const [loaded, setLoaded] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [accepting, setAccepting] = useState<string | null>(null);

  // Only the newest read is applied; a late answer from an earlier read (or
  // from a closed component) is dropped without touching what is on screen.
  const readTicket = useRef(0);
  // A tool being accepted: the second click is refused before the disabled
  // attribute is painted.
  const acceptingRef = useRef<string | null>(null);
  const closed = useRef(false);

  async function load(): Promise<void> {
    const mine = readTicket.current + 1;
    readTicket.current = mine;
    try {
      const answer = await getExternalTools();
      if (closed.current || readTicket.current !== mine) return;
      setData(answer);
      setLoadError(null);
    } catch (err) {
      if (closed.current || readTicket.current !== mine) return;
      // A failure never erases what was already on screen; the error is shown
      // next to it with its own Retry.
      setLoadError(errorText(err, "Could not read the external tools."));
    } finally {
      if (!closed.current && readTicket.current === mine) setLoaded(true);
    }
  }

  useEffect(() => {
    void load();
    whoAmI()
      .then((answer) => {
        if (!closed.current) setScope(answer.scope);
      })
      .catch(() => {
        if (!closed.current) setScope(null);
      });
    return () => {
      closed.current = true;
    };
  }, []);

  // Poll while a server is starting: only with the page visible, never
  // overlapping (the next tick is armed by this effect after each answer), and
  // stopped as soon as no server reads `starting`, on unmount, or when the
  // page is hidden.
  const starting = data !== null && anyStarting(data.servers);
  useEffect(() => {
    if (!starting) return;
    if (typeof document !== "undefined" && document.visibilityState !== "visible") return;
    const id = window.setInterval(() => {
      if (!closed.current && document.visibilityState === "visible") void load();
    }, POLL_MS);
    const onVisible = (): void => {
      if (!closed.current && document.visibilityState === "visible") void load();
    };
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [starting, data]);

  async function onAccept(server: ExternalServer, tool: ExternalTool): Promise<void> {
    if (acceptingRef.current !== null) return;
    if (scope !== "full") {
      setError(
        "Accepting a tool needs an API token of scope “full”. The stored token can read the list but not accept.",
      );
      return;
    }
    acceptingRef.current = tool.tool;
    setAccepting(tool.tool);
    setError(null);
    setNotice(null);
    let outcome: AcceptOutcome;
    try {
      const accepted = await acceptExternalTool(acceptBody(tool));
      outcome = acceptOutcome(null, accepted);
    } catch (err) {
      outcome = acceptOutcome(err);
    }
    if (closed.current) return;
    acceptingRef.current = null;
    setAccepting(null);
    switch (outcome.kind) {
      case "accepted":
        setNotice(
          `Accepted “${tool.tool}”. The change applies to the next step, with no restart. Accepting gives no role permission — that is chosen on Agent roles.`,
        );
        // Re-read so the listing shows the server's new status, not a guess.
        void load();
        return;
      case "conflict":
        setError(
          `“${tool.tool}” changed while you were looking at it: ${outcome.message}. The list was read again — review it before accepting.`,
        );
        void load();
        return;
      case "missing":
        setError(
          `“${tool.tool}” is no longer available: ${outcome.message}. The list was read again.`,
        );
        void load();
        return;
      case "forbidden":
        setScope("agent");
        setError(
          "Accepting a tool needs an API token of scope “full”. The stored token can read the list but not accept.",
        );
        return;
      case "failed":
        setError(outcome.message);
        return;
    }
  }

  const view = data === null ? null : webSearchView(data.web_search);
  const pending = data === null ? 0 : pendingReviewCount(data.servers);
  const writable = canAccept(scope);

  return (
    <section id="external-tools" class="scroll-mt-6">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="flex items-center gap-2">
          <h2 class="text-sm font-semibold text-neutral-50">External tools</h2>
          {pending > 0 ? (
            <span
              class="rounded border border-warning-800/60 bg-warning-900/20 px-1.5 py-0.5 text-[11px] text-warning-300"
              aria-label={`${pending} awaiting review`}
            >
              {pending} awaiting review
            </span>
          ) : null}
        </div>
        <button type="button" class={BTN} onClick={() => void load()}>
          Refresh
        </button>
      </div>
      <p class="mt-1 max-w-prose text-xs text-muted-500">
        Tools from the MCP servers declared in <span class="font-mono">config.toml</span>, and the
        configured web search. pwnproxy does not control an MCP server's traffic: a server is a
        third-party program, and what it does (network calls, file access) is outside the
        session's scope gate.
      </p>

      {!loaded ? (
        <p class="mt-2 text-xs text-muted-500" role="status" aria-busy="true">
          Loading…
        </p>
      ) : (
        <>
          {!writable && loadError === null ? (
            <p class="mt-2 rounded-md border border-warning-800/60 bg-warning-900/20 px-3 py-2 text-xs text-warning-300">
              The stored API token only reads this list. Accepting a tool needs a token of scope
              “full”.
            </p>
          ) : null}

          {loadError !== null ? (
            <div
              role="alert"
              class="mt-2 rounded-md border border-danger-800 bg-danger-900/20 px-3 py-2"
            >
              <p class="text-xs font-medium text-danger-300">External tools unavailable</p>
              <p class="mt-0.5 text-xs text-neutral-300">{loadError}</p>
              <button type="button" onClick={() => void load()} class={`mt-1.5 ${BTN}`}>
                Retry
              </button>
            </div>
          ) : null}

          {error !== null ? (
            <p
              role="alert"
              class="mt-2 rounded-md border border-danger-800 bg-danger-900/20 px-3 py-2 text-xs text-danger-300"
            >
              {error}
            </p>
          ) : null}
          {notice !== null ? (
            <p
              role="status"
              class="mt-2 rounded-md border border-neutral-800 bg-neutral-900 px-3 py-2 text-xs text-neutral-300"
            >
              {notice}
            </p>
          ) : null}

          {view !== null && data !== null ? (
            <div class="mt-3 space-y-2">
              <div class={`${PANEL_CLS} flex flex-wrap items-center gap-2`}>
                <span class="text-xs font-medium text-neutral-100">Web search</span>
                <span
                  class={
                    view.configured
                      ? "rounded border border-success-800 bg-success-900/20 px-1.5 py-0.5 text-[11px] text-success-300"
                      : "rounded border border-warning-800/60 bg-warning-900/20 px-1.5 py-0.5 text-[11px] text-warning-300"
                  }
                >
                  {view.label}
                </span>
                {view.reason !== null ? (
                  <span class="text-[11px] text-muted-500">{view.reason}</span>
                ) : null}
              </div>

              <p class="text-xs text-muted-500">
                Max external calls per task:{" "}
                <span class="text-neutral-200">{maxCallsText(data.max_calls_per_task)}</span> —
                shared by web search and MCP. Read-only; set in{" "}
                <span class="font-mono">config.toml</span>.
              </p>

              {data.servers.length === 0 ? (
                <p class="text-xs text-muted-500" role="status">
                  No MCP servers are declared. Servers are declared in{" "}
                  <span class="font-mono">config.toml</span> under{" "}
                  <span class="font-mono">[pwnagent.mcp_servers.&lt;name&gt;]</span> — there is no
                  form to create one here, and a restart reads a server added after start.
                </p>
              ) : (
                <div class="space-y-3">
                  {data.servers.map((server) => {
                    const serverPending = serverPendingCount(server);
                    const orderedTools = orderTools(server.tools);
                    return (
                      <div key={server.name} class={PANEL_CLS}>
                        <div class="flex flex-wrap items-center gap-2">
                          <span class="font-mono text-xs text-neutral-100">{server.name}</span>
                          <span
                            class={
                              server.available
                                ? "rounded border border-success-800 bg-success-900/20 px-1.5 py-0.5 text-[11px] text-success-300"
                                : "rounded border border-warning-800/60 bg-warning-900/20 px-1.5 py-0.5 text-[11px] text-warning-300"
                            }
                          >
                            {serverStatusText(server)}
                          </span>
                          {!server.available && server.reason !== null && !isStarting(server) ? (
                            <span class="text-[11px] text-muted-500">{server.reason}</span>
                          ) : null}
                          <span class={CHIP_CLS}>
                            {server.trusted ? "trusted" : "not trusted"}
                          </span>
                          {serverPending > 0 ? (
                            <span class="text-[11px] text-warning-300">
                              {serverPending} awaiting review
                            </span>
                          ) : null}
                        </div>

                        {server.tools.length === 0 ? (
                          <p class="mt-2 text-[11px] text-muted-500">No tools reported.</p>
                        ) : (
                          <ul class="mt-2 space-y-2">
                            {orderedTools.map((tool) => (
                              <li
                                key={tool.tool}
                                class="rounded border border-neutral-800 bg-neutral-900 p-2"
                              >
                                <div class="flex flex-wrap items-center gap-2">
                                  <span class="font-mono text-xs text-neutral-100">
                                    {tool.tool}
                                  </span>
                                  <span
                                    class={
                                      tool.status === "accepted"
                                        ? "rounded border border-success-800 bg-success-900/20 px-1.5 py-0.5 text-[11px] text-success-300"
                                        : "rounded border border-warning-800/60 bg-warning-900/20 px-1.5 py-0.5 text-[11px] text-warning-300"
                                    }
                                  >
                                    {STATUS_LABELS[tool.status]}
                                  </span>
                                  <span class="text-[11px] text-muted-500">
                                    {MODE_LABELS[tool.max_mode]}
                                  </span>
                                  {needsReview(tool) && writable ? (
                                    <button
                                      type="button"
                                      class={`ml-auto ${BTN_PRIMARY}`}
                                      disabled={accepting !== null}
                                      onClick={() => void onAccept(server, tool)}
                                    >
                                      {accepting === tool.tool ? "Accepting…" : "Accept"}
                                    </button>
                                  ) : null}
                                </div>
                                {tool.description.length > 0 ? (
                                  <p class="mt-1 break-words text-[11px] text-neutral-300">
                                    {tool.description}
                                  </p>
                                ) : null}
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}

              <p class="text-[11px] text-muted-500">
                Accepting a tool does not give any role permission — a role's tools are chosen on
                Agent roles.
              </p>
            </div>
          ) : null}
        </>
      )}
    </section>
  );
}
