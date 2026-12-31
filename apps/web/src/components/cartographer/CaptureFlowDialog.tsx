/** @jsxImportSource preact */
/**
 * "Capture flow": send ONE route's request, store it as a flow, recompute the
 * route's evidence/kind/risk with the server's rules and show the result.
 *
 * A native `<dialog>` opened with `showModal()` (focus inside, Escape and the
 * backdrop close, focus returns to the opener). Nothing is sent when the
 * dialog opens: the person edits method, URL (path parameters filled in),
 * headers and body first. One request at a time — the send button is disabled
 * while one is in flight so a double click cannot send twice.
 *
 * The captured session (the most recent flow of the SAME origin that carries
 * Cookie/Authorization) is copied by the server when the box is checked; the
 * values never reach this page. Header NAMES and the captured date are all
 * the served answer carries.
 */
import { useEffect, useRef, useState } from "preact/hooks";
import { buildEndpointRequest, targetUnavailableMessage } from "./cartographerActions";
import {
  CAPTURE_METHODS,
  captureVerdict,
  fillUrlTemplate,
  formatHeaderLines,
  methodWarning,
  needsFullToken,
  originOf,
  parseHeaderLines,
  pathMarkers,
  sessionBoxChecked,
  shouldQuerySession,
  templateFromHandEdit,
  urlTemplateHasMarkers,
  type CaptureSessionState,
  type SessionChoice,
} from "./captureFlow";
import { getCartographerCaptureSession, sendCartographerCapture, CartographerCaptureError } from "@/api/cartographer/calls";
import { formatTimestamp } from "@/utils/formatTimestamp";
import type { CartographerCaptureResponse, EndpointEntry } from "@/api/cartographer/types";

interface CaptureFlowDialogProps {
  entry: EndpointEntry;
  /** The recomputed row landed: the page refreshes the view keeping the
   *  selection, zoom and filters. */
  onCaptured?: (result: CartographerCaptureResponse) => void;
  onClose: () => void;
}

const INPUT_CLS =
  "w-full rounded-md border border-neutral-700 bg-neutral-950 px-2 py-1 text-xs text-neutral-100 placeholder:text-neutral-500 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-primary-400";
const LABEL_CLS = "block text-[11px] font-medium text-neutral-300";

const NO_SESSION_HINT = "No captured flow of this origin with a session to reuse.";
const SESSION_CHECK_DELAY_MS = 300;

export function CaptureFlowDialog({ entry, onCaptured, onClose }: CaptureFlowDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const returnFocusRef = useRef<HTMLElement | null>(null);

  const blocked = targetUnavailableMessage(entry);
  const canOpen = blocked === null;

  // Initial request from the row (the same builder Repeater/Scan use). When
  // the row cannot be targeted the dialog shows why and offers nothing.
  const built = canOpen
    ? (() => {
        try {
          return buildEndpointRequest(entry);
        } catch {
          return null;
        }
      })()
    : null;

  const isUnknownMethod = !entry.method || entry.method.toUpperCase() === "UNKNOWN";
  const inferredMethod = built?.method ?? "GET";
  // The template keeps its markers: `path_template` is the raw route string
  // ("/api/users/{id}"), whereas a URL's pathname percent-encodes the braces
  // and would hide them from the fill-in check.
  const templatePath = entry.path_template || "/";
  const markers = pathMarkers(templatePath);
  const baseUrl = built?.url ?? "";

  const [fill, setFill] = useState<Record<string, string>>({});
  const [method, setMethod] = useState(inferredMethod);
  // The URL TEMPLATE: the base URL with its markers. Every parameter field
  // fills THIS (never the text already filled on screen), so typing "421"
  // key by key gives /users/421 instead of /users/4 — and clearing a field
  // puts its marker back. `null` once the person hand-edited the URL into a
  // text with no marker left (the parameter fields then stop applying).
  const [urlTemplate, setUrlTemplate] = useState<string | null>(baseUrl);
  const [urlText, setUrlText] = useState(baseUrl);
  const [headersText, setHeadersText] = useState(formatHeaderLines(built?.headers ?? {}));
  const [bodyText, setBodyText] = useState(built?.body ?? "");
  // Session check, cached PER ORIGIN: a keystroke in the URL field passes
  // through partial origins (``https://e``) — the answer for the origin that
  // finally settles is kept, so returning to an answered origin restores its
  // answer at once and never flashes "loading" again. A FAILED check is not
  // kept for good (returning to that origin retries it).
  const [sessionByOrigin, setSessionByOrigin] = useState<Record<string, CaptureSessionState>>({});
  // The person's own choice over the box, per origin (never the value of the
  // checkbox: that is derived from the session of the CURRENT origin).
  const [choiceByOrigin, setChoiceByOrigin] = useState<Record<string, SessionChoice>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<CartographerCaptureResponse | null>(null);

  // The origin of the URL the person is about to send (it changes when they
  // edit the URL): the captured session is re-asked for THAT origin.
  const origin = originOf(urlText);
  const session: CaptureSessionState = origin
    ? (sessionByOrigin[origin] ?? { kind: "loading" })
    : { kind: "none" };
  // Derived, never stored: a session is available for THIS origin and the
  // person did not uncheck it. A new origin loading shows the box unchecked.
  const useSession = sessionBoxChecked(session, origin ? (choiceByOrigin[origin] ?? null) : null);

  // Ask the server about the captured session when the origin changes, with
  // a short debounce: typing in the URL field must not fire one request per
  // keystroke. The answer is stored per origin; an origin whose check FAILED
  // is asked again (a retry only happens on an edit, so no request loop).
  useEffect(() => {
    if (!canOpen || !origin) return;
    if (!shouldQuerySession(sessionByOrigin, origin)) return;
    let cancelled = false;
    const timer = window.setTimeout(() => {
      if (cancelled) return;
      getCartographerCaptureSession(`${origin}/`)
        .then((answer) => {
          if (cancelled) return;
          const next: CaptureSessionState =
            answer.available && answer.flow_id !== null
              ? {
                  kind: "available",
                  flowId: answer.flow_id,
                  capturedAt: answer.captured_at,
                  headerNames: answer.header_names,
                }
              : { kind: "none" };
          setSessionByOrigin((prev) => ({ ...prev, [origin]: next }));
        })
        .catch((err: unknown) => {
          if (cancelled) return;
          const status = err instanceof CartographerCaptureError ? err.status : null;
          setSessionByOrigin((prev) => ({ ...prev, [origin]: { kind: "error", status } }));
        });
    }, SESSION_CHECK_DELAY_MS);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [canOpen, origin, sessionByOrigin]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    const active = document.activeElement;
    returnFocusRef.current = active instanceof HTMLElement ? active : null;
    if (!dialog.open) dialog.showModal();
    return () => {
      if (dialog.open) dialog.close();
      const target = returnFocusRef.current;
      if (target && document.contains(target)) target.focus();
    };
  }, []);

  // Send is decided by the URL TEXT the person sees (not the fill fields):
  // a hand-corrected URL clears the marker, a marker typed by hand blocks it.
  const unfilled = urlTemplateHasMarkers(urlText);
  // The parameter fields only apply while the template still carries a
  // marker: a hand-edited URL with none disables them (they never overwrite
  // what was typed by hand).
  const paramsActive = urlTemplate !== null;
  const parsed = parseHeaderLines(headersText);
  const warning = methodWarning(method);
  const blockedReason = canOpen ? null : blocked;
  const sendDisabled =
    busy || parsed.error !== null || unfilled || !urlText.trim() || blockedReason !== null;

  async function send() {
    if (sendDisabled) return;
    setBusy(true);
    setError(null);
    try {
      const answer = await sendCartographerCapture({
        row_method: entry.method,
        row_host: entry.host,
        row_path_template: entry.path_template,
        row_operation_key: entry.operation_key ?? "",
        method: method.trim().toUpperCase(),
        url: urlText.trim(),
        headers: parsed.headers,
        body: bodyText.trim() === "" ? null : bodyText,
        use_captured_session: useSession,
      });
      setResult(answer);
      onCaptured?.(answer);
    } catch (err) {
      if (err instanceof CartographerCaptureError && needsFullToken(err.status)) {
        setError("A 'full' API token is needed to capture a flow. Paste a full token and try again.");
      } else {
        setError(err instanceof Error && err.message ? err.message : "Capture failed");
      }
    } finally {
      setBusy(false);
    }
  }

  const sessionUsable = session.kind === "available" && session.flowId !== null;
  const sessionErrorToken =
    session.kind === "error" && session.status !== null && needsFullToken(session.status);

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby="capture-flow-title"
      onCancel={(e) => {
        e.preventDefault();
        e.stopPropagation();
        if (!busy) onClose();
      }}
      onKeyDown={(e) => {
        if (e.key === "Escape") e.stopPropagation();
      }}
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy) onClose();
      }}
      class="m-auto w-[min(34rem,calc(100vw-1.5rem))] max-h-[calc(100dvh-2rem)] overflow-y-auto rounded-lg border border-neutral-700 bg-neutral-900 p-0 text-neutral-200 backdrop:bg-black/50"
    >
      <div class="p-4">
        <h2 id="capture-flow-title" class="text-sm font-semibold text-neutral-50">
          Capture flow
        </h2>
        <p class="mt-1 break-all font-mono text-[11px] text-neutral-400">
          {entry.method} {entry.host}
          {entry.path_template}
        </p>

        {blockedReason && (
          <p class="mt-3 rounded-md border border-neutral-700 bg-neutral-950 px-3 py-2 text-xs text-neutral-300" role="alert">
            {blockedReason}
          </p>
        )}

        {!blockedReason && !result && (
          <div class="mt-3 space-y-3">
            {isUnknownMethod && (
              <p class="rounded-md border border-info-700 bg-info-900/20 px-3 py-2 text-[11px] text-info-200" role="note">
                The method was not in the JavaScript. This proposes{" "}
                <span class="font-mono font-semibold">{inferredMethod}</span> — change it if you know better.
              </p>
            )}

            <div class="grid grid-cols-[auto_1fr] gap-x-3 gap-y-2 items-center">
              <label for="capture-method" class={LABEL_CLS}>
                Method
              </label>
              <select
                id="capture-method"
                class={INPUT_CLS}
                value={method}
                onChange={(e) => setMethod((e.currentTarget as HTMLSelectElement).value)}
              >
                {CAPTURE_METHODS.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
                {CAPTURE_METHODS.includes(method.toUpperCase()) ? null : (
                  <option key={method} value={method}>
                    {method}
                  </option>
                )}
              </select>
            </div>

            {markers.length > 0 && (
              <div class="space-y-2 rounded-md border border-neutral-800 bg-neutral-950 p-2">
                {paramsActive ? (
                  <p class="text-[11px] text-neutral-400">
                    Fill the path parameters (the route template has placeholders):
                  </p>
                ) : (
                  <p class="text-[11px] text-neutral-400">
                    The URL was edited by hand and no longer has placeholders — these fields do not apply:
                  </p>
                )}
                {markers.map((marker) => (
                  <div key={marker.key} class="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 items-center">
                    <label for={`capture-param-${marker.key}`} class={LABEL_CLS}>
                      {marker.label}
                    </label>
                    <input
                      id={`capture-param-${marker.key}`}
                      type="text"
                      class={INPUT_CLS}
                      disabled={!paramsActive}
                      value={fill[marker.key] ?? ""}
                      onInput={(e) => {
                        const value = (e.currentTarget as HTMLInputElement).value;
                        setFill((prev) => {
                          const nextFill = { ...prev, [marker.key]: value };
                          // The URL is recomputed from the TEMPLATE (never
                          // from the text already filled on screen): typing
                          // "421" key by key ends at /users/421 and clearing
                          // the field puts the marker back.
                          if (urlTemplate !== null) {
                            setUrlText(fillUrlTemplate(urlTemplate, nextFill));
                          }
                          return nextFill;
                        });
                      }}
                    />
                  </div>
                ))}
              </div>
            )}

            <div>
              <label for="capture-url" class={LABEL_CLS}>
                URL
              </label>
              <input
                id="capture-url"
                type="text"
                class={`${INPUT_CLS} mt-1 font-mono`}
                value={urlText}
                onInput={(e) => {
                  const text = (e.currentTarget as HTMLInputElement).value;
                  setUrlText(text);
                  // A hand edit that still holds a marker becomes the new
                  // template (the fields keep filling it from there); an edit
                  // with no marker left means the person took over and the
                  // fields stop applying. Focus is untouched: the text is
                  // never rewritten while the person types.
                  setUrlTemplate(templateFromHandEdit(text));
                }}
              />
            </div>

            <div>
              <label for="capture-headers" class={LABEL_CLS}>
                Headers (one Name: value per line)
              </label>
              <textarea
                id="capture-headers"
                rows={4}
                class={`${INPUT_CLS} mt-1 font-mono`}
                value={headersText}
                onInput={(e) => setHeadersText((e.currentTarget as HTMLTextAreaElement).value)}
              />
              {parsed.error && (
                <p class="mt-1 text-[11px] text-warning-300" role="alert">
                  {parsed.error}
                </p>
              )}
            </div>

            <div>
              <label for="capture-body" class={LABEL_CLS}>
                Body
              </label>
              <textarea
                id="capture-body"
                rows={4}
                class={`${INPUT_CLS} mt-1 font-mono`}
                value={bodyText}
                onInput={(e) => setBodyText((e.currentTarget as HTMLTextAreaElement).value)}
              />
            </div>

            <div class="rounded-md border border-neutral-800 bg-neutral-950 p-2">
              <div class="flex items-start gap-2">
                <input
                  id="capture-session"
                  type="checkbox"
                  class="mt-0.5"
                  checked={useSession}
                  disabled={!sessionUsable}
                  onChange={(e) => {
                    const checked = (e.currentTarget as HTMLInputElement).checked;
                    // Record the person's choice for THIS origin only: the
                    // checkbox's value is derived from the origin's session +
                    // this choice, so another origin keeps its own state.
                    if (!origin) return;
                    setChoiceByOrigin((prev) => ({
                      ...prev,
                      [origin]: checked ? "checked" : "unchecked",
                    }));
                  }}
                />
                <label for="capture-session" class="text-xs text-neutral-200">
                  Use my captured session
                </label>
              </div>
              {session.kind === "available" ? (
                <p class="mt-1 text-[11px] text-neutral-400">
                  Copies {session.headerNames.join(", ")} from the captured flow #{session.flowId}
                  {session.capturedAt ? ` (${formatTimestamp(session.capturedAt)})` : ""} of this origin. The values never reach this page.
                </p>
              ) : session.kind === "error" ? (
                <p class="mt-1 text-[11px] text-warning-300" role="alert">
                  {sessionErrorToken
                    ? "Could not check for a captured session: a 'full' API token is needed."
                    : "Could not check for a captured session — the check failed, not a missing session."}
                </p>
              ) : session.kind === "loading" ? (
                <p class="mt-1 text-[11px] text-muted-500">Checking for a captured session of this origin…</p>
              ) : (
                <p class="mt-1 text-[11px] text-muted-500">{NO_SESSION_HINT}</p>
              )}
            </div>

            {warning && (
              <p class="rounded-md border border-warning-700 bg-warning-900/20 px-3 py-2 text-[11px] text-warning-200" role="note">
                {warning}
              </p>
            )}

            {error && (
              <p class="rounded-md border border-danger-700 bg-danger-900/20 px-3 py-2 text-[11px] text-danger-200" role="alert">
                {error}
              </p>
            )}
          </div>
        )}

        {result && (
          <div class="mt-3 space-y-2" role="status">
            <p class="text-sm font-semibold text-neutral-50">
              HTTP {result.status_code}{" "}
              <span class="font-normal text-neutral-300">({result.elapsed_ms} ms)</span>
            </p>
            <p class="text-xs text-neutral-300">
              {captureVerdict(result.kind, result.evidence, result.status_code, result.route_updated)}
            </p>
            <p class="text-[11px] text-neutral-400">
              Kind: <span class="font-medium text-neutral-200">{result.kind}</span> · evidence:{" "}
              <span class="font-medium text-neutral-200">{result.evidence}</span> · statuses:{" "}
              <span class="font-mono">{result.observed_statuses.join(", ") || "—"}</span>
              {result.route_updated ? " · route updated" : " · route not updated"}
              {result.used_session ? " · captured session used" : ""}
            </p>
            <p class="text-[11px]">
              <a
                href={`/proxy/?flow=${result.flow_id}`}
                class="text-primary-300 underline hover:text-primary-200 focus-visible:outline-2 focus-visible:outline-primary-200"
              >
                Open flow #{result.flow_id}
              </a>
            </p>
          </div>
        )}

        <div class="mt-4 flex justify-end gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={onClose}
            class="cursor-pointer rounded-md border border-neutral-700 px-3 py-1 text-xs font-medium text-neutral-200 hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 disabled:opacity-50"
          >
            {result ? "Close" : "Cancel"}
          </button>
          {result ? (
            <button
              type="button"
              disabled={busy}
              onClick={() => {
                setResult(null);
                setError(null);
              }}
              class="cursor-pointer rounded-md bg-solid px-3 py-1 text-xs font-medium text-on-solid hover:bg-solid-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 disabled:opacity-50"
            >
              Edit request
            </button>
          ) : (
            !blockedReason && (
              <button
                type="button"
                disabled={sendDisabled}
                onClick={() => void send()}
                class="cursor-pointer rounded-md bg-solid px-3 py-1 text-xs font-medium text-on-solid hover:bg-solid-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 disabled:opacity-50"
              >
                {busy ? "Sending…" : "Send"}
              </button>
            )
          )}
        </div>
      </div>
    </dialog>
  );
}
