/** @jsxImportSource preact */
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { neutralizeHtml } from "./safeHtmlDom";
import { EXTERNAL_RESOURCES_WARNING, resolveResourceUrl, type ResourcePolicy } from "./safeHtml";

interface SafeHtmlFrameProps {
  /** Raw response body (attacker-controlled). */
  body: string;
  /** Response Content-Type header value. */
  contentType: string;
  /**
   * The request URL the response came from. Relative resource URLs resolve
   * against it only when external resources are loaded; without it only
   * absolute URLs load.
   */
  baseUrl?: string | null;
  /** Accessible name of the frame. */
  title: string;
  class?: string;
}

/**
 * Shows a captured HTML response inside an opaque, scriptless frame.
 *
 * `sandbox=""` is on purpose: an empty allow-list puts the document in an
 * opaque origin, so a target script cannot read `localStorage` (where the
 * API token lives) or touch the UI. Never add `allow-scripts` or
 * `allow-same-origin`. `referrerpolicy="no-referrer"` keeps the UI URL out of
 * the target's logs.
 *
 * On top of the sandbox, the body is rebuilt inert before it reaches the
 * frame (see `safeHtmlDom.ts`): no images/CSS/fonts/media, no prefetch hints,
 * no navigation, and a CSP that forbids every fetch. Loading external
 * resources is an explicit, per-view action; switching response, flow or
 * unmounting starts blocked again.
 */
export function SafeHtmlFrame({ body, contentType, baseUrl, title, class: className }: SafeHtmlFrameProps) {
  const [policy, setPolicy] = useState<ResourcePolicy>("blocked");
  const frameRef = useRef<HTMLIFrameElement>(null);

  // A new body or base URL is a different response: authorization is per
  // response only, so the next render starts blocked again.
  const responseKey = `${contentType}\u0000${baseUrl ?? ""}\u0000${body.length}\u0000${body.slice(0, 64)}`;
  const lastKeyRef = useRef(responseKey);
  useEffect(() => {
    if (lastKeyRef.current !== responseKey) {
      lastKeyRef.current = responseKey;
      setPolicy("blocked");
    }
  }, [responseKey]);

  const base = baseUrl ? resolveResourceUrl(baseUrl, null) ?? baseUrl : null;
  const built = useMemo(
    () => neutralizeHtml(body, contentType, policy, policy === "external" ? base : null),
    [body, contentType, policy, base],
  );

  // The rewriter output is a complete document string; hand it over once per
  // change instead of on every Preact render.
  useEffect(() => {
    const frame = frameRef.current;
    if (frame) frame.srcdoc = built.html;
  }, [built.html]);

  return (
    <div class={`flex min-h-0 flex-col ${className ?? ""}`}>
      <div class="flex flex-wrap items-center gap-2 rounded-t border-b border-neutral-800 bg-neutral-900 px-2 py-1 text-[11px] text-muted-500">
        {policy === "blocked" ? (
          <button
            type="button"
            onClick={() => setPolicy("external")}
            class="cursor-pointer rounded border border-neutral-700 px-2 py-0.5 text-[11px] font-medium text-neutral-200 hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
          >
            Load external resources
          </button>
        ) : (
          <span class="rounded bg-warning-900/40 px-2 py-0.5 font-medium text-warning-300">
            External resources loaded for this response
          </span>
        )}
        {policy === "blocked" && <span>{EXTERNAL_RESOURCES_WARNING}</span>}
        {built.truncated && (
          <span class="ml-auto">
            Showing the first {built.html.length.toLocaleString()} of {built.originalLength.toLocaleString()} characters.
          </span>
        )}
      </div>
      <iframe
        ref={frameRef}
        class="min-h-[200px] w-full flex-1 border-0"
        sandbox=""
        referrerpolicy="no-referrer"
        title={title}
      />
    </div>
  );
}
