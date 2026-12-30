import { useState } from "preact/hooks";
import type { CrawlPolicy } from "@/hooks/useCrawlPolicy";

/**
 * The single "Run Cartographer" control: opt-in knobs, the target-policy
 * advisory (server-owned wording, shown but never enforced client-side — the
 * API gate stays the authority) and the live progress/Stop affordance.
 */

export interface CartographerRunPayload {
  fetch_static_assets: boolean;
  use_llm: boolean;
  max_llm_slices: number;
  max_static_requests: number;
  extension_dir: string | null;
}

interface Props {
  policy: CrawlPolicy;
  running: boolean;
  starting: boolean;
  progress: number | null;
  onRun: (payload: CartographerRunPayload) => Promise<string | null>;
  onStop: () => void;
  /** Called when a run was accepted (the dialog host closes itself). */
  onSuccess?: () => void;
  /** Inside the Run dialog: the page owns the progress strip, so the
   *  in-form progress bar is skipped. */
  embedded?: boolean;
}

const inputCls =
  "w-full rounded-md border border-neutral-700 bg-neutral-800 px-2 py-1.5 text-xs text-neutral-100 focus:border-primary-500 focus:outline-none";
const labelCls = "mb-1 block text-xs font-medium text-neutral-400";

function clamp(value: number, min: number, max: number, fallback: number): number {
  if (!Number.isFinite(value)) return fallback;
  return Math.min(max, Math.max(min, Math.round(value)));
}

export function CartographerRunForm({ policy, running, starting, progress, onRun, onStop, onSuccess, embedded = false }: Props) {
  const [fetchStatic, setFetchStatic] = useState(false);
  const [useLlm, setUseLlm] = useState(false);
  const [maxLlmSlices, setMaxLlmSlices] = useState("40");
  const [maxStaticFetches, setMaxStaticFetches] = useState("35");
  const [extensionDir, setExtensionDir] = useState("");
  const [error, setError] = useState("");

  const busy = running || starting;
  const pct = Math.min(100, Math.max(0, Math.round(progress ?? 0)));

  async function handleSubmit(e: Event) {
    e.preventDefault();
    setError("");
    const message = await onRun({
      fetch_static_assets: fetchStatic,
      use_llm: useLlm,
      max_llm_slices: clamp(Number(maxLlmSlices), 1, 200, 40),
      max_static_requests: clamp(Number(maxStaticFetches), 1, 100, 35),
      extension_dir: extensionDir.trim() || null,
    });
    if (message) setError(message);
    else onSuccess?.();
  }

  return (
    <form onSubmit={handleSubmit} class={embedded ? "p-1" : "rounded-lg border border-neutral-700 bg-neutral-900 p-4"}>
      <h2 class="text-sm font-bold text-neutral-200">Run Cartographer</h2>
      <p class="mt-0.5 text-xs text-muted-500">
        Maps the JavaScript your target ships and diffs it against the traffic that flowed.
      </p>

      <div class="mt-3 flex flex-col gap-2 text-xs text-neutral-300">
        <label class="flex items-center gap-1.5">
          <input
            type="checkbox"
            checked={fetchStatic}
            onChange={(e) => setFetchStatic((e.target as HTMLInputElement).checked)}
            disabled={busy}
            class="rounded border-neutral-600 bg-neutral-800 text-primary-500 focus:ring-primary-500"
          />
          Fetch static JS &amp; sourcemaps
        </label>
        {fetchStatic && !policy.allowed && policy.reason && (
          <p class="rounded-md border border-yellow-800 bg-yellow-900/20 px-3 py-2 text-yellow-500" role="status">
            {policy.reason}
          </p>
        )}
        <label class="flex items-center gap-1.5">
          <input
            type="checkbox"
            checked={useLlm}
            onChange={(e) => setUseLlm((e.target as HTMLInputElement).checked)}
            disabled={busy}
            class="rounded border-neutral-600 bg-neutral-800 text-primary-500 focus:ring-primary-500"
          />
          LLM semantic pass
        </label>
      </div>

      <details class="mt-3 rounded-md border border-neutral-800">
        <summary class="cursor-pointer px-3 py-2 text-xs font-medium text-neutral-400 hover:text-neutral-200">
          <span class="inline-flex items-center gap-1.5 align-middle">Advanced options</span>
        </summary>
        <div class="grid grid-cols-1 gap-3 border-t border-neutral-800 px-3 py-3 md:grid-cols-3">
          <div>
            <label for="cartographer-max-llm-slices" class={labelCls}>
              Max LLM slices
            </label>
            <input
              id="cartographer-max-llm-slices"
              type="number"
              min={1}
              max={200}
              value={maxLlmSlices}
              onInput={(e) => setMaxLlmSlices((e.target as HTMLInputElement).value)}
              disabled={busy}
              class={inputCls}
            />
          </div>
          <div>
            <label for="cartographer-max-static" class={labelCls}>
              Max static fetches
            </label>
            <input
              id="cartographer-max-static"
              type="number"
              min={1}
              max={100}
              value={maxStaticFetches}
              onInput={(e) => setMaxStaticFetches((e.target as HTMLInputElement).value)}
              disabled={busy}
              class={inputCls}
            />
          </div>
          <div>
            <label for="cartographer-extension-dir" class={labelCls}>
              Unpacked extension directory (optional)
            </label>
            <input
              id="cartographer-extension-dir"
              type="text"
              value={extensionDir}
              placeholder={"C:\\path\\to\\unpacked-extension"}
              onInput={(e) => setExtensionDir((e.target as HTMLInputElement).value)}
              disabled={busy}
              class={`${inputCls} font-mono`}
            />
          </div>
        </div>
      </details>

      {error && (
        <div class="mt-3 rounded-md border border-red-800 bg-red-900/20 px-3 py-2 text-xs text-red-400" role="alert">
          {error}
        </div>
      )}

      <div class="mt-4 flex flex-wrap items-center gap-3">
        {!running ? (
          <button
            type="submit"
            disabled={starting}
            class="rounded-md bg-solid px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-solid-hover disabled:cursor-not-allowed disabled:bg-primary-800 disabled:text-primary-400"
          >
            {starting ? "Starting…" : "Run Cartographer"}
          </button>
        ) : (
          <button
            type="button"
            onClick={onStop}
            class="rounded-md border border-danger-800 bg-danger-900/20 px-4 py-2 text-sm font-medium text-danger-400 transition-colors hover:bg-danger-900/40"
          >
            Stop
          </button>
        )}
        {running && !embedded && (
          <div class="flex min-w-[200px] flex-1 items-center gap-2">
            <div
              class="h-1.5 flex-1 overflow-hidden rounded bg-neutral-800"
              role="progressbar"
              aria-valuenow={pct}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-label="Cartographer run progress"
            >
              <div class="h-full rounded bg-primary-500 transition-all" style={{ width: `${pct}%` }} />
            </div>
            <span class="text-xs text-neutral-400">{pct}%</span>
          </div>
        )}
      </div>
    </form>
  );
}