import type { WireMode } from "@/api/repeater/types";

/** Operator-facing knobs of the raw HTTP/1.1 wire mode (change ``raw-wire-transport``). */
export interface RawOptions {
  wireMode: WireMode;
  keepContentLength: boolean;
  pauseOffset: number | null;
  pauseMs: number;
  followUpRawRequest: string;
}

export const DEFAULT_RAW_OPTIONS: RawOptions = {
  wireMode: "standard",
  keepContentLength: false,
  pauseOffset: null,
  pauseMs: 0,
  followUpRawRequest: "",
};

interface AdvancedRawPanelProps {
  value: RawOptions;
  onChange: (next: RawOptions) => void;
}

/**
 * Collapsed «Advanced raw» section for ``POST /repeater/send``.
 *
 * Collapsed by default and purely additive: with ``wireMode="standard"`` the
 * send payload keeps the pre-change contract byte for byte. Pause fields only
 * matter in raw mode, where they arm the CL.0 early-response canary (the API
 * sends ``detect_early_response`` automatically when a pause is set).
 *
 * Hygiene: form controls only — no user data is ever turned into markup
 * (``tests/architecture/test_web_xss.py``), and every call goes through
 * ``apiFetch`` in ``api/repeater/calls.ts``.
 */
export function AdvancedRawPanel({ value, onChange }: AdvancedRawPanelProps) {
  const set = (patch: Partial<RawOptions>) => onChange({ ...value, ...patch });

  const parseNumber = (raw: string): number | null => {
    const trimmed = raw.trim();
    if (trimmed === "") return null;
    const parsed = Number(trimmed);
    return Number.isFinite(parsed) ? parsed : null;
  };

  return (
    <details class="border-b border-neutral-800 bg-neutral-950">
      <summary class="cursor-pointer px-3 py-1 text-[10px] font-semibold uppercase tracking-wider text-neutral-500 transition-colors hover:text-neutral-300">
        Advanced raw
      </summary>
      <div class="grid gap-2 px-3 pb-2 sm:grid-cols-2">
        <label class="flex items-center gap-2 text-[11px] text-neutral-400">
          Wire mode
          <select
            value={value.wireMode}
            onChange={(e) => set({ wireMode: (e.target as HTMLSelectElement).value as WireMode })}
            class="rounded border border-neutral-800 bg-neutral-900 px-1.5 py-0.5 font-mono text-[11px] text-neutral-200 outline-none focus:border-primary-700"
          >
            <option value="standard">standard (httpx)</option>
            <option value="raw_http1">raw_http1 (exact bytes)</option>
          </select>
        </label>

        <label class="flex items-center gap-2 text-[11px] text-neutral-400">
          <input
            type="checkbox"
            checked={value.keepContentLength}
            onChange={(e) => set({ keepContentLength: (e.target as HTMLInputElement).checked })}
            class="h-3 w-3 accent-primary-600"
          />
          Keep Content-Length
        </label>

        <label class="flex items-center gap-2 text-[11px] text-neutral-400">
          Pause offset (byte)
          <input
            type="number"
            min={0}
            step={1}
            value={value.pauseOffset ?? ""}
            placeholder="—"
            onInput={(e) => set({ pauseOffset: parseNumber((e.target as HTMLInputElement).value) })}
            class="w-24 rounded border border-neutral-800 bg-neutral-900 px-1.5 py-0.5 font-mono text-[11px] text-neutral-200 outline-none focus:border-primary-700"
          />
        </label>

        <label class="flex items-center gap-2 text-[11px] text-neutral-400">
          Pause (ms)
          <input
            type="number"
            min={0}
            step={10}
            value={value.pauseMs}
            onInput={(e) => set({ pauseMs: parseNumber((e.target as HTMLInputElement).value) ?? 0 })}
            class="w-24 rounded border border-neutral-800 bg-neutral-900 px-1.5 py-0.5 font-mono text-[11px] text-neutral-200 outline-none focus:border-primary-700"
          />
        </label>

        <label class="flex flex-col gap-1 text-[11px] text-neutral-400 sm:col-span-2">
          Follow-up raw request (keep-alive pair on one socket)
          <textarea
            value={value.followUpRawRequest}
            onInput={(e) => set({ followUpRawRequest: (e.target as HTMLTextAreaElement).value })}
            rows={2}
            spellcheck={false}
            class="w-full resize-y rounded border border-neutral-800 bg-neutral-900 px-2 py-1 font-mono text-[11px] text-neutral-200 outline-none focus:border-primary-700"
            placeholder="GET /next HTTP/1.1&#10;Host: example.com&#10;"
          />
        </label>

        <p class="text-[10px] leading-snug text-neutral-600 sm:col-span-2">
          Raw mode sends the exact bytes over a dedicated socket (out-of-scope targets are
          refused before connecting). A pause arms the CL.0 early-response canary: the client
          aborts with zero orphan bytes when the server answers before the withheld body.
        </p>
      </div>
    </details>
  );
}