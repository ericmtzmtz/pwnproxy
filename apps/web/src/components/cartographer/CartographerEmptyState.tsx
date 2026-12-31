/**
 * Empty state of the cartographer map: the session has no run recorded yet.
 * Split from `CartographerPage` to keep that component under the 300-line rule.
 *
 * Says in one sentence what is missing (a run) and offers the real next step:
 * the Run panel of the same page, opened through the callback the page hands
 * in. No run is ever started from here.
 */
import { EmptyState } from "@/components/EmptyState";

export function CartographerEmptyState({ onRun }: { onRun?: () => void }) {
  return (
    <EmptyState
      title="No application map recorded yet."
      hint="Cartographer reads the JavaScript your target ships - bundles, chunks, sourcemaps and unpacked extensions - and extracts shadow endpoints, ghost fields, lazy chunks, WebSocket routes and runtime boundaries, then diffs them against the traffic that actually flowed."
      action={onRun ? { kind: "button", label: "Run cartographer", onClick: onRun } : null}
    />
  );
}
