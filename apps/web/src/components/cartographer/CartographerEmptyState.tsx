/**
 * Empty state of the cartographer map: the session has no run recorded yet.
 * Split from `CartographerPage` to keep that component under the 300-line rule.
 */
export function CartographerEmptyState() {
  return (
    <div class="rounded-lg border border-neutral-700 bg-neutral-900 p-10 text-center">
      <svg
        xmlns="http://www.w3.org/2000/svg"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        stroke-width="2"
        stroke-linecap="round"
        stroke-linejoin="round"
        class="mx-auto h-10 w-10 text-neutral-600"
        aria-hidden="true"
      >
        <polygon points="3 6 9 3 15 6 21 3 21 18 15 21 9 18 3 21" />
        <line x1="9" y1="3" x2="9" y2="18" />
        <line x1="15" y1="6" x2="15" y2="21" />
      </svg>
      <h2 class="mt-3 text-sm font-bold text-neutral-200">No application map recorded yet</h2>
      <p class="mx-auto mt-2 max-w-md text-xs leading-relaxed text-neutral-400">
        Cartographer reads the JavaScript your target ships — bundles, chunks, sourcemaps and unpacked extensions — and
        extracts shadow endpoints, ghost fields, lazy chunks, WebSocket routes and dangerous runtime boundaries, then
        diffs them against the traffic that actually flowed. Run a pass to build the map.
      </p>
    </div>
  );
}
