/** @jsxImportSource preact */

export interface StatusRegionsProps {
  notice: string | null;
  error: string | null;
}

/**
 * Two aria-live regions that stay mounted for the whole life of the
 * page: empty announcements are `sr-only` instead of unmounted, so the
 * first notice or error is still announced by screen readers.
 */
export function StatusRegions({ notice, error }: StatusRegionsProps) {
  return (
    <div class="flex-none">
      <p
        role="status"
        aria-live="polite"
        class={
          notice
            ? "border-b border-neutral-800 bg-neutral-900 px-3 py-1.5 text-xs text-neutral-300"
            : "sr-only"
        }
      >
        {notice ?? ""}
      </p>
      <p
        role="alert"
        class={
          error
            ? "border-b border-danger-800 bg-danger-900/20 px-3 py-1.5 text-xs text-danger-300"
            : "sr-only"
        }
      >
        {error ?? ""}
      </p>
    </div>
  );
}
