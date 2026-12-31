/** @jsxImportSource preact */
/**
 * One shared, small empty block for the whole Web UI (the empty case only).
 *
 * An empty block says in one sentence what is missing and, when a real next
 * step exists, offers exactly one as a link or a button. Loading and error
 * states are not part of this component — those pages render their own.
 *
 * Deliberately plain: no illustrations and no card inside a card — one dashed
 * border around one block of text. The hint is capped at a readable measure
 * (max-w-prose) so a long sentence never spans the whole page.
 */
type EmptyAction =
  | { kind: "link"; label: string; href: string }
  | { kind: "button"; label: string; onClick: () => void };

interface EmptyStateProps {
  /** One sentence: what is missing. */
  title?: string;
  /** Optional second line: what to do about it. */
  hint?: string;
  /** The one real next step, when one exists. */
  action?: EmptyAction | null;
  /** Smaller block for embedded sections (Dashboard). */
  compact?: boolean;
}

const TITLE_CLASS = "text-sm text-neutral-300";
const HINT_CLASS = "mx-auto mt-1 max-w-prose text-xs text-muted-500";
const QUIET_ACTION =
  "cursor-pointer rounded-md border border-neutral-700 px-3 py-1 text-xs font-medium text-neutral-200 transition-colors hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400";

export function EmptyState({ title, hint, action = null, compact = false }: EmptyStateProps) {
  return (
    <div
      class={`flex flex-col items-center justify-center rounded-lg border border-dashed border-neutral-800 text-center ${
        compact ? "px-4 py-6" : "px-4 py-10"
      }`}
    >
      {title && <p class={TITLE_CLASS}>{title}</p>}
      {hint && <p class={HINT_CLASS}>{hint}</p>}
      {action && (
        <div class="mt-3">
          {action.kind === "link" ? (
            <a href={action.href} class={QUIET_ACTION}>
              {action.label}
            </a>
          ) : (
            <button type="button" onClick={action.onClick} class={QUIET_ACTION}>
              {action.label}
            </button>
          )}
        </div>
      )}
    </div>
  );
}
