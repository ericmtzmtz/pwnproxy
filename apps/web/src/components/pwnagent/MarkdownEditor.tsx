/** @jsxImportSource preact */
/**
 * The text editor of the role dialog: a plain textarea beside a live preview,
 * and the "Review changes" view that replaces both while the user checks the
 * diff before saving.
 *
 * The text is data. It is painted as a textarea value, as parsed Markdown
 * nodes (`MarkdownView`, the same reader the reports use) or as plain text
 * lines — never through `innerHTML` and never diverted with a `pre` that
 * re-parses it.
 *
 * The preview follows the keystrokes with a short delay so a long prompt is
 * not re-parsed on every character.
 */
import { useEffect, useMemo, useState } from "preact/hooks";
import { MarkdownView } from "@/components/reports/MarkdownView";
import { lineDiff, type DiffRow } from "./lineDiff";

/** How long the preview waits after the last keystroke. */
export const PREVIEW_DELAY_MS = 150;

const FIELD_CLS =
  "w-full resize-y rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 font-mono text-[13px] leading-6 text-neutral-100 outline-none focus:border-primary-500";

const FOCUS_RING =
  "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400";

/** What the editor is doing right now: reading, editing or reviewing. */
export type EditorMode = "read" | "edit" | "review";

interface MarkdownEditorProps {
  /** The text as the server holds it (the `-` side of the diff). */
  saved: string;
  /** The draft in the editor (the `+` side of the diff). */
  draft: string;
  onDraft: (next: string) => void;
  /** Human name of the thing being edited, for the labels. */
  noun: string;
  mode: EditorMode;
  onMode: (next: EditorMode) => void;
  /** A save is in flight: the box is frozen while it runs. */
  busy: boolean;
  /** The `422` message for this field, when the server sent one. */
  fieldError?: string | null;
  /** One quiet line under the read view (the dialog explains the fixed rules there). */
  readOnlyNote?: string;
  /**
   * Whether the two columns fill the height of their (flexing) parent or keep
   * a floor height and let the page scroll. The Instructions tab gives the
   * editor the dialog body's whole height (`fill`), so the textarea and the
   * preview are the same tall box and scroll inside themselves; the Skills tab
   * puts its editor mid-panel, where only a floor height makes sense.
   */
  fill?: boolean;
}

/** The 150 ms trailing value of `value`. */
function useDeferredValue(value: string, delayMs: number): string {
  const [settled, setSettled] = useState(value);
  useEffect(() => {
    const timer = setTimeout(() => setSettled(value), delayMs);
    return () => clearTimeout(timer);
  }, [value, delayMs]);
  return settled;
}

const ROW_TONE: Record<DiffRow["kind"], string> = {
  add: "bg-success-900/30 text-success-300",
  del: "bg-danger-900/30 text-danger-200",
  context: "text-neutral-300",
  skip: "text-neutral-400 italic",
};

const ROW_PREFIX: Record<DiffRow["kind"], string> = {
  add: "+",
  del: "-",
  context: " ",
  skip: "",
};

/**
 * The line diff of the two texts, painted as text. A row shows its two line
 * numbers, the `+`/`-` marker (never the colour alone) and the line itself.
 * A huge changed middle arrives as one removed block then one added block
 * with `collapsed` set, and the view says so in one line.
 */
export function DiffView({
  before,
  after,
  label,
}: {
  before: string;
  after: string;
  label: string;
}) {
  const diff = useMemo(() => lineDiff(before, after), [before, after]);

  if (diff.removed === 0 && diff.added === 0) {
    return <p class="text-sm text-neutral-400">No changes to review.</p>;
  }

  return (
    <div>
      <div class="flex flex-wrap items-baseline gap-x-3 gap-y-1 text-xs text-neutral-400">
        <span>
          <span class="font-mono text-danger-300">-{diff.removed}</span> removed
        </span>
        <span>
          <span class="font-mono text-success-300">+{diff.added}</span> added
        </span>
        {diff.collapsed ? (
          <span class="text-warning-300">Too many changed lines to pair: shown as one block each.</span>
        ) : null}
      </div>
      <pre
        role="region"
        aria-label={`${label} changes`}
        tabIndex={0}
        class={`mt-2 max-h-[50vh] overflow-y-auto overscroll-contain rounded-md border border-neutral-800 bg-neutral-950 font-mono text-[12px] leading-5 ${FOCUS_RING}`}
      >
        <code class="block">
          {diff.rows.map((row, index) => (
            <span key={index} class={`block whitespace-pre-wrap break-words px-2 ${ROW_TONE[row.kind]}`}>
              <span aria-hidden="true" class="select-none pr-2 text-neutral-400">
                {row.oldLine !== undefined ? String(row.oldLine).padStart(4, " ") : "    "}
              </span>
              <span aria-hidden="true" class="select-none pr-2 text-neutral-400">
                {row.newLine !== undefined ? String(row.newLine).padStart(4, " ") : "    "}
              </span>
              <span aria-hidden="true" class="select-none pr-1.5 font-semibold">
                {ROW_PREFIX[row.kind]}
              </span>
              {row.text}
            </span>
          ))}
        </code>
      </pre>
    </div>
  );
}

/**
 * The read view: the saved text as rendered Markdown, with a note and the
 * "Edit" button the dialog passes in its footer. No editor is mounted in this
 * mode, so nothing re-parses while the user reads.
 */
export function MarkdownRead({ markdown }: { markdown: string }) {
  if (markdown.trim() === "") {
    return <p class="text-sm text-neutral-400">Nothing written here yet.</p>;
  }
  return (
    <div class="overscroll-contain">
      <MarkdownView markdown={markdown} />
    </div>
  );
}

/**
 * The editing view: textarea on the left, live preview on the right, and the
 * review mode in place of both. The three modes are owned by the dialog (so
 * switching tabs keeps them); this component only paints them.
 */
export function MarkdownEditor({
  saved,
  draft,
  onDraft,
  noun,
  mode,
  onMode,
  busy,
  fieldError,
  readOnlyNote,
  fill = false,
}: MarkdownEditorProps) {
  const preview = useDeferredValue(draft, PREVIEW_DELAY_MS);

  if (mode === "review") {
    return (
      <div>
        <p class="mb-3 text-xs font-semibold tracking-wide text-neutral-400 uppercase">
          Reviewing changes
        </p>
        <DiffView before={saved} after={draft} label={noun} />
        {readOnlyNote !== undefined ? (
          <p class="mt-3 text-xs text-neutral-400">{readOnlyNote}</p>
        ) : null}
      </div>
    );
  }

  if (mode === "read") {
    return (
      <div>
        <MarkdownRead markdown={saved} />
        {readOnlyNote !== undefined ? (
          <p class="mt-3 text-xs text-neutral-400">{readOnlyNote}</p>
        ) : null}
      </div>
    );
  }

  // Editor and preview are the SAME box height: both columns are flex columns
  // and the textarea and the preview are `flex-1`, so the grid row height (set
  // by the taller of the two labels, or by the tall row) is shared. With
  // `fill` (Instructions) the grid takes the parent's height (`h-full` inside
  // a `flex-1 min-h-0` column) and both boxes scroll INSIDE themselves; without
  // it (Skills, mid-panel) a fixed floor keeps both usable and the body scrolls.
  return (
    <div
      class={`grid gap-4 lg:grid-cols-2 ${fill ? "h-full min-h-0" : ""}`}
    >
      <div class="flex min-h-0 min-w-0 flex-col">
        <label class="mb-2 block flex-none text-xs font-semibold tracking-wide text-neutral-400 uppercase">
          Markdown
        </label>
        <textarea
          value={draft}
          disabled={busy}
          aria-invalid={fieldError ? true : undefined}
          aria-describedby={fieldError ? "md-editor-error" : undefined}
          onInput={(e) => onDraft(e.currentTarget.value)}
          class={`${fill ? "min-h-0 flex-1" : "h-[42vh]"} resize-none overflow-y-auto overscroll-contain ${FIELD_CLS} disabled:opacity-60`}
        />
        {fieldError ? (
          <p id="md-editor-error" role="alert" class="mt-1 flex-none text-xs text-danger-300">
            {fieldError}
          </p>
        ) : null}
      </div>
      <div class="flex min-h-0 min-w-0 flex-col">
        <p class="mb-2 flex-none text-xs font-semibold tracking-wide text-neutral-400 uppercase">
          Preview
        </p>
        <div
          class={`overflow-y-auto overscroll-contain rounded-md border border-neutral-800 bg-neutral-950 px-3 py-2 ${fill ? "min-h-0 flex-1" : "h-[42vh]"}`}
        >
          {preview.trim() === "" ? (
            <p class="text-sm text-neutral-400">Nothing to preview yet.</p>
          ) : (
            <MarkdownView markdown={preview} />
          )}
        </div>
      </div>
    </div>
  );
}

export type { DiffRow };
