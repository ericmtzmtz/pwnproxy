/** @jsxImportSource preact */
import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { useModalDialog } from "@/components/agents/useModalDialog";
import { diffAgentVersion, restoreAgentVersion } from "@/api/agents/calls";
import type {
  AgentDetail,
  AgentRestoreResponse,
  AgentVersionDiff,
  AgentVersionItem,
} from "@/api/agents/types";
import {
  DIFF_SCROLL_LINES,
  IDENTICAL_TEXT,
  RESTORE_NEEDS_FULL_TEXT,
  RESTORE_NOTES,
  Ticket,
  VERSION_PAGE_SIZE,
  acceptDiffAnswer,
  acceptRestoreAnswer,
  canRestore,
  canWriteRestore,
  diffIsHuge,
  diffLines,
  fieldHasLineDiff,
  fieldLabel,
  fieldValueText,
  isCurrentVersion,
  restoreButtonText,
  restoreFailure,
  restorePlanView,
  unsavedSummary,
  versionRows,
  type DiffLine,
  type RestoreFailure,
} from "./roleVersionsModel";

/**
 * "Version history" of one role (contract `role-versions-api.md` v2):
 * the list of versions (newest first, current marked, last 10 + «Show all»),
 * «Compare» (a wide dialog with the diff vs. the role as stored now), and
 * «Restore this version» (a confirmation in the same dialog, sent with the
 * `state` the compare returned).
 *
 * The diff goes `from` → `current`; the restore goes the other way: what the
 * dialog presents as «what will happen» is inverted by `restorePlanView`.
 * Every line of a diff is painted as JSX text (never HTML), so markup inside
 * a prompt or a skill stays literal.
 *
 * Late answers are dropped with a `Ticket` plus the role/version the dialog
 * asks for, and a double click restores only once (the busy lock and the
 * ticket share the gate).
 */

const DIALOG_CLS =
  "m-auto max-h-[85vh] w-[92vw] max-w-4xl overflow-hidden rounded-xl border border-neutral-800 bg-neutral-900 p-0 text-neutral-100 backdrop:bg-neutral-950/70";

const BTN_SECONDARY =
  "rounded-md border border-neutral-700 px-2.5 py-1 text-xs font-medium text-neutral-200 hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 disabled:opacity-50";

const BTN_LINK =
  "rounded text-xs font-medium text-primary-300 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400";

const BTN_PRIMARY =
  "rounded-md bg-solid px-3 py-1.5 text-xs font-medium text-white hover:bg-solid-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 disabled:opacity-50";

const CHIP =
  "rounded-full border border-neutral-700 bg-neutral-800 px-1.5 py-0.5 text-[10px] text-neutral-300";

interface RoleVersionsProps {
  roleKey: string;
  currentVersion: number | null;
  versions: AgentVersionItem[];
  /** The role as stored now (the compare is always against `current`). */
  detail: AgentDetail | null;
  /**
   * The panel's own unsaved edits (role form, a skill draft, the grants
   * draft): a restore would discard them, so the confirmation asks twice.
   */
  unsaved: { roleForm: boolean; skills: boolean; tools: boolean };
  /** `full` token may restore; an `agent` token only reads. */
  scope: "full" | "agent" | null;
  /** Called with the fresh role after a restore (reloads role, skills, grants). */
  onRestored: (fresh: AgentRestoreResponse) => Promise<void> | void;
  /** Reports whether a compare or restore call is in flight (blocks other saves). */
  onBusyChange?: (busy: boolean) => void;
}

type DialogMode =
  | { kind: "closed" }
  | { kind: "diff"; version: number }
  | { kind: "restore"; version: number };

/** Neutral text when a field or a skill has no text lines to compare. */
const NO_TEXT = "No text to compare.";

const FOCUS_RING =
  "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400";

/** One line of a text diff; ALWAYS text, never HTML. */
function DiffLines({
  unified,
  label,
}: {
  unified: string | null | undefined;
  label: string;
}) {
  const lines: DiffLine[] = diffLines(unified);
  const huge = diffIsHuge(unified);
  if (lines.length === 0) {
    return <p class="text-xs text-neutral-400">{NO_TEXT}</p>;
  }
  return <DiffLineList lines={lines} huge={huge} label={label} />;
}

/** Paint a list of diff lines; a huge one gets its own scroll box. */
function DiffLineList({
  lines,
  huge,
  label,
}: {
  lines: DiffLine[];
  huge: boolean;
  label: string;
}) {
  if (lines.length === 0) {
    return <p class="text-xs text-neutral-400">{NO_TEXT}</p>;
  }
  // Long lines wrap instead of scrolling sideways; the box only scrolls
  // vertically, and only when it is huge.
  const box = huge ? "max-h-[45vh] overflow-y-auto overscroll-contain" : "";
  return (
    <pre
      role="region"
      aria-label={`${label} diff`}
      tabIndex={0}
      class={`mt-1 rounded-md border border-neutral-800 bg-neutral-950 font-mono text-[11px] leading-5 ${FOCUS_RING} ${box}`}
      data-diff-huge={huge ? "true" : undefined}
    >
      <code class="block">
        {lines.map((line, index) => {
          const tone =
            line.kind === "add"
              ? "bg-success-900/30 text-success-300"
              : line.kind === "del"
                ? "bg-danger-900/30 text-danger-200"
                : line.kind === "meta"
                  ? "text-neutral-400"
                  : "text-neutral-300";
          const prefix =
            line.kind === "add" ? "+" : line.kind === "del" ? "-" : line.kind === "context" ? " " : "";
          return (
            <span key={index} class={`block px-2 whitespace-pre-wrap break-words ${tone}`}>
              <span aria-hidden="true" class="select-none opacity-70">
                {prefix}
              </span>
              {line.text}
            </span>
          );
        })}
      </code>
    </pre>
  );
}

/** Before/after pair of one changed value (a field shown without a line diff). */
function ValueChange({
  label,
  before,
  after,
  note,
}: {
  label: string;
  before: string;
  after: string;
  note?: string;
}) {
  return (
    <div class="rounded-md border border-neutral-800 px-3 py-2">
      <p class="text-xs font-medium text-neutral-200">
        {label}
        {note ? <span class="ml-2 font-normal text-neutral-400">{note}</span> : null}
      </p>
      <div class="mt-1 grid gap-1 text-xs sm:grid-cols-2">
        <p class="break-words whitespace-pre-wrap text-danger-200">
          <span class="mr-1 text-neutral-400">now:</span>
          {before}
        </p>
        <p class="break-words whitespace-pre-wrap text-success-300">
          <span class="mr-1 text-neutral-400">restored:</span>
          {after}
        </p>
      </div>
    </div>
  );
}

export function RoleVersions({
  roleKey,
  currentVersion,
  versions,
  detail,
  unsaved,
  scope,
  onRestored,
  onBusyChange,
}: RoleVersionsProps) {
  const [showAll, setShowAll] = useState(false);
  const [dialog, setDialog] = useState<DialogMode>({ kind: "closed" });
  const [diff, setDiff] = useState<AgentVersionDiff | null>(null);
  const [loading, setLoading] = useState(false);
  const [diffError, setDiffError] = useState<string | null>(null);
  const [restoring, setRestoring] = useState(false);
  const [restoreError, setRestoreError] = useState<RestoreFailure | null>(null);
  const [confirmUnsaved, setConfirmUnsaved] = useState(false);
  const ticketRef = useRef(new Ticket());
  const askedRef = useRef<{ roleKey: string; fromVersion: number } | null>(null);
  const restoringLockRef = useRef(false);

  // A different role resets the section: page back to 10, close the dialog.
  useEffect(() => {
    setShowAll(false);
    setDialog({ kind: "closed" });
    setDiff(null);
    setDiffError(null);
    setRestoreError(null);
    setConfirmUnsaved(false);
    ticketRef.current.invalidate();
    askedRef.current = null;
  }, [roleKey]);

  const { rows, total, hidden } = useMemo(
    () => versionRows(versions, showAll),
    [versions, showAll],
  );

  const open = dialog.kind !== "closed";
  const closeDialog = useCallback((): void => {
    if (restoring) return;
    setDialog({ kind: "closed" });
    ticketRef.current.invalidate();
    askedRef.current = null;
  }, [restoring]);
  const dialogRef = useModalDialog(open, closeDialog);

  const loadDiff = useCallback(
    async (version: number): Promise<void> => {
      const ticket = ticketRef.current.take();
      askedRef.current = { roleKey, fromVersion: version };
      setLoading(true);
      setDiffError(null);
      setRestoreError(null);
      setConfirmUnsaved(false);
      setDiff(null);
      try {
        const answer = await diffAgentVersion(roleKey, version, "current");
        if (
          !acceptDiffAnswer(answer, { roleKey, fromVersion: version }, ticket, ticketRef.current.latest())
        ) {
          return;
        }
        if (askedRef.current?.fromVersion !== version) return;
        setDiff(answer);
      } catch (err) {
        if (!ticketRef.current.isCurrent(ticket)) return;
        setDiffError(err instanceof Error && err.message ? err.message : "Failed to compare the version.");
      } finally {
        if (ticketRef.current.isCurrent(ticket)) setLoading(false);
      }
    },
    [roleKey],
  );

  const onCompare = (version: number): void => {
    setDialog({ kind: "diff", version });
    void loadDiff(version);
  };

  const diffIsFor = (version: number): boolean =>
    diff !== null && diff.key === roleKey && diff.from === version;

  const onAskRestore = (version: number): void => {
    setConfirmUnsaved(false);
    setRestoreError(null);
    setDialog({ kind: "restore", version });
    // A restore needs the `state` the compare returns: fetch the diff when it
    // is not already loaded for this role and version.
    if (!diffIsFor(version)) {
      // A restore answered before this fetch landed must not block the busy
      // flag: the previous restore call is over.
      restoringLockRef.current = false;
      setRestoring(false);
      onBusyChange?.(false);
      void loadDiff(version);
    }
  };

  const onBackToDiff = (version: number): void => {
    setConfirmUnsaved(false);
    setRestoreError(null);
    setDialog({ kind: "diff", version });
    void loadDiff(version);
  };

  const onConfirmRestore = async (): Promise<void> => {
    if (dialog.kind !== "restore" || detail === null || diff === null) return;
    if (!diffIsFor(dialog.version)) return;
    if (restoringLockRef.current) return; // a double click restores only once
    if (unsavedSummary(unsaved.roleForm, unsaved.skills, unsaved.tools).dirty && !confirmUnsaved) {
      setConfirmUnsaved(true);
      return;
    }
    restoringLockRef.current = true;
    setRestoring(true);
    setRestoreError(null);
    onBusyChange?.(true);
    const version = dialog.version;
    const ticket = ticketRef.current.take();
    try {
      // `expected_state` is the `state` the compare returned, sent verbatim.
      const answer = await restoreAgentVersion(roleKey, version, diff.state);
      if (!acceptRestoreAnswer(answer, roleKey, ticket, ticketRef.current.latest())) return;
      await onRestored(answer);
      setDialog({ kind: "closed" });
      askedRef.current = null;
      setDiff(null);
    } catch (err) {
      if (!ticketRef.current.isCurrent(ticket)) return;
      setRestoreError(restoreFailure(err));
    } finally {
      // The lock and the busy state always clear: a stale ticket drops the
      // answer but never leaves the dialog stuck on «Restoring…».
      restoringLockRef.current = false;
      setRestoring(false);
      onBusyChange?.(false);
    }
  };

  const plan = diff === null ? null : restorePlanView(diff);
  const unsavedView = unsavedSummary(unsaved.roleForm, unsaved.skills, unsaved.tools);
  const canWrite = canWriteRestore(scope);
  const dialogVersion = dialog.kind === "closed" ? null : dialog.version;
  const loadedForDialog = dialogVersion !== null && diffIsFor(dialogVersion);

  return (
    <section class="border-t border-neutral-800 pt-3" aria-label="Version history">
      <h3 class="text-sm font-medium text-neutral-50">Version history</h3>
      {versions.length === 0 ? (
        <p class="mt-2 text-sm text-neutral-400">No versions recorded for this role.</p>
      ) : (
        <>
          <ul class="mt-2 space-y-1.5" data-version-list>
            {rows.map((row) => {
              const current = isCurrentVersion(row.version, currentVersion);
              return (
                <li
                  key={row.version}
                  data-version={row.version}
                  class={`rounded-md border px-3 py-2 ${
                    current ? "border-primary-800 bg-primary-900/20" : "border-neutral-800"
                  }`}
                >
                  <div class="flex flex-wrap items-center gap-2">
                    <span class="font-mono text-xs font-semibold text-neutral-100">
                      v{row.version}
                    </span>
                    {current && (
                      <span class="rounded-full border border-primary-700 bg-primary-900/40 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-primary-300">
                        Current
                      </span>
                    )}
                    <span class="min-w-0 flex-1 truncate text-[11px] text-neutral-400">
                      {row.when} · {row.who}
                    </span>
                    <button
                      type="button"
                      class={BTN_SECONDARY}
                      onClick={() => onCompare(row.version)}
                      data-compare={row.version}
                    >
                      Compare
                    </button>
                  </div>
                </li>
              );
            })}
          </ul>
          {hidden > 0 && (
            <button
              type="button"
              class={`mt-2 ${BTN_LINK}`}
              onClick={() => setShowAll(true)}
              data-show-all
            >
              Show all ({total})
            </button>
          )}
          {showAll && total > VERSION_PAGE_SIZE && (
            <button type="button" class={`mt-2 ${BTN_LINK}`} onClick={() => setShowAll(false)}>
              Show the latest {VERSION_PAGE_SIZE}
            </button>
          )}
        </>
      )}

      <dialog
        ref={dialogRef}
        aria-labelledby="role-versions-dialog-title"
        class={DIALOG_CLS}
        data-role-versions-dialog
        onClick={(e) => {
          if (e.target === e.currentTarget && !restoring) closeDialog();
        }}
      >
        <div class="flex max-h-[85vh] flex-col">
          <div class="flex items-center gap-3 border-b border-neutral-800 px-5 py-4">
            <h2
              id="role-versions-dialog-title"
              class="min-w-0 flex-1 truncate text-sm font-semibold text-neutral-50"
            >
              {dialogVersion === null
                ? "Version"
                : dialog.kind === "restore"
                  ? `Restore version ${dialogVersion}`
                  : `Compare version ${dialogVersion} with current`}
            </h2>
            <button
              type="button"
              aria-label="Close"
              onClick={closeDialog}
              disabled={restoring}
              class="flex-none rounded-md border border-transparent px-2 py-1 text-lg leading-none text-neutral-300 hover:bg-neutral-800 hover:text-neutral-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 disabled:opacity-50"
            >
              ✕
            </button>
          </div>

          <div class="min-h-0 flex-1 space-y-3 overflow-y-auto overscroll-contain px-5 py-4">
            {loading && (
              <p class="text-sm text-neutral-400" role="status" aria-busy="true">
                Comparing…
              </p>
            )}
            {diffError !== null && !loading && (
              <p
                role="alert"
                class="rounded-md border border-danger-800 bg-danger-900/20 px-3 py-2 text-xs text-danger-300"
              >
                {diffError}
              </p>
            )}

            {diff !== null && !loading && dialog.kind === "diff" && loadedForDialog && (
              <DiffView diff={diff} />
            )}

            {diff !== null && !loading && dialog.kind === "restore" && loadedForDialog && plan !== null && (
              <>
                <div class="rounded-md border border-neutral-800 bg-neutral-950 px-3 py-2">
                  <p class="text-xs text-neutral-300">
                    Restoring{" "}
                    <span class="font-semibold text-neutral-100">version {dialogVersion}</span> onto
                    the role as it is now (version {diff.current_version}).
                  </p>
                  <ul class="mt-2 space-y-1 text-[11px] text-neutral-400">
                    {RESTORE_NOTES.map((note) => (
                      <li key={note} class="flex gap-1.5">
                        <span aria-hidden="true">•</span>
                        <span>{note}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                {!plan.anything && (
                  <p class="text-xs text-neutral-300">
                    {IDENTICAL_TEXT}: restoring this version would change nothing.
                  </p>
                )}

                {plan.widened.length > 0 && (
                  <div
                    role="alert"
                    data-restore-warning
                    class="rounded-md border border-warning-800/60 bg-warning-900/20 px-3 py-2"
                  >
                    <p class="text-xs font-semibold text-warning-300">
                      Restoring this version gives MORE permission
                    </p>
                    <ul class="mt-1 space-y-0.5 text-xs text-warning-300">
                      {plan.widened.map((c) => (
                        <li key={c.tool} class="font-mono">
                          {c.tool}: {c.before} → {c.after}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {plan.fields.length > 0 && (
                  <div class="space-y-2">
                    <p class="text-xs font-medium text-neutral-200">Fields</p>
                    {plan.fields.map((f) =>
                      f.lineDiff !== null ? (
                        <div key={f.field} class="rounded-md border border-neutral-800 px-3 py-2">
                          <p class="text-xs font-medium text-neutral-200">
                            {f.label}
                            <span class="ml-2 font-normal text-neutral-400">
                              current → version {dialogVersion}
                            </span>
                          </p>
                          <DiffLineList
                            lines={f.lineDiff}
                            huge={f.lineDiff.length > DIFF_SCROLL_LINES}
                            label={f.label}
                          />
                        </div>
                      ) : (
                        <ValueChange key={f.field} label={f.label} before={f.before} after={f.after} />
                      ),
                    )}
                  </div>
                )}

                {plan.skills.length > 0 && (
                  <div class="space-y-2">
                    <p class="text-xs font-medium text-neutral-200">Skills</p>
                    <ul class="space-y-1.5 text-xs text-neutral-300">
                      {plan.skills.map((s) => (
                        <li key={s.name} class="rounded-md border border-neutral-800 px-3 py-2">
                          <p class="flex flex-wrap items-center gap-2">
                            <span class="font-mono text-neutral-100">{s.name}</span>
                            <span class="text-neutral-400">{s.word}</span>
                          </p>
                          {s.lineDiff !== null && (
                            <DiffLineList
                              lines={s.lineDiff}
                              huge={s.lineDiff.length > DIFF_SCROLL_LINES}
                              label={`Skill ${s.name}`}
                            />
                          )}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {plan.tools.length > 0 && (
                  <div class="space-y-1.5">
                    <p class="text-xs font-medium text-neutral-200">Tool permissions</p>
                    <ul class="space-y-1 text-xs text-neutral-300">
                      {plan.tools.map((c) => (
                        <li
                          key={c.tool}
                          class={`flex flex-wrap items-center gap-2 ${
                            c.note === "skipped" ? "text-neutral-400" : ""
                          }`}
                        >
                          <span class="font-mono text-neutral-100">{c.tool}</span>
                          <span>
                            {c.before} → {c.after}
                          </span>
                          {c.note === "skipped" && (
                            <span class={CHIP}>
                              {c.available ? "not restorable" : "no longer in the registry"} — will not
                              be restored
                            </span>
                          )}
                          {c.note === "widens" && (
                            <span class="rounded-full border border-warning-800/60 bg-warning-900/20 px-1.5 py-0.5 text-[10px] font-semibold text-warning-300">
                              more permission
                            </span>
                          )}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {unsavedView.dirty && (
                  <div
                    role="alert"
                    data-unsaved-warning
                    class="rounded-md border border-warning-800/60 bg-warning-900/20 px-3 py-2 text-xs text-warning-300"
                  >
                    {unsavedView.message}
                  </div>
                )}

                {restoreError !== null && (
                  <div
                    role="alert"
                    data-restore-error
                    class="rounded-md border border-danger-800 bg-danger-900/20 px-3 py-2 text-xs text-danger-300"
                  >
                    <p class="break-words">{restoreError.message}</p>
                    {restoreError.offersRecompare && (
                      <button
                        type="button"
                        class={`mt-2 ${BTN_SECONDARY}`}
                        onClick={() => onBackToDiff(dialogVersion ?? 0)}
                      >
                        Compare again
                      </button>
                    )}
                    {restoreError.needsFullScope && (
                      <p class="mt-1 text-warning-300">{RESTORE_NEEDS_FULL_TEXT}</p>
                    )}
                  </div>
                )}

                {!canWrite && <p class="text-xs text-warning-300">{RESTORE_NEEDS_FULL_TEXT}</p>}
              </>
            )}
          </div>

          {dialog.kind !== "closed" && (
            <div class="flex flex-wrap items-center justify-end gap-2 border-t border-neutral-800 px-5 py-3">
              {dialog.kind === "diff" && diff !== null && !loading && loadedForDialog && canRestore(diff) && (
                <>
                  {!canWrite && (
                    <p class="mr-auto max-w-md text-[11px] text-warning-300" data-restore-needs-full>
                      {RESTORE_NEEDS_FULL_TEXT}
                    </p>
                  )}
                  <button
                    type="button"
                    class={BTN_PRIMARY}
                    disabled={!canWrite}
                    onClick={() => onAskRestore(dialog.version)}
                  >
                    {restoreButtonText(dialog.version)}
                  </button>
                </>
              )}
              {dialog.kind === "diff" &&
                diff !== null &&
                !loading &&
                loadedForDialog &&
                diff.restorable === false && (
                  <p class="mr-auto text-[11px] text-neutral-400">
                    Restoring this version would change nothing on the role.
                  </p>
                )}
              {dialog.kind === "restore" && (
                <>
                  <button type="button" class={BTN_SECONDARY} disabled={restoring} onClick={closeDialog}>
                    Cancel
                  </button>
                  <button
                    type="button"
                    class={BTN_PRIMARY}
                    disabled={
                      !canWrite || restoring || diff === null || plan === null || !plan.anything
                    }
                    onClick={() => void onConfirmRestore()}
                    data-confirm-restore
                  >
                    {restoring
                      ? "Restoring…"
                      : confirmUnsaved && unsavedView.dirty
                        ? "Restore and discard unsaved changes"
                        : restoreButtonText(dialog.version)}
                  </button>
                </>
              )}
              {dialog.kind === "diff" && (
                <button type="button" class={BTN_SECONDARY} disabled={restoring} onClick={closeDialog}>
                  Close
                </button>
              )}
            </div>
          )}
        </div>
      </dialog>
    </section>
  );
}

/** The body of the «Compare» dialog: every change, from `from` to `current`. */
function DiffView({ diff }: { diff: AgentVersionDiff }) {
  if (diff.identical) {
    return (
      <p class="text-sm text-neutral-300" data-diff-identical>
        {IDENTICAL_TEXT}
      </p>
    );
  }
  return (
    <div class="space-y-3" data-diff-body>
      <p class="text-[11px] text-neutral-400">
        Version {diff.from} compared with the role as stored now (version {diff.current_version}).
      </p>

      {diff.fields.map((entry) => (
        <div key={entry.field} class="rounded-md border border-neutral-800 px-3 py-2">
          <p class="text-xs font-medium text-neutral-200">
            {fieldLabel(entry.field)}
            {!entry.restorable && (
              <span class="ml-2 text-[11px] font-normal text-neutral-400">
                {entry.field === "enabled" ? "not changed by a restore" : "not restored"}
              </span>
            )}
          </p>
          {fieldHasLineDiff(entry) ? (
            <DiffLines unified={entry.unified_diff} label={fieldLabel(entry.field)} />
          ) : (
            <div class="mt-1 grid gap-1 text-xs sm:grid-cols-2">
              <p class="break-words whitespace-pre-wrap text-danger-200">
                <span class="mr-1 text-neutral-400">v{diff.from}:</span>
                {fieldValueText(entry.field, entry.from)}
              </p>
              <p class="break-words whitespace-pre-wrap text-success-300">
                <span class="mr-1 text-neutral-400">current:</span>
                {fieldValueText(entry.field, entry.to)}
              </p>
            </div>
          )}
        </div>
      ))}

      {diff.skills.length > 0 && (
        <div class="space-y-2">
          <p class="text-xs font-medium text-neutral-200">Skills</p>
          {diff.skills.map((s) => (
            <div key={s.name} class="rounded-md border border-neutral-800 px-3 py-2">
              <p class="flex flex-wrap items-center gap-2 text-xs">
                <span class="font-mono text-neutral-100">{s.name}</span>
                <span class={CHIP}>v{diff.from} → current: {s.change}</span>
                {!s.restorable && <span class="text-[11px] text-neutral-400">not restored</span>}
              </p>
              {typeof s.unified_diff === "string" && s.unified_diff !== "" && (
                <DiffLines unified={s.unified_diff} label={`Skill ${s.name}`} />
              )}
            </div>
          ))}
        </div>
      )}

      {diff.tools.length > 0 && (
        <div class="space-y-1.5">
          <p class="text-xs font-medium text-neutral-200">Tool permissions</p>
          <ul class="space-y-1 text-xs text-neutral-300">
            {diff.tools.map((t) => (
              <li key={t.tool} class="flex flex-wrap items-center gap-2">
                <span class="font-mono text-neutral-100">{t.tool}</span>
                <span>
                  v{diff.from}: {t.from} → current: {t.to}
                </span>
                {!t.available && <span class={CHIP}>no longer in the registry — will not be restored</span>}
                {t.available && !t.restorable && <span class={CHIP}>not restorable — will not be restored</span>}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
