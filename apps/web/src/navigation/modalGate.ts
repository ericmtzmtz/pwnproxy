/**
 * The palette's "don't open on top of another modal" rule, pure and testable
 * in Node. The DOM half lives in src/components/CommandPalette.tsx
 * (`otherModalOpen`), which only snapshots the candidates this module judges.
 *
 * What blocks the palette:
 * - a native `<dialog>` opened with showModal() (ConfirmDialog, TokenGate,
 *   the Cartographer run panel, the Scope dialog, the Agents NewRunDialog):
 *   it has the `open` attribute;
 * - the sidebar session modals, which are plain `<div role="dialog"
 *   aria-modal="true">` (#modal-switch / #modal-new), NOT a `<dialog>`;
 * - any other `role="dialog"` or `aria-modal="true"` element on screen:
 *   menus, panels, drawers.
 *
 * "On screen" is the browser's own answer (`checkVisibility`), so a `hidden`
 * session modal, a display:none one and a popover that is not shown never
 * block opening. The palette's own subtree never blocks itself.
 */

export interface ModalCandidate {
  /** Native `<dialog>` with the `open` attribute (already showModal()'d). */
  openDialog: boolean;
  /** It carries role="dialog" or aria-modal="true". */
  marked: boolean;
  /** Visible to the browser (not hidden, not display:none, not a closed popover). */
  shown: boolean;
  /** This candidate IS the palette's own dialog (or lives inside it). */
  isOurs: boolean;
}

/** True when any modal other than the palette is on screen. */
export function modalBlocksPalette(candidates: Iterable<ModalCandidate>): boolean {
  for (const c of candidates) {
    if (c.isOurs) continue;
    if (c.openDialog) return true;
    if (c.marked && c.shown) return true;
  }
  return false;
}

/**
 * Snapshot the document's modal candidates and decide. `ours` is the palette's
 * own dialog (or any node inside it) — never counted. The rule itself lives in
 * `modalBlocksPalette`.
 */
export function otherModalOpen(ours: Element | null): boolean {
  const candidates: ModalCandidate[] = [];
  for (const dialog of document.querySelectorAll<HTMLDialogElement>("dialog[open]")) {
    candidates.push({ openDialog: true, marked: false, shown: true, isOurs: dialog === ours });
  }
  for (const el of document.querySelectorAll<Element>('[role="dialog"], [aria-modal="true"]')) {
    if (el.tagName === "DIALOG" && el.hasAttribute("open")) continue;
    const isOurs = el === ours || (ours !== null && ours.contains(el));
    const shown =
      typeof el.checkVisibility === "function"
        ? el.checkVisibility({ checkVisibilityCSS: true, visibilityProperty: true })
        : true;
    candidates.push({ openDialog: false, marked: true, shown, isOurs });
  }
  return modalBlocksPalette(candidates);
}
