/**
 * Discard controls of the node map, split in two pieces:
 *
 * - `DiscardCardTrigger`: the idle offer. On cards it sits INSIDE the title
 *   row between the name and the chevron (like the mockup) and rests
 *   `display:none` — gone from layout and from screen readers — appearing on
 *   hover, keyboard focus, selection, its own menu open, its own action
 *   running (visible, `aria-disabled`) or its own failed action. It never
 *   grows the card: the title row has a fixed height. In panels it stays a
 *   plain, tabbable button. The reason menu (published by the server — one
 *   click discards, only a reason that requires detail asks for it) is
 *   portalled to the document body at fixed coordinates and RE-MEASURED after
 *   every draw while open, so it follows its button through wheel, zoom and
 *   live refreshes. Closing returns focus to where it came from: a card menu
 *   to the tree, a panel menu to its own button. An outside click closes the
 *   same way — a card's trigger rests `display:none` while idle, so focusing
 *   it would drop the focus on BODY; a click landing on a real control keeps
 *   THAT control's focus.
 *
 * - `DiscardControls`: the recorded states — the amber proposal with
 *   Confirm/Reject and the dimmed discarded row with its Undo, each showing
 *   the hand-written reason the same way (two clamped lines on cards, full
 *   in the panel) — plus the inheriting line («Proposed/Discarded with
 *   <name>») of a card whose discard is answered by a higher card in its
 *   chain, and the control's own error line (never floating: it sits below
 *   the card's counts). The error text shows on every surface holding that
 *   key, but only the place that LAUNCHED the action carries role="alert"
 *   (one error, one announcement).
 *
 * Presentation and local menu state only: every mutation goes through the
 * `api` callbacks the map owns (one request in flight, the session guard and
 * the verbatim server errors live there). Internal keys and ids never reach
 * the screen: reasons show their published labels and the proposer their
 * published role.
 */
import { createPortal } from "preact";
import { useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import type {
  CartographerDiscardItem,
  CartographerDiscardReason,
  CartographerTreeDiscard,
} from "@/api/cartographer/types";
import { discardButtons } from "./discardState";
import { formatCount, humanize } from "../cartographerLabels";

export interface DiscardApi {
  /** Opaque node id this control discards; null = no discard allowed here. */
  targetNodeId: string | null;
  /** The tree annotation of the node/rows, or null when nothing is recorded. */
  annotation: CartographerTreeDiscard | null;
  /** The server item behind the annotation (cross-referenced by id), or
   *  undefined when the list has not caught up — then no permission buttons. */
  item: CartographerDiscardItem | undefined;
  /** Reasons published by the server (the menu is never a client copy). */
  reasons: CartographerDiscardReason[];
  /** True while ANY discard mutation is in flight: every button refuses
   *  presses but NEVER becomes `disabled` — the browser drops the focus off
   *  a disabled button mid-action (it ends on BODY), so the buttons stay
   *  enabled with `aria-disabled` and their handlers do nothing. */
  busy: boolean;
  /** True while THIS control's own mutation is in flight: reveals its
   *  trigger (visible, aria-disabled) without revealing anyone else's. */
  busyOwn: boolean;
  /** The server's message for this control's last failed action, verbatim. */
  error: string;
  /** True when THIS control's place launched the failing action: only then
   *  does its error line carry role="alert". The text shows on every surface
   *  holding the key, but one error must be announced ONCE; an action from
   *  the bar notice announces nowhere here (that bar is role="status"). */
  errorAlert: boolean;
  onDiscard: (reasonKey: string, detail: string | null) => void;
  onDecide: (decision: "confirm" | "reject") => void;
  onRevoke: () => void;
  /** The menu closed: the tree takes the keyboard focus back. */
  onMenuClosed: () => void;
  /** Re-read the published reasons (the first read may have failed): true =
   *  they arrived and the menu may open; false = the read failed and its
   *  message rides in `error` («Could not read the discard reasons: …»). */
  onReasonsNeeded: () => Promise<boolean>;
}

const miniBtn =
  "rounded border border-neutral-700 bg-neutral-800 px-1.5 py-0.5 text-[10px] font-medium leading-none text-neutral-200 transition-colors hover:border-neutral-500 hover:text-neutral-100 focus-visible:outline-2 focus-visible:outline-primary-200 disabled:cursor-not-allowed disabled:opacity-50 aria-disabled:cursor-not-allowed aria-disabled:opacity-50";
const menuItem =
  "block w-full rounded px-2 py-1 text-left text-[11px] text-neutral-200 hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-primary-200 disabled:cursor-not-allowed disabled:opacity-50 aria-disabled:cursor-not-allowed aria-disabled:opacity-50";

/* Card buttons live inside a clickable card: every action stops the
 * propagation so pressing one never toggles/reloads the card itself. It also
 * refuses while any discard mutation runs — no button is ever `disabled`
 * mid-action (the browser would drop the focus off the pressed button onto
 * BODY), so a press during a run simply does nothing. */
function act(busy: boolean, fn: () => void) {
  return (event: MouseEvent | KeyboardEvent | InputEvent) => {
    event.stopPropagation();
    if (busy) return;
    fn();
  };
}

/** Menu width in px (`w-52`): the placement math needs the real number. */
const MENU_WIDTH = 208;

/** Where the portalled menu goes, from its trigger's box right now. */
function computeMenuPos(
  el: HTMLElement,
  detailMode: boolean,
  reasonCount: number,
): { left: number; top: number } | null {
  const rect = el.getBoundingClientRect();
  let left = rect.right - MENU_WIDTH;
  if (left < 8) left = 8;
  const maxLeft = window.innerWidth - MENU_WIDTH - 8;
  if (left > maxLeft) left = Math.max(8, maxLeft);
  const estimated = detailMode ? 220 : Math.min(reasonCount, 8) * 29 + 12;
  let top = rect.bottom + 4;
  if (top + estimated > window.innerHeight - 8) {
    const above = rect.top - estimated - 4;
    top = above >= 8 ? above : Math.max(8, window.innerHeight - estimated - 8);
  }
  return { left, top };
}

/* ======================================================================== */
/* The idle trigger: the reason menu's door                                   */
/* ======================================================================== */

export function DiscardCardTrigger({
  api,
  label,
  panel = false,
  forceVisible = false,
  keyboardFocused = false,
  openSeq = 0,
}: {
  api: DiscardApi;
  /** The branch's displayed name: qualifies the accessible name. */
  label: string;
  /** Panel mode: always visible, tabbable, focus returns to this button. */
  panel?: boolean;
  /** Show the trigger even without hover (selected card). */
  forceVisible?: boolean;
  /** This card holds the tree's keyboard focus. */
  keyboardFocused?: boolean;
  /** Counter the tree bumps when Delete opens this control's menu. */
  openSeq?: number;
}) {
  const [menuOpen, setMenuOpen] = useState(false);
  const [detailMode, setDetailMode] = useState(false);
  const [detail, setDetail] = useState("");
  const [menuPos, setMenuPos] = useState<{ left: number; top: number } | null>(null);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const pendingReasonRef = useRef("");
  const seenSeqRef = useRef(openSeq);
  const focusKeyRef = useRef("");
  // The element focused when the menu opened: a panel close returns there.
  const menuOriginRef = useRef<HTMLElement | null>(null);
  const menuPosRef = useRef(menuPos);
  menuPosRef.current = menuPos;
  const { targetNodeId, annotation, reasons, busy, busyOwn, error } = api;

  const closeMenu = (moveFocus: boolean): void => {
    // Read the origin BEFORE the reset narrows it away.
    const origin = moveFocus && panel ? menuOriginRef.current : null;
    setMenuOpen(false);
    setDetailMode(false);
    setDetail("");
    setMenuPos(null);
    pendingReasonRef.current = "";
    focusKeyRef.current = "";
    menuOriginRef.current = null;
    if (!moveFocus) return;
    if (origin !== null && origin.isConnected) {
      origin.focus();
      return;
    }
    api.onMenuClosed();
  };

  /* Delete on the focused card: the tree bumps this control's counter. The
   * request waits for the published reasons instead of being swallowed when
   * they have not arrived yet (the click path re-reads them first; the map
   * re-reads them before bumping on the keyboard path). */
  useEffect(() => {
    if (openSeq <= seenSeqRef.current) return;
    if (targetNodeId === null || annotation !== null) {
      // Nothing this control can ever do with it: consume so a later state
      // change does not open the menu on a stale request.
      seenSeqRef.current = openSeq;
      return;
    }
    if (reasons.length === 0) return; // wait for the reasons to arrive
    seenSeqRef.current = openSeq;
    setDetailMode(false);
    setDetail("");
    setMenuOpen(true);
    const pos = triggerRef.current ? computeMenuPos(triggerRef.current, false, reasons.length) : null;
    setMenuPos(pos);
  }, [openSeq, targetNodeId, annotation, reasons.length]);

  /* Keep the menu glued to its trigger while it moves: re-measured after
   * EVERY draw while open (the map pans and zooms underneath, and a wheel
   * listener would measure before the move lands). State changes only when
   * the position actually changed. */
  const remeasure = (): void => {
    const el = triggerRef.current;
    if (!el) return;
    const pos = computeMenuPos(el, detailMode, reasons.length);
    if (!pos) return;
    const prev = menuPosRef.current;
    if (prev !== null && prev.left === pos.left && prev.top === pos.top) return;
    setMenuPos(pos);
  };
  useLayoutEffect(() => {
    if (!menuOpen) return;
    remeasure();
  });
  /* A plain wheel/scroll of the page or a panel never causes a draw, so the
   * layout effect alone would leave the menu floating while its trigger
   * moves under it. While the menu is open, watch those events too. */
  useEffect(() => {
    if (!menuOpen) return;
    let frame = 0;
    const schedule = (): void => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(remeasure);
    };
    document.addEventListener("scroll", schedule, true);
    window.addEventListener("wheel", schedule, true);
    window.addEventListener("resize", schedule);
    return () => {
      cancelAnimationFrame(frame);
      document.removeEventListener("scroll", schedule, true);
      window.removeEventListener("wheel", schedule, true);
      window.removeEventListener("resize", schedule);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [menuOpen]);

  /* Click outside closes the menu — but never the trigger's own press: the
   * button toggles on its click, so closing here first would reopen it.
   * When the click lands on empty space the menu unmounts and the browser
   * would drop the focus to BODY, so hand it back once the paint lands. A
   * card's trigger rests display:none while idle — focusing it would leave
   * the focus on BODY anyway — so a CARD menu hands the focus to the tree;
   * a PANEL menu returns to its own button (still in the layout). A click on
   * a real control keeps THAT control's focus. */
  useEffect(() => {
    if (!menuOpen) return;
    const onPointerDown = (event: PointerEvent): void => {
      const target = event.target as Node;
      if (menuRef.current?.contains(target)) return;
      if (triggerRef.current?.contains(target)) return;
      const focusWasInside = menuRef.current?.contains(document.activeElement);
      closeMenu(false);
      if (focusWasInside) {
        requestAnimationFrame(() => {
          if (document.activeElement !== document.body) return;
          const trigger = triggerRef.current;
          if (panel && trigger !== null) {
            trigger.focus({ preventScroll: true });
          } else {
            // A card's trigger rests display:none while idle: focusing it
            // would drop the focus back on BODY — the tree takes it instead.
            api.onMenuClosed();
          }
        });
      }
    };
    document.addEventListener("pointerdown", onPointerDown);
    return () => document.removeEventListener("pointerdown", onPointerDown);
    // closeMenu is rebuilt per render; the listener only needs menuOpen.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [menuOpen]);

  /* Focus lands inside the menu once positioned: the first item, or the
   * detail field once the "Other" step shows. Once per step — and the step
   * is only remembered once the focus ACTUALLY landed: when the targets are
   * not there yet (the reasons arrive after the menu opened) a saved key
   * would block every later attempt for good. */
  useEffect(() => {
    if (!menuOpen || menuPos === null) return;
    const key = `${menuOpen}:${detailMode}`;
    if (focusKeyRef.current === key) return;
    const target = menuRef.current?.querySelector<HTMLElement>(
      detailMode ? "[data-detail-input]" : "[role=menuitem]",
    );
    if (!target) return;
    focusKeyRef.current = key;
    target.focus();
  }, [menuOpen, detailMode, menuPos]);

  function onMenuKeyDown(event: KeyboardEvent): void {
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      closeMenu(true);
      return;
    }
    if (event.key === "Tab") {
      // In the reason step Tab closes the menu and hands the keyboard back
      // to the origin — the native movement must NOT continue afterwards
      // (it would walk past the origin and end on nothing). In the detail
      // step it walks the field and its two buttons like any form.
      if (!detailMode) {
        event.preventDefault();
        event.stopPropagation();
        closeMenu(true);
      }
      return;
    }
    if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) return;
    const items = Array.from(menuRef.current?.querySelectorAll<HTMLElement>("[role=menuitem]") ?? []);
    if (items.length === 0) return;
    event.preventDefault();
    event.stopPropagation();
    const current = items.indexOf(document.activeElement as HTMLElement);
    let next = current;
    if (event.key === "ArrowDown") next = current < 0 ? 0 : (current + 1) % items.length;
    else if (event.key === "ArrowUp") next = current < 0 ? items.length - 1 : (current - 1 + items.length) % items.length;
    else if (event.key === "Home") next = 0;
    else next = items.length - 1;
    items[next]?.focus();
  }

  function submitDetail(): void {
    const trimmed = detail.trim();
    if (trimmed === "") return;
    api.onDiscard(pendingReasonRef.current, trimmed);
    closeMenu(true);
  }

  if (targetNodeId === null || annotation !== null) return null;

  /* Resting: `hidden` (display:none) keeps the button out of the layout AND
   * out of the accessibility tree. It appears on hover / focus-within of the
   * card (CSS) or whenever state demands it (JS). The title row's fixed
   * height means showing it never grows the card. */
  const revealed = panel || forceVisible || keyboardFocused === true || menuOpen || busyOwn || error !== "";
  return (
    <>
      <button
        ref={triggerRef}
        type="button"
        class={`${miniBtn} flex-none ${revealed ? "inline-flex" : "hidden group-hover:inline-flex group-focus-within:inline-flex"}`}
        tabIndex={panel ? undefined : -1}
        aria-disabled={busy ? "true" : undefined}
        aria-haspopup="menu"
        aria-expanded={menuOpen}
        aria-label={label !== "" ? `Discard ${label}` : "Discard"}
        onClick={act(busy, () => {
          if (menuOpen) {
            closeMenu(true);
            return;
          }
          const openNow = (): void => {
            menuOriginRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
            setDetailMode(false);
            setDetail("");
            setMenuOpen(true);
            const pos = triggerRef.current ? computeMenuPos(triggerRef.current, false, reasons.length) : null;
            setMenuPos(pos);
          };
          if (reasons.length === 0) {
            // No published reasons yet (the first read may have failed):
            // re-read before opening — the button never dies for want of
            // reasons. A failed re-read leaves its message on this control.
            void (async () => {
              if (!(await api.onReasonsNeeded())) return;
              openNow();
            })();
            return;
          }
          openNow();
        })}
      >
        Discard
      </button>
      {menuOpen &&
        reasons.length > 0 &&
        menuPos !== null &&
        createPortal(
          <div
            ref={menuRef}
            role={detailMode ? "group" : "menu"}
            aria-label={detailMode ? "Details required for this reason" : "Discard reason"}
            onKeyDown={onMenuKeyDown}
            onClick={(event) => event.stopPropagation()}
            style={{ position: "fixed", left: `${menuPos.left}px`, top: `${menuPos.top}px`, zIndex: 80 }}
            class="w-52 rounded-md border border-neutral-700 bg-neutral-900 p-1 shadow-lg"
          >
            {detailMode ? (
              <div>
                {/* A text field is not a menu item: the detail step is a
                    labelled group, its buttons plain. */}
                <label class="block px-1.5 pb-1">
                  <span class="text-[11px] font-semibold text-neutral-200">Additional detail (required)</span>
                  <textarea
                    data-detail-input
                    value={detail}
                    rows={3}
                    maxLength={500}
                    onInput={(event) => setDetail((event.target as HTMLTextAreaElement).value)}
                    onKeyDown={(event) => {
                      // Esc closes from ANYWHERE in the menu, textarea
                      // included; every other keystroke stays out of the tree.
                      if (event.key === "Escape") {
                        event.preventDefault();
                        event.stopPropagation();
                        closeMenu(true);
                        return;
                      }
                      event.stopPropagation();
                    }}
                    class="mt-1 w-full rounded border border-neutral-700 bg-neutral-950 px-1.5 py-1 text-[11px] text-neutral-100 focus-visible:outline-2 focus-visible:outline-primary-200"
                  />
                </label>
                <p class="mt-1 flex justify-end gap-1">
                  <button
                    type="button"
                    class={menuItem}
                    aria-disabled={busy ? "true" : undefined}
                    onClick={act(busy, () => {
                      setDetailMode(false);
                      pendingReasonRef.current = "";
                    })}
                  >
                    Back
                  </button>
                  <button
                    type="button"
                    class={`${menuItem} font-semibold text-warning-200`}
                    disabled={detail.trim() === ""}
                    aria-disabled={busy ? "true" : undefined}
                    onClick={act(busy, submitDetail)}
                  >
                    Discard
                  </button>
                </p>
              </div>
            ) : (
              reasons.map((reason) => (
                <button
                  key={reason.key}
                  type="button"
                  role="menuitem"
                  class={menuItem}
                  aria-disabled={busy ? "true" : undefined}
                  onClick={act(busy, () => {
                    if (reason.requires_detail) {
                      pendingReasonRef.current = reason.key;
                      setDetailMode(true);
                      return;
                    }
                    api.onDiscard(reason.key, null);
                    closeMenu(true);
                  })}
                >
                  {reason.label}
                </button>
              ))
            )}
          </div>,
          document.body,
        )}
    </>
  );
}

/* ======================================================================== */
/* The recorded states: proposal block, discarded row, inheriting line, error */
/* ======================================================================== */

/** The hand-written detail of a recorded discard, wherever the item paints:
 *  two clamped lines with the full text in `title` on cards, whole (wrapped)
 *  in panels. ONE component for the proposal AND the active block so both
 *  cases show it identically — never copy the block. */
function DetailLine({ detail, compact }: { detail: string; compact: boolean }) {
  return (
    <p
      class={`mt-0.5 break-words text-[11px] text-neutral-200 ${compact ? "line-clamp-2" : "whitespace-pre-wrap"}`}
      title={detail}
    >
      {detail}
    </p>
  );
}

export function DiscardControls({
  api,
  compact = false,
  label = "",
  inheritFrom = null,
  statusId,
}: {
  api: DiscardApi;
  /** Card variant: tighter spacing, the hand-written reason caps at two
   *  lines, buttons leave the tab order (the tree is one Tab stop). */
  compact?: boolean;
  /** The branch's displayed name: qualifies the buttons' accessible names. */
  label?: string;
  /** Name of the card that answers for this discard (set when this card
   *  inherits): paints the one-line «Proposed/Discarded with <name>» and
   *  never the buttons. Null/absent: this card answers (or nothing recorded). */
  inheritFrom?: string | null;
  /** Id for the status line, so the treeitem's aria-labelledby can name it
   *  without naming the buttons. */
  statusId?: string;
}) {
  const { annotation, item, busy, error, errorAlert } = api;
  const buttons = discardButtons(item);
  const tabIndex = compact ? -1 : undefined;
  const confirmLabel = label !== "" ? `Confirm discard of ${label}` : "Confirm";
  const rejectLabel = label !== "" ? `Reject discard of ${label}` : "Reject";
  const undoLabel = label !== "" ? `Undo discard of ${label}` : "Undo";

  /* ---------- an inherited discard: one line, no buttons ---------- */

  if (annotation !== null && inheritFrom !== null && inheritFrom !== "") {
    if (annotation.status === "proposed") {
      return (
        <p id={statusId} class="mt-1 text-[11px] font-medium text-warning-300">
          Proposed with {inheritFrom}
        </p>
      );
    }
    if (annotation.status === "active") {
      return (
        <p id={statusId} class="mt-1 text-[11px] text-neutral-300">
          Discarded with {inheritFrom}
        </p>
      );
    }
    // Closed rows (rejected/revoked) never live again: nothing paints.
    return error ? (
      <p role={errorAlert ? "alert" : undefined} class="mt-1 text-[11px] leading-snug text-red-300">
        {error}
      </p>
    ) : null;
  }

  /* ---------- an already-recorded discard ---------- */

  if (annotation !== null) {
    const label2 = item?.reason_label || humanize(annotation.reason);
    if (annotation.status === "proposed") {
      return (
        <div class={compact ? "mt-1" : "mt-3"} data-discard-controls>
          <p id={statusId} class="text-[11px] font-medium text-warning-300">
            Proposed discard · {label2}
          </p>
          {item && (
            <p class="mt-0.5 text-[11px] text-neutral-300">Proposed by {humanize(item.created_by)}</p>
          )}
          {item?.detail ? <DetailLine detail={item.detail} compact={compact} /> : null}
          {(buttons.confirm || buttons.reject) && (
            <p class="mt-1 flex gap-1">
              {buttons.confirm && (
                <button
                  type="button"
                  class={`${miniBtn} border-success-700 text-success-300`}
                  tabIndex={tabIndex}
                  aria-disabled={busy ? "true" : undefined}
                  aria-label={confirmLabel}
                  onClick={act(busy, () => api.onDecide("confirm"))}
                >
                  Confirm
                </button>
              )}
              {buttons.reject && (
                <button
                  type="button"
                  class={miniBtn}
                  tabIndex={tabIndex}
                  aria-disabled={busy ? "true" : undefined}
                  aria-label={rejectLabel}
                  onClick={act(busy, () => api.onDecide("reject"))}
                >
                  Reject
                </button>
              )}
            </p>
          )}
          {error && (
            <p role={errorAlert ? "alert" : undefined} class="mt-1 text-[11px] leading-snug text-red-300">
              {error}
            </p>
          )}
        </div>
      );
    }
    if (annotation.status === "active") {
      const shared = item && item.shared_count > 0 ? ` · ${formatCount(item.shared_count)} still visible elsewhere` : "";
      return (
        <div class={compact ? "mt-1" : "mt-3"} data-discard-controls>
          <p id={statusId} class="text-[11px] text-neutral-300">
            Discarded · {label2}
            {shared}
          </p>
          {item?.detail ? <DetailLine detail={item.detail} compact={compact} /> : null}
          {buttons.revoke && (
            <p class="mt-1">
              <button
                type="button"
                class={miniBtn}
                tabIndex={tabIndex}
                aria-disabled={busy ? "true" : undefined}
                aria-label={undoLabel}
                onClick={act(busy, () => api.onRevoke())}
              >
                Undo
              </button>
            </p>
          )}
          {error && (
            <p role={errorAlert ? "alert" : undefined} class="mt-1 text-[11px] leading-snug text-red-300">
              {error}
            </p>
          )}
        </div>
      );
    }
    // Closed rows (rejected/revoked) never live again: nothing paints.
    return error ? (
      <p role={errorAlert ? "alert" : undefined} class="mt-1 text-[11px] text-red-300">
        {error}
      </p>
    ) : null;
  }

  /* ---------- no record yet: only an error ever paints here ---------- */

  if (error === "") return null;
  return (
    <p role={errorAlert ? "alert" : undefined} class="mt-1 text-[11px] leading-snug text-red-300">
      {error}
    </p>
  );
}