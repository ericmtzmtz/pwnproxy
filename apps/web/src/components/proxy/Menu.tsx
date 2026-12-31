/** @jsxImportSource preact */
/**
 * The one action menu used by a flow row: the ⋯ button and the right-click
 * menu open this same list, positioned in the viewport so it never leaves
 * the window. It is a plain element (not a native popover) because it has to
 * open from a contextmenu at the pointer and from a keyboard button at once;
 * focus moves to the first item, Arrow keys move, Escape or Tab closes and
 * gives focus back to whatever opened it.
 */
import { useEffect, useRef } from "preact/hooks";

export interface MenuItem {
  id: string;
  label: string;
  /** Shown as the item's accessibility description (e.g. a pending step). */
  hint?: string;
  danger?: boolean;
  disabled?: boolean;
  onSelect: () => void;
}

interface MenuProps {
  x: number;
  y: number;
  items: MenuItem[];
  label: string;
  onClose: () => void;
}

const MENU_WIDTH = 220;

export function ActionMenu({ x, y, items, label, onClose }: MenuProps) {
  const menuRef = useRef<HTMLDivElement>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  // Remember what had focus when the menu opened, so closing by Escape or
  // Tab puts it back there (a keyboard user must not lose their place).
  const returnFocusRef = useRef<HTMLElement | null>(null);
  useEffect(() => {
    const active = document.activeElement;
    returnFocusRef.current = active instanceof HTMLElement ? active : null;
    return () => {
      const target = returnFocusRef.current;
      if (target && document.contains(target)) target.focus();
    };
  }, []);

  useEffect(() => {
    const menu = menuRef.current;
    if (!menu) return;
    const first = menu.querySelector<HTMLButtonElement>("button:not(:disabled)");
    first?.focus();
  }, []);

  // Keep the menu inside the viewport: when there is no room below, open
  // upwards; when it would stick out on the right, shift left.
  const left = Math.min(x, Math.max(8, window.innerWidth - MENU_WIDTH - 8));
  const estimatedHeight = items.length * 32 + 8;
  const top = y + estimatedHeight > window.innerHeight ? Math.max(8, y - estimatedHeight) : y;

  const onKeyDown = (event: KeyboardEvent) => {
    const menu = menuRef.current;
    if (!menu) return;
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      onCloseRef.current();
      return;
    }
    if (event.key === "Tab") {
      // Tab closes the menu too (it is a transient popup); the browser's own
      // Tab move would land somewhere arbitrary behind the overlay.
      event.preventDefault();
      onCloseRef.current();
      return;
    }
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp" && event.key !== "Home" && event.key !== "End") {
      return;
    }
    event.preventDefault();
    const buttons = [...menu.querySelectorAll<HTMLButtonElement>("button:not(:disabled)")];
    if (buttons.length === 0) return;
    const active = document.activeElement as HTMLElement | null;
    const index = active ? buttons.indexOf(active as HTMLButtonElement) : -1;
    let next = index;
    if (event.key === "ArrowDown") next = index < 0 ? 0 : (index + 1) % buttons.length;
    else if (event.key === "ArrowUp") next = index < 0 ? buttons.length - 1 : (index - 1 + buttons.length) % buttons.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = buttons.length - 1;
    buttons[next]?.focus();
  };

  return (
    <div
      class="fixed inset-0 z-50"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      onContextMenu={(e) => {
        e.preventDefault();
        onClose();
      }}
    >
      <div
        ref={menuRef}
        role="menu"
        aria-label={label}
        tabIndex={-1}
        onKeyDown={onKeyDown}
        style={{ left: `${left}px`, top: `${top}px`, width: `${MENU_WIDTH}px` }}
        class="absolute rounded-md border border-neutral-700 bg-neutral-900 py-1 shadow-lg outline-none"
      >
        {items.map((item) => (
          <button
            key={item.id}
            type="button"
            role="menuitem"
            disabled={item.disabled}
            title={item.hint}
            onClick={(e) => {
              e.stopPropagation();
              // Close first: a selected action may open its own dialog or
              // navigate, and the menu must not linger over the page.
              onClose();
              item.onSelect();
            }}
            class={`flex w-full items-center justify-between gap-2 px-3 py-1.5 text-left text-xs transition-colors focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-primary-400 ${
              item.danger
                ? "text-danger-300 hover:bg-danger-900/30"
                : "text-neutral-200 hover:bg-neutral-800"
            } disabled:cursor-not-allowed disabled:opacity-50`}
          >
            <span>{item.label}</span>
            {item.hint && <span class="text-muted-600">{item.hint}</span>}
          </button>
        ))}
      </div>
    </div>
  );
}
