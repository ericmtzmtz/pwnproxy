/** @jsxImportSource preact */
/**
 * A native `<dialog>` opened with `showModal()`: the page behind is inert,
 * focus stays inside the dialog, Escape and the backdrop close it, and focus
 * returns to the button that opened it when it closes.
 *
 * Escape inside a dialog opened from the detail panel must close only the
 * dialog: the native `cancel` event (and the keydown) bubble up through the
 * Preact tree to the `<aside>`, whose own Escape handler would close the
 * whole panel. Both handlers stop the propagation here.
 */
import { useEffect, useRef } from "preact/hooks";

interface ConfirmDialogProps {
  title: string;
  message: string;
  confirmLabel: string;
  danger?: boolean;
  busy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

export function ConfirmDialog({
  title,
  message,
  confirmLabel,
  danger = false,
  busy = false,
  onConfirm,
  onCancel,
}: ConfirmDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const returnFocusRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    const active = document.activeElement;
    returnFocusRef.current = active instanceof HTMLElement ? active : null;
    if (!dialog.open) dialog.showModal();
    return () => {
      if (dialog.open) dialog.close();
      const target = returnFocusRef.current;
      // Cancelling from a menu item: the button still exists and gets the
      // focus back; if it is gone, leave focus where the caller puts it.
      if (target && document.contains(target)) target.focus();
    };
  }, []);

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby="confirm-title"
      onCancel={(e) => {
        e.preventDefault();
        e.stopPropagation();
        if (!busy) onCancel();
      }}
      onKeyDown={(e) => {
        // The keydown that causes `cancel` also bubbles; keep it inside.
        if (e.key === "Escape") e.stopPropagation();
      }}
      onClick={(e) => {
        // A click on the backdrop itself (outside the inner panel) cancels.
        if (e.target === e.currentTarget && !busy) onCancel();
      }}
      class="m-auto w-full max-w-sm rounded-lg border border-neutral-700 bg-neutral-900 p-0 text-neutral-200 backdrop:bg-black/50"
    >
      <div class="p-4">
        <h2 id="confirm-title" class="text-sm font-semibold text-neutral-50">{title}</h2>
        <p class="mt-2 whitespace-pre-line text-xs text-neutral-400">{message}</p>
        <div class="mt-4 flex justify-end gap-2">
          <button
            type="button"
            autoFocus
            disabled={busy}
            onClick={onCancel}
            class="cursor-pointer rounded-md border border-neutral-700 px-3 py-1 text-xs font-medium text-neutral-200 hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={onConfirm}
            class={`cursor-pointer rounded-md px-3 py-1 text-xs font-medium text-on-solid focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 disabled:opacity-50 ${
              danger ? "bg-danger-solid hover:bg-danger-solid-hover" : "bg-solid hover:bg-solid-hover"
            }`}
          >
            {busy ? "…" : confirmLabel}
          </button>
        </div>
      </div>
    </dialog>
  );
}
