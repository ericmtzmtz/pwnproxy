import { useEffect, useRef } from "preact/hooks";

/**
 * Native `<dialog>` lifecycle: `showModal()` when `open` turns true and
 * `close()` when it turns false. Focus returns to the element that was
 * focused before opening, whoever closed it (button, submit or Escape).
 * `close` callbacks in the caller change `open`; this hook never writes
 * business state.
 */
export function useModalDialog(open: boolean, onClose: () => void) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const restoreRef = useRef<HTMLElement | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open) {
      if (!dialog.open) {
        restoreRef.current =
          document.activeElement instanceof HTMLElement ? document.activeElement : null;
        if (typeof dialog.showModal === "function") dialog.showModal();
        else dialog.setAttribute("open", "");
      }
      return;
    }
    if (dialog.open) dialog.close();
    const target = restoreRef.current;
    restoreRef.current = null;
    if (target && target.isConnected) target.focus();
  }, [open]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    const handleCancel = (event: Event) => {
      event.preventDefault();
      onCloseRef.current();
    };
    dialog.addEventListener("cancel", handleCancel);
    return () => dialog.removeEventListener("cancel", handleCancel);
  }, []);

  return dialogRef;
}
