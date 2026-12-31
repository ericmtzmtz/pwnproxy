/**
 * Copy text to the clipboard and toast the outcome. Shared by the rows and the
 * detail panel so both report failures the same way (a missing clipboard in
 * a non-secure context is an error the person must see, not a silent no-op).
 */
import { useCallback } from "preact/hooks";

function toast(severity: "success" | "error", message: string) {
  const title = severity === "success" ? "Done" : "Error";
  window.dispatchEvent(new CustomEvent("pwnproxy-toast", { detail: { title, message, severity } }));
}

export function useCopyText(): (text: string, label: string) => Promise<void> {
  return useCallback(async (text: string, label: string) => {
    const clipboard = navigator.clipboard;
    if (!clipboard?.writeText) {
      toast("error", "Clipboard unavailable in this context");
      return;
    }
    try {
      await clipboard.writeText(text);
      toast("success", `${label} copied`);
    } catch {
      toast("error", "Clipboard unavailable in this context");
    }
  }, []);
}
