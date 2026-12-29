/**
 * Copies the bash curl command for a raw Repeater request to the clipboard
 * and reports the outcome through the app toast layer. Shared by the request
 * editor button and the command palette command.
 */
import { toCurlCommand } from "./curlCommand";

function toastCurl(severity: "success" | "error", message: string): void {
  window.dispatchEvent(
    new CustomEvent("pwnproxy-toast", {
      detail: { title: "Copy as cURL (bash)", message, severity },
    }),
  );
}

export async function copyCurlToClipboard(raw: string): Promise<void> {
  const command = toCurlCommand(raw);
  if (command === null) {
    toastCurl("error", "Could not parse the request");
    return;
  }
  const clipboard = navigator.clipboard;
  if (!clipboard?.writeText) {
    toastCurl("error", "Clipboard unavailable in this context");
    return;
  }
  try {
    await clipboard.writeText(command);
    toastCurl("success", "Copied to clipboard");
  } catch {
    toastCurl("error", "Clipboard unavailable in this context");
  }
}
