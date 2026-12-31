/**
 * The per-flow actions, defined once and used by both the row menu and the
 * detail panel: send to Repeater / Intruder / Scanner, copy URL, copy as
 * cURL, outscope and delete. Keeping one implementation means the two places
 * cannot drift apart (the detail previously had only Repeater/Scanner and no
 * copy actions at all).
 */
import { useCallback } from "preact/hooks";
import { createTab } from "@/api/repeater/calls";
import { deleteFlow as apiDeleteFlow, outscopeFlow as apiOutscopeFlow } from "@/api/traffic/calls";
import { goTo } from "@/navigation/goTo";
import { buildScanTargetQuery } from "@/utils/scanTarget";
import type { FlowRecord } from "@/api/traffic/types";
import {
  buildRawRequest,
  flowCurlCommand,
  flowTabName,
  outscopeMessage,
  stashIntruderSeed,
} from "./flowActions";
import { useCopyText } from "./useCopyText";

export interface FlowActionCallbacks {
  onDeleted: (flow: FlowRecord) => void;
  onOutscoped: (flow: FlowRecord) => void;
}

export interface FlowActions {
  sendToRepeater: (flow: FlowRecord) => Promise<void>;
  sendToIntruder: (flow: FlowRecord) => void;
  sendToScanner: (flow: FlowRecord) => void;
  copyUrl: (flow: FlowRecord) => Promise<void>;
  copyCurl: (flow: FlowRecord) => Promise<void>;
  outscope: (flow: FlowRecord) => Promise<void>;
  remove: (flow: FlowRecord) => Promise<void>;
  outscopeMessageFor: (flow: FlowRecord) => string;
}

function toast(severity: "success" | "error", message: string) {
  const title = severity === "success" ? "Done" : "Error";
  window.dispatchEvent(new CustomEvent("pwnproxy-toast", { detail: { title, message, severity } }));
}

/** Shared flow actions with a busy flag the caller can show. */
export function useFlowActions(
  callbacks: FlowActionCallbacks,
  onBusy: (flowId: number | null) => void,
): FlowActions {
  const copyText = useCopyText();
  const { onDeleted, onOutscoped } = callbacks;

  const sendToRepeater = useCallback(async (flow: FlowRecord) => {
    try {
      const raw = buildRawRequest(flow);
      const tab = await createTab({ name: flowTabName(flow), raw_request: raw });
      const channel = new BroadcastChannel("pwnproxy-repeater");
      channel.postMessage({ type: "new-tab", focusId: tab.id });
      channel.close();
      window.dispatchEvent(
        new CustomEvent("pwnproxy-toast", {
          detail: { title: "Done", message: `Tab #${tab.id} created — sent to Repeater`, severity: "success", navTo: "/repeater" },
        }),
      );
    } catch (err) {
      toast("error", err instanceof Error ? err.message : "Failed to send request");
    }
  }, []);

  const sendToIntruder = useCallback((flow: FlowRecord) => {
    let raw: string;
    try {
      raw = buildRawRequest(flow);
    } catch {
      toast("error", "This flow cannot be turned into a request");
      return;
    }
    const seed = stashIntruderSeed(raw);
    if (seed === null) {
      toast("error", "Storage unavailable: cannot hand the request to Intruder");
      return;
    }
    goTo(`/intruder?${seed}`);
  }, []);

  const sendToScanner = useCallback((flow: FlowRecord) => {
    goTo(
      buildScanTargetQuery({
        method: flow.method,
        url: flow.url,
        headers: flow.request_headers || {},
        body: flow.request_body,
      }),
    );
  }, []);

  const copyUrl = useCallback((flow: FlowRecord) => copyText(flow.url, "URL"), [copyText]);

  const copyCurl = useCallback(
    (flow: FlowRecord) => {
      const cmd = flowCurlCommand(flow);
      if (cmd === null) {
        toast("error", "Could not build a cURL command for this flow");
        return Promise.resolve();
      }
      return copyText(cmd, "cURL command");
    },
    [copyText],
  );

  const outscope = useCallback(
    async (flow: FlowRecord) => {
      onBusy(flow.id);
      try {
        await apiOutscopeFlow(flow.id);
        toast("success", `Outscoped ${flow.url.slice(0, 60)}`);
        onOutscoped(flow);
      } catch (err) {
        toast("error", err instanceof Error ? err.message : "Failed to outscope flow");
      } finally {
        onBusy(null);
      }
    },
    [onBusy, onOutscoped],
  );

  const remove = useCallback(
    async (flow: FlowRecord) => {
      onBusy(flow.id);
      try {
        await apiDeleteFlow(flow.id);
        toast("success", `Deleted flow ${flow.id}`);
        onDeleted(flow);
      } catch (err) {
        toast("error", err instanceof Error ? err.message : "Failed to delete flow");
      } finally {
        onBusy(null);
      }
    },
    [onBusy, onDeleted],
  );

  const outscopeMessageFor = useCallback((flow: FlowRecord) => outscopeMessage(flow.url), []);

  return { sendToRepeater, sendToIntruder, sendToScanner, copyUrl, copyCurl, outscope, remove, outscopeMessageFor };
}
