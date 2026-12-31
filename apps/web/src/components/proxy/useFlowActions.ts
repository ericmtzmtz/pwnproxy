/**
 * The per-flow actions, defined once and used by both the row menu and the
 * detail panel: send to Repeater / Intruder / Scanner, copy URL, copy as
 * cURL, outscope and delete. Keeping one implementation means the two places
 * cannot drift apart (the detail previously had only Repeater/Scanner and no
 * copy actions at all).
 *
 * List rows are `FlowSummary` — headers and bodies were never fetched. Any
 * action that needs them resolves the full flow with `getFlow(id)` first
 * (`useFlowActions` takes a `resolveFull` callback for that). If the fetch
 * fails the action reports an error and sends/copies nothing: a request
 * without its headers or body would be a silently wrong request.
 */
import { useCallback, useRef } from "preact/hooks";
import { createTab } from "@/api/repeater/calls";
import { deleteFlow as apiDeleteFlow, outscopeFlow as apiOutscopeFlow } from "@/api/traffic/calls";
import { goTo } from "@/navigation/goTo";
import { buildScanTargetQuery } from "@/utils/scanTarget";
import type { FlowRecord, FlowSummary } from "@/api/traffic/types";
import {
  buildRawRequest,
  flowCurlCommand,
  flowTabName,
  outscopeMessage,
  stashIntruderSeed,
} from "./flowActions";
import { createActionGuard, resolveActionFlow } from "./flowResolve";
import { useCopyText } from "./useCopyText";

export interface FlowActionCallbacks {
  onDeleted: (flow: { id: number }) => void;
  onOutscoped: (flow: { id: number }) => void;
}

export interface FlowActions {
  sendToRepeater: (flow: FlowSummary | FlowRecord) => Promise<void>;
  sendToIntruder: (flow: FlowSummary | FlowRecord) => Promise<void>;
  sendToScanner: (flow: FlowSummary | FlowRecord) => Promise<void>;
  copyUrl: (flow: FlowSummary | FlowRecord) => Promise<void>;
  copyCurl: (flow: FlowSummary | FlowRecord) => Promise<void>;
  outscope: (flow: FlowSummary | FlowRecord) => Promise<void>;
  remove: (flow: FlowSummary | FlowRecord) => Promise<void>;
  outscopeMessageFor: (flow: FlowSummary | FlowRecord) => string;
}

function toast(severity: "success" | "error", message: string) {
  const title = severity === "success" ? "Done" : "Error";
  window.dispatchEvent(new CustomEvent("pwnproxy-toast", { detail: { title, message, severity } }));
}

/** Shared flow actions with a busy flag the caller can show.
 *
 * `resolveFull` fetches the complete flow (headers and body) for an id: the
 * list rows do not carry them. It is required — without it the actions that
 * build a request would have nothing to build from. */
export function useFlowActions(
  callbacks: FlowActionCallbacks,
  onBusy: (flowId: number | null) => void,
  resolveFull: (id: number) => Promise<FlowRecord>,
): FlowActions {
  const copyText = useCopyText();
  const { onDeleted, onOutscoped } = callbacks;
  // One action per flow at a time: a double click while the full flow is
  // still loading must not create two Repeater tabs or navigate twice.
  const guardRef = useRef<ReturnType<typeof createActionGuard> | null>(null);
  if (guardRef.current === null) guardRef.current = createActionGuard();
  const guarded = useCallback(
    (kind: string, flowId: number, action: () => Promise<void>) =>
      guardRef.current!.run(`${kind}:${flowId}`, action).catch((err) => {
        toast("error", err instanceof Error ? err.message : "Action failed");
      }),
    [],
  );

  /** Get the full flow for an action: the flow itself when it already is a
   *  full record, otherwise a fetch. A failure is reported to the caller as
   *  `null` (the caller shows the error and does nothing else). */
  const fullFlow = useCallback(
    async (flow: FlowSummary | FlowRecord): Promise<FlowRecord | null> => {
      const resolved = await resolveActionFlow(flow, resolveFull);
      if (resolved === null) {
        toast("error", `Could not load flow ${flow.id}`);
        return null;
      }
      return resolved.flow;
    },
    [resolveFull],
  );

  const sendToRepeater = useCallback(
    async (flow: FlowSummary | FlowRecord) =>
      guarded("repeater", flow.id, async () => {
        const full = await fullFlow(flow);
        if (!full) return;
        try {
          const raw = buildRawRequest(full);
          const tab = await createTab({ name: flowTabName(full), raw_request: raw });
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
      }),
    [fullFlow, guarded],
  );

  const sendToIntruder = useCallback(
    async (flow: FlowSummary | FlowRecord) =>
      guarded("intruder", flow.id, async () => {
        const full = await fullFlow(flow);
        if (!full) return;
        let raw: string;
        try {
          raw = buildRawRequest(full);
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
      }),
    [fullFlow, guarded],
  );

  const sendToScanner = useCallback(
    async (flow: FlowSummary | FlowRecord) =>
      guarded("scanner", flow.id, async () => {
        const full = await fullFlow(flow);
        if (!full) return;
        goTo(
          buildScanTargetQuery({
            method: full.method,
            url: full.url,
            headers: full.request_headers || {},
            body: full.request_body,
          }),
        );
      }),
    [fullFlow, guarded],
  );

  const copyUrl = useCallback(
    (flow: FlowSummary | FlowRecord) => copyText(flow.url, "URL"),
    [copyText],
  );

  const copyCurl = useCallback(
    async (flow: FlowSummary | FlowRecord) =>
      guarded("curl", flow.id, async () => {
        // The URL is on the row, but the cURL command carries the headers and
        // the body: those need the full flow.
        const full = await fullFlow(flow);
        if (!full) return;
        const cmd = flowCurlCommand(full);
        if (cmd === null) {
          toast("error", "Could not build a cURL command for this flow");
          return;
        }
        await copyText(cmd, "cURL command");
      }),
    [copyText, fullFlow, guarded],
  );

  const outscope = useCallback(
    async (flow: FlowSummary | FlowRecord) => {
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
    async (flow: FlowSummary | FlowRecord) => {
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

  const outscopeMessageFor = useCallback(
    (flow: FlowSummary | FlowRecord) => outscopeMessage(flow.url),
    [],
  );

  return { sendToRepeater, sendToIntruder, sendToScanner, copyUrl, copyCurl, outscope, remove, outscopeMessageFor };
}
