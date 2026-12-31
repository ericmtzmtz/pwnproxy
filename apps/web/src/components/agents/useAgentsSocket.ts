import { useCallback, useRef } from "preact/hooks";
import { wsUrl } from "@/api/client";
import { useWebSocket, type WsMessage } from "@/hooks/useWebSocket";
import type { RegisterWsHandler } from "./useWorkspaceRun";

export interface AgentsSocket {
  connected: boolean;
  /** Register one message handler; returns the unsubscriber. */
  subscribe: RegisterWsHandler;
}

/**
 * The Agents page's only WebSocket: the shared room `hunt:<session>`,
 * where the server fans out both hunt events (`hunt.event`) and the
 * pwnagent topics (`pwnagent.message|board|turn|presence`). Views
 * subscribe through {@link AgentsSocket.subscribe} instead of opening
 * their own socket, so only one connection exists while a view is
 * active.
 */
export function useAgentsSocket(sessionName: string): AgentsSocket {
  const handlersRef = useRef(new Set<(msg: WsMessage) => void>());

  const subscribe = useCallback((handler: (msg: WsMessage) => void) => {
    handlersRef.current.add(handler);
    return () => {
      handlersRef.current.delete(handler);
    };
  }, []);

  const { connected } = useWebSocket({
    url: wsUrl(`/ws/rooms/hunt:${encodeURIComponent(sessionName)}`),
    onMessage: (msg) => {
      for (const handler of [...handlersRef.current]) handler(msg);
    },
  });

  return { connected, subscribe };
}
