import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import {
  getPwnAgentState,
  listPwnAgentBoard,
  listPwnAgentChat,
  listPwnAgentTurns,
} from "@/api/pwnagent/calls";
import type {
  PwnAgentMessage,
  PwnAgentState,
  PwnAgentTask,
  PwnAgentTurn,
} from "@/api/pwnagent/types";
import { listHuntApprovals } from "@/api/hunt/calls";
import type { HuntApprovalItem, HuntEvent } from "@/api/hunt/types";
import type { WsMessage } from "@/hooks/useWebSocket";
import { decideCursorStep, errorMessage, isSystemEventType } from "./agentsState";
import {
  mergePwnAgentMessages,
  mergePwnAgentTasks,
  mergePwnAgentTurns,
} from "./pwnagentState";

const CHAT_PAGE_SIZE = 200;
const RELAY_MS = 30_000;

/** Live topics on the shared `hunt:<session>` room (D14). */
const PWNAGENT_TOPICS = new Set([
  "pwnagent.message",
  "pwnagent.board",
  "pwnagent.turn",
  "pwnagent.presence",
]);

export type RegisterWsHandler = (handler: (msg: WsMessage) => void) => () => void;

export interface UseWorkspaceRunOptions {
  sessionName: string;
  runId: string;
  /** PwnAgent-origin run: has chat, board, turns and state. External runs only read approvals. */
  enabled: boolean;
  terminal: boolean;
  registerWsHandler: RegisterWsHandler;
}

export interface WorkspaceRunState {
  state: PwnAgentState | null;
  messages: PwnAgentMessage[];
  tasks: PwnAgentTask[];
  turns: PwnAgentTurn[];
  approvals: HuntApprovalItem[];
  loading: boolean;
  /** Run read failure (state, board, turns, approvals). */
  error: string | null;
  /** Conversation read failure; cleared only by a successful chat catch-up. */
  chatError: string | null;
  retry: () => Promise<void>;
  retryChat: () => Promise<void>;
  refresh: () => Promise<void>;
  applyMessage: (message: PwnAgentMessage) => void;
  applyTurn: (turn: PwnAgentTurn) => void;
  applyTask: (task: PwnAgentTask) => void;
}

function sessionMatches(msg: WsMessage, data: Record<string, unknown>, sessionName: string): boolean {
  const msgSession = typeof msg.session_id === "string" ? msg.session_id : null;
  if (msgSession !== null && msgSession !== "" && msgSession !== sessionName) return false;
  const dataSession = typeof data.session_id === "string" ? data.session_id : null;
  if (dataSession !== null && dataSession !== "" && dataSession !== sessionName) return false;
  return true;
}

/**
 * Single data owner of one run for the Workspace view: state, chat cursor,
 * board, turns and approvals, with the D5 catch-up loop, the 30 s relay
 * while the run is live, and live notices on `hunt:<session>`. Every
 * response is checked against the run that asked for it, so a stale
 * answer of a deselected run is discarded. The component mounts one
 * instance per run (keyed), so switching runs starts from empty.
 *
 * A live message whose id skips past the cursor never advances it: the
 * message is painted and the hole is filled by a catch-up read. A notice
 * that arrives while a catch-up is in flight marks the hole as pending
 * and the catch-up runs once more when it lands (never waits for the
 * 30 s relay). Run errors and chat errors are tracked apart and each one
 * clears only on its own success.
 */
export function useWorkspaceRun(opts: UseWorkspaceRunOptions): WorkspaceRunState {
  const { sessionName, runId, enabled, terminal, registerWsHandler } = opts;
  const [state, setState] = useState<PwnAgentState | null>(null);
  const [messages, setMessages] = useState<PwnAgentMessage[]>([]);
  const [tasks, setTasks] = useState<PwnAgentTask[]>([]);
  const [turns, setTurns] = useState<PwnAgentTurn[]>([]);
  const [approvals, setApprovals] = useState<HuntApprovalItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [chatError, setChatError] = useState<string | null>(null);

  const runIdRef = useRef(runId);
  runIdRef.current = runId;
  const cursorRef = useRef(0);
  const chatFlightRef = useRef(false);
  const chatPendingRef = useRef(false);
  const activeRef = useRef(false);
  activeRef.current = !terminal;
  const registerRef = useRef(registerWsHandler);
  registerRef.current = registerWsHandler;

  /**
   * Catch-up by cursor: page the chat from the highest id seen. A call
   * made while another catch-up is in flight is remembered and runs once
   * more after it finishes.
   */
  const catchUpChat = useCallback(async (): Promise<void> => {
    if (!enabled) return;
    if (chatFlightRef.current) {
      chatPendingRef.current = true;
      return;
    }
    chatFlightRef.current = true;
    try {
      do {
        chatPendingRef.current = false;
        const snapshot = runIdRef.current;
        try {
          for (;;) {
            const page = await listPwnAgentChat({
              afterId: cursorRef.current,
              limit: CHAT_PAGE_SIZE,
              runId: snapshot,
            });
            if (runIdRef.current !== snapshot) return;
            if (page.data.length > 0) {
              setMessages((prev) => mergePwnAgentMessages(prev, page.data));
              cursorRef.current = Math.max(cursorRef.current, page.data[page.data.length - 1].id);
            }
            if (page.data.length < CHAT_PAGE_SIZE) break;
          }
          if (runIdRef.current === snapshot) setChatError(null);
        } catch (err) {
          if (runIdRef.current === snapshot) {
            setChatError(errorMessage(err, "Failed to load the conversation."));
          }
          return;
        }
        if (runIdRef.current !== snapshot) return;
      } while (chatPendingRef.current);
    } finally {
      chatFlightRef.current = false;
    }
  }, [enabled]);

  /** Read state, board, turns and approvals of the run that is on screen now. */
  const loadAll = useCallback(
    async (includeChat: boolean): Promise<void> => {
      const snapshot = runIdRef.current;
      try {
        if (!enabled) {
          const approvalsRes = await listHuntApprovals(snapshot);
          if (runIdRef.current !== snapshot) return;
          setApprovals(approvalsRes.approvals);
          setError(null);
          return;
        }
        const [stateRes, boardRes, turnsRes, approvalsRes] = await Promise.all([
          getPwnAgentState(snapshot),
          listPwnAgentBoard({ runId: snapshot }),
          listPwnAgentTurns(snapshot),
          listHuntApprovals(snapshot),
        ]);
        if (runIdRef.current !== snapshot) return;
        setState(stateRes);
        setTasks(boardRes.data);
        setTurns(turnsRes.data);
        setApprovals(approvalsRes.approvals);
        setError(null);
        if (includeChat) await catchUpChat();
      } catch (err) {
        if (runIdRef.current === snapshot) {
          setError(errorMessage(err, "Failed to load the run."));
        }
      }
    },
    [enabled, catchUpChat],
  );

  // Mount: first load (loading gate), then the run's own data.
  useEffect(() => {
    runIdRef.current = runId;
    cursorRef.current = 0;
    chatFlightRef.current = false;
    chatPendingRef.current = false;
    setLoading(true);
    void (async () => {
      await loadAll(true);
      if (runIdRef.current === runId) setLoading(false);
    })();
  }, [runId, loadAll]);

  // D5-style relay: re-read by cursor every 30 s while the run is live.
  useEffect(() => {
    if (terminal) return;
    const timer = window.setInterval(() => {
      if (!activeRef.current) return;
      void catchUpChat();
      void loadAll(false);
    }, RELAY_MS);
    return () => window.clearInterval(timer);
  }, [terminal, catchUpChat, loadAll]);

  // Live notices ride the shared room `hunt:<session>`; filter by topic,
  // by this page's session and by the run on screen.
  useEffect(() => {
    const handler = (msg: WsMessage): void => {
      const raw = msg.data;
      if (msg.type === "hunt.event") {
        if (!raw || typeof raw !== "object") return;
        const data = raw as unknown as HuntEvent;
        if (!sessionMatches(msg, data as unknown as Record<string, unknown>, sessionName)) return;
        if (typeof data.run_id !== "string" || data.run_id !== runIdRef.current) return;
        if (isSystemEventType(data.event_type)) void loadAll(false);
        return;
      }
      if (!enabled || !PWNAGENT_TOPICS.has(msg.type)) return;
      if (!raw || typeof raw !== "object") return;
      const data = raw as Record<string, unknown>;
      if (!sessionMatches(msg, data, sessionName)) return;
      const dataRunId = typeof data.run_id === "string" ? data.run_id : null;
      if (dataRunId !== null && dataRunId !== runIdRef.current) return;

      if (msg.type === "pwnagent.message") {
        const message = data as unknown as PwnAgentMessage;
        if (typeof message.id !== "number") return;
        const step = decideCursorStep(cursorRef.current, message.id);
        if (step.duplicate) return;
        setMessages((prev) => mergePwnAgentMessages(prev, [message]));
        if (step.advanceTo !== null) cursorRef.current = step.advanceTo;
        if (step.catchUp) void catchUpChat();
      } else if (msg.type === "pwnagent.board") {
        const task = data as unknown as PwnAgentTask;
        if (typeof task.id !== "string") return;
        setTasks((prev) => mergePwnAgentTasks(prev, [task]));
        void loadAll(false);
      } else if (msg.type === "pwnagent.turn") {
        const turn = data as unknown as PwnAgentTurn;
        if (typeof turn.id !== "number") return;
        setTurns((prev) => mergePwnAgentTurns(prev, [turn]));
      } else if (msg.type === "pwnagent.presence") {
        void loadAll(false);
      }
    };
    return registerRef.current(handler);
  }, [enabled, sessionName, catchUpChat, loadAll]);

  // Each error clears only on its own success: the run retry re-reads the
  // run (and the conversation through the catch-up, which owns chatError),
  // and the chat retry leaves the message up until a catch-up succeeds.
  const retry = useCallback(async (): Promise<void> => {
    setError(null);
    setLoading(true);
    await loadAll(true);
    setLoading(false);
  }, [loadAll]);

  const retryChat = useCallback(async (): Promise<void> => {
    await catchUpChat();
  }, [catchUpChat]);

  const refresh = useCallback(async (): Promise<void> => {
    await loadAll(false);
  }, [loadAll]);

  const applyMessage = useCallback(
    (message: PwnAgentMessage): void => {
      const step = decideCursorStep(cursorRef.current, message.id);
      setMessages((prev) => mergePwnAgentMessages(prev, [message]));
      if (step.advanceTo !== null) cursorRef.current = step.advanceTo;
      // A hole (the server assigned ids the UI never saw) keeps the cursor
      // where it is and reads the missing messages instead of skipping them.
      if (step.catchUp) void catchUpChat();
    },
    [catchUpChat],
  );

  const applyTurn = useCallback((turn: PwnAgentTurn): void => {
    setTurns((prev) => mergePwnAgentTurns(prev, [turn]));
  }, []);

  const applyTask = useCallback((task: PwnAgentTask): void => {
    setTasks((prev) => mergePwnAgentTasks(prev, [task]));
  }, []);

  return {
    state,
    messages,
    tasks,
    turns,
    approvals,
    loading,
    error,
    chatError,
    retry,
    retryChat,
    refresh,
    applyMessage,
    applyTurn,
    applyTask,
  };
}
