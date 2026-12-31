/** @jsxImportSource preact */
import { memo } from "preact/compat";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import type { PwnAgentMessage, PwnAgentParticipant } from "@/api/pwnagent/types";
import { formatTimestamp } from "@/utils/formatTimestamp";
import { BTN, BTN_PRIMARY, INPUT_CLS, LINK_BTN } from "./agentsUi";
import { composerKeyAction } from "./asks";
import {
  authorKindLabel,
  brakeLabel,
  chatAuthorLabel,
  chatScrollAction,
  type ChatComposerState,
} from "./agentsState";
import {
  anchoredScrollTop,
  earlierWindowStart,
  initialWindowStart,
  revealStart,
  windowAfterGrowth,
} from "./chatWindow";
import { formatPwnAgentMessageText, pwnAgentMessageLinks } from "./pwnagentState";

const DRAFT_KEY = "agents-chat-draft";

interface ChatMessageRowProps {
  message: PwnAgentMessage;
  canCompose: boolean;
  /** Stable callback (setReplyToId): the memoized row only re-renders when its message changes. */
  onReply: (id: number) => void;
}

/**
 * One painted message. Memoized on the message object (the data owner keeps
 * the old object when a read brings the same content) and on two stable
 * props, so a new message only paints its own row and never re-renders the
 * hundred rows above it.
 */
const ChatMessageRow = memo(function ChatMessageRow({
  message,
  canCompose,
  onReply,
}: ChatMessageRowProps) {
  const links = pwnAgentMessageLinks(message);
  return (
    <article
      data-message-id={message.id}
      class={`min-w-0 rounded-lg border border-neutral-800 px-3 py-2 ${
        message.author_kind === "human" ? "bg-primary-900/20" : "bg-neutral-900"
      }`}
    >
      <p class="flex flex-wrap items-baseline gap-x-1.5 text-[11px] text-neutral-400">
        <span class="font-semibold text-neutral-200">
          {chatAuthorLabel(message.author, message.author_kind)}
        </span>
        <span>{authorKindLabel(message.author_kind)}</span>
        <span>· #{message.id}</span>
        <span>· {formatTimestamp(message.ts)}</span>
        {message.payload?.brake && (
          <span class="ml-1 rounded bg-yellow-900/40 px-1.5 py-0.5 text-yellow-300">
            Brake: {brakeLabel(message.payload.brake)}
          </span>
        )}
      </p>
      {/* plain JSX text only: message text is data, never markup */}
      <p class="mt-1 max-w-[75ch] whitespace-pre-wrap break-words text-sm text-neutral-200">
        {formatPwnAgentMessageText(message)}
      </p>
      {message.payload?.next && (
        <p class="mt-1 max-w-[75ch] text-xs text-neutral-400">Next: {message.payload.next}</p>
      )}
      {(links.length > 0 || canCompose) && (
        <p class="mt-1 flex flex-wrap items-center gap-2 text-xs">
          {links.map((link) => (
            <a key={`${link.href}:${link.label}`} href={link.href} class={LINK_BTN}>
              {link.label}
            </a>
          ))}
          {canCompose && (
            <button
              type="button"
              onClick={() => onReply(message.id)}
              class="rounded text-xs text-neutral-400 hover:text-neutral-200 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
            >
              Reply
            </button>
          )}
        </p>
      )}
    </article>
  );
});

export interface ChatPanelProps {
  messages: PwnAgentMessage[];
  /**
   * What sits where the composer is: the textarea on a live run this page
   * controls, the ending note with "New run" on a finished pwnagent run, or
   * the page's own notice on a run another client controls. Always shown, so
   * the box never disappears without a word.
   */
  composer: ChatComposerState;
  posting: boolean;
  /** Send the message; resolves to null on success or the error message. */
  onSend: (text: string, replyToId: number | null) => Promise<string | null>;
  /** Open the page's New run dialog (only used when the run has ended). */
  onNewRun: () => void;
  participants: PwnAgentParticipant[];
  participantId: string;
  onParticipantChange: (id: string) => void;
  canAddParticipant: boolean;
  onAddParticipant: (name: string) => Promise<string | null>;
  addingParticipant: boolean;
}

/**
 * The conversation with the orchestrator. It stays mounted while the board
 * or a task detail is on screen (hidden with CSS), so the draft and the
 * scroll position survive switching to a task detail and back.
 */
export function ChatPanel({
  messages,
  composer,
  posting,
  onSend,
  onNewRun,
  participants,
  participantId,
  onParticipantChange,
  canAddParticipant,
  onAddParticipant,
  addingParticipant,
}: ChatPanelProps) {
  const canCompose = composer.kind === "compose";
  const [chatText, setChatText] = useState<string>(() => {
    try {
      return window.sessionStorage.getItem(DRAFT_KEY) ?? "";
    } catch {
      return "";
    }
  });
  const [replyToId, setReplyToId] = useState<number | null>(null);
  const [newParticipantName, setNewParticipantName] = useState("");
  const composerRef = useRef<HTMLTextAreaElement | null>(null);

  const chatScrollRef = useRef<HTMLDivElement>(null);
  const atBottomRef = useRef(true);
  const ownScrollRef = useRef(false);
  const prevCountRef = useRef(0);
  const [newBelow, setNewBelow] = useState(false);
  /**
   * The `scrollTop` this panel itself assigned when following the tail. The
   * scroll event that assignment fires can arrive after the list grew again
   * (another chat page landed), so its geometry would wrongly say "not at the
   * bottom" and turn the next growth into a "New messages" offer. A scroll
   * event that still reports this exact position is our own and says nothing
   * about where the person is; any other position is a real scroll.
   */
  const lastProgrammaticTopRef = useRef<number | null>(null);
  /** Set when a growth must end at the bottom (the person was following the tail). */
  const followTailRef = useRef(false);

  const scrollPanelToBottom = (el: HTMLDivElement): void => {
    el.scrollTop = el.scrollHeight;
    lastProgrammaticTopRef.current = el.scrollTop;
  };

  // The conversation paints only the last window of messages (see
  // `chatWindow.ts`): a long run holds thousands of them and every row is
  // links, buttons and formatted text. `windowStart` is the index in the
  // full list where the painted slice begins; the question search and the
  // links above the panel read the FULL `messages` prop, only painting is
  // windowed.
  const [windowStart, setWindowStart] = useState<number>(() => initialWindowStart(messages.length));
  // Height of the list before "Show earlier messages" inserted rows above
  // the reading position, and the offset that was being read: the new offset
  // is restored in the layout pass so the reading position never moves.
  const anchorHeightRef = useRef<number | null>(null);
  const anchorScrollTopRef = useRef<number | null>(null);

  // Persist the draft in sessionStorage (the page already uses it for the
  // sidebar scroll); never in localStorage.
  useEffect(() => {
    try {
      if (chatText) window.sessionStorage.setItem(DRAFT_KEY, chatText);
      else window.sessionStorage.removeItem(DRAFT_KEY);
    } catch {
      // storage unavailable: the draft still lives in the component
    }
  }, [chatText]);

  useEffect(() => {
    const count = messages.length;
    const previousCount = prevCountRef.current;
    const action = chatScrollAction(previousCount, count, atBottomRef.current, ownScrollRef.current);
    ownScrollRef.current = false;
    prevCountRef.current = count;
    // A shorter list (a fresh page of a run) cannot keep a start past its end.
    setWindowStart((prev) => {
      const bounded = Math.min(prev, count);
      return windowAfterGrowth(bounded, previousCount, count, action);
    });
    if (action === "stay") return;
    if (action === "bottom") {
      // Follow the tail once the DOM has the new window (see the layout
      // effect below): sliding the window to the tail shrinks the list, and
      // scrolling to the bottom before that shrink would be clamped away.
      followTailRef.current = true;
      atBottomRef.current = true;
      setNewBelow(false);
      return;
    }
    followTailRef.current = false;
    setNewBelow(true);
  }, [messages.length]);

  // After the DOM has the painted slice from this render:
  // - following the tail: stay at the bottom (the window slid to the newest
  //   messages, so the bottom is the newest one);
  // - "Show earlier messages" inserted rows ABOVE what the person is reading:
  //   put the same message back under the same pixel (no reading jump).
  useLayoutEffect(() => {
    const el = chatScrollRef.current;
    if (!el) return;
    if (followTailRef.current) {
      followTailRef.current = false;
      scrollPanelToBottom(el);
      return;
    }
    const previousHeight = anchorHeightRef.current;
    const previousTop = anchorScrollTopRef.current;
    anchorHeightRef.current = null;
    anchorScrollTopRef.current = null;
    if (previousHeight === null || previousTop === null) return;
    el.scrollTop = anchoredScrollTop(previousTop, el.scrollHeight - previousHeight);
  }, [windowStart, messages.length]);

  // A reply target is a link to a message that may be older than the painted
  // window: widen the window (in the layout pass, before paint) so the
  // quoted message is on screen.
  useLayoutEffect(() => {
    if (replyToId === null) return;
    const index = messages.findIndex((m) => m.id === replyToId);
    if (index < 0) return;
    setWindowStart((prev) => revealStart(prev, index));
  }, [replyToId, messages]);

  const showEarlier = (): void => {
    const el = chatScrollRef.current;
    anchorHeightRef.current = el ? el.scrollHeight : null;
    // A click on the button is the person moving: not a tail-follow growth
    // and not an offer, the reading position is restored in the layout pass.
    followTailRef.current = false;
    // Capture the reading position NOW: the focused button is about to be
    // removed and re-added, and a browser may scroll the position back to 0
    // when the focused element leaves the DOM. Restoring `scrollTop +
    // heightDelta` from a capture taken before the rows are inserted does not
    // depend on where the browser put the scroller in between.
    anchorScrollTopRef.current = el ? el.scrollTop : null;
    setWindowStart((prev) => earlierWindowStart(prev));
  };

  const toggleReply = useCallback((id: number): void => {
    setReplyToId(id);
  }, []);

  const scrollToBottom = (): void => {
    const el = chatScrollRef.current;
    if (el) scrollPanelToBottom(el);
    atBottomRef.current = true;
    // Back at the tail: follow it again with the newest window of messages.
    setWindowStart(initialWindowStart(messages.length));
    setNewBelow(false);
  };

  const onChatScroll = (): void => {
    const el = chatScrollRef.current;
    if (!el) return;
    if (lastProgrammaticTopRef.current !== null && el.scrollTop === lastProgrammaticTopRef.current) {
      // The position this panel itself assigned: not a move by the person.
      return;
    }
    lastProgrammaticTopRef.current = null;
    const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight <= 32;
    atBottomRef.current = atBottom;
    if (atBottom && newBelow) setNewBelow(false);
  };

  const submit = async (event?: Event): Promise<void> => {
    event?.preventDefault();
    const text = chatText.trim();
    if (!text || posting) return;
    ownScrollRef.current = true;
    const error = await onSend(text, replyToId);
    if (error === null) {
      setChatText("");
      setReplyToId(null);
      // Focus stays in the box after a good send (it never left for a bad one).
      composerRef.current?.focus();
    }
  };

  // Enter sends, Shift+Enter is a new line; the decision is the pure
  // `composerKeyAction` (composition, repeat, modifiers, empty box, an open
  // suggestion list and a send in flight are all handled there).
  const onComposerKeyDown = (event: KeyboardEvent): void => {
    const action = composerKeyAction({
      key: event.key,
      shiftKey: event.shiftKey,
      ctrlKey: event.ctrlKey,
      metaKey: event.metaKey,
      altKey: event.altKey,
      repeat: event.repeat,
      isComposing: event.isComposing,
      keyCode: event.keyCode,
      text: chatText,
      sending: posting,
      listOpen: false,
    });
    if (action === "ignore") return;
    if (action === "newline") return; // let the box insert the line break
    event.preventDefault();
    if (action === "send") void submit();
  };

  const onAddParticipantSubmit = async (event: Event): Promise<void> => {
    event.preventDefault();
    const name = newParticipantName.trim();
    if (!name || addingParticipant) return;
    const error = await onAddParticipant(name);
    if (error === null) setNewParticipantName("");
  };

  return (
    <div class="flex min-h-0 flex-1 flex-col overflow-hidden">
      <div class="relative min-h-0 flex-1">
        <div
          ref={chatScrollRef}
          onScroll={onChatScroll}
          class="absolute inset-0 space-y-2 overflow-y-auto p-3"
          aria-label="Conversation messages"
        >
          {messages.length === 0 ? (
            <p class="text-xs text-neutral-400">No messages in this run yet.</p>
          ) : (
            <>
              {windowStart > 0 && (
                <button type="button" class={`${BTN} mb-2 w-full`} onClick={showEarlier}>
                  Show earlier messages
                </button>
              )}
              {messages.slice(windowStart).map((message) => (
                <ChatMessageRow
                  key={message.id}
                  message={message}
                  canCompose={canCompose}
                  onReply={toggleReply}
                />
              ))}
            </>
          )}
        </div>
        {newBelow && (
          <button
            type="button"
            class={`${BTN_PRIMARY} absolute bottom-2 left-1/2 -translate-x-1/2 shadow-lg`}
            onClick={scrollToBottom}
          >
            New messages
          </button>
        )}
      </div>

      {/* The footer is always there: a finished run says so instead of
          losing the box, and a run another client controls shows the page's
          own notice. */}
      {composer.kind === "compose" ? (
        <div class="flex-none border-t border-neutral-800">
          <form onSubmit={submit} class="space-y-2 p-3 pb-2">
            {replyToId !== null && (
              <p class="flex items-center gap-2 text-xs text-neutral-400">
                Replying to #{replyToId}
                <button type="button" class={LINK_BTN} onClick={() => setReplyToId(null)}>
                  Clear
                </button>
              </p>
            )}
            <label class="sr-only" for="agents-composer">
              Message the agent
            </label>
            <textarea
              id="agents-composer"
              name="agents-composer"
              ref={composerRef}
              rows={2}
              value={chatText}
              onInput={(event) => setChatText(event.currentTarget.value)}
              onKeyDown={onComposerKeyDown}
              aria-describedby="agents-composer-hint"
              placeholder="Tell the agent what to do next…"
              class={`${INPUT_CLS} resize-y`}
            />
            <div class="flex items-center gap-2">
              <label class="sr-only" for="agents-acting-as">
                Acting as
              </label>
              <select
                id="agents-acting-as"
                value={participantId}
                onInput={(event) => onParticipantChange(event.currentTarget.value)}
                aria-label="Acting as"
                class="min-w-0 max-w-[9rem] rounded-md border border-neutral-700 bg-neutral-800 px-2 py-1 text-[11px] text-neutral-200 outline-none focus:border-primary-500"
              >
                <option value="">Human (no participant)</option>
                {participants.map((participant) => (
                  <option key={participant.id} value={participant.id}>
                    {participant.name}
                  </option>
                ))}
              </select>
              <button
                type="submit"
                class={`${BTN_PRIMARY} ml-auto flex-none`}
                disabled={posting || chatText.trim().length === 0}
              >
                {posting ? "Sending…" : "Send"}
              </button>
            </div>
            <p
              id="agents-composer-hint"
              class="mt-1 whitespace-nowrap text-[11px] text-muted-500"
            >
              Enter to send · Shift+Enter for new line
            </p>
          </form>
        </div>
      ) : composer.kind === "ended" ? (
        <div class="flex-none border-t border-neutral-800 p-3">
          <p class="text-xs text-neutral-300">
            This run has ended. Start a new run to keep talking to the agents.
          </p>
          <button type="button" class={`${BTN_PRIMARY} mt-2`} onClick={onNewRun}>
            New run
          </button>
        </div>
      ) : (
        <div class="flex-none border-t border-neutral-800 p-3">
          <p class="text-xs text-neutral-400">{composer.reason}</p>
        </div>
      )}
      {canAddParticipant && (
        <details class="flex-none border-t border-neutral-800 px-3 py-1.5">
          <summary class="cursor-pointer text-[11px] text-neutral-400">
            Participants ({participants.length}) · add one
          </summary>
          <form onSubmit={onAddParticipantSubmit} class="mt-1.5 flex gap-2">
            <label class="sr-only" for="agents-participant-name">
              New participant name
            </label>
            <input
              id="agents-participant-name"
              type="text"
              required
              maxLength={120}
              placeholder="New participant name"
              value={newParticipantName}
              onInput={(event) => setNewParticipantName(event.currentTarget.value)}
              class="min-w-0 flex-1 rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1 text-xs text-neutral-100 outline-none focus:border-primary-500"
            />
            <button type="submit" class={BTN} disabled={addingParticipant}>
              {addingParticipant ? "Adding…" : "Add"}
            </button>
          </form>
        </details>
      )}
    </div>
  );
}
