/** @jsxImportSource preact */
import { memo } from "preact/compat";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "preact/hooks";
import type { PwnAgentMessage, PwnAgentParticipant, PwnAgentTask } from "@/api/pwnagent/types";
import { formatTimestamp } from "@/utils/formatTimestamp";
import { MarkdownView } from "@/components/reports/MarkdownView";
import { BTN, BTN_PRIMARY, LINK_BTN } from "./agentsUi";
import { composerKeyAction } from "./asks";
import { brakeLabel, chatScrollAction, type ChatComposerState } from "./agentsState";
import {
  anchoredScrollTop,
  earlierWindowStart,
  initialWindowStart,
  revealStart,
  windowAfterGrowth,
} from "./chatWindow";
import {
  clipText,
  conversationAuthorLabel,
  conversationMessages,
  conversationRows,
  conversationStatusLine,
  cutMessageText,
  isLongMessage,
  keepSamePainted,
  type ConversationRow,
} from "./chatConversation";
import { formatPwnAgentMessageText, pwnAgentMessageLinks } from "./pwnagentState";

const DRAFT_KEY = "agents-chat-draft";

/** The composer's textarea grows with its text to this many lines, then scrolls. */
const COMPOSER_MAX_ROWS = 8;
/** Line height of the composer (`leading-6`), to size the JS fallback. */
const COMPOSER_LINE_HEIGHT = 24;
/** The composer's padding, shared by the box (`py-1.5`) above and below. */
const COMPOSER_PAD_Y = 12;

/** Focus ring shared by the controls of the conversation (tokens only). */
const FOCUS =
  "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400";

interface ChatMessageRowProps {
  message: PwnAgentMessage;
  /** Name above the message; null inside a group by the same author. */
  authorLabel: string | null;
  /** True when this row opens a group: it gets the larger gap. */
  groupStart: boolean;
  /** Short clock (`HH:MM`) painted on this row, or "" for none. */
  clockLabel: string;
  /** Day separator label above this row, or "" when the day did not change. */
  dayLabel: string;
  /** Replied-to author of the one-line quote, or "" for none. */
  quoteAuthor: string;
  /** Replied-to text, one line, or "" for none. */
  quoteText: string;
  /** Box tone of a turn notice ("danger" | "warning"), or "" for a plain row. */
  noticeTone: string;
  /** Title of the turn notice box, or "" for a plain row. */
  noticeTitle: string;
  /** Cited person's message of a turn notice: author, or "" for none. */
  noticeQuoteAuthor: string;
  /** Cited person's message of a turn notice: one line of text, or "". */
  noticeQuoteText: string;
  canCompose: boolean;
  onReply: (id: number) => void;
}

/** Small, dim clock: the instant of the message, full stamp on hover. */
function Clock({ ts, label }: { ts: string; label: string }) {
  return (
    <time datetime={ts} title={formatTimestamp(ts)} class="text-[11px] tabular-nums text-muted-500">
      {label}
    </time>
  );
}

function DayDivider({ label }: { label: string }) {
  return (
    <div role="presentation" data-day-separator="true" class="my-3 flex items-center gap-2">
      <span class="h-px flex-1 bg-neutral-800" />
      <span class="text-[11px] font-medium text-muted-500">{label}</span>
      <span class="h-px flex-1 bg-neutral-800" />
    </div>
  );
}

function ExpandToggle({ expanded, onToggle }: { expanded: boolean; onToggle: () => void }) {
  return (
    <button type="button" onClick={onToggle} class={`mt-1 ${LINK_BTN}`}>
      {expanded ? "Show less" : "Show more"}
    </button>
  );
}

/** The one-line quote above the message: author and cut text, no id. */
function Quote({ author, text }: { author: string; text: string }) {
  return (
    <p
      data-quote-author={author}
      class="mt-1 w-full min-w-0 truncate rounded-md border-l-2 border-neutral-700 bg-neutral-900/60 px-2 py-1 text-[11px] text-neutral-400"
    >
      <span class="font-medium text-neutral-300">{author}:</span> {text}
    </p>
  );
}

function Links({ links }: { links: ReturnType<typeof pwnAgentMessageLinks> }) {
  if (links.length === 0) return null;
  return (
    <p class="mt-1 flex flex-wrap items-center gap-2">
      {links.map((link) => (
        <a key={`${link.href}:${link.label}`} href={link.href} class={LINK_BTN}>
          {link.label}
        </a>
      ))}
    </p>
  );
}

/**
 * One painted message. Memoized on the message object (the data owner keeps
 * the old object when a read brings the same content) and on stable props, so
 * a new message only paints its own row and never re-renders the rows above.
 *
 * The shape follows the speaker: a person's message is a bubble on the right
 * with their own line breaks; the orchestrator is full width, without a box,
 * with its Markdown read by the report reader in its narrow variant; a system
 * notice is one small, dim, centred line.
 */
const ChatMessageRow = memo(function ChatMessageRow({
  message,
  authorLabel,
  groupStart,
  clockLabel,
  dayLabel,
  quoteAuthor,
  quoteText,
  noticeTone,
  noticeTitle,
  noticeQuoteAuthor,
  noticeQuoteText,
  canCompose,
  onReply,
}: ChatMessageRowProps) {
  const [expanded, setExpanded] = useState(false);
  const text = formatPwnAgentMessageText(message);
  const long = isLongMessage(text);
  const shownText = long && !expanded ? cutMessageText(text) : text;
  const links = pwnAgentMessageLinks(message);
  const kind = (message.kind ?? "").trim();
  const isHuman = message.author_kind === "human";
  const brake = message.payload?.brake;
  const isSystemNotice =
    !isHuman && message.author_kind === "system" && kind !== "question" && kind !== "card" && !brake;
  const hasQuote = quoteAuthor !== "" && quoteText !== "";
  // A turn notice only draws a box for the two notices the server emits
  // (`turnNotice`); anything else stays the small, dim, centred line.
  const notice =
    noticeTitle !== "" && (noticeTone === "danger" || noticeTone === "warning")
      ? { tone: noticeTone, title: noticeTitle }
      : null;
  const noticeQuote = noticeQuoteAuthor !== "" && noticeQuoteText !== "";
  const hasHeader = authorLabel !== null || clockLabel !== "";

  // A person's row is pushed to the right edge with `items-end` on a
  // full-width flex column: the list stacks rows in a plain block flow (not a
  // flex column), so `self-end` alone did nothing and the row stayed on the
  // left. The row spans the panel; the bubble, the header and the quote are
  // as wide as their content and end at that edge — the same right edge the
  // full-width orchestrator rows end on — and a long text wraps at 85% of the
  // panel (`max-w-[85%]` on the bubble).
  //
  // While the panel can compose, the panel keeps a LEFT gutter (`pl-12` on the
  // row) the Reply control floats in, to the bubble's left; the orchestrator's
  // row has no gutter, its control floats over the row's right end (the header
  // line, or the first line when the row has none). Either way the control
  // never adds a line and never covers the text.
  const rowClass = isHuman
    ? `group relative flex min-w-0 flex-col items-end ${
        canCompose ? "pl-12" : ""
      } ${groupStart ? "mt-3" : "mt-1.5"}`
    : `group relative flex min-w-0 flex-col ${groupStart ? "mt-3" : "mt-1.5"}`;

  const separator = dayLabel === "" ? null : <DayDivider label={dayLabel} />;

  // The two turn notices the server writes (a turn that could not finish, a
  // turn that ended without answering the person): a box like the Brake one,
  // red for a failure, yellow for a missing answer. The title is plain text,
  // so the state never rests on the colour alone; no `role="alert"` and no
  // Reply control: nothing here can be answered. The turn id is never shown.
  if (isSystemNotice && notice !== null) {
    const fails = notice.tone === "danger";
    const box = fails
      ? "mt-1 w-full rounded-lg border border-danger-700 bg-danger-900/20 px-3 py-2"
      : "mt-1 w-full rounded-lg border border-warning-700 bg-warning-900/20 px-3 py-2";
    const heading = fails
      ? "text-[11px] font-semibold uppercase tracking-wider text-danger-300"
      : "text-[11px] font-semibold uppercase tracking-wider text-warning-300";
    return (
      <>
        {separator}
        <article data-message-id={message.id} class="flex min-w-0 flex-col">
          <div class={box} data-turn-notice={notice.tone}>
            <div class="flex items-baseline gap-2">
              <p class={heading}>{notice.title}</p>
              {clockLabel !== "" && <Clock ts={message.ts} label={clockLabel} />}
            </div>
            {/* plain JSX text only: message text is data, never markup */}
            {shownText !== "" && (
              <p class="mt-1 whitespace-pre-wrap break-words text-sm text-neutral-100">
                {shownText}
              </p>
            )}
            {long && <ExpandToggle expanded={expanded} onToggle={() => setExpanded((v) => !v)} />}
            {noticeQuote && <Quote author={noticeQuoteAuthor} text={noticeQuoteText} />}
          </div>
        </article>
      </>
    );
  }

  if (isSystemNotice) {
    return (
      <>
        {separator}
        <article data-message-id={message.id} class="py-1 text-center text-[11px] text-muted-500">
          {/* plain JSX text only: message text is data, never markup */}
          <span class="break-words">{shownText}</span>
          {long && <ExpandToggle expanded={expanded} onToggle={() => setExpanded((v) => !v)} />}{" "}
          {clockLabel !== "" && <Clock ts={message.ts} label={clockLabel} />}
        </article>
      </>
    );
  }

  return (
    <>
      {separator}
      <article data-message-id={message.id} class={rowClass}>
        {/* The name opens a group; the clock sits beside it (only when 5
            minutes passed since the row above inside a group). A row with
            neither reserves no line at all. The reply control floats over the
            row's top corner on hover/focus, so it never moves the content:
            for a person it sits LEFT of the bubble, for the orchestrator at
            the left of its text (the row's start). */}
        {hasHeader && (
          <div
            class={`flex items-baseline gap-2 ${isHuman ? "max-w-[85%]" : "w-full justify-start"}`}
          >
            {authorLabel !== null && (
              <span class="text-[11px] font-semibold text-neutral-300">{authorLabel}</span>
            )}
            {clockLabel !== "" && <Clock ts={message.ts} label={clockLabel} />}
          </div>
        )}
        {/* The Reply control floats INSIDE the row so the scrolling panel never
            clips it: for a person, in the left gutter the bubble leaves (its
            right alignment); for the orchestrator, over the row's right end (the
            header line, or the first line when the row has none). It never
            takes a line of its own and never moves the content. */}
        {canCompose && (
          <button
            type="button"
            aria-label="Reply to this message"
            onClick={() => onReply(message.id)}
            class={`absolute z-10 rounded bg-neutral-900/80 px-1 text-[11px] text-neutral-400 opacity-0 transition-opacity hover:text-neutral-200 focus-visible:opacity-100 group-hover:opacity-100 [@media(hover:none)]:opacity-100 ${
              hasHeader ? "top-0" : "top-4"
            } ${isHuman ? "left-0" : "right-0"} ${FOCUS}`}
          >
            Reply
          </button>
        )}

        {hasQuote && <Quote author={quoteAuthor} text={quoteText} />}

        {kind === "question" ? (
          <div class="mt-1 w-full rounded-lg border border-primary-700 bg-primary-900/20 px-3 py-2">
            <p class="text-[11px] font-semibold uppercase tracking-wider text-primary-300">
              Question
            </p>
            {/* plain JSX text only: message text is data, never markup */}
            <p class="mt-1 whitespace-pre-wrap break-words text-sm text-neutral-100">{shownText}</p>
            {long && <ExpandToggle expanded={expanded} onToggle={() => setExpanded((v) => !v)} />}
          </div>
        ) : kind === "card" ? (
          <div class="mt-1 w-full rounded-lg border border-neutral-800 bg-neutral-900 px-3 py-2">
            {/* The card's own title and body are painted once: `formatPwnAgentMessageText`
                joins them already, so a separate title line would repeat it. */}
            {shownText !== "" && (
              <p class="whitespace-pre-wrap break-words text-sm text-neutral-200">{shownText}</p>
            )}
            {long && <ExpandToggle expanded={expanded} onToggle={() => setExpanded((v) => !v)} />}
            {message.payload?.next && (
              <p class="mt-1 text-xs text-neutral-400">Next: {message.payload.next}</p>
            )}
            <Links links={links} />
          </div>
        ) : brake ? (
          <div class="mt-1 w-full rounded-lg border border-warning-700 bg-warning-900/20 px-3 py-2">
            <p class="text-[11px] font-semibold uppercase tracking-wider text-warning-300">
              Brake: {brakeLabel(brake)}
            </p>
            {shownText !== "" && (
              <p class="mt-1 whitespace-pre-wrap break-words text-sm text-neutral-100">{shownText}</p>
            )}
            {long && <ExpandToggle expanded={expanded} onToggle={() => setExpanded((v) => !v)} />}
          </div>
        ) : isHuman ? (
          // The bubble is as wide as its text, up to 85% of the panel, and
          // ends at the panel's right edge: neutral-800 reads as a distinct
          // surface on both themes, and neutral-100 on it stays well past
          // 4.5:1.
          <div class="mt-1 max-w-[85%] rounded-2xl rounded-br-md bg-neutral-800 px-3 py-2">
            <p class="whitespace-pre-wrap break-words text-sm text-neutral-100">{shownText}</p>
            {long && <ExpandToggle expanded={expanded} onToggle={() => setExpanded((v) => !v)} />}
          </div>
        ) : (
          <div class="mt-1 w-full min-w-0">
            {shownText !== "" && <MarkdownView markdown={shownText} compact />}
            {long && <ExpandToggle expanded={expanded} onToggle={() => setExpanded((v) => !v)} />}
            <Links links={links} />
          </div>
        )}
      </article>
    </>
  );
});

export interface ChatPanelProps {
  messages: PwnAgentMessage[];
  /** The board's tasks: read only for the one status line above the composer. */
  tasks?: PwnAgentTask[];
  /** Effective run status: a terminal run paints no status line. */
  runStatus?: string | null;
  /** The page's pause switch: a paused run says "Paused · N tasks on hold". */
  paused?: boolean;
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
 *
 * Only what a person has to read is painted (`chatConversation.ts`): a
 * specialist's steps, results and review notices live on the task. The window,
 * the scroll and the "New messages" offer count the painted list, so a hidden
 * step never offers "New messages"; the page keeps the full `messages` prop
 * for the asks, the approvals and the question links.
 */
export function ChatPanel({
  messages,
  tasks = [],
  runStatus = null,
  paused = false,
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

  /** Participant ids -> names, to name a person by the participant they act as. */
  const participantNames = useMemo(
    () => Object.fromEntries(participants.map((p) => [p.id, p.name])),
    [participants],
  );

  /**
   * What the conversation paints. The FULL `messages` prop stays in the page
   * (it reads the asks, the approvals and the question links from it). The
   * painted list keeps its reference while its messages do not change: a
   * hidden step landing makes a new `messages` array but the same painted one.
   */
  const paintedRef = useRef<ReadonlyArray<PwnAgentMessage>>([]);
  const painted = useMemo(() => {
    const next = keepSamePainted(paintedRef.current, conversationMessages(messages));
    paintedRef.current = next;
    return next;
  }, [messages]);

  /**
   * One plain-descriptor row per painted message (see `conversationRows`):
   * strings only, so `ChatMessageRow`'s memo compares equal props. The day
   * label is resolved against the reader's clock each time the list is built
   * (a new message re-reads it, so a page left open past midnight says
   * "Yesterday" for the rows above the new day's separator).
   */
  const rows = useMemo<ConversationRow[]>(
    () => conversationRows(painted, participantNames, new Date()),
    [painted, participantNames],
  );

  const statusLine = useMemo(
    () => conversationStatusLine(tasks, runStatus, paused),
    [tasks, runStatus, paused],
  );

  const scrollPanelToBottom = (el: HTMLDivElement): void => {
    el.scrollTop = el.scrollHeight;
    lastProgrammaticTopRef.current = el.scrollTop;
  };

  // The conversation paints only the last window of messages (see
  // `chatWindow.ts`): a long run holds thousands of them and every row is
  // links, buttons and formatted text. `windowStart` is the index in the
  // PAINTED list where the slice begins; the question search and the links
  // above the panel read the FULL `messages` prop, only painting is windowed.
  const [windowStart, setWindowStart] = useState<number>(() => initialWindowStart(painted.length));
  // Two readings kept for that anchor: the height of the list before "Show
  // earlier messages" inserted rows above the reading position, and the offset
  // that was being read; the new offset is restored in the layout pass so the
  // reading position never moves.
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
    const count = painted.length;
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
  }, [painted.length]);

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
  }, [windowStart, painted.length]);

  // A reply target is a link to a message that may be older than the painted
  // window: widen the window (in the layout pass, before paint) so the
  // quoted message is on screen.
  useLayoutEffect(() => {
    if (replyToId === null) return;
    const index = painted.findIndex((m) => m.id === replyToId);
    if (index < 0) return;
    setWindowStart((prev) => revealStart(prev, index));
  }, [replyToId, painted]);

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
    setWindowStart(initialWindowStart(painted.length));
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

  /** Who and what the composer is replying to (a name and a cut text, no id). */
  const replyRow = useMemo(() => {
    if (replyToId === null) return null;
    const target = painted.find((m) => m.id === replyToId);
    if (target === undefined) return null;
    const author = conversationAuthorLabel(target, participantNames);
    return { author, text: clipText(formatPwnAgentMessageText(target)) };
  }, [replyToId, painted, participantNames]);

  /**
   * The composer's textarea grows with its text to `COMPOSER_MAX_ROWS` lines
   * and then scrolls. `field-sizing: content` does it in CSS where the
   * browser supports it; the height is also set here from the scroll height
   * so the box grows everywhere else (and is reset to one row on send).
   */
  useLayoutEffect(() => {
    const el = composerRef.current;
    if (!el) return;
    const style = window.getComputedStyle(el) as CSSStyleDeclaration & { fieldSizing?: string };
    if (style.fieldSizing === "content") return;
    const maxHeight = COMPOSER_LINE_HEIGHT * COMPOSER_MAX_ROWS;
    el.style.height = "auto";
    const content = el.scrollHeight - COMPOSER_PAD_Y;
    const next = Math.min(maxHeight, Math.max(COMPOSER_LINE_HEIGHT, content));
    el.style.height = `${next + COMPOSER_PAD_Y}px`;
    el.style.overflowY = content > maxHeight ? "auto" : "hidden";
  }, [chatText, composer.kind]);

  return (
    <div class="flex min-h-0 flex-1 flex-col overflow-hidden">
      <div class="relative min-h-0 flex-1">
        <div
          ref={chatScrollRef}
          onScroll={onChatScroll}
          class="absolute inset-0 overflow-y-auto p-3"
          aria-label="Conversation messages"
        >
          {rows.length === 0 ? (
            <p class="text-xs text-neutral-400">
              Nothing to read yet. The orchestrator writes here when it needs you or has something
              to report.
            </p>
          ) : (
            <>
              {windowStart > 0 && (
                <button type="button" class={`${BTN} mb-2 w-full`} onClick={showEarlier}>
                  Show earlier messages
                </button>
              )}
              {rows.slice(windowStart).map((row) => (
                <ChatMessageRow
                  key={row.message.id}
                  message={row.message}
                  authorLabel={row.authorLabel}
                  groupStart={row.groupStart}
                  clockLabel={row.clockLabel}
                  dayLabel={row.dayLabel}
                  quoteAuthor={row.quoteAuthor}
                  quoteText={row.quoteText}
                  noticeTone={row.noticeTone}
                  noticeTitle={row.noticeTitle}
                  noticeQuoteAuthor={row.noticeQuoteAuthor}
                  noticeQuoteText={row.noticeQuoteText}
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

      {/* The one status line between the list and the composer: what the board
          is doing now, in plain words. Not a live region: it changes often and
          a screen reader would announce every change. */}
      {statusLine !== "" && (
        <p class="flex-none border-t border-neutral-800 px-3 py-1 text-[11px] text-muted-500">
          {statusLine}
        </p>
      )}

      {/* The footer is always there: a finished run says so instead of
          losing the box, and a run another client controls shows the page's
          own notice. */}
      {composer.kind === "compose" ? (
        <div class="flex-none border-t border-neutral-800">
          <form onSubmit={submit} class="p-3">
            {replyRow !== null && replyToId !== null && (
              <p
                data-reply-to={replyToId}
                class="mb-2 flex min-w-0 items-center gap-2 text-xs text-neutral-400"
              >
                <span class="min-w-0 flex-1 truncate">
                  Replying to{" "}
                  <span class="font-medium text-neutral-300">{replyRow.author}</span>:{" "}
                  {replyRow.text}
                </span>
                <button
                  type="button"
                  class={`flex-none ${LINK_BTN}`}
                  onClick={() => setReplyToId(null)}
                >
                  Clear
                </button>
              </p>
            )}
            <label class="sr-only" for="agents-composer">
              Message the agent
            </label>
            {/* One box: the textarea and the Send button share the bottom row.
                It grows with the text until `COMPOSER_MAX_ROWS` lines, then
                scrolls inside itself. */}
            <div class="flex items-end gap-2 rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 focus-within:border-primary-500">
              <textarea
                id="agents-composer"
                name="agents-composer"
                ref={composerRef}
                rows={1}
                value={chatText}
                onInput={(event) => setChatText(event.currentTarget.value)}
                onKeyDown={onComposerKeyDown}
                aria-describedby="agents-composer-hint"
                placeholder="Tell the agent what to do next…"
                style={{ maxHeight: `${COMPOSER_MAX_ROWS * 1.5}rem`, fieldSizing: "content" }}
                class="min-w-0 flex-1 resize-none border-0 bg-transparent text-sm leading-6 text-neutral-100 outline-none placeholder:text-neutral-400 [field-sizing:content]"
              />
              <button
                type="submit"
                class={`${BTN_PRIMARY} flex-none`}
                disabled={posting || chatText.trim().length === 0}
              >
                {posting ? "Sending…" : "Send"}
              </button>
            </div>
            <div class="mt-1 flex flex-wrap items-center gap-2">
              {participants.length > 0 && (
                <>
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
                </>
              )}
              <p id="agents-composer-hint" class="whitespace-nowrap text-[11px] text-muted-500">
                Enter to send · Shift+Enter for new line
              </p>
            </div>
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
