/** @jsxImportSource preact */
import { useEffect, useRef, useState } from "preact/hooks";
import type { HuntApprovalItem } from "@/api/hunt/types";
import { formatDateTimeShort } from "@/utils/formatTimestamp";
import {
  actionHost,
  actionReason,
  actionSummary,
  approvalDecidable,
  askId,
  askTitle,
  composerKeyAction,
  deciderNote,
  positionLabel,
  questionSummary,
  questionText,
  resolveQuestionLink,
  routeTemplateRows,
  type Ask,
  type Asks,
  type QuestionLink,
} from "./asks";
import { BTN, BTN_PRIMARY, DIALOG_CLS, FIELD_LABEL_CLS, INPUT_CLS } from "./agentsUi";
import { useModalDialog } from "./useModalDialog";

const TITLE_ID = "agents-ask-modal-title";

export interface DecidedElsewhere {
  approvalId: number;
  /** Last data the page saw of that approval (so the modal still shows it). */
  approval: HuntApprovalItem | null;
}

export interface QuestionElsewhere {
  taskId: string;
  title: string;
  question: string;
}

export interface AskModalProps {
  /** Whether the modal is open (never opened by the app itself, only by a click). */
  open: boolean;
  onClose: () => void;
  /** Everything the run is waiting on the person for (approvals first). */
  asks: Asks;
  /** 0-based index in `asks.all` of the ask the modal shows. */
  index: number;
  onIndexChange: (next: number) => void;
  decidingId: number | null;
  decisionReasons: Record<number, string>;
  onReasonChange: (approvalId: number, value: string) => void;
  onDecide: (approval: HuntApprovalItem, decision: "approved" | "rejected") => void;
  /** An approval the person was looking at that was decided somewhere else. */
  decidedElsewhere: DecidedElsewhere | null;
  onDismissDecidedElsewhere: () => void;
  /** A question the person was looking at that was answered somewhere else. */
  questionElsewhere: QuestionElsewhere | null;
  /** Open a task whose question cannot be answered inline. */
  onOpenTask: (taskId: string) => void;
  /**
   * The fresh data of a STILL-PENDING approval that just stopped being this
   * caller's to decide (`can_decide` flipped to false on a live re-read, so it
   * left `asks`): the modal holds it read-only instead of claiming nothing is
   * waiting. Null when there is none.
   */
  pendingReadOnly?: HuntApprovalItem | null;
  /** Answer a `awaiting_human` question: replies to `replyToId`; null on success or the error. */
  onAnswer: (taskId: string, text: string, replyToId: number | null) => Promise<string | null>;
  /** Drafts, keyed by task id: kept across navigation and modal close. */
  answerDrafts: Record<string, string>;
  onAnswerDraft: (taskId: string, value: string) => void;
  /** The chat messages the question link is resolved from (same rule as the notice). */
  messages: ReadonlyArray<{
    id: number;
    kind: string;
    task_id: string | null;
    in_reply_to: number | null;
  }>;
  /** Error of the last decision or answer (kept while the modal stays open). */
  actionError: string | null;
  /** Decision or answer in flight: buttons disabled (the second click of a double click lands here). */
  busy: boolean;
}

/**
 * The detail behind the floating notice: FULL reason, host, time, the request
 * rows, the decision buttons and the optional decision reason; or, for a task
 * waiting on the person, the whole question and a box to answer it.
 *
 * Native `<dialog>` via `useModalDialog`: Escape closes WITHOUT deciding and
 * focus returns to whatever had it. The decision reason box never decides on
 * Enter (Enter in a single-line input arrives on the form; there is no
 * implicit-submit button inside a form here — the buttons sit outside it).
 * The modal is tall at most 85vh with its body scrolling, so the buttons are
 * always visible, and long unbroken words wrap instead of widening it.
 *
 * When the ask the modal is showing is decided somewhere else while it is
 * open, the modal keeps that ask's data on screen and drops Approve/Reject:
 * only «Next» (to the next pending ask) or «Close» remain. The same holds for
 * a question answered elsewhere. A question whose message cannot be pointed
 * at with certainty (`resolveQuestionLink` not `linked`) shows an «Open task»
 * button instead of a text field: the server only resumes a task when the
 * reply names its own question.
 *
 * Approve/Reject/Reason exist ONLY while the server says `can_decide:
 * true` on that approval; `false` or missing is a read-only view that prints
 * «Who decides» with the server's `decider_label` (and `decider_reason` when
 * sent). Nothing here derives the rule from `decider`, `status` or the token.
 */
export function AskModal({
  open,
  onClose,
  asks,
  index,
  onIndexChange,
  decidingId,
  decisionReasons,
  onReasonChange,
  onDecide,
  decidedElsewhere,
  onDismissDecidedElsewhere,
  questionElsewhere,
  onOpenTask,
  pendingReadOnly = null,
  onAnswer,
  answerDrafts,
  onAnswerDraft,
  messages,
  actionError,
  busy,
}: AskModalProps) {
  // `useModalDialog` restores whatever had focus when the modal opened; if
  // that node was re-rendered away while the modal was up (the notice
  // re-renders on a new count), put focus back on the notice's own trigger
  // instead of leaving the keyboard on the page body.
  const refocusTrigger = (): void => {
    window.setTimeout(() => {
      const active = document.activeElement;
      if (active && active !== document.body) return;
      const trigger = document.querySelector<HTMLElement>(
        "[data-ask-details], [data-ask-answer]",
      );
      trigger?.focus();
    }, 0);
  };
  const dialogRef = useModalDialog(open, () => {
    onClose();
    refocusTrigger();
  });
  const [answering, setAnswering] = useState(false);
  const [answerError, setAnswerError] = useState<string | null>(null);
  const answerRef = useRef<HTMLTextAreaElement | null>(null);
  const answerIdRef = useRef<string>("");

  const total = asks.all.length;
  const safeIndex = total === 0 ? -1 : Math.min(Math.max(index, 0), total - 1);
  const ask: Ask | null = safeIndex >= 0 ? asks.all[safeIndex] : null;
  const askKey = ask === null ? "" : askId(ask);

  // A different ask in the box: its own error. Its draft is kept per task id
  // (in the parent) so navigating away and back never loses what was typed.
  useEffect(() => {
    if (askKey === answerIdRef.current) return;
    answerIdRef.current = askKey;
    setAnswerError(null);
  }, [askKey]);

  // Focus the answer box when a question opens (it is the one field the
  // person came to type in); the decision modal leaves focus on the dialog.
  useEffect(() => {
    if (!open) return;
    if (ask !== null && ask.kind === "question") {
      const id = window.setTimeout(() => answerRef.current?.focus(), 0);
      return () => window.clearTimeout(id);
    }
    return undefined;
  }, [open, askKey]);

  // The view the modal is showing right now. A decided-elsewhere approval (or
  // question) wins over `asks`: its data stays on screen with no
  // Approve/Reject and no text field.
  const showDecidedElsewhere = decidedElsewhere !== null;
  const showQuestionElsewhere = questionElsewhere !== null;
  const currentApproval: HuntApprovalItem | null =
    ask !== null && ask.kind === "approval" ? ask.approval : null;
  // An approval the server stopped letting this caller decide (`can_decide`
  // flipped to false on a live re-read) leaves `asks` (`buildAsks` drops it)
  // and the page hands it here as `pendingReadOnly`: the modal keeps showing
  // it, read-only — it never says «nothing waiting» about a request that is
  // still pending, and never keeps the stale buttons.
  const readOnlyApproval = pendingReadOnly !== null && pendingReadOnly.status === "pending" ? pendingReadOnly : null;
  // Only when NOTHING else is on screen: a QUESTION selected must never turn
  // into the stale approval `pendingReadOnly` is holding.
  const showReadOnlyApproval =
    !showDecidedElsewhere &&
    !showQuestionElsewhere &&
    ask === null &&
    readOnlyApproval !== null;
  const viewApproval: HuntApprovalItem | null = showDecidedElsewhere
    ? decidedElsewhere.approval
    : currentApproval !== null
      ? currentApproval
      : showReadOnlyApproval
        ? readOnlyApproval
        : null;
  const viewQuestion: QuestionElsewhere | null =
    showQuestionElsewhere
      ? questionElsewhere
      : ask !== null && ask.kind === "question"
        ? { taskId: ask.taskId, title: ask.task.title ?? "", question: questionText(ask.task) }
        : null;
  const isDecidedView = showDecidedElsewhere || showQuestionElsewhere;
  // The server's `can_decide` is the ONLY thing that draws Approve/Reject.
  // False or missing -> the approval is read-only here: the decider note and
  // no buttons. Re-read on every render, so a live update to `can_decide:
  // false` while the modal is open takes the buttons away.
  const decidable =
    !isDecidedView && ask !== null && ask.kind === "approval" && approvalDecidable(ask.approval);
  const viewTaskId = viewQuestion !== null ? viewQuestion.taskId : null;
  const link: QuestionLink | null =
    viewTaskId !== null && !isDecidedView ? resolveQuestionLink(viewTaskId, messages) : null;
  const canAnswerInline = link !== null && link.reason === "linked";
  const draft = viewTaskId !== null ? (answerDrafts[viewTaskId] ?? "") : "";

  const submitAnswer = async (): Promise<void> => {
    if (viewTaskId === null || !canAnswerInline || answering || busy) return;
    const text = draft.trim();
    if (text.length === 0) return;
    setAnswering(true);
    setAnswerError(null);
    try {
      const message = await onAnswer(viewTaskId, text, link!.replyToId);
      if (message !== null) {
        setAnswerError(message);
        return;
      }
    } finally {
      setAnswering(false);
    }
  };

  const onAnswerKeyDown = (event: KeyboardEvent): void => {
    const action = composerKeyAction({
      key: event.key,
      shiftKey: event.shiftKey,
      ctrlKey: event.ctrlKey,
      metaKey: event.metaKey,
      altKey: event.altKey,
      repeat: event.repeat,
      isComposing: event.isComposing,
      keyCode: event.keyCode,
      text: draft,
      sending: answering || busy,
      listOpen: false,
    });
    if (action === "ignore") return;
    if (action === "newline") return; // let the box insert the line break
    event.preventDefault();
    if (action === "send") void submitAnswer();
  };

  const title = showDecidedElsewhere
    ? "Approval already decided"
    : showQuestionElsewhere
      ? "Question already answered"
      : ask === null
        ? showReadOnlyApproval
          ? "Approval needed"
          : "Waiting for you"
        : modalTitle(ask, asks);
  // The prev/next position counts within the current KIND, matching the
  // counter in the title: «2 of 3» approvals next to «2 of 5» asks would be
  // two numbers saying different things. Recomputed from the current ask
  // (a decided-elsewhere ask has no position: it is no longer in the list).
  const kindTotal =
    ask === null || ask.kind !== "approval" ? 0 : asks.approvals.length;
  const kindIndex =
    ask === null || ask.kind !== "approval" ? -1 : asks.approvals.indexOf(ask);
  // «Next» is offered on a decided-elsewhere view only when another ask is
  // still pending (or a question); otherwise only Close remains.
  const hasNextAfterDecided = isDecidedView && total > 0;
  const nextIndexAfterDecided =
    total === 0 ? -1 : Math.min(Math.max(safeIndex, 0), total - 1);

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={TITLE_ID}
      data-ask-modal="true"
      class={`${DIALOG_CLS} w-[92vw] max-w-xl`}
    >
      <div class="flex min-h-0 flex-col" data-ask-modal-body="true">
        <div class="flex flex-none items-baseline gap-2">
          <h2 id={TITLE_ID} class="min-w-0 flex-1 break-words text-sm font-semibold text-neutral-50">
            {title}
          </h2>
        </div>

        <div class="mt-3 min-h-0 flex-1 space-y-3 overflow-y-auto pr-1 text-xs" data-ask-modal-scroll="true">
          {isDecidedView ? (
            <>
              <p
                role="status"
                class="break-words rounded-md border border-neutral-700 bg-neutral-800/60 px-2.5 py-2 text-[11px] text-neutral-200"
                data-ask-decided-elsewhere="true"
              >
                {showDecidedElsewhere
                  ? "This approval was already decided somewhere else. Nothing was decided here."
                  : "This question was already answered somewhere else. Nothing was sent here."}
              </p>
              {viewApproval !== null && (
                <ApprovalDetails
                  approval={viewApproval}
                  reason={decisionReasons[viewApproval.id] ?? ""}
                  onReasonChange={null}
                />
              )}
              {viewQuestion !== null && (
                <QuestionDetails
                  title={viewQuestion.title}
                  question={viewQuestion.question}
                  link={null}
                  text=""
                  onText={null}
                  onKeyDown={null}
                  textareaRef={null}
                  error={null}
                  busy={true}
                  readOnly
                />
              )}
            </>
          ) : ask === null ? (
            showReadOnlyApproval && viewApproval !== null ? (
              <ApprovalDetails
                approval={viewApproval}
                reason=""
                onReasonChange={null}
                readOnly
              />
            ) : (
              <p class="text-xs text-neutral-300" data-ask-modal-gone="true">
                Nothing is waiting for you here any more.
              </p>
            )
          ) : ask.kind === "approval" ? (
            <ApprovalDetails
              approval={ask.approval}
              reason={decisionReasons[ask.approval.id] ?? ""}
              onReasonChange={(value) => onReasonChange(ask.approval.id, value)}
              readOnly={!decidable}
            />
          ) : (
            <QuestionDetails
              title={questionSummary(ask.task)}
              question={questionText(ask.task)}
              link={link}
              text={draft}
              onText={(value) => onAnswerDraft(ask.taskId, value)}
              onKeyDown={onAnswerKeyDown}
              textareaRef={answerRef}
              error={answerError}
              busy={answering || busy}
            />
          )}

          {!isDecidedView && actionError !== null && (
            <p
              role="alert"
              class="break-words rounded-md border border-danger-800 bg-danger-900/20 px-2.5 py-2 text-[11px] text-danger-300"
              data-ask-modal-error="true"
            >
              {actionError}
            </p>
          )}
        </div>

        <div class="mt-3 flex flex-none flex-wrap items-center gap-2 border-t border-neutral-800 pt-3">
          {!isDecidedView && ask !== null && ask.kind === "approval" && kindTotal > 1 && (
            <>
              <button
                type="button"
                disabled={kindIndex <= 0}
                onClick={() => onIndexChange(safeIndex - 1)}
                class={BTN}
                data-ask-modal-prev="true"
              >
                ‹ Previous
              </button>
              <span class="flex-none text-[11px] text-neutral-400" data-ask-modal-position="true">
                {positionLabel(kindIndex, kindTotal)}
              </span>
              <button
                type="button"
                disabled={kindIndex >= kindTotal - 1}
                onClick={() => onIndexChange(safeIndex + 1)}
                class={BTN}
                data-ask-modal-next="true"
              >
                Next ›
              </button>
            </>
          )}
          {hasNextAfterDecided && (
            <button
              type="button"
              class={BTN}
              onClick={() => {
                onDismissDecidedElsewhere();
                onIndexChange(nextIndexAfterDecided);
              }}
              data-ask-modal-next="true"
            >
              Next ›
            </button>
          )}
          <span class="flex-1" />
          {decidable && ask !== null && ask.kind === "approval" && (
            <>
              <button
                type="button"
                disabled={busy}
                onClick={() => onDecide(ask.approval, "rejected")}
                class={BTN}
                data-ask-modal-reject="true"
              >
                Reject
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => onDecide(ask.approval, "approved")}
                class={BTN_PRIMARY}
                data-ask-modal-approve="true"
              >
                {decidingId === ask.approval.id ? "Deciding…" : "Approve"}
              </button>
            </>
          )}
          {!isDecidedView && ask !== null && ask.kind === "question" && canAnswerInline && (
            <button
              type="button"
              disabled={answering || busy || draft.trim().length === 0}
              onClick={() => void submitAnswer()}
              class={BTN_PRIMARY}
              data-ask-modal-send="true"
            >
              {answering ? "Sending…" : "Send answer"}
            </button>
          )}
          {!isDecidedView && ask !== null && ask.kind === "question" && !canAnswerInline && (
            <button
              type="button"
              class={BTN_PRIMARY}
              onClick={() => {
                onOpenTask(ask.taskId);
                onClose();
                refocusTrigger();
              }}
              data-ask-modal-open-task="true"
            >
              Open task
            </button>
          )}
          <button
            type="button"
            class={BTN}
            onClick={() => {
              onClose();
              refocusTrigger();
            }}
            data-ask-modal-close="true"
          >
            Close
          </button>
        </div>
      </div>
    </dialog>
  );
}

function modalTitle(ask: Ask, asks: Asks): string {
  if (ask.kind === "question") {
    const i = asks.questions.indexOf(ask);
    return asks.questions.length > 1
      ? `Question for you · ${positionLabel(i, asks.questions.length)}`
      : "Question for you";
  }
  const approvalIndex = asks.approvals.indexOf(ask);
  return askTitle(ask, approvalIndex, asks.approvals.length);
}

function ApprovalDetails({
  approval,
  reason,
  onReasonChange,
  readOnly = false,
}: {
  approval: HuntApprovalItem;
  reason: string;
  /** Null in the decided-elsewhere view: the reason box is not editable. */
  onReasonChange: ((value: string) => void) | null;
  /**
   * The caller cannot decide this one (`can_decide` false or missing): no
   * reason box, and the decider the server names is read out verbatim under
   * «Who decides» (`decider_label`, then `decider_reason` when sent).
   */
  readOnly?: boolean;
}) {
  const summary = actionSummary(approval.action);
  const route = routeTemplateRows(approval.action.route_template);
  const inputId = `approval-reason-${approval.id}`;
  // A plain-path route_template is already the path read on the first line
  // («POST /password-reset»): showing it again under «Parameters» repeats it.
  const plainPath = route.kind === "text" && summary.line.includes(route.text);
  const decider = readOnly ? deciderNote(approval) : null;
  return (
    <div class="space-y-3">
      <dl class="space-y-1.5">
        <Row label="Request" value={summary.line} mono />
        <Row label="Host" value={actionHost(approval.action)} mono />
        <Row label="Requested" value={formatDateTimeShort(approval.requested_at)} />
      </dl>
      {readOnly && decider !== null && (
        <section aria-label="Who decides" data-ask-modal-decider="true">
          <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-500">Who decides</h3>
          <p class="mt-1 break-words text-xs text-neutral-100" data-ask-modal-decider-label="true">
            {decider.label}
          </p>
          {decider.reason !== null && (
            <p
              class="mt-1 whitespace-pre-wrap break-words text-xs text-neutral-300 [overflow-wrap:anywhere]"
              data-ask-modal-decider-reason="true"
            >
              {decider.reason}
            </p>
          )}
        </section>
      )}
      <section aria-label="Reason">
        <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-500">Reason</h3>
        <p
          class="mt-1 whitespace-pre-wrap break-words text-xs text-neutral-100 [overflow-wrap:anywhere]"
          data-ask-modal-reason="true"
        >
          {actionReason(approval.action)}
        </p>
      </section>
      {!plainPath && (
        <section aria-label="Parameters">
          <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-500">Parameters</h3>
          {route.kind === "rows" ? (
            <dl class="mt-1.5 space-y-1" data-ask-modal-params="rows">
              {route.rows.map(([key, value]) => (
                <div key={key} class="flex gap-2">
                  <dt
                    class="w-28 flex-none break-words font-mono text-[11px] text-muted-500 [overflow-wrap:anywhere]"
                    title={key}
                  >
                    {key}
                  </dt>
                  <dd
                    class="min-w-0 flex-1 whitespace-pre-wrap break-words font-mono text-[11px] text-neutral-100 [overflow-wrap:anywhere]"
                    data-ask-param-value={key}
                  >
                    {value}
                  </dd>
                </div>
              ))}
            </dl>
          ) : route.kind === "text" ? (
            <p
              class="mt-1.5 whitespace-pre-wrap break-words rounded-md border border-neutral-800 bg-neutral-900 px-2.5 py-1.5 font-mono text-[11px] text-neutral-100 [overflow-wrap:anywhere]"
              data-ask-modal-params="text"
            >
              {route.text}
            </p>
          ) : (
            <p class="mt-1.5 text-[11px] text-neutral-400" data-ask-modal-params="empty">
              No parameters recorded.
            </p>
          )}
        </section>
      )}
      {!readOnly && onReasonChange !== null && (
        <div>
          <label class={FIELD_LABEL_CLS} for={inputId}>
            Decision reason (optional)
          </label>
          <input
            id={inputId}
            name={inputId}
            type="text"
            placeholder="Why you approve or reject (optional)"
            value={reason}
            onInput={(event) => onReasonChange(event.currentTarget.value)}
            class={`${INPUT_CLS} mt-1`}
            data-ask-reason-input="true"
          />
        </div>
      )}
    </div>
  );
}

function Row({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) {
  return (
    <div class="flex gap-2">
      <dt class="w-20 flex-none text-muted-500">{label}</dt>
      <dd
        class={`min-w-0 flex-1 break-words text-neutral-100 [overflow-wrap:anywhere] ${mono ? "font-mono text-[11px]" : ""}`}
      >
        {value}
      </dd>
    </div>
  );
}

function QuestionDetails({
  title,
  question,
  link,
  text,
  onText,
  onKeyDown,
  textareaRef,
  error,
  busy,
  readOnly = false,
}: {
  title: string;
  question: string;
  link: QuestionLink | null;
  text: string;
  onText: ((value: string) => void) | null;
  onKeyDown: ((event: KeyboardEvent) => void) | null;
  textareaRef: { current: HTMLTextAreaElement | null } | null;
  error: string | null;
  busy: boolean;
  readOnly?: boolean;
}) {
  const canAnswer = !readOnly && onText !== null && link !== null && link.reason === "linked";
  return (
    <div class="space-y-3">
      <dl class="space-y-1.5">
        <Row label="Task" value={title || "Task"} />
      </dl>
      <section aria-label="Question">
        <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-500">Question</h3>
        <p
          class="mt-1.5 whitespace-pre-wrap break-words rounded-md border border-neutral-800 bg-neutral-900 px-2.5 py-1.5 text-xs text-neutral-100 [overflow-wrap:anywhere]"
          data-ask-modal-question="true"
        >
          {question}
        </p>
        {!readOnly && link !== null && !canAnswer && (
          <p class="mt-1 text-[11px] text-neutral-400" data-ask-modal-link-notice="true">
            {link.reason === "ambiguous"
              ? "Several open questions name this task: open the task to answer it."
              : "The question message is not in the loaded conversation: open the task to answer it."}
          </p>
        )}
      </section>
      {canAnswer && (
        <div>
          <label class={FIELD_LABEL_CLS} for="agents-answer-text">
            Your answer
          </label>
          <textarea
            id="agents-answer-text"
            name="agents-answer-text"
            ref={textareaRef}
            rows={4}
            value={text}
            disabled={busy}
            onInput={(event) => onText?.(event.currentTarget.value)}
            onKeyDown={onKeyDown ?? undefined}
            aria-describedby="agents-answer-hint"
            placeholder="Answer the agent…"
            class={`${INPUT_CLS} mt-1 resize-y disabled:opacity-60`}
            data-ask-answer-input="true"
          />
          <p id="agents-answer-hint" class="mt-1 text-[11px] text-neutral-400">
            Enter to send · Shift+Enter for new line
          </p>
          {error !== null && (
            <p
              role="alert"
              class="mt-1 break-words rounded-md border border-danger-800 bg-danger-900/20 px-2 py-1.5 text-[11px] text-danger-300"
              data-ask-answer-error="true"
            >
              {error}
            </p>
          )}
        </div>
      )}
    </div>
  );
}
