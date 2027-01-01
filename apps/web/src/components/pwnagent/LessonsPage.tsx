/** @jsxImportSource preact */
import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import { EmptyState } from "@/components/EmptyState";
import {
  BTN,
  BTN_DANGER,
  BTN_PRIMARY,
  CHIP_CLS,
  FIELD_LABEL_CLS,
  INPUT_CLS,
  LINK_BTN,
  SELECT_CLS,
} from "@/components/agents/agentsUi";
import { CatalogTabs } from "./CatalogTabs";
import {
  activateLesson,
  archiveLesson,
  deleteLesson,
  editLesson,
  listLessons,
} from "@/api/lessons/calls";
import { whoAmI } from "@/api/auth/calls";
import type { Lesson, LessonKind } from "@/api/lessons/types";
import { formatTimestamp } from "@/utils/formatTimestamp";
import {
  DEFAULT_FILTERS,
  INTRO_SENTENCE,
  MAX_TEXT_CHARS,
  READ_ONLY_NOTE,
  actionLabel,
  actionsFor,
  appendLessons,
  draftFromLesson,
  editRequest,
  emptyState,
  factsOf,
  failureText,
  hostAllowed,
  kindLabel,
  listParams,
  matchesFilters,
  pageFull,
  primaryActionFor,
  refusalText,
  rowStillListed,
  statusLabel,
  type EditDraft,
  type LessonAction,
  type LessonFilters,
} from "./lessonsModel";

/** Rows asked per page. The server accepts 1..500 and bounds no total here. */
const PAGE_SIZE = 50;

/** Short wait before a typed query is sent (the control stays instant). */
const QUERY_DEBOUNCE_MS = 250;

const TEXTAREA_CLS =
  "mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500";

const STATUS_OPTIONS: Array<{ value: LessonFilters["status"]; label: string }> = [
  { value: "proposed", label: "Proposed" },
  { value: "active", label: "Active" },
  { value: "archived", label: "Archived" },
  { value: "all", label: "All" },
];

const KIND_OPTIONS: Array<{ value: LessonKind; label: string }> = [
  { value: "technique", label: "Technique" },
  { value: "false_positive", label: "False positive" },
  { value: "target_fact", label: "Target fact" },
  { value: "preference", label: "Preference" },
];

/** The status chip: quiet neutral tones, never the danger palette (that is for failures). */
function statusChipClass(status: Lesson["status"]): string {
  switch (status) {
    case "active":
      return "rounded bg-neutral-800 px-1.5 py-0.5 text-[11px] font-medium text-success-300";
    case "proposed":
      return "rounded bg-neutral-800 px-1.5 py-0.5 text-[11px] font-medium text-primary-300";
    case "archived":
      return "rounded bg-neutral-800 px-1.5 py-0.5 text-[11px] font-medium text-neutral-400";
  }
}

/** The message of a refusal (`422`) for this lesson, when there is one. */
function refusalFor(refusals: Record<number, string>, id: number): string | null {
  return Object.prototype.hasOwnProperty.call(refusals, id) ? (refusals[id] ?? null) : null;
}

/**
 * Lesson review (/agents/lessons): what the agents propose to remember and a
 * person approves. Reads with any token; the write buttons only appear when
 * `whoAmI()` says the token is `full`.
 */
export function LessonsPage() {
  const [filters, setFilters] = useState<LessonFilters>(DEFAULT_FILTERS);
  /** The query the list was actually asked for (it lags behind the typed one). */
  const [appliedQuery, setAppliedQuery] = useState("");
  const [lessons, setLessons] = useState<Lesson[]>([]);
  const [phase, setPhase] = useState<"loading" | "ready" | "error">("loading");
  const [error, setError] = useState<string | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const [loadMoreError, setLoadMoreError] = useState<string | null>(null);
  const [moreAvailable, setMoreAvailable] = useState(false);

  /** `null` while `whoAmI()` is unanswered: no button is painted until the scope is known. */
  const [scope, setScope] = useState<"full" | "agent" | null>(null);
  /** `whoAmI()` failed: no buttons and a short note with Retry (never "loading" forever). */
  const [scopeFailed, setScopeFailed] = useState(false);
  const editable = scope === "full";

  /** In-flight row action per lesson (the double-click guard). */
  const [busyIds, setBusyIds] = useState<Record<number, LessonAction | undefined>>({});
  /** `422` sentence per lesson, shown beside it. */
  const [refusals, setRefusals] = useState<Record<number, string>>({});
  /** Row-level failures that are not a `422` (network, 404, 403...). */
  const [rowErrors, setRowErrors] = useState<Record<number, string>>({});
  /** The lesson whose delete is armed ("Confirm delete" is the second click). */
  const [confirmDeleteId, setConfirmDeleteId] = useState<number | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [editingId, setEditingId] = useState<number | null>(null);
  const [draft, setDraft] = useState<EditDraft | null>(null);
  const [draftProblem, setDraftProblem] = useState<string | null>(null);

  const listTicket = useRef(0);
  const mounted = useRef(true);
  const debounceTimer = useRef<number | null>(null);
  const listRef = useRef<HTMLDivElement | null>(null);
  /**
   * The list on screen now, readable from a late answer without a stale
   * closure: `applyLessons` writes it and `setLessons` synchronously, so a
   * decision taken after an await (a filter change, a second answer) reads the
   * rows that are actually shown and not the ones of the render of the click.
   */
  const lessonsRef = useRef<Lesson[]>([]);
  /** Whether "Load more" was offered by the last list answer. */
  const moreRef = useRef(false);
  /**
   * Where focus goes once the next render has painted: a lesson row, the list
   * head, or the Edit button of a lesson (when its editor closes).
   */
  const focusAfterRender = useRef<{ kind: "row"; id: number } | { kind: "top" } | { kind: "edit"; id: number } | null>(null);
  /**
   * The synchronous guard: a second click landing before Preact re-renders
   * still sees the previous `busyIds` state, so the ref is what stops it.
   */
  const busyRef = useRef<Record<number, LessonAction | undefined>>({});
  /** The filters the list on screen was asked for (read by late answers). */
  const appliedFiltersRef = useRef<LessonFilters>(DEFAULT_FILTERS);
  /** Current `editingId`, readable from a late answer without a stale closure. */
  const editingIdRef = useRef<number | null>(null);
  /** The page title: the focus fallback when the list has no row left. */
  const titleRef = useRef<HTMLHeadingElement | null>(null);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      if (debounceTimer.current !== null) window.clearTimeout(debounceTimer.current);
    };
  }, []);

  const loadScope = useCallback((): void => {
    setScopeFailed(false);
    whoAmI()
      .then((answer) => {
        if (!mounted.current) return;
        setScope(answer.scope);
      })
      .catch(() => {
        if (!mounted.current) return;
        setScope(null);
        setScopeFailed(true);
      });
  }, []);

  useEffect(() => {
    loadScope();
  }, [loadScope]);

  // A typed query waits a short beat before it is asked for; a status or kind
  // change goes out at once.
  const onQueryInput = (value: string): void => {
    setFilters((prev) => ({ ...prev, query: value }));
    if (debounceTimer.current !== null) window.clearTimeout(debounceTimer.current);
    debounceTimer.current = window.setTimeout(() => {
      debounceTimer.current = null;
      if (mounted.current) setAppliedQuery(value);
    }, QUERY_DEBOUNCE_MS);
  };

  const onStatusChange = (value: LessonFilters["status"]): void => {
    if (debounceTimer.current !== null) {
      window.clearTimeout(debounceTimer.current);
      debounceTimer.current = null;
    }
    setAppliedQuery(filters.query);
    setFilters((prev) => ({ ...prev, status: value }));
  };

  const onKindChange = (value: LessonKind | ""): void => {
    if (debounceTimer.current !== null) {
      window.clearTimeout(debounceTimer.current);
      debounceTimer.current = null;
    }
    setAppliedQuery(filters.query);
    setFilters((prev) => ({ ...prev, kind: value }));
  };

  const appliedFilters: LessonFilters = { ...filters, query: appliedQuery };

  /**
   * Put a list on screen and keep `lessonsRef` in step with it: `setLessons` is
   * flushed by Preact on a microtask, so a late answer reading render state
   * would see the rows of the render that started the action. Every write to
   * the list goes through here.
   */
  const applyLessons = (next: Lesson[]): void => {
    lessonsRef.current = next;
    setLessons(next);
  };

  /**
   * Load the first page for `appliedFilters`: the one path used by the effect
   * on a filter change and by Retry after a failed load. A newer request bumps
   * the ticket, so an older answer (or its failure) is dropped.
   */
  const loadFirstPage = useCallback((): void => {
    const ticket = ++listTicket.current;
    const asked = appliedFiltersRef.current;
    setPhase("loading");
    setError(null);
    setLoadMoreError(null);
    applyLessons([]);
    setMoreAvailable(false);
    moreRef.current = false;
    void (async () => {
      try {
        const res = await listLessons(listParams(asked, PAGE_SIZE, 0));
        if (!mounted.current || ticket !== listTicket.current) return;
        applyLessons(res.data);
        setMoreAvailable(pageFull(res.data.length, PAGE_SIZE));
        moreRef.current = pageFull(res.data.length, PAGE_SIZE);
        setPhase("ready");
      } catch (err) {
        if (!mounted.current || ticket !== listTicket.current) return;
        setError(failureText(err, "Failed to load lessons."));
        setPhase("error");
      }
    })();
  }, []);

  // The list: one request per filter set.
  useEffect(() => {
    appliedFiltersRef.current = appliedFilters;
    loadFirstPage();
    // `appliedFilters` is rebuilt each render; its three fields are the identity.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [appliedFilters.status, appliedFilters.kind, appliedFilters.query, loadFirstPage]);

  const loadMore = useCallback(async (): Promise<void> => {
    const ticket = listTicket.current;
    setLoadingMore(true);
    setLoadMoreError(null);
    try {
      const res = await listLessons(listParams(appliedFilters, PAGE_SIZE, lessons.length));
      if (!mounted.current || ticket !== listTicket.current) return;
      applyLessons(appendLessons(lessonsRef.current, res.data));
      setMoreAvailable(pageFull(res.data.length, PAGE_SIZE));
      moreRef.current = pageFull(res.data.length, PAGE_SIZE);
    } catch (err) {
      if (!mounted.current || ticket !== listTicket.current) return;
      setLoadMoreError(failureText(err, "Failed to load more lessons."));
    } finally {
      if (mounted.current) setLoadingMore(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [appliedFilters.status, appliedFilters.kind, appliedFilters.query, lessons.length]);

  const retryFirstPage = (): void => {
    loadFirstPage();
  };

  const clearLessonMessage = (id: number): void => {
    setRefusals((prev) => {
      if (!(id in prev)) return prev;
      const next = { ...prev };
      delete next[id];
      return next;
    });
    setRowErrors((prev) => {
      if (!(id in prev)) return prev;
      const next = { ...prev };
      delete next[id];
      return next;
    });
  };

  const setRowBusy = (id: number, action: LessonAction | null): void => {
    if (action === null) delete busyRef.current[id];
    else busyRef.current[id] = action;
    setBusyIds((prev) => {
      const next = { ...prev };
      if (action === null) delete next[id];
      else next[id] = action;
      return next;
    });
  };

  /** Whether this lesson has an action in flight (state or the sync ref). */
  const isBusy = (id: number): boolean =>
    busyIds[id] !== undefined || busyRef.current[id] !== undefined;

  /** The row that should take focus after `removedId` leaves the list. */
  const nextFocusTarget = (removedId: number): { kind: "row"; id: number } | { kind: "top" } => {
    const list = lessonsRef.current;
    const index = list.findIndex((lesson) => lesson.id === removedId);
    if (index === -1) return { kind: "top" };
    const neighbour = list[index + 1] ?? list[index - 1];
    return neighbour ? { kind: "row", id: neighbour.id } : { kind: "top" };
  };

  // After a removal or the editor closing: put focus where a keyboard user
  // expects it (the neighbour row, the list head, the Edit button) so it is
  // never dropped onto <body>. With no row left the list head is gone too:
  // focus goes to the page title. The timer runs after the commit: Preact's
  // passive effects can fire before the browser has the new nodes.
  useEffect(() => {
    const target = focusAfterRender.current;
    if (target === null) return;
    focusAfterRender.current = null;
    window.setTimeout(() => {
      if (!mounted.current) return;
      const scope = listRef.current;
      if (target.kind === "top" || scope === null) {
        (scope ?? titleRef.current)?.focus({ preventScroll: false });
        return;
      }
      if (target.kind === "edit") {
        const edit = scope.querySelector<HTMLElement>(
          `[data-lesson-row="${target.id}"] [data-edit-btn]`,
        );
        if (edit) edit.focus();
        else scope.focus();
        return;
      }
      const el = scope.querySelector<HTMLElement>(`[data-lesson-row="${target.id}"]`);
      if (el) el.focus();
      else (titleRef.current ?? scope).focus({ preventScroll: false });
    }, 0);
  }, [lessons, editingId]);

  /**
   * Put a fresh row into the visible list: update it when the current filters
   * still match, or drop it (focusing the neighbour) when they do not. A row
   * that is not in the list (a late answer after a filter change) changes
   * nothing and steals no focus. Returns whether the row was kept, decided
   * from the list in `lessonsRef` (`setLessons` is flushed later, on Preact's
   * microtask, so state cannot answer the caller).
   */
  const settleRow = (fresh: Lesson): boolean => {
    const list = lessonsRef.current;
    if (!rowStillListed(list, fresh.id)) return false;
    if (!matchesFilters(fresh, appliedFiltersRef.current)) {
      focusAfterRender.current = nextFocusTarget(fresh.id);
      applyLessons(list.filter((item) => item.id !== fresh.id));
      return false;
    }
    applyLessons(list.map((lesson) => (lesson.id === fresh.id ? fresh : lesson)));
    return true;
  };

  /**
   * When the visible list empties but the server said the page was full, the
   * rows left are only the ones spent by the actions above: ask for the first
   * page again instead of painting "no lessons" over rows the server still has.
   */
  const refillIfEmptied = (): void => {
    if (lessonsRef.current.length === 0 && moreRef.current) loadFirstPage();
  };

  const onRowAction = async (lesson: Lesson, action: "activate" | "archive" | "delete"): Promise<void> => {
    if (isBusy(lesson.id)) return;
    const previousStatus = lesson.status;
    clearLessonMessage(lesson.id);
    setNotice(null);
    setRowBusy(lesson.id, action);
    try {
      if (action === "delete") {
        await deleteLesson(lesson.id);
        if (!mounted.current) return;
        if (editingIdRef.current === lesson.id) {
          editingIdRef.current = null;
          setEditingId(null);
          setDraft(null);
          setDraftProblem(null);
        }
        const list = lessonsRef.current;
        if (rowStillListed(list, lesson.id)) {
          focusAfterRender.current = nextFocusTarget(lesson.id);
          applyLessons(list.filter((item) => item.id !== lesson.id));
        }
        setNotice("Lesson deleted.");
        refillIfEmptied();
        return;
      }
      const fresh = action === "activate" ? await activateLesson(lesson.id) : await archiveLesson(lesson.id);
      if (!mounted.current) return;
      settleRow(fresh);
      setNotice(
        action === "activate"
          ? previousStatus === "archived"
            ? "Lesson restored."
            : "Lesson approved: the agents can now recall it."
          : "Lesson archived: it is no longer recalled.",
      );
      refillIfEmptied();
    } catch (err) {
      if (!mounted.current) return;
      const refusal = refusalText(err);
      if (refusal !== null) setRefusals((prev) => ({ ...prev, [lesson.id]: refusal }));
      else setRowErrors((prev) => ({ ...prev, [lesson.id]: failureText(err, "The action failed.") }));
    } finally {
      if (mounted.current) {
        setRowBusy(lesson.id, null);
        setConfirmDeleteId((prev) => (prev === lesson.id ? null : prev));
      }
    }
  };

  const onDeleteClick = (lesson: Lesson): void => {
    if (isBusy(lesson.id)) return;
    if (confirmDeleteId !== lesson.id) {
      clearLessonMessage(lesson.id);
      setNotice(null);
      setConfirmDeleteId(lesson.id);
      return;
    }
    void onRowAction(lesson, "delete");
  };

  const openEditor = (lesson: Lesson): void => {
    // One editor at a time: opening another would drop the unsaved draft.
    if (editingIdRef.current !== null && editingIdRef.current !== lesson.id) return;
    clearLessonMessage(lesson.id);
    setNotice(null);
    setDraftProblem(null);
    editingIdRef.current = lesson.id;
    setEditingId(lesson.id);
    setDraft(draftFromLesson(lesson));
  };

  /**
   * Leave the editor: focus returns to that lesson's Edit button (or its row).
   * Only clears when that lesson is still the one open, read from the ref so a
   * late answer for a lesson no longer open cannot close the editor that is.
   */
  const closeEditor = (lessonId: number): void => {
    if (editingIdRef.current !== lessonId) return;
    focusAfterRender.current = { kind: "edit", id: lessonId };
    editingIdRef.current = null;
    setEditingId(null);
    setDraft(null);
    setDraftProblem(null);
  };

  const saveEditor = async (ev: Event, lesson: Lesson): Promise<void> => {
    ev.preventDefault();
    if (draft === null || isBusy(lesson.id)) return;
    const decided = editRequest(lesson, draft);
    if (decided.body === null) {
      setDraftProblem(decided.problem);
      return;
    }
    setDraftProblem(null);
    clearLessonMessage(lesson.id);
    setNotice(null);
    setRowBusy(lesson.id, "edit");
    try {
      const fresh = await editLesson(lesson.id, decided.body);
      if (!mounted.current) return;
      const kept = settleRow(fresh);
      setNotice("Lesson saved.");
      // The row still matches the filters: the editor closes and focus lands
      // on its Edit button. When `settleRow` dropped it, that focus target is
      // the neighbour already set there; leave it alone.
      if (kept) closeEditor(lesson.id);
      refillIfEmptied();
    } catch (err) {
      if (!mounted.current) return;
      const refusal = refusalText(err);
      if (refusal !== null) {
        // The refusal sits next to the lesson; the typed draft stays as it is.
        setRefusals((prev) => ({ ...prev, [lesson.id]: refusal }));
      } else {
        setDraftProblem(failureText(err, "Failed to save the lesson."));
      }
    } finally {
      if (mounted.current) setRowBusy(lesson.id, null);
    }
  };

  const title = (
    <div class="mb-4">
      <CatalogTabs current="lessons" />
      <h1 ref={titleRef} tabIndex={-1} class="inline-block text-xl font-bold text-neutral-50 outline-none focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400">
        Lessons
      </h1>
      <p class="mt-0.5 max-w-prose text-sm text-neutral-400">
        {INTRO_SENTENCE}{" "}
        <a href="/agents" class="text-primary-300 hover:underline">
          Back to Agents
        </a>
      </p>
    </div>
  );

  const controls = (
    <div class="mb-4 flex flex-wrap items-end gap-3">
      <div class="flex flex-col gap-1">
        <span id="lessons-status-label" class={FIELD_LABEL_CLS}>
          Status
        </span>
        <div role="group" aria-labelledby="lessons-status-label" class="inline-flex overflow-hidden rounded-md border border-neutral-700">
          {STATUS_OPTIONS.map((option) => (
            <button
              key={option.value}
              type="button"
              aria-pressed={filters.status === option.value}
              onClick={() => onStatusChange(option.value)}
              class={`rounded px-3 py-1.5 text-xs font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 ${
                filters.status === option.value
                  ? "bg-solid text-white"
                  : "bg-neutral-900 text-neutral-300 hover:bg-neutral-800"
              }`}
            >
              {option.label}
            </button>
          ))}
        </div>
      </div>
      <label class="flex flex-col gap-1">
        <span class={FIELD_LABEL_CLS}>Type</span>
        <select
          class={SELECT_CLS}
          value={filters.kind}
          onChange={(e) => onKindChange(e.currentTarget.value as LessonKind | "")}
        >
          <option value="">Any type</option>
          {KIND_OPTIONS.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>
      </label>
      <label class="flex min-w-56 flex-1 flex-col gap-1">
        <span class={FIELD_LABEL_CLS}>Search</span>
        <input
          type="search"
          class={INPUT_CLS}
          value={filters.query}
          placeholder="Search lesson text and tags"
          onInput={(e) => onQueryInput(e.currentTarget.value)}
        />
      </label>
    </div>
  );

  const readOnlyNote =
    scope === "agent" ? (
      <p class="mb-4 rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-3 text-xs text-neutral-300">
        {READ_ONLY_NOTE}
      </p>
    ) : scopeFailed ? (
      <div
        role="status"
        class="mb-4 flex flex-wrap items-center gap-2 rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-3 text-xs text-neutral-300"
      >
        <span>Could not check your permissions.</span>
        <button type="button" class={LINK_BTN} onClick={loadScope}>
          Retry
        </button>
      </div>
    ) : null;

  const empty = emptyState(appliedFilters, !editable);

  return (
    <div>
      {title}
      {readOnlyNote}
      {controls}

      {notice !== null && (
        <p class="mb-4 rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-3 text-sm text-neutral-300" role="status">
          {notice}
        </p>
      )}

      {phase === "loading" && (
        <p class="text-sm text-neutral-400" role="status" aria-busy="true">
          Loading lessons…
        </p>
      )}

      {phase === "error" && (
        <div
          role="alert"
          class="mb-4 flex flex-wrap items-center gap-2 rounded-lg border border-danger-800 bg-danger-900/20 px-4 py-3 text-sm text-danger-300"
        >
          <span>Could not load lessons: {error ?? "the request failed."}</span>
          <button type="button" class={LINK_BTN} onClick={retryFirstPage}>
            Retry
          </button>
        </div>
      )}

      {phase === "ready" && lessons.length === 0 && (
        <EmptyState compact title={empty.title} hint={empty.hint} />
      )}

      {phase === "ready" && lessons.length > 0 && (
        <>
          <div ref={listRef} tabIndex={-1} aria-label="Lessons" class="space-y-3 outline-none">
            {lessons.map((lesson) => {
              const facts = factsOf(lesson);
              const actions = actionsFor(lesson.status, editable);
              const busy = busyIds[lesson.id];
              const refusal = refusalFor(refusals, lesson.id);
              const rowError = rowErrors[lesson.id] ?? null;
              const primary = primaryActionFor(lesson.status);
              const editing = editingId === lesson.id && draft !== null;
              const anotherEditorOpen = editingId !== null && editingId !== lesson.id;
              return (
                <article
                  key={lesson.id}
                  data-lesson-row={lesson.id}
                  tabIndex={-1}
                  class="rounded-lg border border-neutral-800 bg-neutral-900 p-3 outline-none focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
                >
                  <div class="flex flex-wrap items-center gap-2">
                    <span class={statusChipClass(lesson.status)}>{statusLabel(lesson.status)}</span>
                    <span class={CHIP_CLS}>{kindLabel(lesson.kind)}</span>
                    {facts.tags.map((tag) => (
                      <span key={tag} class={CHIP_CLS}>
                        {tag}
                      </span>
                    ))}
                  </div>

                  {editing ? (
                    <form
                      class="mt-2 space-y-2"
                      onSubmit={(ev) => void saveEditor(ev, lesson)}
                    >
                      <label class={FIELD_LABEL_CLS}>
                        Text ({draft.text.length}/{MAX_TEXT_CHARS})
                        <textarea
                          rows={4}
                          value={draft.text}
                          onInput={(e) =>
                            setDraft((prev) => (prev ? { ...prev, text: e.currentTarget.value } : prev))
                          }
                          class={TEXTAREA_CLS}
                        />
                      </label>
                      <div class="grid gap-2 sm:grid-cols-2">
                        <label class={FIELD_LABEL_CLS}>
                          Type
                          <select
                            class={`${SELECT_CLS} mt-1 w-full`}
                            value={draft.kind}
                            onChange={(e) =>
                              setDraft((prev) =>
                                prev ? { ...prev, kind: e.currentTarget.value as LessonKind } : prev,
                              )
                            }
                          >
                            {KIND_OPTIONS.map((option) => (
                              <option key={option.value} value={option.value}>
                                {option.label}
                              </option>
                            ))}
                          </select>
                        </label>
                        <label class={FIELD_LABEL_CLS}>
                          Tags (comma or space separated)
                          <input
                            type="text"
                            value={draft.tags}
                            onInput={(e) =>
                              setDraft((prev) => (prev ? { ...prev, tags: e.currentTarget.value } : prev))
                            }
                            class={INPUT_CLS}
                          />
                        </label>
                      </div>
                      {hostAllowed(draft.kind) && (
                        <label class={FIELD_LABEL_CLS}>
                          Host
                          <input
                            type="text"
                            value={draft.host}
                            placeholder="host or host:port"
                            onInput={(e) =>
                              setDraft((prev) => (prev ? { ...prev, host: e.currentTarget.value } : prev))
                            }
                            class={INPUT_CLS}
                          />
                        </label>
                      )}
                      {draftProblem !== null && (
                        <p role="alert" class="text-xs text-danger-300">
                          {draftProblem}
                        </p>
                      )}
                      <div class="flex gap-2">
                        <button type="submit" class={BTN_PRIMARY} disabled={busy !== undefined}>
                          {busy === "edit" ? "Saving…" : "Save"}
                        </button>
                        <button
                          type="button"
                          class={BTN}
                          onClick={() => closeEditor(lesson.id)}
                          disabled={busy === "edit"}
                        >
                          Cancel
                        </button>
                      </div>
                    </form>
                  ) : (
                    <p class="mt-2 whitespace-pre-wrap break-words text-sm text-neutral-100">
                      {lesson.text}
                    </p>
                  )}

                  <p class="mt-2 text-[11px] text-neutral-400">
                    {facts.session !== null && <span>Session {facts.session}</span>}
                    {facts.session !== null && (facts.host !== null || facts.author !== null) && (
                      <span aria-hidden="true"> · </span>
                    )}
                    {facts.host !== null && <span>Host {facts.host}</span>}
                    {facts.host !== null && facts.author !== null && <span aria-hidden="true"> · </span>}
                    {facts.author !== null && <span>Proposed by {facts.author}</span>}
                  </p>
                  <p class="mt-0.5 text-[11px] text-neutral-400">
                    <span>{formatTimestamp(lesson.created_at)}</span>
                    <span aria-hidden="true"> · </span>
                    <span>{facts.uses}</span>
                    {lesson.approved_at !== null && (
                      <>
                        <span aria-hidden="true"> · </span>
                        <span>Approved {formatTimestamp(lesson.approved_at)}</span>
                      </>
                    )}
                  </p>

                  {actions.length > 0 && !editing && (
                    <div class="mt-2 flex flex-wrap gap-2">
                      {actions
                        .filter((action): action is "activate" | "archive" =>
                          action === "activate" || action === "archive",
                        )
                        .map((action) => (
                          <button
                            key={action}
                            type="button"
                            class={primary === action ? BTN_PRIMARY : BTN}
                            disabled={busy !== undefined}
                            onClick={() => void onRowAction(lesson, action)}
                          >
                            {busy === action ? "Working…" : actionLabel(action, lesson.status)}
                          </button>
                        ))}
                      {actions.includes("edit") && (
                        <button
                          type="button"
                          data-edit-btn
                          class={BTN}
                          disabled={busy !== undefined || anotherEditorOpen}
                          title={anotherEditorOpen ? "Finish the open edit first" : undefined}
                          onClick={() => openEditor(lesson)}
                        >
                          Edit
                        </button>
                      )}
                      {actions.includes("delete") && (
                        <button
                          type="button"
                          class={confirmDeleteId === lesson.id ? BTN_DANGER : BTN}
                          disabled={busy !== undefined}
                          onClick={() => onDeleteClick(lesson)}
                        >
                          {busy === "delete"
                            ? "Deleting…"
                            : confirmDeleteId === lesson.id
                              ? "Confirm delete"
                              : "Delete"}
                        </button>
                      )}
                      {confirmDeleteId === lesson.id && (
                        <>
                          <span class="self-center text-[11px] text-neutral-400">
                            Deleting cannot be undone.
                          </span>
                          <button
                            type="button"
                            class={LINK_BTN}
                            disabled={busy !== undefined}
                            onClick={() => setConfirmDeleteId(null)}
                          >
                            Cancel
                          </button>
                        </>
                      )}
                    </div>
                  )}

                  {refusal !== null && (
                    <p role="alert" class="mt-2 text-xs text-danger-300">
                      {refusal}
                    </p>
                  )}
                  {rowError !== null && (
                    <p role="alert" class="mt-2 text-xs text-danger-300">
                      {rowError}
                    </p>
                  )}
                </article>
              );
            })}
          </div>

          {moreAvailable && (
            <div class="mt-3 flex flex-col items-center gap-1.5">
              <button type="button" class={BTN} disabled={loadingMore} onClick={() => void loadMore()}>
                {loadingMore ? "Loading…" : "Load more"}
              </button>
              {loadMoreError !== null && (
                <p role="alert" class="flex flex-wrap items-center gap-1.5 text-xs text-warning-300">
                  <span>Could not load more: {loadMoreError}</span>
                  <button type="button" class={LINK_BTN} onClick={() => void loadMore()}>
                    Retry
                  </button>
                </p>
              )}
            </div>
          )}
        </>
      )}
    </div>
  );
}
