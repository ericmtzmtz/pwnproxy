/** @jsxImportSource preact */
import { useEffect, useId, useMemo, useRef, useState } from "preact/hooks";
import { listAiModels } from "@/api/ai/calls";
import type {
  AgentDefaultsResponse,
  AiModelsResponse,
  AiProvider,
  AiProviderId,
} from "@/api/ai/types";
import {
  KEPT_PIN_VALUE,
  activeIndexForModel,
  capabilityControls,
  capabilityList,
  capabilityProviderId,
  capabilitySource,
  capabilityView,
  chooseModel,
  chooseProvider,
  comboHasRows,
  comboRowCount,
  comboRows,
  defaultsScreenFallbackText,
  defaultEffortLabel,
  defaultThinkingLabel,
  filterModelOptions,
  inheritedModelValue,
  modelFieldAcceptsTyping,
  modelFieldShowsList,
  modelListNote,
  modelListNotice,
  moveActiveIndex,
  providerInheritsText,
  providerOptions,
  providerSelectValue,
  providerWarning,
  typedModelEntry,
  type CapabilityLook,
  type LlmDraft,
} from "./llmFieldsModel";
import { createModelActions, type ProviderListState } from "./modelActions";

/**
 * The four model fields: Provider and Model each take the full width of the
 * side panel so a long provider or model id reads whole, and Effort and
 * Thinking share a row under them (one column when narrow).
 *
 * Everything offered comes from the server responses handed to it
 * (`providers`, `defaults`, the model list); no list of our own. Which
 * capabilities the effort/thinking selects describe, which Default text they
 * get and when a typed id can be committed are decided by the tested
 * functions of `llmFieldsModel.ts`; this component only wires them to the DOM.
 *
 * Model lists are fetched per provider (`modelActions.ts`): a provider asked
 * once and answered well is not asked again; a failed or cancelled one can be
 * asked again; unmount cancels everything in flight.
 */

const FIELD_BASE_CLS =
  "w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500 disabled:opacity-50";

const FIELD_CLS = `mt-1 ${FIELD_BASE_CLS}`;

const FIELD_LABEL_CLS = "block text-xs font-medium text-neutral-300";

const NOTE_CLS = "mt-1 text-[11px] text-neutral-400";

const SMALL_BTN =
  "flex-none rounded-md border border-neutral-700 px-2 py-1.5 text-xs font-medium text-neutral-200 hover:bg-neutral-800 disabled:opacity-50";

export interface LlmFieldsProps {
  draft: LlmDraft;
  onDraft: (next: LlmDraft) => void;
  /** The `llm` the draft started from (untouched → the PUT omits `llm`). */
  saved: LlmDraft;
  /** `GET /ai/providers`; `null` while loading or failed. */
  providers: AiProvider[] | null;
  /** `GET /ai/agent-defaults`; `null` while loading or failed. */
  defaults: AgentDefaultsResponse | null;
  /** Why the model routes are unavailable (404, network), or `null`. */
  routesError: string | null;
  onRetry: () => void;
  /** A refusal from the save attempt (or the form block) for one field. */
  fieldError: { field: string | null; message: string } | null;
  /**
   * On the agent-defaults screen the Default entries say `from config.toml`
   * and there is no "Inherits …": `effective` there already includes what was
   * saved on that screen, so it is not "what I inherit if I pick Default".
   */
  defaultFallbackLabel?: string;
}

function errorText(err: unknown): string {
  if (err instanceof Error && err.message) return err.message;
  return "The model list could not be loaded.";
}

type FieldName = "provider" | "model" | "effort" | "thinking";

/** True when `field` names this control (`llm.provider`, `provider`, ...). */
function namesField(field: string | null, target: FieldName): boolean {
  if (field === null) return false;
  const leaf = field.split(".").pop() ?? field;
  return leaf === target;
}

export function LlmFields({
  draft,
  onDraft,
  saved,
  providers,
  defaults,
  routesError,
  onRetry,
  fieldError,
  defaultFallbackLabel,
}: LlmFieldsProps) {
  const providerList = providers ?? [];
  const effective = defaults?.effective ?? null;
  const defaultsScreen = defaultFallbackLabel !== undefined;
  const effortDefaultText =
    defaultFallbackLabel ?? (defaults === null ? "not loaded" : defaultEffortLabel(effective));
  const thinkingDefaultText =
    defaultFallbackLabel ?? (defaults === null ? "not loaded" : defaultThinkingLabel(effective));

  // Per-provider list state: `{ openai: { list, failed, error, loading } }`.
  const [states, setStates] = useState<Record<string, ProviderListState>>({});
  const actionsRef = useRef<ReturnType<typeof createModelActions> | null>(null);
  if (actionsRef.current === null) {
    actionsRef.current = createModelActions({
      fetchList: (provider, refresh, signal) => listAiModels(provider, refresh, signal),
      onChange: setStates,
      errorText,
    });
  }
  const actions = actionsRef.current;

  const [modelNotice, setModelNotice] = useState<string | null>(null);
  const [typedModel, setTypedModel] = useState(false);
  const [comboOpen, setComboOpen] = useState(false);
  /** Text typed in the combobox while the list is open; `null` = not typing. */
  const [query, setQuery] = useState<string | null>(null);
  const [activeIndex, setActiveIndex] = useState(-1);
  // The whole combobox (Provider + Model + the open list) is `rootRef`: a press
  // or a focus anywhere inside it keeps the list open, including a press on
  // the list's scrollbar. Only leaving `rootRef` (or pressing outside it)
  // closes it.
  const rootRef = useRef<HTMLDivElement | null>(null);
  const modelBoxRef = useRef<HTMLDivElement | null>(null);
  const listRef = useRef<HTMLUListElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  // True while a press that began inside the combobox (the list, its native
  // scrollbar, a control of the combobox) is still held down. A scrollbar drag
  // blurs the input towards the nearest focusable ancestor (the dialog), which
  // is NOT inside `rootRef`; that blur must not close the list (and the focus
  // comes back to the input when the press ends).
  const pressInsideRef = useRef(false);
  // True while the focus handed back to the input after a press inside the
  // combobox is being applied: that focus must NOT re-open/re-layout the list
  // (it would jump the scroll position the drag just set).
  const refocusingRef = useRef(false);
  const uid = useId();
  const listboxId = `llm-model-listbox-${uid}`;
  const providerIdAttr = `llm-provider-${uid}`;
  const modelId = `llm-model-${uid}`;
  const effortId = `llm-effort-${uid}`;
  const thinkingId = `llm-thinking-${uid}`;

  const lists = useMemo(() => {
    const out: Record<string, AiModelsResponse | null> = {};
    for (const [provider, state] of Object.entries(states)) out[provider] = state.list;
    return out;
  }, [states]);

  const look: CapabilityLook = { draft, saved, effective, lists, defaultsScreen };
  const origin = capabilityControls(look);
  const capList = capabilityList(look);
  const capProviderId = capabilityProviderId(look);

  const providerId = draft.provider;
  const activeState = providerId ? (states[providerId] ?? null) : null;
  const activeList = activeState?.list ?? null;
  const listError = activeState?.error ?? null;
  const loading = activeState?.loading ?? false;

  // Ask for the list of the provider the Model field reads, and for the one
  // the capability selects need. The gate (one answer in flight, one good
  // answer per opening) lives in `actions`.
  useEffect(() => {
    actions.ensure(providerId);
    actions.ensure(capProviderId);
  }, [providerId, capProviderId, actions]);

  // Cancel everything in flight when the panel closes.
  useEffect(() => () => actions.cancelAll(), [actions]);

  const effortDisabled = draft.pinKept !== null;
  const effortView = capabilityView(
    "effort",
    origin.capabilities?.effort ?? null,
    draft.effort,
    effortDefaultText,
    origin.kind === "manual",
  );
  const thinkingView = capabilityView(
    "thinking",
    origin.capabilities?.thinking ?? null,
    draft.thinking,
    thinkingDefaultText,
    origin.kind === "manual",
  );

  const options = providerOptions(providerList, draft.pinKept);
  const selectValue = providerSelectValue(draft);
  const warning = providerWarning(draft, providerList);
  const service = providerId ? (providerList.find((p) => p.id === providerId)?.service ?? null) : null;
  const inherits = defaultsScreen
    ? defaultsScreenFallbackText(draft)
    : draft.pinKept === null && providerId === null
      ? providerInheritsText(effective, providerList)
      : null;

  // A failure of the provider of `effective` is not about the Model field
  // (disabled while on Default); it is said under Effort/Thinking.
  const capProviderError =
    capProviderId !== null && capProviderId !== providerId
      ? (states[capProviderId]?.error ?? null)
      : null;

  const listNotice = modelListNotice(activeList);
  const listNote = modelListNote(activeList, draft.model, typedModel);
  const allModels = activeList?.models ?? [];
  const matches = useMemo(() => filterModelOptions(allModels, query), [allModels, query]);
  const listCount = allModels.length;
  const canShowList = modelFieldShowsList(activeList);
  const acceptsTyping = modelFieldAcceptsTyping(activeList);
  const useEntry = typedModelEntry(query, canShowList, acceptsTyping, allModels);
  const rows = comboRows(matches, useEntry);
  const rowCount = comboRowCount(matches, useEntry);

  /**
   * Commit a model id (picked from the list, or typed by hand). A commit made
   * through the combobox (a picked row or the trailing `Use "<text>"` entry)
   * always closes it; the plain typed path (no list shown) never had one.
   */
  function commitModel(value: string, byHand: boolean): void {
    const trimmed = value.trim();
    const nextModel = trimmed === "" ? null : trimmed;
    const caps = capabilitySource(capList, nextModel).capabilities;
    const { next, notice } = chooseModel(draft, nextModel, caps);
    setTypedModel(byHand && next.model !== null);
    setModelNotice(notice);
    onDraft(next);
    if (!byHand || comboOpen) closeList();
  }

  /** Close the list with no change; the input goes back to the draft's value. */
  function closeList(): void {
    pressInsideRef.current = false;
    setComboOpen(false);
    setQuery(null);
    setActiveIndex(-1);
  }

  function openList(from: "first" | "last" = "first"): void {
    if (!canShowList || draft.provider === null) return;
    const root = rootRef.current;
    const box = modelBoxRef.current;
    if (root !== null && box !== null) {
      root.style.setProperty("--llm-model-bottom", `${box.offsetTop + box.offsetHeight}px`);
    }
    setQuery(null);
    setComboOpen(true);
    const count = comboRowCount(allModels, null);
    // Opening with ArrowUp highlights the LAST row (it is the mirror of
    // ArrowDown opening on the first); opening any other way highlights the
    // current model's row.
    setActiveIndex(
      from === "last"
        ? Math.max(0, count - 1)
        : activeIndexForModel(allModels, draft.model, count),
    );
  }

  function onProvider(value: string): void {
    const next = chooseProvider(draft, value);
    setModelNotice(null);
    setTypedModel(false);
    closeList();
    onDraft(next);
    actions.ensure(value === "" ? null : value);
  }

  /**
   * Click on the chevron: open the list, or close it when it is open; the
   * focus stays in the field (the button is out of the tab order and never
   * takes focus from the input).
   */
  function onChevronClick(): void {
    if (modelDisabled) return;
    const input = inputRef.current;
    if (comboOpen) {
      closeList();
      // Closing hands the focus back to the field without re-opening it: the
      // `onFocus` of that focus must not undo the close.
      refocusingRef.current = true;
      input?.focus();
      refocusingRef.current = false;
      return;
    }
    if (input !== null && document.activeElement !== input) {
      input.focus(); // its onFocus opens the list
    }
    openList();
  }

  function onKeyDown(event: KeyboardEvent): void {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      if (!comboOpen) openList();
      else setActiveIndex((i) => moveActiveIndex(i, 1, rowCount));
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      if (!comboOpen) openList("last");
      else setActiveIndex((i) => moveActiveIndex(i, -1, rowCount));
    } else if (event.key === "Enter") {
      // Never submits the surrounding form. With the list open it picks the
      // highlighted row (a model, or the trailing `Use "<text>"` entry); the
      // rows count includes that entry, so it is reachable with the arrows.
      event.preventDefault();
      if (!comboOpen) return;
      const row = rows[activeIndex];
      if (row === undefined) closeList();
      else if (row.kind === "use") commitModel(row.entry.text, true);
      else commitModel(row.option.id, false);
    } else if (event.key === "Escape") {
      // Escape only closes the list; a second Escape reaches the dialog.
      if (comboOpen) {
        event.preventDefault();
        event.stopPropagation();
        closeList();
      }
    } else if (event.key === "Tab") {
      if (comboOpen) closeList();
    }
  }

  // Scroll the highlighted option into view as the arrows move it.
  useEffect(() => {
    if (!comboOpen || activeIndex < 0) return;
    const node = listRef.current?.children[activeIndex];
    if (node instanceof HTMLElement) node.scrollIntoView({ block: "nearest" });
  }, [comboOpen, activeIndex]);

  // A press outside the combobox closes the list with no change. A press
  // inside it (the list, its scrollbar, the Provider select) never does: the
  // scrollbar of the list is part of the list element, so `contains(target)`
  // is true for a drag on it. A native scrollbar drag can be reported with a
  // target other than the list (the thumb is not a DOM node): then the press
  // coordinates landing inside the list's box are what counts.
  useEffect(() => {
    if (!comboOpen) return;
    const insideCombobox = (ev: Event): boolean => {
      const root = rootRef.current;
      const target = ev.target;
      if (root !== null && target instanceof Node && root.contains(target)) return true;
      const list = listRef.current;
      const pointer = ev as { clientX?: unknown; clientY?: unknown };
      if (
        list === null ||
        typeof pointer.clientX !== "number" ||
        typeof pointer.clientY !== "number" ||
        typeof list.getBoundingClientRect !== "function"
      ) {
        return false;
      }
      const rect = list.getBoundingClientRect();
      return (
        pointer.clientX >= rect.left &&
        pointer.clientX <= rect.right &&
        pointer.clientY >= rect.top &&
        pointer.clientY <= rect.bottom
      );
    };
    const onDown = (ev: Event): void => {
      if (insideCombobox(ev)) {
        pressInsideRef.current = true;
        return;
      }
      closeList();
    };
    const onUp = (): void => {
      if (!pressInsideRef.current) return;
      pressInsideRef.current = false;
      // A scrollbar drag moves focus out of the input to its nearest
      // focusable ancestor (the dialog): give it back so the keyboard keeps
      // working and the blur of that drag never closes the list.
      const input = inputRef.current;
      const root = rootRef.current;
      const active = document.activeElement;
      if (
        input !== null &&
        active !== input &&
        !(root !== null && active instanceof Node && root.contains(active))
      ) {
        refocusingRef.current = true;
        input.focus();
        refocusingRef.current = false;
      }
    };
    document.addEventListener("pointerdown", onDown);
    document.addEventListener("mousedown", onDown);
    document.addEventListener("pointerup", onUp);
    document.addEventListener("mouseup", onUp);
    return () => {
      pressInsideRef.current = false;
      document.removeEventListener("pointerdown", onDown);
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("pointerup", onUp);
      document.removeEventListener("mouseup", onUp);
    };
  }, [comboOpen]);


  const providerErr = namesField(fieldError?.field ?? null, "provider")
    ? (fieldError?.message ?? null)
    : null;
  const modelErr = namesField(fieldError?.field ?? null, "model")
    ? (fieldError?.message ?? null)
    : null;
  const effortErr = namesField(fieldError?.field ?? null, "effort")
    ? (fieldError?.message ?? null)
    : null;
  const thinkingErr = namesField(fieldError?.field ?? null, "thinking")
    ? (fieldError?.message ?? null)
    : null;

  const inheritedModel = inheritedModelValue(draft, effective, defaultsScreen);
  const modelDisabled = draft.provider === null || draft.pinKept !== null;
  const placeholder =
    draft.provider === null
      ? (inheritedModel ?? "Choose a provider")
      : listCount > 0
        ? "Search models…"
        : loading
          ? "Loading models…"
          : "Type the model id";
  const inputValue =
    draft.provider === null || draft.pinKept !== null
      ? (inheritedModel ?? "")
      : comboOpen
        ? (query ?? (draft.model ?? ""))
        : (draft.model ?? "");

  return (
    <div class="space-y-2">
      {routesError !== null ? (
        <div role="alert" class="rounded-md border border-warning-800/60 bg-warning-900/20 px-3 py-2">
          <p class="text-xs font-medium text-warning-300">Model options unavailable</p>
          <p class="mt-0.5 text-xs text-neutral-300">
            {routesError} The rest of the role can still be edited.
          </p>
          <button
            type="button"
            onClick={onRetry}
            class="mt-1.5 rounded-md border border-neutral-700 px-2.5 py-1 text-xs font-medium text-neutral-200 hover:bg-neutral-800"
          >
            Retry
          </button>
        </div>
      ) : null}

      <div class="grid grid-cols-1 gap-x-3 gap-y-2 sm:grid-cols-2">
        {/* Provider and Model each take a full row, one under the other, and
            the open model list is positioned inside this block. */}
        <div ref={rootRef} class="col-span-full relative min-w-0">
        {/* --- Provider --- */}
        <div class="min-w-0">
          <label class={FIELD_LABEL_CLS} for={providerIdAttr}>
            Provider
          </label>
          <select
            id={providerIdAttr}
            value={selectValue}
            disabled={routesError !== null && providers === null}
            onInput={(e) => onProvider(e.currentTarget.value)}
            aria-invalid={providerErr !== null ? true : undefined}
            aria-describedby={
              [
                providerErr !== null ? "llm-provider-error" : null,
                warning !== null ? "llm-provider-warning" : null,
                service !== null && draft.provider !== null && draft.pinKept === null
                  ? "llm-provider-service"
                  : null,
                inherits !== null ? "llm-provider-inherits" : null,
              ]
                .filter(Boolean)
                .join(" ") || undefined
            }
            class={FIELD_CLS}
          >
            {options.map((option) => (
              <option
                key={option.value}
                value={option.value}
                disabled={option.disabled && option.value !== selectValue}
              >
                {option.label}
              </option>
            ))}
          </select>
          {providerErr !== null ? (
            <p id="llm-provider-error" role="alert" class="mt-1 text-xs text-danger-300">
              {providerErr}
            </p>
          ) : null}
          {warning !== null ? (
            <p id="llm-provider-warning" class="mt-1 text-xs text-warning-300">
              {warning}
            </p>
          ) : null}
          {service !== null && draft.provider !== null && draft.pinKept === null ? (
            <p id="llm-provider-service" class={`${NOTE_CLS} font-mono`}>
              {service}
            </p>
          ) : null}
          {inherits !== null ? (
            <p id="llm-provider-inherits" class={NOTE_CLS}>
              {inherits}
            </p>
          ) : null}
        </div>

        {/* --- Model --- */}
        <div ref={modelBoxRef} class="relative mt-2 min-w-0">
          <label class={FIELD_LABEL_CLS} for={modelId}>
            Model
          </label>
          <div class="mt-1 flex gap-1.5">
            <div class="relative min-w-0 flex-1">
              <input
                id={modelId}
                type="text"
                role={canShowList ? "combobox" : undefined}
                aria-expanded={canShowList ? comboOpen : undefined}
                aria-controls={comboOpen && canShowList ? listboxId : undefined}
                aria-autocomplete={canShowList ? "list" : undefined}
                aria-activedescendant={
                  comboOpen && canShowList && activeIndex >= 0
                    ? `${listboxId}-${activeIndex}`
                    : undefined
                }
                aria-invalid={modelErr !== null ? true : undefined}
                aria-describedby={
                  [
                    modelErr !== null ? "llm-model-error" : null,
                    listError !== null ? "llm-model-list-error" : null,
                    listNotice !== null ? "llm-model-notice" : null,
                    listNote !== null ? "llm-model-note" : null,
                    modelNotice !== null ? "llm-model-reset" : null,
                  ]
                    .filter(Boolean)
                    .join(" ") || undefined
                }
                autocomplete="off"
                spellcheck={false}
                disabled={modelDisabled}
                value={inputValue}
                title={draft.model ?? undefined}
                placeholder={placeholder}
                ref={inputRef}
                onFocus={() => {
                  if (refocusingRef.current) return;
                  if (canShowList && !modelDisabled) openList();
                }}
                onBlur={(e) => {
                  if (!comboOpen) return;
                  // A press inside the combobox is in progress (a scrollbar
                  // drag blurs the input towards the dialog): keep the list.
                  if (pressInsideRef.current) return;
                  // Focus leaving for anything inside the combobox (the Refresh
                  // button, the Provider select) keeps the list open: only a
                  // blur out of the whole combobox closes it.
                  const root = rootRef.current;
                  const to = e.relatedTarget;
                  if (root !== null && to instanceof Node && root.contains(to)) return;
                  closeList();
                }}
                onInput={(e) => {
                  const value = e.currentTarget.value;
                  if (canShowList) {
                    // First keystroke while the input still shows the draft
                    // model replaces it: the visitor is typing a search, not
                    // editing the id. `query === null` marks "not typing yet".
                    let next = value;
                    if (query === null && draft.model !== null && value.startsWith(draft.model)) {
                      next = value.slice(draft.model.length);
                    }
                    setQuery(next);
                    setComboOpen(true);
                    setActiveIndex(0);
                  } else if (acceptsTyping) {
                    commitModel(value, true);
                  }
                }}
                onKeyDown={onKeyDown}
                onClick={() => {
                  // A click on a field that already has the focus (after a
                  // pick, after Escape, or when the list arrived late) opens
                  // the list: `onFocus` alone never fires again. Never closes
                  // here: the click that comes with the focus must not undo it.
                  if (!comboOpen && canShowList && !modelDisabled) openList();
                }}
                class={canShowList ? `${FIELD_BASE_CLS} pr-8` : FIELD_BASE_CLS}
              />
              {canShowList ? (
                <button
                  type="button"
                  tabIndex={-1}
                  aria-label={comboOpen ? "Close the model list" : "Open the model list"}
                  aria-controls={listboxId}
                  disabled={modelDisabled}
                  onMouseDown={(ev) => {
                    // The chevron never takes the focus from the input: the
                    // click keeps the combobox focused and its blur never runs.
                    ev.preventDefault();
                  }}
                  onClick={onChevronClick}
                  class="absolute inset-y-0 right-0 flex w-8 items-center justify-center rounded-r-md text-neutral-100 disabled:opacity-50"
                >
                  <svg
                    viewBox="0 0 16 16"
                    width="16"
                    height="16"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="2"
                    stroke-linecap="round"
                    stroke-linejoin="round"
                    aria-hidden="true"
                    class={comboOpen ? "rotate-180" : undefined}
                  >
                    <path d="M4 6l4 4 4-4" />
                  </svg>
                </button>
              ) : null}
            </div>
            <button
              type="button"
              disabled={draft.provider === null || loading}
              title="Refresh the model list from the provider"
              onClick={() => draft.provider && actions.refresh(draft.provider)}
              class={SMALL_BTN}
            >
              {loading ? "…" : "Refresh"}
            </button>
          </div>
          {modelErr !== null ? (
            <p id="llm-model-error" role="alert" class="mt-1 text-xs text-danger-300">
              {modelErr}
            </p>
          ) : null}
          {listError !== null ? (
            <div id="llm-model-list-error" role="alert" class="mt-1 text-xs text-danger-300">
              <span>
                {listError}
                {acceptsTyping ? " Type the model id above." : ""}
              </span>{" "}
              <button
                type="button"
                onClick={() => draft.provider && actions.retry(draft.provider)}
                class="rounded-md border border-neutral-700 px-2 py-0.5 text-[11px] font-medium text-neutral-200 hover:bg-neutral-800"
              >
                Retry
              </button>
            </div>
          ) : null}
          {listNotice !== null ? (
            <p id="llm-model-notice" class="mt-1 text-xs text-warning-300">
              {listNotice}
            </p>
          ) : null}
          {listNote !== null ? (
            <p id="llm-model-note" class="mt-1 text-xs text-warning-300">
              {listNote}
            </p>
          ) : null}
          {modelNotice !== null ? (
            <p id="llm-model-reset" class="mt-1 text-xs text-warning-300" role="status">
              {modelNotice}
            </p>
          ) : null}
        </div>
        {comboOpen && canShowList ? (
          <ul
            ref={listRef}
            id={listboxId}
            role="listbox"
            aria-label="Models"
            // The open list is positioned against the Provider + Model block:
            // right under the Model field, and as wide as that block so the
            // long ids fit without overflowing the side panel.
            class="llm-model-list absolute right-0 left-0 z-30 max-h-72 overflow-y-auto rounded-md border border-neutral-700 bg-neutral-900 py-1 shadow-xl"
          >
                  {!comboHasRows(matches, useEntry) ? (
                    <li class="px-2.5 py-1.5 text-xs text-neutral-400">No model matches.</li>
                  ) : null}
                  {rows.map((row, index) => {
                    if (row.kind === "use") {
                      return (
                        <li
                          key={`use:${row.entry.text}`}
                          id={`${listboxId}-${index}`}
                          role="option"
                          aria-selected={false}
                          onMouseDown={(ev) => {
                            ev.preventDefault();
                            commitModel(row.entry.text, true);
                          }}
                          class={`flex cursor-pointer items-center gap-2 border-t border-neutral-800 px-2.5 py-1.5 text-sm ${
                            index === activeIndex
                              ? "bg-primary-900/60 text-primary-100"
                              : "text-primary-200 hover:bg-neutral-800"
                          }`}
                        >
                          {row.entry.label}
                        </li>
                      );
                    }
                    const chosen = row.option.id === draft.model;
                    return (
                      <li
                        key={row.option.id}
                        id={`${listboxId}-${index}`}
                        role="option"
                        aria-selected={chosen}
                        onMouseDown={(ev) => {
                          ev.preventDefault();
                          commitModel(row.option.id, false);
                        }}
                        class={`flex cursor-pointer items-start gap-2 px-2.5 py-1.5 ${
                          index === activeIndex
                            ? "bg-primary-900/60 text-primary-100"
                            : "text-neutral-200 hover:bg-neutral-800"
                        }`}
                      >
                        <span class="min-w-0 flex-1">
                          <span class="block truncate text-sm">{row.option.name}</span>
                          <span class="block truncate font-mono text-[11px] text-neutral-400">
                            {row.option.id}
                          </span>
                        </span>
                        {chosen ? (
                          <span class="mt-0.5 flex-none text-[11px] text-primary-300">current</span>
                        ) : null}
                      </li>
                    );
                  })}
                </ul>
              ) : null}
        </div>
        {/* Provider + Model block closed; Effort and Thinking follow it in the
            outer grid, two columns when there is room. */}

        {/* --- Effort --- */}
        <div class="min-w-0">
          <label class={FIELD_LABEL_CLS} for={effortId}>
            Effort
          </label>
          <select
            id={effortId}
            value={effortView.value}
            disabled={effortDisabled}
            aria-invalid={effortErr !== null ? true : undefined}
            aria-describedby={
              [
                effortErr !== null ? "llm-effort-error" : null,
                !effortDisabled && effortView.note !== null ? "llm-effort-note" : null,
                !effortDisabled && capProviderError !== null ? "llm-effort-caps-error" : null,
              ]
                .filter(Boolean)
                .join(" ") || undefined
            }
            onInput={(e) =>
              onDraft({
                ...draft,
                effort: e.currentTarget.value === "" ? null : e.currentTarget.value,
              })
            }
            class={FIELD_CLS}
          >
            {effortView.options.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
          {effortErr !== null ? (
            <p id="llm-effort-error" role="alert" class="mt-1 text-xs text-danger-300">
              {effortErr}
            </p>
          ) : null}
          {!effortDisabled && effortView.note !== null ? (
            <p id="llm-effort-note" class={NOTE_CLS}>
              Effort: {effortView.note}
            </p>
          ) : null}
          {!effortDisabled && capProviderError !== null ? (
            <p id="llm-effort-caps-error" class="mt-1 text-xs text-warning-300">
              Capabilities not available: {capProviderError}
            </p>
          ) : null}
        </div>

        {/* --- Thinking --- */}
        <div class="min-w-0">
          <label class={FIELD_LABEL_CLS} for={thinkingId}>
            Thinking
          </label>
          <select
            id={thinkingId}
            value={thinkingView.value}
            disabled={effortDisabled}
            aria-invalid={thinkingErr !== null ? true : undefined}
            aria-describedby={
              [
                thinkingErr !== null ? "llm-thinking-error" : null,
                !effortDisabled && thinkingView.note !== null ? "llm-thinking-note" : null,
                !effortDisabled && capProviderError !== null ? "llm-thinking-caps-error" : null,
              ]
                .filter(Boolean)
                .join(" ") || undefined
            }
            onInput={(e) =>
              onDraft({
                ...draft,
                thinking: e.currentTarget.value === "" ? null : e.currentTarget.value,
              })
            }
            class={FIELD_CLS}
          >
            {thinkingView.options.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
          {thinkingErr !== null ? (
            <p id="llm-thinking-error" role="alert" class="mt-1 text-xs text-danger-300">
              {thinkingErr}
            </p>
          ) : null}
          {!effortDisabled && thinkingView.note !== null ? (
            <p id="llm-thinking-note" class={NOTE_CLS}>
              Thinking: {thinkingView.note}
            </p>
          ) : null}
          {!effortDisabled && capProviderError !== null ? (
            <p id="llm-thinking-caps-error" class="mt-1 text-xs text-warning-300">
              Capabilities not available: {capProviderError}
            </p>
          ) : null}
        </div>
      </div>
    </div>
  );
}
