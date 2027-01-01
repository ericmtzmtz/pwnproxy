/** @jsxImportSource preact */
import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { getPwnTools, setAgentTools } from "@/api/agents/calls";
import type { AgentToolGrant, AgentToolMode } from "@/api/agents/types";
import type { PwnToolModeOption, PwnToolsCatalog } from "./toolPermissionsModel";
import {
  acceptSavedAnswer,
  buildToolView,
  changesToSave,
  defaultOpenGroupIds,
  draftFromSaved,
  modeLabel,
  modeOf,
  rebaseDraft,
  sameGrants,
  setDraftMode,
  visibleGroups,
  visibleUnavailable,
} from "./toolPermissionsModel";
import type { CatalogToolRow, ToolPermissionsView } from "./toolPermissionsModel";

/**
 * Tool permissions of one role, painted from the server's catalog
 * (`GET /api/v1/pwnagent/tools`, contract `tools-catalog-api.md`).
 *
 * Every label, group, effect and mode comes from the answer — the Web copies
 * no text of the catalog. The draft is a `name -> mode` map of CATALOG tools;
 * saving sends `PUT /api/v1/agents/{key}/tools` with ONLY the changed entries
 * (`deny` removes a tool: the route upserts and a missing row means `deny`).
 * A grant stored on the role whose tool is no longer in the catalog is shown
 * apart, read-only, and is never sent.
 *
 * The caller keys this component by the role key (`key={roleKey}`) so a draft
 * never leaks from one role to another, and every save is guarded with the
 * role key it was issued for: a late answer of another role is dropped.
 */

/** How long a save confirmation stays on the bar before it clears itself. */
const NOTICE_MS = 4000;

interface ToolPermissionsProps {
  /** Role key whose grants are edited; used for the save route and the race guard. */
  roleKey: string;
  /** The role's stored grants (`AgentDetail.tools`), as answered by `GET /agents/{key}`. */
  saved: Record<string, AgentToolMode>;
  /**
   * Called after a successful save with the role key the save was issued for
   * and the answer's grants map. The panel passes its `roleKey` so the caller
   * can drop an answer that arrives after another role was opened.
   */
  onSaved: (roleKey: string, tools: Record<string, AgentToolMode>) => void;
  /** Disables the controls while another part of the page is busy. */
  disabled?: boolean;
  /** Reports whether a tool save is in flight, so the page can block its other actions. */
  onSavingChange?: (saving: boolean) => void;
  /**
   * Reports whether the grants draft has unsaved changes, so the page can
   * warn that a version restore would discard them.
   */
  onDirtyChange?: (dirty: boolean) => void;
}

/**
 * Tone cue of the mode control. The catalog's own order is deny, ask, allow
 * (contract §1), so the tone follows the position in the catalog's `modes`
 * list: default mode is neutral, an intermediate mode (ask) gets the warning
 * tone, the last one (allow) the success tone, and any unknown id stays
 * neutral — the painted label is always the catalog's.
 */
function modeCue(view: ToolPermissionsView, mode: string): string {
  if (mode === view.defaultMode) return "border-neutral-700 bg-neutral-800 text-neutral-300";
  const idx = view.modeOptions.findIndex((m) => m.id === mode);
  const last = view.modeOptions.length - 1;
  if (idx > 0 && idx < last) return "border-warning-700 bg-warning-900/30 text-warning-300";
  if (idx === last && idx > 0) return "border-success-800 bg-success-900/20 text-success-300";
  return "border-neutral-700 bg-neutral-800 text-neutral-300";
}

/** The mode choices the catalog declares, painted as a native `<select>`. */
function ModeSelect({
  id,
  label,
  value,
  options,
  onChoose,
  disabled,
  cue,
}: {
  id: string;
  label: string;
  value: string;
  options: PwnToolModeOption[];
  onChoose: (mode: string) => void;
  disabled: boolean;
  cue: string;
}) {
  return (
    <div class="flex flex-none items-center gap-2">
      <label class="sr-only" for={id}>
        Mode for {label}
      </label>
      <select
        id={id}
        value={value}
        disabled={disabled}
        onChange={(e) => onChoose(e.currentTarget.value)}
        class={`max-w-[9.5rem] rounded-md border px-2 py-1.5 text-xs font-medium focus:border-primary-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 disabled:opacity-50 ${cue}`}
      >
        {options.map((m) => (
          <option key={m.id} value={m.id}>
            {m.label}
          </option>
        ))}
      </select>
    </div>
  );
}

/** One catalog tool row: label, description, effect, name and the mode control. */
function ToolRow({
  row,
  index,
  view,
  mode,
  onChoose,
  disabled,
}: {
  row: CatalogToolRow;
  index: number;
  view: ToolPermissionsView;
  mode: string;
  onChoose: (name: string, mode: string) => void;
  disabled: boolean;
}) {
  const selectId = `tool-mode-${index}-${row.name}`;
  return (
    <li class="flex items-start gap-3 px-3 py-2">
      <div class="min-w-0 flex-1">
        <div class="flex flex-wrap items-center gap-x-2 gap-y-1">
          <span class="text-sm font-medium text-neutral-50">{row.label}</span>
          <span
            class={`inline-flex items-center gap-1 rounded-full border px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider ${
              row.effectWarns
                ? "border-warning-700 bg-warning-900/30 text-warning-300"
                : "border-neutral-700 bg-neutral-800 text-neutral-300"
            }`}
          >
            {row.effectWarns && (
              <span aria-hidden="true" class="font-bold">
                !
              </span>
            )}
            {row.effectLabel}
          </span>
        </div>
        <p class="mt-0.5 text-xs leading-relaxed break-words text-neutral-300">
          {row.description}
        </p>
        <p class="mt-0.5 font-mono text-[11px] break-all text-muted-500">{row.name}</p>
      </div>
      <ModeSelect
        id={selectId}
        label={row.label}
        value={mode}
        options={view.modeOptions}
        disabled={disabled}
        onChoose={(next) => onChoose(row.name, next)}
        cue={modeCue(view, mode)}
      />
    </li>
  );
}

export function ToolPermissions({
  roleKey,
  saved,
  onSaved,
  disabled = false,
  onSavingChange,
  onDirtyChange,
}: ToolPermissionsProps) {
  const [catalog, setCatalog] = useState<PwnToolsCatalog | null>(null);
  const [catalogError, setCatalogError] = useState<string | null>(null);
  const [loadingCatalog, setLoadingCatalog] = useState(true);
  const [catalogTicket, setCatalogTicket] = useState(0);

  const [draft, setDraft] = useState<Record<string, string>>({});
  const [base, setBase] = useState<Record<string, string>>({});
  const [query, setQuery] = useState("");
  const [enabledOnly, setEnabledOnly] = useState(false);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [openGroups, setOpenGroups] = useState<Record<string, boolean>>({});
  /** Base the group layout was computed for (a fresh load or another role). */
  const [layoutBase, setLayoutBase] = useState<Record<string, string> | null>(null);

  /**
   * Role key the current state belongs to. A late answer is checked against
   * this AND against the base/draft it was issued for (`acceptSavedAnswer`),
   * and the caller receives the key so it can drop an answer for a role that
   * is no longer open.
   */
  const roleRef = useRef(roleKey);
  roleRef.current = roleKey;
  /** Latest saved/draft/base the answer handler compares against. */
  const latestRef = useRef({ saved, draft, base });
  latestRef.current = { saved, draft, base };
  /** Last base handed to the panel (what the current draft was rebuilt from). */
  const seenBaseRef = useRef<Record<string, string>>({});

  useEffect(() => {
    let cancelled = false;
    setLoadingCatalog(true);
    setCatalogError(null);
    getPwnTools()
      .then((answer) => {
        if (cancelled) return;
        setCatalog(answer);
        setLoadingCatalog(false);
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        setCatalog(null);
        setCatalogError(
          err instanceof Error && err.message ? err.message : "Failed to load the tool catalog.",
        );
        setLoadingCatalog(false);
      });
    return () => {
      cancelled = true;
    };
  }, [catalogTicket]);

  const view = useMemo(
    () => (catalog === null ? null : buildToolView(catalog, saved)),
    [catalog, saved],
  );

  /**
   * Follow the role's SAVED grants (the component is keyed by role key, so a
   * different role remounts it; `saved` also changes identity when the role
   * form or a skill save reloads the detail). Pending choices in the draft are
   * rebased over the new saved map, never thrown away; only a save of the
   * tools themselves (applied below), a discard, or a role change resets it.
   */
  useEffect(() => {
    if (view === null) return;
    const nextBase = { ...saved };
    const oldBase = seenBaseRef.current;
    if (Object.keys(oldBase).length === 0 && !layoutBase) {
      // First load (or catalog retry while nothing was edited yet): start clean.
      seenBaseRef.current = nextBase;
      latestRef.current.base = nextBase;
      setBase(nextBase);
      setDraft(draftFromSaved(view, saved));
      setLayoutBase(nextBase);
      return;
    }
    if (sameGrants(oldBase, nextBase)) return;
    seenBaseRef.current = nextBase;
    setBase(nextBase);
    setDraft((prev) => rebaseDraft(view, oldBase, nextBase, prev));
    latestRef.current.base = nextBase;
  }, [view, saved, layoutBase]);

  // A new role starts with no search and no explicit group toggles.
  const lastKeyRef = useRef(roleKey);
  useEffect(() => {
    if (lastKeyRef.current === roleKey) return;
    lastKeyRef.current = roleKey;
    setQuery("");
    setEnabledOnly(false);
    setSaveError(null);
    setNotice(null);
    setOpenGroups({});
    setLayoutBase(null);
    seenBaseRef.current = {};
  }, [roleKey]);

  /**
   * The "enabled only" filter keeps a row when it is enabled in the DRAFT or in
   * the SAVED grants (passed as `base`): a row switched off stays on screen
   * until the change is saved, and a row switched on without saving is shown
   * too. The row's mode, the counts and the group's "on" number follow the
   * draft.
   */
  const visible = useMemo(
    () => (view === null ? null : visibleGroups(view, draft, query, enabledOnly, base)),
    [view, draft, query, enabledOnly, base],
  );

  const unavailable = useMemo(
    () => (view === null ? [] : visibleUnavailable(view, query)),
    [view, query],
  );

  const changed = useMemo(
    () => (view === null ? [] : changesToSave(view, base, draft)),
    [view, base, draft],
  );
  const dirty = changed.length > 0;
  const searching = query.trim() !== "";
  /** The bar stays pinned while any of these is true. */
  const pinned = dirty || saving || saveError !== null || notice !== null;

  // Tell the page whether the grants draft is unsaved (a version restore
  // would discard it). Unmounting a role clears the flag: the panel that
  // owned the draft is gone.
  useEffect(() => {
    onDirtyChange?.(dirty);
    return () => onDirtyChange?.(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- the callback
    // identity is the caller's (often an inline arrow); only `dirty` matters.
  }, [dirty, roleKey]);
  const barRef = useRef<HTMLDivElement>(null);
  /** Measured height of the pinned bar; the spacer matches it so the last row is never covered. */
  const [barHeight, setBarHeight] = useState(56);

  /**
   * The confirmation ("1 tool saved.") is cleared 4 s after it appears, by the
   * next change, by another save, or when the panel unmounts (the timer is
   * cleaned up on every exit so a late fire cannot touch anything gone).
   */
  useEffect(() => {
    if (notice === null) return;
    const timer = setTimeout(() => setNotice(null), NOTICE_MS);
    return () => clearTimeout(timer);
  }, [notice]);

  /**
   * Keep the spacer as tall as the pinned bar. An error message wraps and the
   * bar grows; without this the last row would end up under it. Re-measured
   * whenever the bar's content can change (pinned state, messages, buttons).
   */
  useEffect(() => {
    const bar = barRef.current;
    if (!pinned || bar === null) return;
    const measure = (): void => {
      const next = Math.ceil(bar.getBoundingClientRect().height);
      setBarHeight((prev) => (prev === next ? prev : next));
    };
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(bar);
    return () => observer.disconnect();
  }, [pinned, saveError, notice, dirty, saving]);

  /**
   * Group layout: computed ONCE from the saved grants when the role loads
   * (`layoutBase`), and afterwards it changes only because the person toggled
   * a group or a search is active. Switching the last active tool to Off does
   * NOT fold its group under the pointer.
   */
  const initialOpen = useMemo(
    () => (view === null || layoutBase === null ? null : defaultOpenGroupIds(view, layoutBase)),
    [view, layoutBase],
  );

  const isOpen = useCallback(
    (groupId: string): boolean => {
      if (searching) return true;
      if (view === null || initialOpen === null) return false;
      const explicit = openGroups[groupId];
      if (explicit !== undefined) return explicit;
      return initialOpen.includes(groupId);
    },
    [searching, openGroups, view, initialOpen],
  );

  const toggleGroup = (groupId: string): void => {
    setOpenGroups((prev) => ({ ...prev, [groupId]: !isOpen(groupId) }));
  };

  const onChoose = (name: string, mode: string): void => {
    if (view === null) return;
    setNotice(null);
    setSaveError(null);
    setDraft((prev) => setDraftMode(view, prev, name, mode));
  };

  const onDiscard = (): void => {
    if (view === null) return;
    setDraft(draftFromSaved(view, base));
    setSaveError(null);
    setNotice(null);
  };

  const onSave = async (): Promise<void> => {
    if (view === null || !dirty || saving) return;
    const forRole = roleKey;
    const savedFor = base;
    const draftFor = draft;
    onSavingChange?.(true);
    setSaving(true);
    setSaveError(null);
    setNotice(null);
    try {
      // The catalog's mode ids are the server's own (`deny`, `ask`, `allow`), the
      // same vocabulary `AgentToolMode` names; the wire shape is `{tool, mode}`.
      const res = await setAgentTools(
        forRole,
        changed.map((c) => ({ tool: c.tool, mode: c.mode as AgentToolMode })) as AgentToolGrant[],
      );
      if (roleRef.current !== forRole) return;
      const latest = latestRef.current;
      const decision = acceptSavedAnswer(
        view,
        forRole,
        roleRef.current,
        { ...res.tools },
        savedFor,
        draftFor,
        latest.saved,
        latest.draft,
      );
      if (!decision.apply) return;
      seenBaseRef.current = { ...res.tools };
      latestRef.current.base = { ...res.tools };
      setBase({ ...res.tools });
      setDraft(decision.draft);
      onSaved(forRole, { ...res.tools });
      setNotice(changed.length === 1 ? "1 tool saved." : `${changed.length} tools saved.`);
    } catch (err) {
      if (roleRef.current !== forRole) return;
      setSaveError(
        err instanceof Error && err.message ? err.message : "Failed to save the tool permissions.",
      );
    } finally {
      if (roleRef.current === forRole) {
        setSaving(false);
        onSavingChange?.(false);
      }
    }
  };

  if (loadingCatalog && catalog === null) {
    return (
      <section class="border-t border-neutral-800 pt-3">
        <h3 class="text-sm font-medium text-neutral-50">Tools</h3>
        <p class="mt-2 text-sm text-neutral-400" role="status" aria-busy="true">
          Loading tools…
        </p>
      </section>
    );
  }

  if (catalogError !== null || view === null) {
    const storedNames = Object.keys(saved);
    return (
      <section class="border-t border-neutral-800 pt-3">
        <h3 class="text-sm font-medium text-neutral-50">Tools</h3>
        <div
          role="alert"
          class="mt-2 rounded-md border border-warning-700 bg-warning-900/20 px-3 py-2 text-xs text-warning-300"
        >
          <p class="font-medium">The tool catalog is not available.</p>
          <p class="mt-1">
            The installed server did not answer the tool catalog, so the modes cannot be edited
            here. The permissions this role already has are shown below, read-only.
          </p>
          <button
            type="button"
            onClick={() => setCatalogTicket((n) => n + 1)}
            class="mt-2 rounded-md border border-neutral-700 px-3 py-1 text-xs font-medium text-neutral-200 hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
          >
            Retry
          </button>
        </div>
        {storedNames.length === 0 ? (
          <p class="mt-2 text-sm text-neutral-400">No tool permissions saved on this role.</p>
        ) : (
          <ul class="mt-2 space-y-1.5">
            {storedNames.map((name) => (
              <li
                key={name}
                class="flex items-center gap-2 rounded-md border border-neutral-800 px-2 py-1"
              >
                <span class="min-w-0 flex-1 truncate font-mono text-xs text-neutral-300">
                  {name}
                </span>
                <span class="flex-none rounded-full border border-neutral-700 bg-neutral-800 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-neutral-300">
                  {saved[name]}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>
    );
  }

  const modesWithDesc = view.modeOptions.filter((m) => m.description.trim() !== "");
  const totalConfigurable = view.configurableNames.length;

  return (
    <section class="border-t border-neutral-800 pt-3">
      <div class="flex flex-wrap items-baseline gap-x-2 gap-y-1">
        <h3 class="text-sm font-medium text-neutral-50">Tools</h3>
        <span class="text-xs text-neutral-400">{totalConfigurable} available</span>
      </div>

      {modesWithDesc.length > 0 && (
        <ul class="mt-1.5 space-y-0.5 text-xs text-neutral-400">
          {modesWithDesc.map((m) => (
            <li key={m.id}>
              <span class="font-medium text-neutral-200">{m.label}</span>
              {" — "}
              {m.description}
            </li>
          ))}
        </ul>
      )}

      <div class="mt-3 flex flex-wrap items-center gap-2">
        <div class="min-w-[180px] flex-1">
          <label class="sr-only" for="tool-search">
            Search tools
          </label>
          <input
            id="tool-search"
            type="search"
            value={query}
            disabled={disabled}
            onInput={(e) => setQuery(e.currentTarget.value)}
            placeholder="Search by name or description"
            class="w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 placeholder-muted-500 focus:border-primary-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
          />
        </div>
        <label class="flex flex-none items-center gap-2 text-xs font-medium text-neutral-300">
          <input
            type="checkbox"
            checked={enabledOnly}
            disabled={disabled}
            onChange={(e) => setEnabledOnly(e.currentTarget.checked)}
            class="h-4 w-4 accent-primary-500"
          />
          Enabled only
        </label>
      </div>

      {visible !== null && (
        <div class="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-neutral-400">
          {visible.countsByMode.map((c) => (
            <span key={c.id}>
              <span class="font-semibold text-neutral-200">{c.count}</span> {c.label}
            </span>
          ))}
          {visible.totalVisible === 0 && (
            <span class="text-muted-500">No tools match the filter.</span>
          )}
        </div>
      )}

      {visible !== null && visible.groups.length > 0 && (
        <div class="mt-3 space-y-2">
          {visible.groups.map((group) => {
            const open = isOpen(group.id);
            return (
              <div key={group.id} class="rounded-md border border-neutral-800">
                <button
                  type="button"
                  aria-expanded={open}
                  aria-controls={`tool-group-${group.id}`}
                  onClick={() => toggleGroup(group.id)}
                  class="flex w-full items-center gap-2 rounded-md px-3 py-2 text-left text-xs font-medium text-neutral-200 hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
                >
                  <span
                    aria-hidden="true"
                    class={`inline-block flex-none text-[10px] text-neutral-400 transition-transform ${open ? "rotate-90" : ""}`}
                  >
                    ▶
                  </span>
                  <span class="min-w-0 flex-1 truncate">{group.label}</span>
                  <span
                    class={`flex-none rounded-full px-1.5 py-0.5 text-[10px] font-semibold ${
                      group.onCount > 0
                        ? "bg-success-900/20 text-success-300"
                        : "bg-neutral-800 text-neutral-300"
                    }`}
                  >
                    {group.onCount} of {group.total} on
                  </span>
                </button>
                {open && (
                  <ul
                    id={`tool-group-${group.id}`}
                    class="divide-y divide-neutral-800 border-t border-neutral-800"
                  >
                    {group.rows.map((row, index) => (
                      <ToolRow
                        key={row.name}
                        row={row}
                        index={index}
                        view={view}
                        mode={modeOf(view, draft, row.name)}
                        onChoose={onChoose}
                        disabled={disabled || saving}
                      />
                    ))}
                  </ul>
                )}
              </div>
            );
          })}
        </div>
      )}

      {unavailable.length > 0 && (
        <div class="mt-3 rounded-md border border-neutral-800">
          <div class="flex items-center gap-2 border-b border-neutral-800 px-3 py-2">
            <h4 class="min-w-0 flex-1 text-xs font-medium text-neutral-200">No longer available</h4>
            <span class="flex-none rounded-full bg-neutral-800 px-1.5 py-0.5 text-[10px] font-semibold text-neutral-300">
              {unavailable.length}
            </span>
          </div>
          <p class="border-b border-neutral-800 px-3 py-2 text-xs text-neutral-400">
            Saved on this role, but not in the installed server's tool catalog. They stay as they
            are and cannot be changed here.
          </p>
          <ul class="divide-y divide-neutral-800">
            {unavailable.map((tool) => (
              <li key={tool.name} class="flex items-center gap-3 px-3 py-2">
                <span class="min-w-0 flex-1 truncate font-mono text-xs text-neutral-300">
                  {tool.name}
                </span>
                <span class="flex-none rounded-full border border-neutral-700 bg-neutral-800 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-neutral-300">
                  {modeLabel(view, tool.mode)}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {/*
        Save bar: pinned to the bottom of the viewport while there is something
        to save, a save is in flight, a save failed, or a confirmation is on
        screen, so none of it ever leaves sight on a long list. The save error
        and the confirmation live INSIDE the bar, above the buttons: painted at
        the end of the list they sat below the fold, hidden behind the bar.
        It is `fixed` (not `sticky` inside the scrolling panel: a sticky box in
        an overflow container hung screenshot capture in headless Chrome). It
        spans the side panel (480px, same right edge); the spacer below takes
        the bar's real height (an error wraps and the bar grows) so the last
        row stays reachable above it.
      */}
      {pinned && <div aria-hidden="true" style={{ height: `${barHeight}px` }} />}
      <div
        ref={barRef}
        class={`${
          pinned
            ? "fixed bottom-0 right-0 w-[480px] max-w-[calc(100%-2rem)] border-t border-neutral-800 bg-neutral-900 px-5 py-3"
            : "mt-3 border-t border-neutral-800 pt-3"
        }`}
      >
        {(saveError !== null || notice !== null) && (
          <div class="mb-2 space-y-1.5">
            {saveError !== null && (
              <p
                role="alert"
                class="rounded-md border border-danger-800 bg-danger-900/20 px-3 py-2 text-xs break-words text-danger-300"
              >
                {saveError}
              </p>
            )}
            {notice !== null && (
              <p
                role="status"
                class="rounded-md border border-neutral-800 bg-neutral-950 px-3 py-2 text-xs text-neutral-300"
              >
                {notice}
              </p>
            )}
          </div>
        )}
        <div class="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={disabled || saving || !dirty}
            onClick={() => void onSave()}
            class="rounded-md bg-solid px-3 py-1.5 text-xs font-medium text-white hover:bg-solid-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 disabled:opacity-50"
          >
            {saving ? "Saving…" : "Save tools"}
          </button>
          <button
            type="button"
            disabled={disabled || saving || !dirty}
            onClick={onDiscard}
            class="rounded-md border border-neutral-700 px-3 py-1.5 text-xs font-medium text-neutral-200 hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 disabled:opacity-50"
          >
            Discard changes
          </button>
          {dirty && !saving && (
            <span class="text-[11px] text-warning-300">
              {changed.length === 1 ? "1 unsaved change" : `${changed.length} unsaved changes`}
            </span>
          )}
          {!dirty && !saving && (
            <span class="text-[11px] text-muted-500">No unsaved changes</span>
          )}
        </div>
      </div>
    </section>
  );
}
