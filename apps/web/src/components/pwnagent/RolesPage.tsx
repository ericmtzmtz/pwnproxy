/** @jsxImportSource preact */
/**
 * The Roles catalog: a Map | List switcher over the same catalog, a shared
 * search, and the "New role" side panel.
 *
 * - **Map** is the default view: `AgentsMap` fills the rest of the window
 *   (the page's column is `h-full`, so no page scrollbar appears at 1440x800).
 *   The map is never unmounted while the dialog is open or the list refreshes:
 *   zoom and pan survive, and the focus returns to the node that was opened.
 * - **List** is the card grid, with its own scroll.
 * - The search box filters the List and dims the Map (the map keeps its
 *   geometry so nothing moves under the person's eyes).
 * - The list route (`GET /agents`) carries no description, skills or tool
 *   names: `agentsDetails.ts` reads `GET /agents/{key}` at most four at a
 *   time. A save's answer updates that one agent's detail in place.
 *
 * Editing an existing role is `AgentDialog`: the big modal that owns the role
 * drafts, its five tabs and its saves. This page keeps only the views, the
 * loading, the creation panel and the banner lines the dialog reports to.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { EmptyState } from "@/components/EmptyState";
import { useModalDialog } from "@/components/agents/useModalDialog";
import {
  createAgent,
  getAgent,
  listAgentVersions,
  listAgents,
} from "@/api/agents/calls";
import { getAgentDefaults, listAiProviders } from "@/api/ai/calls";
import { LlmRequestError } from "@/api/ai/errorDetail";
import type {
  AgentDetail,
  AgentRestoreResponse,
  AgentSummary,
  AgentVersionItem,
} from "@/api/agents/types";
import { CatalogTabs } from "./CatalogTabs";
import { RoleCard } from "./RoleCard";
import { AgentDialog } from "./AgentDialog";
import { AgentsMap } from "./AgentsMap";
import { filterAgents } from "./agentsMapModel";
import {
  loadDetails,
  mapAgentsFrom,
  mergeDetail,
  withFreshDetail,
  type DetailsRecord,
} from "./agentsDetails";
import {
  PAGE_NOTICE_MS,
  ROLES_VIEW_STORAGE_KEY,
  viewButtonPressed,
  viewFromStored,
  type RolesView,
} from "./rolesPageModel";
import { LlmFields } from "./LlmFields";
import { EMPTY_LLM, decideCreate, type LlmDraft } from "./llmFieldsModel";
import type { AgentDefaultsResponse, AiProvider } from "@/api/ai/types";

/** Same slug rule the server enforces for a created role's key. */
const ROLE_KEY_PATTERN = /^[a-z][a-z0-9-]{0,63}$/;

/**
 * The side panel of "New role": pinned to the right edge, full height.
 * Overrides the UA centering and the UA `max-height: calc(100% - 6px - 2em)` a
 * `<dialog>` gets.
 */
const PANEL_CLS =
  "fixed inset-y-0 right-0 left-auto m-0 h-full max-h-none w-[480px] max-w-[calc(100%-2rem)] overflow-y-auto border-l border-neutral-800 bg-neutral-900 p-0 text-neutral-200 shadow-xl";

const FIELD_CLS =
  "mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500";

const FIELD_LABEL_CLS = "block text-xs font-medium text-neutral-300";

const BTN_PRIMARY_CLS =
  "rounded-md bg-solid px-3 py-1.5 text-xs font-medium text-white hover:bg-solid-hover disabled:opacity-50";

/** The view switcher segment (on / off), the same shape as the settings tabs. */
const SEG_ON =
  "bg-solid px-3 py-1.5 text-xs font-semibold text-white focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400";
const SEG_OFF =
  "bg-neutral-900 px-3 py-1.5 text-xs text-neutral-300 hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400";

/** The shared search box. */
const SEARCH_CLS =
  "w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500 sm:w-72";

const EMPTY_HINT =
  "The catalog is global: a role defines a prompt, skills and tool grants that agents can run. Use “+ New role” above to create the first one.";

function errorText(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback;
}

/** The field a `422` from the contract names, or `null` (list/string detail). */
function fieldOf(err: unknown): string | null {
  return err instanceof LlmRequestError ? err.field : null;
}

function routesErrorMessage(err: unknown): string {
  const detail = errorText(err, "The model routes are not available.");
  return `The model routes (/ai/providers, /ai/agent-defaults) answered: ${detail}`;
}

/**
 * The stored view of the switcher. The server renders the page with the
 * default (Map) and the client reads the stored choice once, after mount:
 * a stored value that fails to read, or is not `map`/`list`, is Map. The
 * switcher is not painted as Map before that read: it would flicker a view
 * the person turned off.
 */
function useStoredView(): [RolesView, boolean, (view: RolesView) => void] {
  const [view, setView] = useState<RolesView>(viewFromStored(null));
  const [read, setRead] = useState(false);
  useEffect(() => {
    let stored: string | null = null;
    try {
      stored = window.localStorage.getItem(ROLES_VIEW_STORAGE_KEY);
    } catch {
      stored = null;
    }
    setView(viewFromStored(stored));
    setRead(true);
  }, []);
  const choose = useCallback((next: RolesView): void => {
    setView(next);
    try {
      window.localStorage.setItem(ROLES_VIEW_STORAGE_KEY, next);
    } catch {
      // Storage blocked: the choice still applies for this visit.
    }
  }, []);
  return [view, read, choose];
}

export function RolesPage() {
  const [agents, setAgents] = useState<AgentSummary[]>([]);
  const [details, setDetails] = useState<DetailsRecord>({});
  const [query, setQuery] = useState("");
  const [view, viewRead, chooseView] = useStoredView();
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [detail, setDetail] = useState<AgentDetail | null>(null);
  const [versions, setVersions] = useState<AgentVersionItem[]>([]);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [creating, setCreating] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  /**
   * A success notice of the page ("Role … created.", or whatever the dialog
   * just reported). Painted as a floating line that does not move the map,
   * and it clears itself after `NOTICE_MS`. Errors (`error`) are a different
   * state and stay until they are resolved.
   */
  const [notice, setNotice] = useState<string | null>(null);
  /** The role could not be read: the dialog shows it with Retry and can close. */
  const [loadError, setLoadError] = useState<string | null>(null);
  /** The node the dialog was opened from: the focus goes back to it on close. */
  const focusNodeRef = useRef<HTMLElement | null>(null);

  const [newRoleKey, setNewRoleKey] = useState("");
  const [newRoleName, setNewRoleName] = useState("");
  const [newRoleDescription, setNewRoleDescription] = useState("");
  const [newRoleSystemPrompt, setNewRoleSystemPrompt] = useState("");
  const [newRoleLlmDraft, setNewRoleLlmDraft] = useState<LlmDraft>(EMPTY_LLM);
  const [newRoleKeyTouched, setNewRoleKeyTouched] = useState(false);
  const [creatingRole, setCreatingRole] = useState(false);
  const [newRoleLlmFieldError, setNewRoleLlmFieldError] = useState<{
    field: string | null;
    message: string;
  } | null>(null);

  const [aiProviders, setAiProviders] = useState<AiProvider[] | null>(null);
  const [aiDefaults, setAiDefaults] = useState<AgentDefaultsResponse | null>(null);
  const [aiRoutesError, setAiRoutesError] = useState<string | null>(null);

  // `/ai/providers` + `/ai/agent-defaults`: when both fail with 404/5xx/network,
  // the panel says so once (with Retry) and the rest of the role stays editable.
  const loadAiRoutes = useCallback(async (): Promise<void> => {
    try {
      const [providers, defaults] = await Promise.all([listAiProviders(), getAgentDefaults()]);
      setAiProviders(providers.providers);
      setAiDefaults(defaults);
      setAiRoutesError(null);
    } catch (err) {
      setAiProviders(null);
      setAiDefaults(null);
      setAiRoutesError(routesErrorMessage(err));
    }
  }, []);

  useEffect(() => {
    void loadAiRoutes();
  }, [loadAiRoutes]);

  /**
   * A success notice of the page clears itself after `PAGE_NOTICE_MS` (the
   * same 4 s the dialog and the Tools footer use); the timer is cleaned up on
   * every exit so a late fire cannot touch anything gone. Errors are not
   * notices and are never on this timer.
   */
  useEffect(() => {
    if (notice === null) return;
    const timer = setTimeout(() => setNotice(null), PAGE_NOTICE_MS);
    return () => clearTimeout(timer);
  }, [notice]);

  const refreshList = useCallback(async (): Promise<void> => {
    const res = await listAgents();
    setAgents(res.data);
  }, []);

  useEffect(() => {
    void (async () => {
      try {
        await refreshList();
        setError(null);
      } catch (err) {
        setError(errorText(err, "Failed to load roles."));
      } finally {
        setLoading(false);
      }
    })();
  }, [refreshList]);

  // Details: one `GET /agents/{key}` per agent, at most four at a time. A
  // failed read marks that agent `failed` and never stops the rest; a key
  // that is already loaded is not asked again until the list changes, and a
  // key that failed IS asked again on the next list refresh (a role is read
  // again when the catalog answers again).
  //
  // Each answer is merged for ITS key into the state the page holds right
  // now — never the record the loader started from: a save that landed while
  // the read was in flight is newer and `mergeDetail` keeps it.
  const detailsTicket = useRef(0);
  const keysRef = useRef<string[]>([]);
  keysRef.current = agents.map((agent) => agent.key);
  const detailsRef = useRef<DetailsRecord>({});
  detailsRef.current = details;
  useEffect(() => {
    const ticket = detailsTicket.current + 1;
    detailsTicket.current = ticket;
    const keys = agents.map((agent) => agent.key);
    // The snapshot this pass starts from: what is already loaded is kept; a
    // `failed` key is not, so it is asked again on this pass.
    const start: DetailsRecord = {};
    for (const key of keys) {
      const held = detailsRef.current[key];
      if (held !== undefined && held !== "failed") start[key] = held;
    }
    void loadDetails({
      keys,
      details: start,
      getAgent,
      onUpdate: (key, result) => {
        if (detailsTicket.current !== ticket) return;
        setDetails((previous) => mergeDetail(previous, key, result, keysRef.current));
      },
    });
    // `details` is read as the starting snapshot, never a dependency: updating
    // it must not trigger a new pass.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [agents]);

  // Forget details of roles that left the catalog, so a re-appearing role is
  // read fresh and the record never grows without bound.
  useEffect(() => {
    setDetails((previous) => {
      const keys = new Set(agents.map((agent) => agent.key));
      const removed = Object.keys(previous).filter((key) => !keys.has(key));
      if (removed.length === 0) return previous;
      const next: DetailsRecord = { ...previous };
      for (const key of removed) delete next[key];
      return next;
    });
  }, [agents]);

  const mapAgents = useMemo(() => mapAgentsFrom(agents, details), [agents, details]);
  const filteredAgents = useMemo(
    () => filterAgents(mapAgents, query),
    [mapAgents, query],
  );

  /** Read the role and its version history; the dialog paints what lands. */
  const loadRole = useCallback(async (key: string): Promise<void> => {
    const [fresh, versionRes] = await Promise.all([
      getAgent(key),
      listAgentVersions(key).catch(() => null),
    ]);
    // A role that was closed before its answer arrived is dropped.
    if (openKeyRef.current !== key) return;
    if (versionRes) {
      // The server answers oldest-first; render newest-first without mutating.
      setVersions([...versionRes.data].sort((a, b) => b.version - a.version));
    }
    setDetail(fresh);
  }, []);

  /** The role the dialog has open (null when nothing is open). */
  const openKeyRef = useRef<string | null>(null);
  openKeyRef.current = dialogOpen && !creating ? selectedKey : null;
  /** The edit dialog is mounted (not the create panel, not closed). */
  const editDialogOpen = dialogOpen && !creating;

  /**
   * The control the dialog is being opened from (a map node or a list card).
   * It is remembered now, before the dialog mounts, because `<dialog>.showModal()`
   * would later see whatever it moved the focus to. `useModalDialog` already
   * puts the focus back on the element that had it when the dialog opened; the
   * map is never unmounted, so that element is still connected — this is the
   * same guarantee for the list (which may have re-rendered its cards).
   */
  const openedNode = (): HTMLElement | null =>
    document.activeElement instanceof HTMLElement ? document.activeElement : null;

  /**
   * Put the focus back on the node the dialog was opened from, if it is still
   * there. It has to run AFTER the dialog has left the DOM: while it is still
   * open in the top layer (`showModal`) the rest of the page is inert and
   * `focus()` on the node is ignored. The effect below runs after the commit
   * that unmounted the dialog, which is when the node is focusable again.
   */
  const restoreFocus = (): void => {
    const node = focusNodeRef.current;
    focusNodeRef.current = null;
    if (node && node.isConnected) node.focus({ preventScroll: true });
  };

  /** The dialog was unmounted (`editDialogOpen` false after being true): restore focus. */
  const dialogWasOpenRef = useRef(false);
  useEffect(() => {
    if (dialogWasOpenRef.current && !editDialogOpen) restoreFocus();
    dialogWasOpenRef.current = editDialogOpen;
  }, [editDialogOpen]);

  const onSelect = async (key: string): Promise<void> => {
    setSelectedKey(key);
    setCreating(false);
    setDetail(null);
    setVersions([]);
    setLoadError(null);
    setDialogOpen(true);
    setError(null);
    setNotice(null);
    try {
      await loadRole(key);
    } catch (err) {
      if (openKeyRef.current !== key) return;
      // The dialog shows this with Retry (it can still be closed).
      setLoadError(errorText(err, "Failed to load the role."));
    }
  };

  /** "Retry" of the load failure: read the open role again. */
  const onRetryLoad = (): void => {
    if (selectedKey === null) return;
    setLoadError(null);
    void loadRole(selectedKey).catch((err) => {
      if (openKeyRef.current !== selectedKey) return;
      setLoadError(errorText(err, "Failed to load the role."));
    });
  };

  /**
   * The server answered a save: store the fresh detail if the role it belongs
   * to is still the one open, and update that one agent's detail on the map
   * (no need to re-read the catalog). A late answer for another role is dropped.
   */
  const onDetail = useCallback((fresh: AgentDetail): void => {
    setDetails((previous) =>
      withFreshDetail(
        previous,
        fresh,
        agentsRef.current.map((agent) => agent.key),
      ),
    );
    if (fresh.key !== selectedKey) return;
    setDetail(fresh);
  }, [selectedKey]);
  const agentsRef = useRef(agents);
  agentsRef.current = agents;

  /** Re-read the version history after a save. Never throws: the save landed. */
  const onVersions = useCallback(async (): Promise<void> => {
    if (selectedKey === null) return;
    const forKey = selectedKey;
    try {
      const versionRes = await listAgentVersions(forKey);
      if (openKeyRef.current !== forKey) return;
      setVersions([...versionRes.data].sort((a, b) => b.version - a.version));
    } catch {
      // The role was saved; a stale history is not a failed save.
    }
  }, [selectedKey]);

  const onCloseCreatePanel = useCallback((): void => {
    if (creatingRole) return;
    setDialogOpen(false);
    setCreating(false);
  }, [creatingRole]);

  const createPanelRef = useModalDialog(dialogOpen && creating, onCloseCreatePanel);

  const onOpenNewRole = (): void => {
    setCreating(true);
    setSelectedKey(null);
    setDetail(null);
    setVersions([]);
    setError(null);
    setNotice(null);
    setNewRoleLlmFieldError(null);
    setNewRoleLlmDraft(EMPTY_LLM);
    setNewRoleKeyTouched(false);
    setDialogOpen(true);
  };

  const onCreateRole = async (ev: Event): Promise<void> => {
    ev.preventDefault();
    const key = newRoleKey.trim();
    const roleName = newRoleName.trim();
    if (!key || !roleName) return;
    if (!ROLE_KEY_PATTERN.test(key)) {
      setNewRoleKeyTouched(true);
      setError(
        "Role key must be a slug: lowercase letters, digits and hyphens, " +
          "starting with a letter (1-64 chars).",
      );
      return;
    }
    // Untouched model fields → no `llm` in the body (the role is all Default).
    const decision = decideCreate(newRoleLlmDraft);
    if (decision.block) {
      setNewRoleLlmFieldError({ field: decision.block.field, message: decision.block.message });
      setError(decision.block.message);
      return;
    }
    setNewRoleLlmFieldError(null);
    setCreatingRole(true);
    setError(null);
    setNotice(null);
    let fresh: AgentDetail;
    try {
      fresh = await createAgent({
        key,
        name: roleName,
        description: newRoleDescription,
        system_prompt: newRoleSystemPrompt,
        ...(decision.llm !== undefined ? { llm: decision.llm } : {}),
      });
    } catch (err) {
      if (fieldOf(err) !== null) {
        setNewRoleLlmFieldError({
          field: fieldOf(err),
          message: errorText(err, "Failed to create the role."),
        });
      }
      setError(errorText(err, "Failed to create the role."));
      setCreatingRole(false);
      return;
    }

    // The role EXISTS from here on. Everything below is a refresh: its
    // failure is reported as a reload problem (in the modal), never as a
    // failed creation — and the panel closes, the modal opens on the new role.
    setNewRoleKey("");
    setNewRoleName("");
    setNewRoleDescription("");
    setNewRoleSystemPrompt("");
    setNewRoleLlmDraft(EMPTY_LLM);
    setNewRoleKeyTouched(false);
    setCreating(false);
    setDialogOpen(true);
    setSelectedKey(fresh.key);
    setDetail(null);
    setVersions([]);
    setLoadError(null);
    setDetail(fresh);
    setDetails((previous) => withFreshDetail(previous, fresh, agentsRef.current.map((a) => a.key)));
    setNotice(`Role "${fresh.name}" created.`);
    setCreatingRole(false);
    void refreshList().catch(() => undefined);
    try {
      await loadRole(fresh.key);
    } catch (err) {
      if (openKeyRef.current !== fresh.key) return;
      // Reported in the modal with Retry, never as a failed creation.
      setLoadError(
        `The role was created, but it could not be reloaded: ${errorText(err, "unknown error")}`,
      );
    }
  };

  /** The dialog closed: drop the selection so a stale role is never reopened. */
  const onDialogClose = (): void => {
    setDialogOpen(false);
    setDetail(null);
    setVersions([]);
    setSelectedKey(null);
    setLoadError(null);
    // The focus goes back to the node that opened it once the dialog is gone
    // (see the effect above) - and the same zoom and pan, never a re-fit: the
    // map was not unmounted.
  };

  /**
   * A restore answered with the fresh detail plus what it did. The dialog
   * already took the answer; the page stores it and refreshes the list (the
   * cards carry version and tool count). A failed refresh is not a failed
   * restore: the answer already landed.
   */
  const onRestored = (answer: AgentRestoreResponse): void => {
    if (selectedKey !== answer.key) return;
    setDetail(answer);
    setDetails((previous) =>
      withFreshDetail(previous, answer, agentsRef.current.map((a) => a.key)),
    );
    void onVersions();
    void refreshList().catch(() => undefined);
  };

  const newRoleKeyInvalid =
    newRoleKeyTouched && newRoleKey.trim() !== "" && !ROLE_KEY_PATTERN.test(newRoleKey.trim());

  const newRoleForm = (
    <form onSubmit={onCreateRole} class="space-y-2">
      <label class={FIELD_LABEL_CLS}>
        Key
        <input
          type="text"
          required
          value={newRoleKey}
          aria-invalid={newRoleKeyInvalid || undefined}
          aria-describedby="new-role-key-hint"
          onBlur={() => setNewRoleKeyTouched(true)}
          onInput={(e) => setNewRoleKey(e.currentTarget.value)}
          class={FIELD_CLS}
        />
        <span
          id="new-role-key-hint"
          class={`mt-1 block text-xs ${newRoleKeyInvalid ? "text-danger-300" : "text-neutral-400"}`}
        >
          Lowercase letters, digits and hyphens, starting with a letter (1-64 chars).
        </span>
      </label>
      <label class={FIELD_LABEL_CLS}>
        Name
        <input
          type="text"
          required
          value={newRoleName}
          onInput={(e) => setNewRoleName(e.currentTarget.value)}
          class={FIELD_CLS}
        />
      </label>
      <label class={FIELD_LABEL_CLS}>
        Description
        <textarea
          rows={2}
          value={newRoleDescription}
          onInput={(e) => setNewRoleDescription(e.currentTarget.value)}
          class={FIELD_CLS}
        />
      </label>
      <label class={FIELD_LABEL_CLS}>
        System prompt
        <textarea
          rows={8}
          value={newRoleSystemPrompt}
          onInput={(e) => setNewRoleSystemPrompt(e.currentTarget.value)}
          class={`${FIELD_CLS} font-mono text-xs`}
        />
      </label>
      <section class="border-t border-neutral-800 pt-3">
        <h3 class="text-sm font-medium text-neutral-50">Model</h3>
        <div class="mt-2">
          <LlmFields
            draft={newRoleLlmDraft}
            onDraft={setNewRoleLlmDraft}
            saved={EMPTY_LLM}
            providers={aiProviders}
            defaults={aiDefaults}
            routesError={aiRoutesError}
            onRetry={() => void loadAiRoutes()}
            fieldError={newRoleLlmFieldError}
          />
        </div>
      </section>
      <button type="submit" disabled={creatingRole} class={BTN_PRIMARY_CLS}>
        {creatingRole ? "Creating…" : "Create role"}
      </button>
    </form>
  );

  const createPanelOpen = dialogOpen && creating;

  /**
   * The page's floating notice. The "New role" panel paints its own notice
   * inline (inside the panel, where a floating line would be under the modal
   * backdrop), so the floating one only shows when no panel is open.
   */
  const pageNotice = createPanelOpen ? null : notice;

  const listEmpty = filteredAgents.length === 0;

  // The page is fullBleed (`#content-scroll` no longer pads it, so Map and List
  // can fill the rest of the window), and the p-6 that Lessons and Schedules
  // get from the layout is applied here, on both views. `box-border` is
  // Tailwind's default preflight: `h-full` is the window minus this padding,
  // and the flex-1 child (the map) fills what is left inside it.
  return (
    <div class="flex h-full min-h-0 flex-1 flex-col p-6">
      <CatalogTabs current="roles" />
      <div class="mb-4 flex flex-none flex-wrap items-start justify-between gap-3">
        <div>
          <h1 class="text-xl font-bold text-neutral-50">Roles</h1>
          <p class="mt-0.5 text-sm text-neutral-400">
            Global agent catalog — prompts, skills and tools.{" "}
            <a href="/agents" class="text-primary-300 hover:underline">
              Back to Agents
            </a>
          </p>
        </div>
        <div class="flex flex-wrap items-center gap-3">
          <a
            href="/settings#agent-models"
            class="text-xs font-medium text-primary-300 hover:underline"
          >
            Default models
          </a>
          <button type="button" onClick={onOpenNewRole} class={BTN_PRIMARY_CLS}>
            + New role
          </button>
        </div>
      </div>

      {/* One search and one switcher for both views. */}
      <div class="mb-3 flex flex-none flex-wrap items-center justify-between gap-3">
        <div class="flex items-center gap-3">
          <input
            aria-label="Search roles"
            type="search"
            value={query}
            placeholder="Search name, key, skill or tool"
            onInput={(e) => setQuery(e.currentTarget.value)}
            class={SEARCH_CLS}
          />
        </div>
        {!loading && agents.length > 0 ? (
          <div
            role="group"
            aria-label="Roles view"
            class="inline-flex overflow-hidden rounded-md border border-neutral-700"
          >
            <button
              type="button"
              aria-pressed={viewButtonPressed(view).map}
              onClick={() => chooseView("map")}
              class={view === "map" ? SEG_ON : SEG_OFF}
            >
              Map
            </button>
            <button
              type="button"
              aria-pressed={viewButtonPressed(view).list}
              onClick={() => chooseView("list")}
              class={view === "list" ? SEG_ON : SEG_OFF}
            >
              List
            </button>
          </div>
        ) : null}
      </div>

      {!dialogOpen && error !== null && (
        <p
          role="alert"
          class="mb-4 flex-none rounded-lg border border-danger-800 bg-danger-900/20 px-4 py-3 text-sm text-danger-300"
        >
          {error}
        </p>
      )}
      {/* A success notice floats over the page instead of sitting in the flow:
          an in-flow banner pushed the whole map down 60 px when it appeared
          and pulled it back when it cleared. It stays clear of the sidebar and
          the bottom edge, never covers a control the person needs, and clears
          itself after NOTICE_MS. */}
      {!dialogOpen && pageNotice !== null && (
        <div
          role="status"
          class="pointer-events-none fixed bottom-6 left-1/2 z-30 -translate-x-1/2 rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-2.5 text-sm text-neutral-200 shadow-lg"
        >
          {pageNotice}
        </div>
      )}

      {loading ? (
        <p class="text-sm text-neutral-400" role="status" aria-busy="true">
          Loading roles…
        </p>
      ) : agents.length === 0 ? (
        // An empty catalog: the same EmptyState in both views, no canvas.
        <EmptyState compact title="No roles in the catalog yet." hint={EMPTY_HINT} />
      ) : view === "map" ? (
        // The map fills the rest of the window: `h-full` above, `min-h-0
        // flex-1` here. Never unmounted while the dialog is open or the list
        // refreshes: zoom and pan survive and the focus returns to a node.
        <div class="min-h-0 flex-1">
          <AgentsMap
            agents={mapAgents}
            query={query}
            onOpen={(key) => {
              focusNodeRef.current = openedNode();
              void onSelect(key);
            }}
          />
        </div>
      ) : (
        <div class="min-h-0 flex-1 overflow-y-auto">
          {listEmpty ? (
            <p class="text-sm text-neutral-400" role="status">
              No agent matches
            </p>
          ) : (
            <div class="grid grid-cols-[repeat(auto-fill,minmax(280px,1fr))] gap-4 pb-4">
              {filteredAgents.map((agent) => {
                const summary = agents.find((entry) => entry.key === agent.key);
                if (!summary) return null;
                return (
                  <RoleCard
                    key={agent.key}
                    agent={summary}
                    onSelect={(key) => {
                      focusNodeRef.current = openedNode();
                      void onSelect(key);
                    }}
                  />
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Create a role: the same side panel and form as before. */}
      <dialog
        ref={createPanelRef}
        aria-labelledby="new-role-panel-title"
        class={PANEL_CLS}
        onClick={(e) => {
          if (e.target === e.currentTarget && !creatingRole) onCloseCreatePanel();
        }}
      >
        <div class="flex items-center gap-3 border-b border-neutral-800 px-5 py-4">
          <h2
            id="new-role-panel-title"
            class="min-w-0 flex-1 truncate text-base font-semibold text-neutral-50"
          >
            New role
          </h2>
          <button
            type="button"
            aria-label="Close panel"
            onClick={onCloseCreatePanel}
            disabled={creatingRole}
            class="flex-none rounded-md border border-transparent px-2 py-1 text-lg leading-none text-neutral-300 hover:bg-neutral-800 hover:text-neutral-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 disabled:opacity-50"
          >
            ✕
          </button>
        </div>
        <div class="space-y-4 px-5 py-4">
          {createPanelOpen && error !== null && (
            <p
              role="alert"
              class="rounded-lg border border-danger-800 bg-danger-900/20 px-4 py-3 text-sm text-danger-300"
            >
              {error}
            </p>
          )}
          {createPanelOpen && notice !== null && (
            <p
              role="status"
              class="rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-3 text-sm text-neutral-300"
            >
              {notice}
            </p>
          )}
          {newRoleForm}
        </div>
      </dialog>

      {/* Edit an existing role: the big modal. */}
      {editDialogOpen && selectedKey !== null && (
        <AgentDialog
          key={selectedKey}
          roleKey={selectedKey}
          detail={detail}
          loadError={loadError}
          onRetryLoad={onRetryLoad}
          versions={versions}
          onDetail={onDetail}
          onVersions={onVersions}
          onChanged={refreshList}
          onRefreshError={(message) => setError(message)}
          onRestored={onRestored}
          onNotice={setNotice}
          onClose={onDialogClose}
        />
      )}
    </div>
  );
}
