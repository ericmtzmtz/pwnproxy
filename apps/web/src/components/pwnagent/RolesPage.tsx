/** @jsxImportSource preact */
import { useCallback, useEffect, useState } from "preact/hooks";
import { EmptyState } from "@/components/EmptyState";
import { useModalDialog } from "@/components/agents/useModalDialog";
import {
  createAgent,
  createAgentSkill,
  deleteAgentSkill,
  getAgent,
  listAgentVersions,
  listAgents,
  updateAgent,
  updateAgentSkill,
} from "@/api/agents/calls";
import { getAgentDefaults, listAiProviders } from "@/api/ai/calls";
import { LlmRequestError } from "@/api/ai/errorDetail";
import { whoAmI } from "@/api/auth/calls";
import type {
  AgentDetail,
  AgentRestoreResponse,
  AgentSkill,
  AgentSummary,
  AgentVersionItem,
} from "@/api/agents/types";
import { CatalogTabs } from "./CatalogTabs";
import { RoleVersions } from "./RoleVersions";
import { restoreNotice } from "./roleVersionsModel";
import type { AgentDefaultsResponse, AiProvider } from "@/api/ai/types";
import { formatTimestamp } from "@/utils/formatTimestamp";
import { LlmFields } from "./LlmFields";
import {
  EMPTY_LLM,
  decideCreate,
  decideUpdate,
  draftFromLlm,
  routeIgnoredText,
  routeIsStale,
  routeOriginText,
  routeText,
  type LlmDraft,
} from "./llmFieldsModel";
import { RoleCard } from "./RoleCard";
import { ToolPermissions } from "./ToolPermissions";

/** Same slug rule the server enforces for a created role's key. */
const ROLE_KEY_PATTERN = /^[a-z][a-z0-9-]{0,63}$/;

/**
 * The side panel: pinned to the right edge, full height. Overrides the UA
 * centering and the UA `max-height: calc(100% - 6px - 2em)` a `<dialog>` gets.
 */
const PANEL_CLS =
  "fixed inset-y-0 right-0 left-auto m-0 h-full max-h-none w-[480px] max-w-[calc(100%-2rem)] overflow-y-auto border-l border-neutral-800 bg-neutral-900 p-0 text-neutral-200 shadow-xl";

const FIELD_CLS =
  "mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500";

const FIELD_LABEL_CLS = "block text-xs font-medium text-neutral-300";

const BTN_SECONDARY_CLS =
  "rounded-md border border-neutral-700 px-3 py-1.5 text-xs font-medium text-neutral-200 hover:bg-neutral-800 disabled:opacity-50";

const BTN_PRIMARY_CLS =
  "rounded-md bg-solid px-3 py-1.5 text-xs font-medium text-white hover:bg-solid-hover disabled:opacity-50";

interface SkillDraft {
  name: string;
  content: string;
  enabled: boolean;
  position: number;
}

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

/** The "Will use" line of the panel (saved route; flagged when the draft moved). */
function routeSummary(detail: AgentDetail, draft: LlmDraft, saved: LlmDraft): string {
  const route = detail.model_route ?? null;
  if (route === null) return "The server did not report what this role will use.";
  const line = routeText(route);
  const stale = routeIsStale(route, draft, saved);
  const flag = stale ? " (unsaved changes — saving may change it)" : "";
  if (!route.usable) {
    return `${line} — not usable: ${route.reason ?? "no reason given"}${flag}`;
  }
  return `${line}${flag}`;
}

/** Second line: where each part comes from, plus any ignored inherited value. */
function routeSummaryDetail(detail: AgentDetail): string {
  const route = detail.model_route ?? null;
  if (route === null) return "";
  const parts = [routeOriginText(route), ...routeIgnoredText(route)];
  if (route.listed === false) parts.push("This model is not in the provider's list.");
  return parts.join(" · ");
}

function skillDraftOf(skill: AgentSkill): SkillDraft {
  return {
    name: skill.name,
    content: skill.content,
    enabled: skill.enabled,
    position: skill.position,
  };
}

/**
 * Role editor over the global catalog (`/api/v1/agents`, no session): a grid of
 * role cards plus a side panel to create a role, edit its name/description/
 * system prompt/model/enabled, manage its skills and its tool permissions.
 * The tool permissions are painted from the server's tool catalog
 * (`GET /api/v1/pwnagent/tools`) by `ToolPermissions` — no free-text tool
 * names.
 */
export function RolesPage() {
  const [agents, setAgents] = useState<AgentSummary[]>([]);
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [detail, setDetail] = useState<AgentDetail | null>(null);
  const [versions, setVersions] = useState<AgentVersionItem[]>([]);
  const [panelOpen, setPanelOpen] = useState(false);
  const [creating, setCreating] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [systemPrompt, setSystemPrompt] = useState("");
  const [enabled, setEnabled] = useState(true);
  const [savingRole, setSavingRole] = useState(false);

  // The model fields: the draft the form edits, and the saved `llm` it started
  // from (untouched → the PUT omits `llm`). `llmFieldError` puts a refusal
  // next to its control instead of only in the banner.
  const [llmDraft, setLlmDraft] = useState<LlmDraft>(EMPTY_LLM);
  const [llmSaved, setLlmSaved] = useState<LlmDraft>(EMPTY_LLM);
  const [llmFieldError, setLlmFieldError] = useState<{ field: string | null; message: string } | null>(
    null,
  );

  // Provider/model options and the PwnAgent defaults: the `/ai/*` routes.
  const [aiProviders, setAiProviders] = useState<AiProvider[] | null>(null);
  const [aiDefaults, setAiDefaults] = useState<AgentDefaultsResponse | null>(null);
  const [aiRoutesError, setAiRoutesError] = useState<string | null>(null);

  const [newRoleKey, setNewRoleKey] = useState("");
  const [newRoleName, setNewRoleName] = useState("");
  const [newRoleDescription, setNewRoleDescription] = useState("");
  const [newRoleSystemPrompt, setNewRoleSystemPrompt] = useState("");
  const [newRoleLlmDraft, setNewRoleLlmDraft] = useState<LlmDraft>(EMPTY_LLM);
  const [newRoleKeyTouched, setNewRoleKeyTouched] = useState(false);
  const [creatingRole, setCreatingRole] = useState(false);

  const [skillDrafts, setSkillDrafts] = useState<Record<number, SkillDraft>>({});
  const [savingSkillId, setSavingSkillId] = useState<number | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<number | null>(null);
  const [newSkillName, setNewSkillName] = useState("");
  const [newSkillContent, setNewSkillContent] = useState("");
  const [newSkillPosition, setNewSkillPosition] = useState("0");
  const [creatingSkill, setCreatingSkill] = useState(false);
  const [savingTools, setSavingTools] = useState(false);
  /** Unsaved edits in the tool-permission draft (reported by ToolPermissions). */
  const [toolsDirty, setToolsDirty] = useState(false);
  /** Token scope read once: a `full` token may restore a version, `agent` only reads. */
  const [scope, setScope] = useState<"full" | "agent" | null>(null);
  /** While a version compare/restore call is in flight (blocks other saves). */
  const [versionsBusy, setVersionsBusy] = useState(false);

  useEffect(() => {
    whoAmI()
      .then((answer) => setScope(answer.scope))
      .catch(() => setScope(null));
  }, []);

  /** The role form has edits the server does not hold yet. */
  const roleFormDirty =
    detail !== null &&
    (name !== detail.name ||
      description !== detail.description ||
      systemPrompt !== detail.system_prompt ||
      enabled !== detail.enabled ||
      llmDraft.provider !== llmSaved.provider ||
      llmDraft.model !== llmSaved.model ||
      llmDraft.effort !== llmSaved.effort ||
      llmDraft.thinking !== llmSaved.thinking);

  /** A skill draft differs from the saved skill (a restore would drop it). */
  const skillsDirty =
    detail !== null &&
    detail.skills.some((skill) => {
      const draft = skillDrafts[skill.id];
      if (!draft) return false;
      return (
        draft.name !== skill.name ||
        draft.content !== skill.content ||
        draft.enabled !== skill.enabled ||
        draft.position !== skill.position
      );
    });

  const busy =
    savingRole ||
    creatingRole ||
    savingSkillId !== null ||
    creatingSkill ||
    savingTools ||
    versionsBusy;

  const closePanel = useCallback((): void => {
    if (busy) return;
    setPanelOpen(false);
    setCreating(false);
  }, [busy]);

  const dialogRef = useModalDialog(panelOpen, closePanel);

  const applyDetail = useCallback((next: AgentDetail) => {
    setDetail(next);
    setName(next.name);
    setDescription(next.description);
    setSystemPrompt(next.system_prompt);
    setEnabled(next.enabled);
    setSkillDrafts(
      Object.fromEntries(next.skills.map((skill) => [skill.id, skillDraftOf(skill)])),
    );
    setConfirmDeleteId(null);
    const saved = draftFromLlm(next.llm ?? null, next.legacy_pin ?? null);
    setLlmSaved(saved);
    setLlmDraft(saved);
    setLlmFieldError(null);
  }, []);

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

  const reloadDetail = useCallback(
    async (key: string): Promise<void> => {
      const [fresh, versionRes] = await Promise.all([
        getAgent(key),
        listAgentVersions(key).catch(() => null),
      ]);
      // The server answers oldest-first; render newest-first without mutating the response.
      if (versionRes) {
        setVersions([...versionRes.data].sort((a, b) => b.version - a.version));
      }
      applyDetail(fresh);
    },
    [applyDetail],
  );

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

  const onSelect = async (key: string): Promise<void> => {
    setSelectedKey(key);
    setCreating(false);
    setPanelOpen(true);
    setError(null);
    setNotice(null);
    try {
      await reloadDetail(key);
    } catch (err) {
      setError(errorText(err, "Failed to load the role."));
      setDetail(null);
    }
  };

  const onOpenNewRole = (): void => {
    setCreating(true);
    setSelectedKey(null);
    setDetail(null);
    setVersions([]);
    setError(null);
    setNotice(null);
    setLlmFieldError(null);
    setNewRoleLlmDraft(EMPTY_LLM);
    setNewRoleKeyTouched(false);
    setPanelOpen(true);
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
      setLlmFieldError({ field: decision.block.field, message: decision.block.message });
      setError(decision.block.message);
      return;
    }
    setLlmFieldError(null);
    setCreatingRole(true);
    setError(null);
    setNotice(null);
    try {
      const fresh = await createAgent({
        key,
        name: roleName,
        description: newRoleDescription,
        system_prompt: newRoleSystemPrompt,
        ...(decision.llm !== undefined ? { llm: decision.llm } : {}),
      });
      setNewRoleKey("");
      setNewRoleName("");
      setNewRoleDescription("");
      setNewRoleSystemPrompt("");
      setNewRoleLlmDraft(EMPTY_LLM);
      setNewRoleKeyTouched(false);
      await refreshList();
      setCreating(false);
      setSelectedKey(fresh.key);
      await reloadDetail(fresh.key);
      setNotice(`Role "${fresh.name}" created.`);
    } catch (err) {
      if (fieldOf(err) !== null) {
        setLlmFieldError({ field: fieldOf(err), message: errorText(err, "Failed to create the role.") });
      }
      setError(errorText(err, "Failed to create the role."));
    } finally {
      setCreatingRole(false);
    }
  };

  const onSaveRole = async (ev: Event): Promise<void> => {
    ev.preventDefault();
    if (!detail) return;
    // Untouched → the body omits `llm` (a legacy_pin survives a description
    // edit); touched → all four fields, unless the draft cannot be sent yet.
    const decision = decideUpdate(llmDraft, llmSaved);
    if (decision.block) {
      setLlmFieldError({ field: decision.block.field, message: decision.block.message });
      setError(decision.block.message);
      return;
    }
    setLlmFieldError(null);
    setSavingRole(true);
    setError(null);
    setNotice(null);
    try {
      const fresh = await updateAgent(detail.key, {
        name: name.trim(),
        description,
        system_prompt: systemPrompt,
        enabled,
        ...(decision.llm !== undefined ? { llm: decision.llm } : {}),
      });
      applyDetail(fresh);
      await refreshList();
      setNotice(`Role saved (version ${fresh.version}).`);
    } catch (err) {
      if (fieldOf(err) !== null) {
        setLlmFieldError({ field: fieldOf(err), message: errorText(err, "Failed to save the role.") });
      }
      setError(errorText(err, "Failed to save the role."));
    } finally {
      setSavingRole(false);
    }
  };

  const patchSkillDraft = (skillId: number, patch: Partial<SkillDraft>) => {
    setSkillDrafts((prev) => ({
      ...prev,
      [skillId]: { ...prev[skillId], ...patch },
    }));
  };

  const onSaveSkill = async (skill: AgentSkill): Promise<void> => {
    if (!detail) return;
    const draft = skillDrafts[skill.id];
    if (!draft) return;
    setSavingSkillId(skill.id);
    setError(null);
    setNotice(null);
    try {
      await updateAgentSkill(detail.key, skill.id, {
        name: draft.name.trim(),
        content: draft.content,
        enabled: draft.enabled,
        position: draft.position,
      });
      await reloadDetail(detail.key);
      setNotice(`Skill "${draft.name.trim()}" saved.`);
    } catch (err) {
      setError(errorText(err, "Failed to save the skill."));
    } finally {
      setSavingSkillId(null);
    }
  };

  const onDeleteSkill = async (skill: AgentSkill): Promise<void> => {
    if (!detail) return;
    if (confirmDeleteId !== skill.id) {
      setConfirmDeleteId(skill.id);
      return;
    }
    setSavingSkillId(skill.id);
    setError(null);
    setNotice(null);
    try {
      await deleteAgentSkill(detail.key, skill.id);
      await reloadDetail(detail.key);
      setNotice(`Skill "${skill.name}" deleted.`);
    } catch (err) {
      setError(errorText(err, "Failed to delete the skill."));
    } finally {
      setSavingSkillId(null);
      setConfirmDeleteId(null);
    }
  };

  const onCreateSkill = async (ev: Event): Promise<void> => {
    ev.preventDefault();
    if (!detail || !newSkillName.trim() || !newSkillContent) return;
    setCreatingSkill(true);
    setError(null);
    setNotice(null);
    try {
      await createAgentSkill(detail.key, {
        name: newSkillName.trim(),
        content: newSkillContent,
        position: Number(newSkillPosition) || 0,
      });
      setNewSkillName("");
      setNewSkillContent("");
      setNewSkillPosition("0");
      await reloadDetail(detail.key);
      setNotice("Skill added.");
    } catch (err) {
      setError(errorText(err, "Failed to add the skill."));
    } finally {
      setCreatingSkill(false);
    }
  };

  /**
   * A restore answered with the fresh role detail plus what it did. Reload the
   * role, the list (the cards carry the version and the tool count), the
   * skills, the tool permissions (they live in `detail.tools`) and the
   * version history. An answer for a role that is no longer open is dropped.
   */
  const onRestored = async (answer: AgentRestoreResponse): Promise<void> => {
    const landedKey = answer.key;
    if (selectedKey !== landedKey) return;
    applyDetail(answer);
    await Promise.all([
      reloadDetail(landedKey).catch(() => undefined),
      refreshList().catch(() => undefined),
    ]);
    setNotice(restoreNotice(answer));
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
            fieldError={llmFieldError}
          />
        </div>
      </section>
      <button type="submit" disabled={creatingRole} class={BTN_PRIMARY_CLS}>
        {creatingRole ? "Creating…" : "Create role"}
      </button>
    </form>
  );

  return (
    <div>
      <CatalogTabs current="roles" />
      <div class="mb-6 flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 class="text-xl font-bold text-neutral-50">Roles</h1>
          <p class="mt-0.5 text-sm text-neutral-400">
            Global agent catalog — prompts, skills and tools.{" "}
            <a href="/agents" class="text-primary-300 hover:underline">
              Back to Agents
            </a>
          </p>
        </div>
        <div class="flex items-center gap-3">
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

      {!panelOpen && error !== null && (
        <p role="alert" class="mb-4 rounded-lg border border-danger-800 bg-danger-900/20 px-4 py-3 text-sm text-danger-300">
          {error}
        </p>
      )}
      {!panelOpen && notice !== null && (
        <p class="mb-4 rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-3 text-sm text-neutral-300">
          {notice}
        </p>
      )}

      {loading ? (
        <p class="text-sm text-neutral-400" role="status" aria-busy="true">Loading roles…</p>
      ) : agents.length === 0 ? (
        <EmptyState
          compact
          title="No roles in the catalog yet."
          hint="The catalog is global: a role defines a prompt, skills and tool grants that agents can run. Use “+ New role” above to create the first one."
        />
      ) : (
        <div class="grid grid-cols-[repeat(auto-fill,minmax(280px,1fr))] gap-4">
          {agents.map((agent) => (
            <RoleCard key={agent.key} agent={agent} onSelect={(key) => void onSelect(key)} />
          ))}
        </div>
      )}

      <dialog
        ref={dialogRef}
        aria-labelledby="role-panel-title"
        class={PANEL_CLS}
        onClick={(e) => {
          if (e.target === e.currentTarget && !busy) closePanel();
        }}
      >
        <div class="flex items-center gap-3 border-b border-neutral-800 px-5 py-4">
          <h2 id="role-panel-title" class="min-w-0 flex-1 truncate text-base font-semibold text-neutral-50">
            {creating ? "New role" : detail ? `${detail.key} — version ${detail.version}` : "Role"}
          </h2>
          <button
            type="button"
            aria-label="Close panel"
            onClick={closePanel}
            disabled={busy}
            class="flex-none rounded-md border border-transparent px-2 py-1 text-lg leading-none text-neutral-300 hover:bg-neutral-800 hover:text-neutral-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 disabled:opacity-50"
          >
            ✕
          </button>
        </div>

        <div class="space-y-4 px-5 py-4">
          {error !== null && (
            <p role="alert" class="rounded-lg border border-danger-800 bg-danger-900/20 px-4 py-3 text-sm text-danger-300">
              {error}
            </p>
          )}
          {notice !== null && (
            <p class="rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-3 text-sm text-neutral-300">
              {notice}
            </p>
          )}
          {creating ? (
            newRoleForm
          ) : detail === null ? (
            <p class="text-sm text-neutral-400" role="status" aria-busy="true">
              Loading role…
            </p>
          ) : (
            <>
              <p class="text-xs text-neutral-400">
                Updated {formatTimestamp(detail.updated_at)}
              </p>
              <form onSubmit={onSaveRole} class="space-y-2">
                <label class={FIELD_LABEL_CLS}>
                  Name
                  <input
                    type="text"
                    required
                    value={name}
                    onInput={(e) => setName(e.currentTarget.value)}
                    class={FIELD_CLS}
                  />
                </label>
                <label class={FIELD_LABEL_CLS}>
                  Description
                  <textarea
                    rows={4}
                    value={description}
                    onInput={(e) => setDescription(e.currentTarget.value)}
                    class={FIELD_CLS}
                  />
                </label>
                <label class={FIELD_LABEL_CLS}>
                  System prompt
                  <textarea
                    rows={8}
                    value={systemPrompt}
                    onInput={(e) => setSystemPrompt(e.currentTarget.value)}
                    class={`${FIELD_CLS} font-mono text-xs`}
                  />
                </label>
                <section class="border-t border-neutral-800 pt-3">
                  <h3 class="text-sm font-medium text-neutral-50">Model</h3>
                  <div class="mt-2">
                    <LlmFields
                      draft={llmDraft}
                      onDraft={setLlmDraft}
                      saved={llmSaved}
                      providers={aiProviders}
                      defaults={aiDefaults}
                      routesError={aiRoutesError}
                      onRetry={() => void loadAiRoutes()}
                      fieldError={llmFieldError}
                    />
                  </div>
                </section>
                <label class="flex items-center gap-2 pb-1.5 text-xs font-medium text-neutral-300">
                  <input
                    type="checkbox"
                    checked={enabled}
                    onChange={(e) => setEnabled(e.currentTarget.checked)}
                    class="h-4 w-4"
                  />
                  Enabled
                </label>
                <button type="submit" disabled={busy} class={BTN_PRIMARY_CLS}>
                  {savingRole ? "Saving…" : "Save role"}
                </button>
              </form>
              <RoleVersions
                roleKey={detail.key}
                currentVersion={detail.version}
                versions={versions}
                detail={detail}
                unsaved={{ roleForm: Boolean(roleFormDirty), skills: skillsDirty, tools: toolsDirty }}
                scope={scope}
                onRestored={onRestored}
                onBusyChange={setVersionsBusy}
              />
              <section class="border-t border-neutral-800 pt-3" aria-label="Model in use">
                <h3 class="text-sm font-medium text-neutral-50">In use</h3>
                <p class="mt-1 text-xs text-neutral-300">
                  {routeSummary(detail, llmDraft, llmSaved)}
                </p>
                <p class="mt-0.5 text-[11px] text-neutral-400">
                  {routeSummaryDetail(detail)}
                </p>
              </section>

              <section class="border-t border-neutral-800 pt-3">
                <h3 class="text-sm font-medium text-neutral-50">
                  Skills ({detail.skills.length}/10)
                </h3>
                {detail.skills.length === 0 ? (
                  <p class="mt-2 text-sm text-neutral-400">No skills on this role.</p>
                ) : (
                  <ul class="mt-2 space-y-2">
                    {detail.skills.map((skill) => {
                      const draft = skillDrafts[skill.id];
                      if (!draft) return null;
                      return (
                        <li key={skill.id} class="rounded-md border border-neutral-800">
                          <details>
                            <summary class="cursor-pointer px-3 py-2 text-xs text-neutral-200">
                              <span class="inline-flex flex-wrap items-center gap-2 align-middle">
                                <span
                                  aria-hidden="true"
                                  class={`inline-block h-2 w-2 rounded-full ${draft.enabled ? "bg-success-500" : "bg-neutral-600"}`}
                                />
                                <span class="font-medium">{draft.name}</span>
                                <span class="text-neutral-400">position {draft.position}</span>
                              </span>
                            </summary>
                            <div class="border-t border-neutral-800 px-3 py-2">
                              <div class="grid gap-2 sm:grid-cols-[1fr_90px_auto]">
                                <label class={FIELD_LABEL_CLS}>
                                  Name
                                  <input
                                    type="text"
                                    value={draft.name}
                                    onInput={(e) =>
                                      patchSkillDraft(skill.id, { name: e.currentTarget.value })
                                    }
                                    class={FIELD_CLS}
                                  />
                                </label>
                                <label class={FIELD_LABEL_CLS}>
                                  Position
                                  <input
                                    type="number"
                                    value={draft.position}
                                    onInput={(e) =>
                                      patchSkillDraft(skill.id, {
                                        position: Number(e.currentTarget.value) || 0,
                                      })
                                    }
                                    class={FIELD_CLS}
                                  />
                                </label>
                                <label class="flex items-end gap-2 pb-1.5 text-xs font-medium text-neutral-300">
                                  <input
                                    type="checkbox"
                                    checked={draft.enabled}
                                    onChange={(e) =>
                                      patchSkillDraft(skill.id, {
                                        enabled: e.currentTarget.checked,
                                      })
                                    }
                                    class="h-4 w-4"
                                  />
                                  Enabled
                                </label>
                              </div>
                              <label class={`mt-2 ${FIELD_LABEL_CLS}`}>
                                Content
                                <textarea
                                  rows={4}
                                  value={draft.content}
                                  onInput={(e) =>
                                    patchSkillDraft(skill.id, { content: e.currentTarget.value })
                                  }
                                  class={`${FIELD_CLS} font-mono text-xs`}
                                />
                              </label>
                              <div class="mt-2 flex gap-2">
                                <button
                                  type="button"
                                  disabled={busy}
                                  onClick={() => void onSaveSkill(skill)}
                                  class={BTN_PRIMARY_CLS}
                                >
                                  {savingSkillId === skill.id ? "Saving…" : "Save skill"}
                                </button>
                                <button
                                  type="button"
                                  disabled={busy}
                                  onClick={() => void onDeleteSkill(skill)}
                                  class={`rounded-md border px-3 py-1.5 text-xs font-medium disabled:opacity-50 ${
                                    confirmDeleteId === skill.id
                                      ? "border-danger-600 bg-danger-900/30 text-danger-200"
                                      : "border-neutral-700 text-neutral-300 hover:bg-neutral-800"
                                  }`}
                                >
                                  {confirmDeleteId === skill.id
                                    ? "Confirm delete"
                                    : "Delete skill"}
                                </button>
                              </div>
                            </div>
                          </details>
                        </li>
                      );
                    })}
                  </ul>
                )}

                <form onSubmit={onCreateSkill} class="mt-3 space-y-2 border-t border-neutral-800 pt-3">
                  <h4 class="text-xs font-medium text-neutral-300">Add a skill</h4>
                  <div class="grid gap-2 sm:grid-cols-[1fr_90px]">
                    <label class={FIELD_LABEL_CLS}>
                      Name
                      <input
                        type="text"
                        required
                        value={newSkillName}
                        onInput={(e) => setNewSkillName(e.currentTarget.value)}
                        class={FIELD_CLS}
                      />
                    </label>
                    <label class={FIELD_LABEL_CLS}>
                      Position
                      <input
                        type="number"
                        value={newSkillPosition}
                        onInput={(e) => setNewSkillPosition(e.currentTarget.value)}
                        class={FIELD_CLS}
                      />
                    </label>
                  </div>
                  <label class={FIELD_LABEL_CLS}>
                    Content
                    <textarea
                      rows={4}
                      required
                      value={newSkillContent}
                      onInput={(e) => setNewSkillContent(e.currentTarget.value)}
                      class={`${FIELD_CLS} font-mono text-xs`}
                    />
                  </label>
                  <button type="submit" disabled={busy} class={BTN_SECONDARY_CLS}>
                    {creatingSkill ? "Adding…" : "Add skill"}
                  </button>
                </form>
              </section>

              <ToolPermissions
                key={detail.key}
                roleKey={detail.key}
                saved={detail.tools}
                disabled={busy}
                onSavingChange={setSavingTools}
                onDirtyChange={setToolsDirty}
                onSaved={(savedKey, tools) => {
                  // An answer that lands after another role was opened belongs
                  // to the role it was saved for: drop it instead of painting
                  // its grants on the role now open.
                  setDetail((prev) =>
                    prev && prev.key === savedKey ? { ...prev, tools } : prev,
                  );
                  // The cards carry a tool count: refresh them like every other save.
                  void refreshList();
                }}
              />
            </>
          )}
        </div>
      </dialog>
    </div>
  );
}
