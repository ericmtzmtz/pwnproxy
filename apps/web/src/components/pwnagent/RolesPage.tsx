/** @jsxImportSource preact */
import { useCallback, useEffect, useState } from "preact/hooks";
import { EmptyState } from "@/components/EmptyState";
import {
  createAgent,
  createAgentSkill,
  deleteAgentSkill,
  getAgent,
  listAgentVersions,
  listAgents,
  setAgentTools,
  updateAgent,
  updateAgentSkill,
} from "@/api/agents/calls";
import type {
  AgentDetail,
  AgentSkill,
  AgentSummary,
  AgentToolMode,
  AgentVersionItem,
} from "@/api/agents/types";
import { formatTimestamp } from "@/utils/formatTimestamp";

const TOOL_MODES: AgentToolMode[] = ["allow", "ask", "deny"];

/** Same slug rule the server enforces for a created role's key. */
const ROLE_KEY_PATTERN = /^[a-z][a-z0-9-]{0,63}$/;

interface SkillDraft {
  name: string;
  content: string;
  enabled: boolean;
  position: number;
}

function errorText(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback;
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
 * Role editor over the global catalog (`/api/v1/agents`, no session):
 * create a role, pick one, edit its name/description/system prompt/
 * model/enabled, manage its skills and its tool grants. There is no read route for
 * the catalog of valid tool names, so a new grant takes the tool name
 * as free text — the server answers `422` for an unknown tool.
 */
export function RolesPage() {
  const [agents, setAgents] = useState<AgentSummary[]>([]);
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [detail, setDetail] = useState<AgentDetail | null>(null);
  const [versions, setVersions] = useState<AgentVersionItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [systemPrompt, setSystemPrompt] = useState("");
  const [model, setModel] = useState("");
  const [enabled, setEnabled] = useState(true);
  const [savingRole, setSavingRole] = useState(false);

  const [newRoleKey, setNewRoleKey] = useState("");
  const [newRoleName, setNewRoleName] = useState("");
  const [newRoleDescription, setNewRoleDescription] = useState("");
  const [newRoleSystemPrompt, setNewRoleSystemPrompt] = useState("");
  const [newRoleModel, setNewRoleModel] = useState("");
  const [newRoleKeyTouched, setNewRoleKeyTouched] = useState(false);
  const [creatingRole, setCreatingRole] = useState(false);

  const [skillDrafts, setSkillDrafts] = useState<Record<number, SkillDraft>>({});
  const [savingSkillId, setSavingSkillId] = useState<number | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<number | null>(null);
  const [newSkillName, setNewSkillName] = useState("");
  const [newSkillContent, setNewSkillContent] = useState("");
  const [newSkillPosition, setNewSkillPosition] = useState("0");
  const [creatingSkill, setCreatingSkill] = useState(false);

  const [grants, setGrants] = useState<Record<string, AgentToolMode>>({});
  const [newToolName, setNewToolName] = useState("");
  const [newToolMode, setNewToolMode] = useState<AgentToolMode>("allow");
  const [savingTools, setSavingTools] = useState(false);

  const applyDetail = useCallback((next: AgentDetail) => {
    setDetail(next);
    setName(next.name);
    setDescription(next.description);
    setSystemPrompt(next.system_prompt);
    setModel(next.model ?? "");
    setEnabled(next.enabled);
    setSkillDrafts(
      Object.fromEntries(next.skills.map((skill) => [skill.id, skillDraftOf(skill)])),
    );
    setGrants({ ...next.tools });
    setConfirmDeleteId(null);
  }, []);

  const reloadDetail = useCallback(
    async (key: string): Promise<void> => {
      const [fresh, versionRes] = await Promise.all([
        getAgent(key),
        listAgentVersions(key).catch(() => null),
      ]);
      if (versionRes) setVersions(versionRes.data);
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
    setError(null);
    setNotice(null);
    try {
      await reloadDetail(key);
    } catch (err) {
      setError(errorText(err, "Failed to load the role."));
      setDetail(null);
    }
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
    setCreatingRole(true);
    setError(null);
    setNotice(null);
    try {
      const fresh = await createAgent({
        key,
        name: roleName,
        description: newRoleDescription,
        system_prompt: newRoleSystemPrompt,
        model: newRoleModel.trim(),
      });
      setNewRoleKey("");
      setNewRoleName("");
      setNewRoleDescription("");
      setNewRoleSystemPrompt("");
      setNewRoleModel("");
      setNewRoleKeyTouched(false);
      await refreshList();
      await onSelect(fresh.key);
      setNotice(`Role "${fresh.name}" created.`);
    } catch (err) {
      setError(errorText(err, "Failed to create the role."));
    } finally {
      setCreatingRole(false);
    }
  };

  const onSaveRole = async (ev: Event): Promise<void> => {
    ev.preventDefault();
    if (!detail) return;
    setSavingRole(true);
    setError(null);
    setNotice(null);
    try {
      const fresh = await updateAgent(detail.key, {
        name: name.trim(),
        description,
        system_prompt: systemPrompt,
        model: model.trim(),
        enabled,
      });
      applyDetail(fresh);
      await refreshList();
      setNotice(`Role saved (version ${fresh.version}).`);
    } catch (err) {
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

  const onAddToolGrant = (): void => {
    const tool = newToolName.trim();
    if (!tool) return;
    if (grants[tool]) {
      setError(`Tool "${tool}" already has a grant — change its mode below.`);
      return;
    }
    setError(null);
    setGrants((prev) => ({ ...prev, [tool]: newToolMode }));
    setNewToolName("");
  };

  const onSaveTools = async (): Promise<void> => {
    if (!detail) return;
    setSavingTools(true);
    setError(null);
    setNotice(null);
    try {
      const res = await setAgentTools(
        detail.key,
        Object.entries(grants).map(([tool, mode]) => ({ tool, mode })),
      );
      setGrants({ ...res.tools });
      setNotice("Tool grants saved.");
    } catch (err) {
      setError(errorText(err, "Failed to save tool grants."));
    } finally {
      setSavingTools(false);
    }
  };

  const newRoleKeyInvalid =
    newRoleKeyTouched && newRoleKey.trim() !== "" && !ROLE_KEY_PATTERN.test(newRoleKey.trim());

  const newRoleForm = (
    <section class="rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-3">
      <h2 class="text-sm font-medium text-neutral-50">New role</h2>
      <form onSubmit={onCreateRole} class="mt-3 space-y-2">
        <label class="block text-xs font-medium text-neutral-300">
          Key
          <input
            type="text"
            required
            value={newRoleKey}
            aria-invalid={newRoleKeyInvalid || undefined}
            aria-describedby="new-role-key-hint"
            onBlur={() => setNewRoleKeyTouched(true)}
            onInput={(e) => setNewRoleKey(e.currentTarget.value)}
            class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500"
          />
          <span
            id="new-role-key-hint"
            class={`mt-1 block text-xs ${newRoleKeyInvalid ? "text-danger-300" : "text-neutral-400"}`}
          >
            Lowercase letters, digits and hyphens, starting with a letter (1-64 chars).
          </span>
        </label>
        <label class="block text-xs font-medium text-neutral-300">
          Name
          <input
            type="text"
            required
            value={newRoleName}
            onInput={(e) => setNewRoleName(e.currentTarget.value)}
            class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500"
          />
        </label>
        <label class="block text-xs font-medium text-neutral-300">
          Description
          <textarea
            rows={2}
            value={newRoleDescription}
            onInput={(e) => setNewRoleDescription(e.currentTarget.value)}
            class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500"
          />
        </label>
        <label class="block text-xs font-medium text-neutral-300">
          System prompt
          <textarea
            rows={8}
            value={newRoleSystemPrompt}
            onInput={(e) => setNewRoleSystemPrompt(e.currentTarget.value)}
            class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 font-mono text-xs text-neutral-100 outline-none focus:border-primary-500"
          />
        </label>
        <label class="block text-xs font-medium text-neutral-300">
          Model pin
          <input
            type="text"
            placeholder="provider/model[#effort] — empty means no pin"
            value={newRoleModel}
            onInput={(e) => setNewRoleModel(e.currentTarget.value)}
            class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500"
          />
        </label>
        <button
          type="submit"
          disabled={creatingRole}
          class="rounded-md border border-neutral-700 px-3 py-1.5 text-xs font-medium text-neutral-200 hover:bg-neutral-800 disabled:opacity-50"
        >
          {creatingRole ? "Creating…" : "Create role"}
        </button>
      </form>
    </section>
  );

  return (
    <div>
      <div class="mb-6">
        <h1 class="text-xl font-bold text-neutral-50">Roles</h1>
        <p class="mt-0.5 text-sm text-neutral-400">
          Global agent catalog — prompts, skills and tool grants.{" "}
          <a href="/agents" class="text-primary-300 hover:underline">
            Back to Agents
          </a>
        </p>
      </div>

      {error !== null && (
        <p role="alert" class="mb-4 rounded-lg border border-danger-800 bg-danger-900/20 px-4 py-3 text-sm text-danger-300">
          {error}
        </p>
      )}
      {notice !== null && (
        <p class="mb-4 rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-3 text-sm text-neutral-300">
          {notice}
        </p>
      )}

      {loading ? (
        <p class="text-sm text-neutral-400" role="status" aria-busy="true">Loading roles…</p>
      ) : agents.length === 0 ? (
        <>
          <EmptyState
            compact
            title="No roles in the catalog yet."
            hint="The catalog is global: a role defines a prompt, skills and tool grants that agents can run. Fill in the form below to create the first one."
          />
          <div class="mt-4">{newRoleForm}</div>
        </>
      ) : (
        <div class="grid gap-4 lg:grid-cols-[280px_1fr]">
          <section aria-label="Roles" class="space-y-2">
            {agents.map((agent) => (
              <button
                key={agent.key}
                type="button"
                aria-pressed={agent.key === selectedKey}
                onClick={() => void onSelect(agent.key)}
                class={`block w-full rounded-lg border px-3 py-2 text-left ${
                  agent.key === selectedKey
                    ? "border-primary-600 bg-primary-800/20"
                    : "border-neutral-800 bg-neutral-900 hover:bg-neutral-800"
                }`}
              >
                <span class="block truncate text-sm font-medium text-neutral-100">
                  {agent.name}
                </span>
                <span class="mt-0.5 block text-xs text-neutral-400">
                  {agent.key} · v{agent.version} · {agent.tools_count} tools ·{" "}
                  {agent.enabled ? "enabled" : "disabled"}
                </span>
                {agent.model && (
                  <span class="mt-0.5 block truncate text-xs text-neutral-400">
                    {agent.model}
                  </span>
                )}
              </button>
            ))}
            {newRoleForm}
          </section>

          <div class="space-y-4">
            {detail === null ? (
              <p class="rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-6 text-sm text-neutral-400">
                Select a role to edit it.
              </p>
            ) : (
              <>
                <section class="rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-3">
                  <h2 class="text-sm font-medium text-neutral-50">
                    {detail.key} — version {detail.version}
                  </h2>
                  <p class="mt-0.5 text-xs text-neutral-400">
                    Updated {formatTimestamp(detail.updated_at)}
                  </p>
                  <form onSubmit={onSaveRole} class="mt-3 space-y-2">
                    <label class="block text-xs font-medium text-neutral-300">
                      Name
                      <input
                        type="text"
                        required
                        value={name}
                        onInput={(e) => setName(e.currentTarget.value)}
                        class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500"
                      />
                    </label>
                    <label class="block text-xs font-medium text-neutral-300">
                      Description
                      <textarea
                        rows={2}
                        value={description}
                        onInput={(e) => setDescription(e.currentTarget.value)}
                        class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500"
                      />
                    </label>
                    <label class="block text-xs font-medium text-neutral-300">
                      System prompt
                      <textarea
                        rows={8}
                        value={systemPrompt}
                        onInput={(e) => setSystemPrompt(e.currentTarget.value)}
                        class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 font-mono text-xs text-neutral-100 outline-none focus:border-primary-500"
                      />
                    </label>
                    <div class="grid gap-2 sm:grid-cols-2">
                      <label class="block text-xs font-medium text-neutral-300">
                        Model pin
                        <input
                          type="text"
                          placeholder="provider/model[#effort] — empty clears the pin"
                          value={model}
                          onInput={(e) => setModel(e.currentTarget.value)}
                          class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500"
                        />
                      </label>
                      <label class="flex items-end gap-2 pb-1.5 text-xs font-medium text-neutral-300">
                        <input
                          type="checkbox"
                          checked={enabled}
                          onChange={(e) => setEnabled(e.currentTarget.checked)}
                          class="h-4 w-4"
                        />
                        Enabled
                      </label>
                    </div>
                    <button
                      type="submit"
                      disabled={savingRole}
                      class="rounded-md bg-solid px-3 py-1.5 text-xs font-medium text-white hover:bg-solid-hover disabled:opacity-50"
                    >
                      {savingRole ? "Saving…" : "Save role"}
                    </button>
                  </form>
                  {versions.length > 0 && (
                    <p class="mt-3 border-t border-neutral-800 pt-2 text-xs text-neutral-400">
                      Versions:{" "}
                      {versions.map((v) => `v${v.version}`).join(", ")} (latest first)
                    </p>
                  )}
                </section>

                <section class="rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-3">
                  <h2 class="text-sm font-medium text-neutral-50">
                    Skills ({detail.skills.length}/10)
                  </h2>
                  {detail.skills.length === 0 ? (
                    <p class="mt-2 text-sm text-neutral-400">No skills on this role.</p>
                  ) : (
                    <ul class="mt-2 space-y-2">
                      {detail.skills.map((skill) => {
                        const draft = skillDrafts[skill.id];
                        if (!draft) return null;
                        return (
                          <li
                            key={skill.id}
                            class="rounded-md border border-neutral-800 px-3 py-2"
                          >
                            <div class="grid gap-2 sm:grid-cols-[1fr_90px_auto]">
                              <label class="text-xs font-medium text-neutral-300">
                                Name
                                <input
                                  type="text"
                                  value={draft.name}
                                  onInput={(e) =>
                                    patchSkillDraft(skill.id, {
                                      name: e.currentTarget.value,
                                    })
                                  }
                                  class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500"
                                />
                              </label>
                              <label class="text-xs font-medium text-neutral-300">
                                Position
                                <input
                                  type="number"
                                  value={draft.position}
                                  onInput={(e) =>
                                    patchSkillDraft(skill.id, {
                                      position: Number(e.currentTarget.value) || 0,
                                    })
                                  }
                                  class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500"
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
                            <label class="mt-2 block text-xs font-medium text-neutral-300">
                              Content
                              <textarea
                                rows={4}
                                value={draft.content}
                                onInput={(e) =>
                                  patchSkillDraft(skill.id, {
                                    content: e.currentTarget.value,
                                  })
                                }
                                class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 font-mono text-xs text-neutral-100 outline-none focus:border-primary-500"
                              />
                            </label>
                            <div class="mt-2 flex gap-2">
                              <button
                                type="button"
                                disabled={savingSkillId === skill.id}
                                onClick={() => void onSaveSkill(skill)}
                                class="rounded-md bg-solid px-3 py-1.5 text-xs font-medium text-white hover:bg-solid-hover disabled:opacity-50"
                              >
                                {savingSkillId === skill.id ? "Saving…" : "Save skill"}
                              </button>
                              <button
                                type="button"
                                disabled={savingSkillId === skill.id}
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
                          </li>
                        );
                      })}
                    </ul>
                  )}

                  <form
                    onSubmit={onCreateSkill}
                    class="mt-3 space-y-2 border-t border-neutral-800 pt-3"
                  >
                    <h3 class="text-xs font-medium text-neutral-300">Add a skill</h3>
                    <div class="grid gap-2 sm:grid-cols-[1fr_90px]">
                      <label class="text-xs font-medium text-neutral-300">
                        Name
                        <input
                          type="text"
                          required
                          value={newSkillName}
                          onInput={(e) => setNewSkillName(e.currentTarget.value)}
                          class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500"
                        />
                      </label>
                      <label class="text-xs font-medium text-neutral-300">
                        Position
                        <input
                          type="number"
                          value={newSkillPosition}
                          onInput={(e) => setNewSkillPosition(e.currentTarget.value)}
                          class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500"
                        />
                      </label>
                    </div>
                    <label class="block text-xs font-medium text-neutral-300">
                      Content
                      <textarea
                        rows={4}
                        required
                        value={newSkillContent}
                        onInput={(e) => setNewSkillContent(e.currentTarget.value)}
                        class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 font-mono text-xs text-neutral-100 outline-none focus:border-primary-500"
                      />
                    </label>
                    <button
                      type="submit"
                      disabled={creatingSkill}
                      class="rounded-md border border-neutral-700 px-3 py-1.5 text-xs font-medium text-neutral-200 hover:bg-neutral-800 disabled:opacity-50"
                    >
                      {creatingSkill ? "Adding…" : "Add skill"}
                    </button>
                  </form>
                </section>

                <section class="rounded-lg border border-neutral-800 bg-neutral-900 px-4 py-3">
                  <h2 class="text-sm font-medium text-neutral-50">Tool grants</h2>
                  <p class="mt-1 text-xs text-neutral-400">
                    The API has no read route for the valid tool names, so a new
                    grant is typed by hand (an unknown name answers 422 on save).
                    Grants are upserted — there is no delete route.
                  </p>
                  {Object.keys(grants).length === 0 ? (
                    <p class="mt-2 text-sm text-neutral-400">No grants on this role.</p>
                  ) : (
                    <ul class="mt-2 space-y-1.5">
                      {Object.entries(grants).map(([tool, mode], index) => (
                        <li key={tool} class="flex items-center gap-2">
                          <span class="min-w-0 flex-1 truncate font-mono text-sm text-neutral-200">
                            {tool}
                          </span>
                          <label class="sr-only" for={`tool-mode-${index}`}>
                            Mode for {tool}
                          </label>
                          <select
                            id={`tool-mode-${index}`}
                            value={mode}
                            onInput={(e) =>
                              setGrants((prev) => ({
                                ...prev,
                                [tool]: e.currentTarget.value as AgentToolMode,
                              }))
                            }
                            class="rounded-md border border-neutral-700 bg-neutral-800 px-2 py-1.5 text-xs text-neutral-100 outline-none focus:border-primary-500"
                          >
                            {TOOL_MODES.map((m) => (
                              <option key={m} value={m}>
                                {m}
                              </option>
                            ))}
                          </select>
                        </li>
                      ))}
                    </ul>
                  )}
                  <div class="mt-3 flex flex-wrap items-end gap-2 border-t border-neutral-800 pt-3">
                    <label class="text-xs font-medium text-neutral-300">
                      New tool name
                      <input
                        type="text"
                        value={newToolName}
                        onInput={(e) => setNewToolName(e.currentTarget.value)}
                        placeholder="free text — no catalog route"
                        class="mt-1 block w-56 rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 font-mono text-sm text-neutral-100 outline-none focus:border-primary-500"
                      />
                    </label>
                    <label class="text-xs font-medium text-neutral-300">
                      Mode
                      <select
                        value={newToolMode}
                        onInput={(e) =>
                          setNewToolMode(e.currentTarget.value as AgentToolMode)
                        }
                        class="mt-1 block rounded-md border border-neutral-700 bg-neutral-800 px-2 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500"
                      >
                        {TOOL_MODES.map((m) => (
                          <option key={m} value={m}>
                            {m}
                          </option>
                        ))}
                      </select>
                    </label>
                    <button
                      type="button"
                      onClick={onAddToolGrant}
                      class="rounded-md border border-neutral-700 px-3 py-1.5 text-xs font-medium text-neutral-200 hover:bg-neutral-800"
                    >
                      Add grant
                    </button>
                    <button
                      type="button"
                      disabled={savingTools}
                      onClick={() => void onSaveTools()}
                      class="rounded-md bg-solid px-3 py-1.5 text-xs font-medium text-white hover:bg-solid-hover disabled:opacity-50"
                    >
                      {savingTools ? "Saving…" : "Save tool grants"}
                    </button>
                  </div>
                </section>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
