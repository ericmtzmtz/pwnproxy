/** @jsxImportSource preact */
/**
 * The role dialog: a big native `<dialog>` (about 1100px wide, 85vh tall) with
 * a pinned header, header tabs, a pinned message line and a single pinned
 * footer; only the tab body scrolls.
 *
 * The dialog owns every draft (prompt, skills, name/description/model, the
 * Enabled switch, the tool-permission draft) so switching tabs keeps them and
 * a dot marks the tabs with unsaved edits. What the server last answered lives
 * in `state.detail` — a save puts the fresh answer there through
 * `applySave`, which resets only the part that was saved and leaves the other
 * drafts alone.
 *
 * Closing with unsaved edits (the X, Escape or a click outside) opens a nested
 * native `<dialog>` that asks first: "Discard changes" or "Keep editing".
 * Nothing closes while a request is in flight, and the outer dialog returns
 * the focus to whoever opened it.
 */
import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import { useModalDialog } from "@/components/agents/useModalDialog";
import { whoAmI } from "@/api/auth/calls";
import {
  createAgentSkill,
  deleteAgentSkill,
  getAgent,
  updateAgent,
  updateAgentSkill,
} from "@/api/agents/calls";
import { getAgentDefaults, listAiProviders } from "@/api/ai/calls";
import { LlmRequestError } from "@/api/ai/errorDetail";
import type { AgentDetail, AgentRestoreResponse, AgentVersionItem } from "@/api/agents/types";
import type { AgentDefaultsResponse, AiProvider } from "@/api/ai/types";
import { formatTimestamp } from "@/utils/formatTimestamp";
import { LlmFields } from "./LlmFields";
import {
  ToolPermissions,
  type ToolPermissionsCommands,
  type ToolPermissionsStatus,
} from "./ToolPermissions";
import { RoleVersions } from "./RoleVersions";
import { restoreNotice } from "./roleVersionsModel";
import {
  routeIgnoredText,
  routeIsStale,
  routeOriginText,
  routeText,
  type LlmDraft,
} from "./llmFieldsModel";
import {
  DIALOG_TABS,
  EMPTY_DIALOG_STATE,
  FIXED_RULE_NOTE,
  NOTICE_MS,
  applySave,
  dialogDirty,
  dirtyTabs,
  edgeTab,
  enabledSave,
  hasFixedRules,
  instructionSave,
  loadDetail,
  modelSave,
  newSkillFormDirty,
  nextTab,
  noticeAfterTabChange,
  noticeForTab,
  raiseNotice,
  selectedSkillAfter,
  skillDraftChanged,
  skillPosition,
  skillSave,
  skillWriteMessage,
  type DialogState,
  type DialogTab,
  type SavedPart,
  type ScopedNotice,
  type SkillDraft,
  type SkillWriteOutcome,
} from "./agentDialogModel";
import { MarkdownEditor, MarkdownRead, type EditorMode } from "./MarkdownEditor";
import { categoryOf, roleInitials } from "./rolesCategory";

/**
 * The dialog itself: centered, 1100px wide, 85vh tall, body scrolls only.
 *
 * `overflow-clip` (not just `overflow-hidden`): `hidden` still makes the
 * dialog a scroll container, and a focus scroll (`scrollIntoView` / Tab) put
 * the whole dialog 312–379 px up, header and tabs gone. The flex column
 * inside is `relative` and the body is `min-h-0 overflow-y-auto`, so every
 * absolutely positioned child is contained and only the body scrolls.
 */
const DIALOG_CLS =
  "m-auto h-[85vh] max-h-none w-[min(1100px,94vw)] max-w-none overflow-clip rounded-xl border border-neutral-800 bg-neutral-900 p-0 text-neutral-200 shadow-xl backdrop:bg-black/60";

/** The discard confirmation: a nested modal, centered over the role dialog. */
const CONFIRM_CLS =
  "m-auto w-[min(420px,92vw)] rounded-xl border border-neutral-800 bg-neutral-900 p-0 text-neutral-200 shadow-xl backdrop:bg-black/60";

const TAB_CLS =
  "border-b-2 px-3 pt-2.5 pb-2 text-[13px] font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400";

const BTN_SECONDARY_CLS =
  "rounded-md border border-neutral-700 px-3 py-1.5 text-xs font-medium text-neutral-200 hover:bg-neutral-800 disabled:opacity-50";

const BTN_PRIMARY_CLS =
  "rounded-md bg-solid px-3 py-1.5 text-xs font-medium text-white hover:bg-solid-hover disabled:opacity-50";

const FIELD_CLS =
  "mt-1 w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500";

const FIELD_LABEL_CLS = "block text-xs font-medium text-neutral-300";

const TAB_LABELS: Record<DialogTab, string> = {
  instructions: "Instructions",
  skills: "Skills",
  tools: "Tools",
  model: "Model & details",
  versions: "Versions",
};

/**
 * The unsaved-changes state of the footer: always the LEFTMOST item (it takes
 * `mr-auto`, the same as the empty spacer that replaces it), so the buttons
 * sit on the right in every mode — reading was left-aligned and editing jumped
 * them to the left. The primary action comes last.
 */
function UnsavedDot({ label = "Unsaved changes" }: { label?: string }) {
  return (
    <span class="mr-auto inline-flex flex-none items-center gap-2 text-xs text-neutral-400">
      <span aria-hidden="true" class="inline-block h-1.5 w-1.5 rounded-full bg-warning-400" />
      <span>{label}</span>
    </span>
  );
}

interface AgentDialogProps {
  /** The key the dialog was opened for. */
  roleKey: string;
  /** The list could not be refreshed after a save: reported under the tabs. */
  onRefreshError?: (message: string) => void;
  /** The role as the page already has it; `null` while loading. */
  detail: AgentDetail | null;
  /** The page could not read the role: show it with Retry and let it close. */
  loadError: string | null;
  /** Try the read again (the page asks the server and updates `detail`). */
  onRetryLoad: () => void;
  versions: AgentVersionItem[];
  /** The server answered a save: the page stores it if the role is still open. */
  onDetail: (fresh: AgentDetail) => void;
  /** Refresh the version history after a save. */
  onVersions: () => void;
  /** The list cards carry version and tool count: refresh them after a save. */
  onChanged: () => void;
  /** Put a restored detail (and its versions) into place. */
  onRestored: (answer: AgentRestoreResponse) => void;
  /** The page's notice line. */
  onNotice: (message: string) => void;
  /** The dialog closed (after the discard confirmation, if any). */
  onClose: () => void;
}

function errorText(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback;
}

/**
 * Run a refresh that must never make a landed save fail: its failure is
 * reported through `onFail` (never thrown back into the save), so an answer
 * that already reached the server stays a save.
 */
async function refreshQuietly(
  run: () => unknown,
  onFail?: (err: unknown) => void,
): Promise<void> {
  try {
    await run();
  } catch (err) {
    onFail?.(err);
  }
}

/** The field a `422` from the contract names, or `null` (list/string detail). */
function fieldOf(err: unknown): string | null {
  return err instanceof LlmRequestError ? err.field : null;
}

function routesErrorMessage(err: unknown): string {
  const detail = errorText(err, "The model routes are not available.");
  return `The model routes (/ai/providers, /ai/agent-defaults) answered: ${detail}`;
}

/** The "In use" line (saved route; flagged when the draft moved). */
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

/** Second line of "In use": where each part comes from, plus any ignored value. */
function routeSummaryDetail(detail: AgentDetail): string {
  const route = detail.model_route ?? null;
  if (route === null) return "";
  const parts = [routeOriginText(route), ...routeIgnoredText(route)];
  if (route.listed === false) parts.push("This model is not in the provider's list.");
  return parts.join(" · ");
}

export function AgentDialog({
  roleKey,
  onRefreshError,
  detail,
  loadError,
  onRetryLoad,
  versions,
  onDetail,
  onVersions,
  onChanged,
  onRestored,
  onNotice,
  onClose,
}: AgentDialogProps) {
  const [tab, setTab] = useState<DialogTab>("instructions");

  // The whole draft state: the detail shown plus the drafts of every tab.
  const [state, setState] = useState<DialogState>(EMPTY_DIALOG_STATE);
  const { role, skills, tools, selectedSkillId } = state;
  const shown = state.detail;

  // Editor modes: the Instructions tab and the skill's content keep their own
  // (so switching tabs and back does not drop a half-written diff view).
  const [promptMode, setPromptMode] = useState<EditorMode>("read");
  const [skillMode, setSkillMode] = useState<EditorMode>("read");
  /** Whether "Cancel" of the prompt editor asks before dropping the edits. */
  const [confirmCancelEdit, setConfirmCancelEdit] = useState(false);
  const [confirmCancelSkill, setConfirmCancelSkill] = useState(false);
  const [confirmDeleteId, setConfirmDeleteId] = useState<number | null>(null);
  const [confirmDiscard, setConfirmDiscard] = useState(false);

  const [savingPrompt, setSavingPrompt] = useState(false);
  const [savingModel, setSavingModel] = useState(false);
  const [savingEnabled, setSavingEnabled] = useState(false);
  const [savingSkillId, setSavingSkillId] = useState<number | null>(null);
  /** `ToolPermissions` reports when its own save is in flight, so the dialog blocks with it. */
  const [savingTools, setSavingTools] = useState(false);
  /** `ToolPermissions` keeps its own draft; this is whether it differs from what the server holds. */
  const [toolsDraftDirty, setToolsDraftDirty] = useState(false);
  /**
   * The Tools tab's actions live in the dialog's pinned footer (inside the
   * modal), not in a bar of their own: the component publishes its status
   * (changes, save in flight, error, notice) and the footer calls back into
   * it through this handle.
   */
  const [toolsStatus, setToolsStatus] = useState<ToolPermissionsStatus>({
    dirty: false,
    changed: 0,
    saving: false,
    saveError: null,
    notice: null,
  });
  const toolsCommandsRef = useRef<ToolPermissionsCommands | null>(null);
  const [creatingSkill, setCreatingSkill] = useState(false);
  const [versionsBusy, setVersionsBusy] = useState(false);

  const [error, setError] = useState<string | null>(null);
  /**
   * The success notice ("Role saved (version 12).") is painted in the pinned
   * footer, not under the tabs: it must not push the tab body down. It carries
   * the tab that raised it so a tab change drops it, and it clears itself
   * after `NOTICE_MS`. Errors are a different state (`error`): they stay.
   */
  const [notice, setNotice] = useState<ScopedNotice | null>(null);
  /** The `422` beside its field, when the server named one. */
  const [fieldError, setFieldError] = useState<{ field: string | null; message: string } | null>(
    null,
  );

  const [aiProviders, setAiProviders] = useState<AiProvider[] | null>(null);
  const [aiDefaults, setAiDefaults] = useState<AgentDefaultsResponse | null>(null);
  const [aiRoutesError, setAiRoutesError] = useState<string | null>(null);

  const [newSkillName, setNewSkillName] = useState("");
  const [newSkillContent, setNewSkillContent] = useState("");
  const [newSkillPosition, setNewSkillPosition] = useState("0");
  /**
   * Whether the "Add a skill" form is showing. It starts closed: an always-open
   * form took the bottom half of the tab away from the skill list. "+ Add
   * skill" at the end of the list opens it in the right-hand panel (where the
   * selected skill's editor would be).
   */
  const [addingSkill, setAddingSkill] = useState(false);

  /** Token scope, read once: a `full` token may restore a version. */
  const [scope, setScope] = useState<"full" | "agent" | null>(null);

  const busy =
    savingPrompt ||
    savingModel ||
    savingEnabled ||
    savingSkillId !== null ||
    savingTools ||
    creatingSkill ||
    versionsBusy;

  const dirty = dialogDirty({
    detail: shown,
    systemPrompt: role.systemPrompt,
    name: role.name,
    description: role.description,
    enabled: role.enabled,
    llmDraft: role.llmDraft,
    llmSaved: role.llmSaved,
    skillDrafts: skills,
    tools,
  });
  const newSkillDirty = newSkillFormDirty({ name: newSkillName, content: newSkillContent });
  const skillsDirty = dirty.skills || newSkillDirty;
  /** `ToolPermissions` holds its own draft, so its own flag is the Tools edit. */
  const toolsDirty = dirty.tools || toolsDraftDirty;
  const anyDirty = dirty.any || newSkillDirty || toolsDraftDirty;
  const marked = dirtyTabs({ ...dirty, skills: skillsDirty, tools: toolsDirty });

  useEffect(() => {
    whoAmI()
      .then((answer) => setScope(answer.scope))
      .catch(() => setScope(null));
  }, []);

  // The role is read for the first time: every draft starts at the server's
  // values. A later `detail` change (after a save) does NOT come through here
  // — `applySave` already put the fresh answer in place without dropping the
  // other drafts — and a retry after a failed read starts it from scratch.
  const loadedKeyRef = useRef<string | null>(null);
  useEffect(() => {
    if (detail === null || detail.key !== roleKey) return;
    if (loadedKeyRef.current === detail.key) return;
    loadedKeyRef.current = detail.key;
    setState((previous) => loadDetail(previous, detail));
  }, [detail, roleKey]);

  // `/ai/providers` + `/ai/agent-defaults`: when both fail, the model tab
  // says so once (with Retry) and the rest of the role stays editable.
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

  const closeDialog = useCallback((): void => {
    if (busy) return;
    if (anyDirty) {
      setConfirmDiscard(true);
      return;
    }
    onClose();
  }, [busy, anyDirty, onClose]);

  const dialogRef = useModalDialog(true, closeDialog);

  const patchRole = (patch: Partial<DialogState["role"]>): void => {
    setState((previous) => ({ ...previous, role: { ...previous.role, ...patch } }));
  };

  const patchSkillDraft = (skillId: number, patch: Partial<SkillDraft>): void => {
    setState((previous) => ({
      ...previous,
      skills: {
        ...previous.skills,
        [skillId]: { ...previous.skills[skillId]!, ...patch },
      },
    }));
  };

  /**
   * A save that landed: the notice is painted in the pinned footer of the tab
   * that raised it (`noticeForTab`) and clears itself after `NOTICE_MS`. It
   * also goes up to the page, so the notice survives the dialog closing: the
   * page floats it. The tab that raised it is remembered so moving to another
   * tab drops it.
   */
  const announce = (message: string): void => {
    setNotice(raiseNotice(tab, message));
    onNotice(message);
  };

  const fail = (message: string, namedField: string | null): void => {
    if (namedField !== null) setFieldError({ field: namedField, message });
    setError(message);
    setNotice(null);
  };

  /**
   * The server answered a save: the fresh role goes into the dialog through
   * `applySave` (only the saved part's drafts reset), and up to the page so
   * the detail it holds, the version history and the list follow.
   *
   * A failure while refreshing the list or the versions is NOT a failed save:
   * the answer already landed. The page reports it on its own, so the notice
   * of the save stays and the drafts are untouched. Every refresh runs inside
   * its own `try` (and the list refresh is not awaited): a throwing refresh
   * can never turn a landed save into "Failed to save".
   */
  const afterSave = async (
    fresh: AgentDetail,
    part: SavedPart,
    skillId: number | null = null,
  ): Promise<void> => {
    setState((previous) => applySave(previous, fresh, part, skillId));
    onDetail(fresh);
    void refreshQuietly(onVersions);
    void refreshQuietly(onChanged, (err) =>
      onRefreshError?.(`The role list could not be refreshed: ${errorText(err, "unknown error")}`),
    );
  };

  // ── Saving one part at a time ──────────────────────────────────────────────

  const onSavePrompt = async (): Promise<void> => {
    if (!shown || savingPrompt) return;
    const changed = instructionSave(shown, role.systemPrompt);
    if (changed === null) {
      setPromptMode("read");
      return;
    }
    setSavingPrompt(true);
    setError(null);
    setNotice(null);
    setFieldError(null);
    try {
      const body: Record<string, unknown> = {};
      for (const field of changed) {
        if (field === "system_prompt") body.system_prompt = role.systemPrompt;
      }
      const fresh = await updateAgent(shown.key, body);
      setPromptMode("read");
      await afterSave(fresh, "instructions");
      announce(`Instructions saved (version ${fresh.version}).`);
    } catch (err) {
      // Keep what the user wrote: only the error changes.
      fail(errorText(err, "Failed to save the role."), fieldOf(err));
    } finally {
      setSavingPrompt(false);
    }
  };

  const onSaveModel = async (ev: Event): Promise<void> => {
    ev.preventDefault();
    if (!shown || savingModel) return;
    const plan = modelSave(shown, {
      name: role.name,
      description: role.description,
      llmDraft: role.llmDraft,
      llmSaved: role.llmSaved,
      enabled: role.enabled,
    });
    if (plan.block !== null) {
      setFieldError({ field: plan.block.field, message: plan.block.message });
      setError(plan.block.message);
      return;
    }
    setSavingModel(true);
    setError(null);
    setNotice(null);
    setFieldError(null);
    try {
      const fresh = await updateAgent(shown.key, plan.body);
      await afterSave(fresh, "model");
      announce(`Role saved (version ${fresh.version}).`);
    } catch (err) {
      fail(errorText(err, "Failed to save the role."), fieldOf(err));
    } finally {
      setSavingModel(false);
    }
  };

  const onToggleEnabled = async (next: boolean): Promise<void> => {
    if (!shown || savingEnabled) return;
    const body = enabledSave(shown, next);
    if (body === null) return;
    setSavingEnabled(true);
    setError(null);
    setNotice(null);
    try {
      const fresh = await updateAgent(shown.key, body);
      await afterSave(fresh, "enabled");
      announce(`Role ${fresh.enabled ? "enabled" : "disabled"} (version ${fresh.version}).`);
    } catch (err) {
      // The switch falls back to what the server holds: the draft never moved.
      fail(errorText(err, "Failed to save the role."), fieldOf(err));
    } finally {
      setSavingEnabled(false);
    }
  };

  /** A skill write that landed but whose re-read failed (the Retry reads only). */
  const [reloadPending, setReloadPending] = useState<SavedPart | null>(null);

  /**
   * Read the role again after a write that returned nothing usable (a skill
   * write: the server says `{ok}` and not the whole role). A read that fails
   * is reported as what it is — the write LANDED and only the reload failed —
   * never as a failed write: a retry of a failed write would save, add or
   * delete the same skill twice. Returns the outcome so the caller words its
   * message from `skillWriteMessage`.
   */
  const rereadAfterSkillWrite = async (
    part: SavedPart,
    skillId: number | null = null,
  ): Promise<SkillWriteOutcome> => {
    try {
      const fresh = await getAgent(roleKey);
      await afterSave(fresh, part, skillId);
      return { written: true, detail: "fresh", fresh };
    } catch {
      setReloadPending(part);
      return { written: true, detail: "stale" };
    }
  };

  /**
   * "Retry" of a failed reload: reads the role again and lays it over the
   * drafts. It NEVER repeats the write — the skill is already saved, added
   * or deleted on the server, and repeating it would add it twice.
   */
  const onRetryReload = async (): Promise<void> => {
    if (reloadPending === null || busy) return;
    const part = reloadPending;
    setError(null);
    try {
      const fresh = await getAgent(roleKey);
      setReloadPending(null);
      await afterSave(fresh, part);
      announce("Role reloaded.");
    } catch (err) {
      fail(errorText(err, "The role could not be reloaded."), null);
    }
  };

  const onSaveSkill = async (skillId: number): Promise<void> => {
    if (!shown || savingSkillId !== null) return;
    const draft = skills[skillId];
    if (draft === undefined) return;
    const savedSkill = shown.skills.find((entry) => entry.id === skillId);
    if (savedSkill !== undefined && !skillDraftChanged(savedSkill, draft)) {
      setSkillMode("read");
      return;
    }
    setSavingSkillId(skillId);
    setError(null);
    setNotice(null);
    setFieldError(null);
    try {
      await updateAgentSkill(shown.key, skillId, skillSave(draft));
    } catch (err) {
      // The write itself failed: the text stays in the draft.
      setSavingSkillId(null);
      fail(errorText(err, "Failed to save the skill."), fieldOf(err));
      return;
    }
    const outcome: SkillWriteOutcome = await rereadAfterSkillWrite("skill-saved", skillId);
    setSavingSkillId(null);
    if (outcome.written && outcome.detail === "fresh") setSkillMode("read");
    const message = skillWriteMessage("save", outcome, {
      done: `Skill "${draft.name.trim()}" saved.`,
      failed: "Failed to save the skill.",
    });
    if (outcome.written && outcome.detail === "stale") fail(message, null);
    else announce(message);
  };

  const onDeleteSkill = async (skillId: number): Promise<void> => {
    if (!shown || savingSkillId !== null) return;
    if (confirmDeleteId !== skillId) {
      setConfirmDeleteId(skillId);
      return;
    }
    const target = shown.skills.find((entry) => entry.id === skillId);
    setSavingSkillId(skillId);
    setError(null);
    setNotice(null);
    let write: SkillWriteOutcome;
    try {
      await deleteAgentSkill(shown.key, skillId);
      write = { written: true, detail: "stale" };
    } catch (err) {
      setSavingSkillId(null);
      setConfirmDeleteId(null);
      fail(errorText(err, "Failed to delete the skill."), fieldOf(err));
      return;
    }
    const outcome: SkillWriteOutcome = await rereadAfterSkillWrite("skill-deleted", skillId);
    setSavingSkillId(null);
    setConfirmDeleteId(null);
    const message = skillWriteMessage("delete", outcome, {
      done: `Skill "${target?.name ?? ""}" deleted.`,
      failed: "Failed to delete the skill.",
    });
    if (outcome.written && outcome.detail === "stale") fail(message, null);
    else announce(message);
  };

  const onCreateSkill = async (ev: Event): Promise<void> => {
    ev.preventDefault();
    if (!shown || creatingSkill) return;
    if (!newSkillName.trim() || !newSkillContent) return;
    setCreatingSkill(true);
    setError(null);
    setNotice(null);
    let created: { id: number };
    try {
      created = await createAgentSkill(shown.key, {
        name: newSkillName.trim(),
        content: newSkillContent,
        position: skillPosition(newSkillPosition),
      });
    } catch (err) {
      setCreatingSkill(false);
      fail(errorText(err, "Failed to add the skill."), fieldOf(err));
      return;
    }
    // The skill exists on the server from here on: the form is cleared so a
    // retry of the reload can never add it a second time.
    setNewSkillName("");
    setNewSkillContent("");
    setNewSkillPosition("0");
    setAddingSkill(false);
    const outcome: SkillWriteOutcome = await rereadAfterSkillWrite("skill-added");
    if (outcome.written && outcome.detail === "fresh") {
      setState((previous) => ({ ...previous, selectedSkillId: created.id }));
    }
    setCreatingSkill(false);
    const message = skillWriteMessage("add", outcome, {
      done: "Skill added.",
      failed: "Failed to add the skill.",
    });
    if (outcome.written && outcome.detail === "stale") fail(message, null);
    else announce(message);
  };

  /**
   * A restore answered with the fresh detail plus what it did. The dialog
   * takes every field from it (a restore resets every draft), the page
   * reloads its own copy and the list. An answer for a role that is no longer
   * open is dropped.
   */
  const onRestoredAnswer = async (answer: AgentRestoreResponse): Promise<void> => {
    if (answer.key !== roleKey) return;
    setState((previous) => loadDetail(previous, answer));
    setPromptMode("read");
    setSkillMode("read");
    setError(null);
    setFieldError(null);
    onRestored(answer);
    announce(restoreNotice(answer));
  };

  // ── Tabs ──────────────────────────────────────────────────────────────────

  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  /**
   * Move to another tab: the success notice of the tab being left goes with
   * it (`noticeAfterTabChange`), so a save's message never follows the person
   * into a tab it does not describe. Errors are untouched.
   */
  const changeTab = (next: DialogTab): void => {
    setTab(next);
    setNotice((previous) => noticeAfterTabChange(previous, next));
  };

  const onTabKey = (ev: KeyboardEvent): void => {
    let target: DialogTab | null = null;
    if (ev.key === "ArrowRight" || ev.key === "ArrowDown") target = nextTab(tab, 1);
    else if (ev.key === "ArrowLeft" || ev.key === "ArrowUp") target = nextTab(tab, -1);
    else if (ev.key === "Home") target = edgeTab("first");
    else if (ev.key === "End") target = edgeTab("last");
    if (target === null) return;
    ev.preventDefault();
    changeTab(target);
    const at = DIALOG_TABS.indexOf(target);
    tabRefs.current[at]?.focus();
  };

  // ── The nested discard confirmation ────────────────────────────────────────

  const confirmRef = useModalDialog(confirmDiscard, () => setConfirmDiscard(false));
  // Focus starts on "Keep editing" (the safe choice), not on the discard: the
  // dialog opens on the first focusable control, and that is this button.
  const keepEditingRef = useRef<HTMLButtonElement | null>(null);
  useEffect(() => {
    if (confirmDiscard) keepEditingRef.current?.focus();
  }, [confirmDiscard]);

  /**
   * The footer's success line for the tab on screen. A save's notice is short
   * lived: `NOTICE_MS` after it appears it clears itself, and the timer is
   * cleaned up on every exit (a new notice, a tab change, unmount) so a late
   * fire cannot touch anything gone.
   */
  const footerNotice = noticeForTab(notice, tab);
  useEffect(() => {
    if (notice === null) return;
    const timer = setTimeout(() => setNotice(null), NOTICE_MS);
    return () => clearTimeout(timer);
  }, [notice]);

  const category = categoryOf(detail?.key ?? roleKey);
  const fixedRules = hasFixedRules(detail?.key ?? roleKey);

  const skillList = shown?.skills ?? [];
  const selectedSkill =
    selectedSkillId !== null
      ? skillList.find((skill) => skill.id === selectedSkillId) ?? null
      : null;
  const selectedDraft = selectedSkill !== null ? skills[selectedSkill.id] ?? null : null;
  const selectedSkillDirty =
    selectedSkill !== null && selectedDraft !== null && skillDraftChanged(selectedSkill, selectedDraft);

  /** The active skill's name, position or switch differ from the saved skill. */
  const skillMetaDirty =
    selectedSkill !== null &&
    selectedDraft !== null &&
    (selectedDraft.name !== selectedSkill.name ||
      selectedDraft.position !== selectedSkill.position ||
      selectedDraft.enabled !== selectedSkill.enabled);

  /** The footer of the active tab: every action lives here, outside the scroll. */
  const footerActions = ((): preact.JSX.Element | null => {
    if (shown === null) return null;

    if (tab === "instructions") {
      if (promptMode === "read") {
        return (
          <>
            <p class="mr-auto min-w-0 text-xs text-neutral-400">
              Read in place. Edit to change the instructions.
            </p>
            <button
              type="button"
              disabled={busy}
              onClick={() => setPromptMode("edit")}
              class={BTN_SECONDARY_CLS}
            >
              Edit
            </button>
          </>
        );
      }
      return (
        <>
          {dirty.instructions ? <UnsavedDot /> : <span class="mr-auto" />}
          {confirmCancelEdit ? (
            <>
              <button
                type="button"
                disabled={busy || !dirty.instructions}
                onClick={() => {
                  setConfirmCancelEdit(false);
                  patchRole({ systemPrompt: shown.system_prompt });
                  setPromptMode("read");
                }}
                class="rounded-md border border-danger-600 bg-danger-900/30 px-3 py-1.5 text-xs font-medium text-danger-200 hover:bg-danger-900/50 disabled:opacity-50"
              >
                Discard edits
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => setConfirmCancelEdit(false)}
                class={BTN_SECONDARY_CLS}
              >
                Keep editing
              </button>
            </>
          ) : (
            <>
              <button
                type="button"
                disabled={busy}
                onClick={() => {
                  if (dirty.instructions) setConfirmCancelEdit(true);
                  else setPromptMode("read");
                }}
                class={BTN_SECONDARY_CLS}
              >
                Cancel
              </button>
              {promptMode === "edit" ? (
                <button
                  type="button"
                  disabled={busy || !dirty.instructions}
                  onClick={() => setPromptMode("review")}
                  class={BTN_PRIMARY_CLS}
                >
                  Review changes
                </button>
              ) : (
                <>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => setPromptMode("edit")}
                    class={BTN_SECONDARY_CLS}
                  >
                    Back to edit
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void onSavePrompt()}
                    class={BTN_PRIMARY_CLS}
                  >
                    {savingPrompt ? "Saving…" : "Save changes"}
                  </button>
                </>
              )}
            </>
          )}
        </>
      );
    }

    if (tab === "skills") {
      if (addingSkill) {
        return (
          <>
            {newSkillDirty ? <UnsavedDot /> : <span class="mr-auto" />}
            <button
              type="submit"
              form="agent-skill-add-form"
              disabled={
                busy ||
                skillList.length >= 10 ||
                newSkillName.trim() === "" ||
                newSkillContent.trim() === ""
              }
              class={BTN_PRIMARY_CLS}
            >
              {creatingSkill ? "Adding…" : "Add skill"}
            </button>
          </>
        );
      }
      if (selectedSkill === null || selectedDraft === null) {
        return (
          <p class="mr-auto text-xs text-neutral-400">
            {skillList.length === 0
              ? "No skills on this role. Use “+ Add skill” to create one."
              : "Select a skill to read it."}
          </p>
        );
      }
      const hasChanges = selectedSkillDirty || skillMetaDirty;
      const discardEdits = (): void => {
        patchSkillDraft(selectedSkill.id, {
          name: selectedSkill.name,
          content: selectedSkill.content,
          enabled: selectedSkill.enabled,
          position: selectedSkill.position,
        });
        setSkillMode("read");
      };
      if (skillMode === "read") {
        return (
          <>
            {hasChanges ? <UnsavedDot /> : <span class="mr-auto" />}
            <button
              type="button"
              disabled={busy}
              onClick={() => void onDeleteSkill(selectedSkill.id)}
              class={`rounded-md border px-3 py-1.5 text-xs font-medium disabled:opacity-50 ${
                confirmDeleteId === selectedSkill.id
                  ? "border-danger-600 bg-danger-900/30 text-danger-200"
                  : "border-neutral-700 text-neutral-300 hover:bg-neutral-800"
              }`}
            >
              {confirmDeleteId === selectedSkill.id ? "Confirm delete" : "Delete skill"}
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => setSkillMode("edit")}
              class={BTN_SECONDARY_CLS}
            >
              Edit
            </button>
            {hasChanges ? (
              <button
                type="button"
                disabled={busy}
                onClick={() => void onSaveSkill(selectedSkill.id)}
                class={BTN_PRIMARY_CLS}
              >
                {savingSkillId === selectedSkill.id ? "Saving…" : "Save changes"}
              </button>
            ) : null}
          </>
        );
      }
      return (
        <>
          {hasChanges ? <UnsavedDot /> : <span class="mr-auto" />}
          {confirmCancelSkill ? (
            <>
              <button
                type="button"
                disabled={busy}
                onClick={() => {
                  setConfirmCancelSkill(false);
                  discardEdits();
                }}
                class="rounded-md border border-danger-600 bg-danger-900/30 px-3 py-1.5 text-xs font-medium text-danger-200 hover:bg-danger-900/50 disabled:opacity-50"
              >
                Discard edits
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => setConfirmCancelSkill(false)}
                class={BTN_SECONDARY_CLS}
              >
                Keep editing
              </button>
            </>
          ) : (
            <>
              <button
                type="button"
                disabled={busy}
                onClick={() => {
                  if (selectedSkillDirty) setConfirmCancelSkill(true);
                  else discardEdits();
                }}
                class={BTN_SECONDARY_CLS}
              >
                Cancel
              </button>
              {skillMode === "edit" ? (
                <button
                  type="button"
                  disabled={busy || !selectedSkillDirty}
                  onClick={() => setSkillMode("review")}
                  class={BTN_PRIMARY_CLS}
                >
                  Review changes
                </button>
              ) : (
                <>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => setSkillMode("edit")}
                    class={BTN_SECONDARY_CLS}
                  >
                    Back to edit
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void onSaveSkill(selectedSkill.id)}
                    class={BTN_PRIMARY_CLS}
                  >
                    {savingSkillId === selectedSkill.id ? "Saving…" : "Save changes"}
                  </button>
                </>
              )}
            </>
          )}
        </>
      );
    }

    if (tab === "tools") {
      const count = toolsStatus.changed;
      return (
        <>
          {toolsDirty ? <UnsavedDot /> : <span class="mr-auto" />}
          {toolsStatus.saveError !== null ? (
            <span role="alert" class="mr-1 max-w-[360px] text-xs break-words text-danger-300">
              {toolsStatus.saveError}
            </span>
          ) : toolsStatus.notice !== null ? (
            <span role="status" class="mr-1 text-xs text-neutral-300">
              {toolsStatus.notice}
            </span>
          ) : toolsDirty && !toolsStatus.saving ? (
            <span class="mr-1 text-[11px] text-warning-300">
              {count === 1 ? "1 unsaved change" : `${count} unsaved changes`}
            </span>
          ) : null}
          <button
            type="button"
            disabled={busy || !toolsDirty}
            onClick={() => toolsCommandsRef.current?.discard()}
            class={BTN_SECONDARY_CLS}
          >
            Discard changes
          </button>
          <button
            type="button"
            disabled={busy || !toolsDirty}
            onClick={() => toolsCommandsRef.current?.save()}
            class={BTN_PRIMARY_CLS}
          >
            {savingTools ? "Saving…" : "Save tools"}
          </button>
        </>
      );
    }

    if (tab === "model") {
      return (
        <>
          {dirty.model ? <UnsavedDot /> : <span class="mr-auto" />}
          <button
            type="submit"
            form="agent-model-form"
            disabled={busy || !dirty.model}
            class={BTN_PRIMARY_CLS}
          >
            {savingModel ? "Saving…" : "Save changes"}
          </button>
        </>
      );
    }

    return (
      <p class="mr-auto text-xs text-neutral-400">Saving a change adds a new version.</p>
    );
  })();

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby="agent-dialog-title"
      class={DIALOG_CLS}
      onCancel={(e) => {
        // While the discard confirmation is open, Escape belongs to it (its
        // own `useModalDialog` turns it into "Keep editing"); it must never
        // reach this dialog and close it from under the question.
        if (confirmDiscard) e.preventDefault();
      }}
      onClick={(e) => {
        if (e.target === e.currentTarget) closeDialog();
      }}
    >
      <div class="flex h-full min-h-0 flex-col overflow-hidden">
        {/* Header: pinned. */}
        <div class="flex flex-none items-center gap-3.5 border-b border-neutral-800 px-5 py-4">
          <span
            aria-hidden="true"
            class={`inline-flex h-10 w-10 flex-none items-center justify-center rounded-full text-sm font-bold ${category.badgeClass}`}
          >
            {roleInitials(detail?.key ?? roleKey)}
          </span>
          <div class="min-w-0 flex-1">
            <h2
              id="agent-dialog-title"
              class="truncate text-[17px] leading-tight font-semibold text-neutral-50"
            >
              {shown !== null ? shown.name : detail !== null ? detail.name : roleKey}
            </h2>
            <p class="mt-0.5 flex flex-wrap items-center gap-2 text-xs text-neutral-400">
              <span class="font-mono">{detail?.key ?? roleKey}</span>
              <span class={`rounded px-1.5 py-0.5 text-[11px] font-semibold ${category.badgeClass}`}>
                {category.label}
              </span>
            </p>
          </div>
          <div class="flex flex-none items-center gap-3">
            <label class="inline-flex items-center gap-2 text-xs font-medium text-neutral-300">
              <input
                type="checkbox"
                role="switch"
                class="h-4 w-4"
                checked={role.enabled}
                disabled={shown === null || savingEnabled || busy}
                onChange={(e) => void onToggleEnabled(e.currentTarget.checked)}
              />
              Enabled
            </label>
            <span class="text-xs whitespace-nowrap text-neutral-400">
              {shown !== null ? `version ${shown.version}` : ""}
            </span>
            <button
              type="button"
              aria-label="Close role dialog"
              onClick={closeDialog}
              disabled={busy}
              class="flex-none rounded-md border border-transparent px-2 py-1 text-lg leading-none text-neutral-300 hover:bg-neutral-800 hover:text-neutral-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 disabled:opacity-50"
            >
              ✕
            </button>
          </div>
        </div>

        {/* Tabs: pinned. */}
        <div
          role="tablist"
          aria-label="Role sections"
          class="flex flex-none gap-0.5 border-b border-neutral-800 px-5"
          onKeyDown={onTabKey}
        >
          {DIALOG_TABS.map((entry, index) => {
            const selected = entry === tab;
            const dirtyNow = marked.includes(entry);
            return (
              <button
                key={entry}
                ref={(el) => {
                  tabRefs.current[index] = el;
                }}
                type="button"
                role="tab"
                id={`agent-tab-${entry}`}
                aria-selected={selected}
                aria-controls={`agent-panel-${entry}`}
                tabIndex={selected ? 0 : -1}
                onClick={() => changeTab(entry)}
                class={`${TAB_CLS} ${
                  selected
                    ? "border-primary-500 text-neutral-50"
                    : "border-transparent text-neutral-400 hover:text-neutral-100"
                }`}
              >
                <span class="inline-flex items-center gap-1.5">
                  {TAB_LABELS[entry]}
                  {dirtyNow ? (
                    <span aria-hidden="true" class="inline-block h-1.5 w-1.5 rounded-full bg-warning-400" />
                  ) : null}
                  {dirtyNow ? <span class="sr-only">unsaved changes</span> : null}
                </span>
              </button>
            );
          })}
        </div>

        {/* Errors: pinned under the tabs, readable without scrolling and
            never dismissed on their own — they stay until the save or read
            that raised them is resolved. */}
        {error !== null && (
          <div class="flex-none space-y-2 border-b border-neutral-800 px-5 pt-3 pb-3">
            <div class="rounded-lg border border-danger-800 bg-danger-900/20 px-4 py-2.5">
              <p role="alert" class="text-sm text-danger-300">
                {error}
              </p>
              {reloadPending !== null ? (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void onRetryReload()}
                  class={`${BTN_SECONDARY_CLS} mt-2`}
                >
                  Retry
                </button>
              ) : null}
            </div>
          </div>
        )}

        {/* Body: the only scrolling part. It is a flex column so a tab that
            asks for it (the Instructions editor: equal-height editor and
            preview filling the space) can take the whole height and scroll
            inside its own boxes instead of the body.

            `relative` here is the fix for the clipping bug: every absolutely
            positioned node a tab paints (the `sr-only` labels of the search box
            and of each mode select, `ToolPermissions.tsx`) takes this box as
            its containing block instead of the dialog, so nothing is painted
            outside the scroll box. Without it those labels sat at their flow
            offset against the dialog's padding box, the dialog (or the column)
            counted that as scrollable overflow, and a focus scroll put the
            whole modal 312–379 px up with the header gone. */}
        <div class="relative flex min-h-0 flex-1 flex-col overflow-y-auto overscroll-contain px-5 py-4">
          {shown === null && loadError !== null ? (
            <div class="space-y-3">
              <p role="alert" class="text-sm text-danger-300">
                {loadError}
              </p>
              <button type="button" onClick={onRetryLoad} class={BTN_SECONDARY_CLS}>
                Retry
              </button>
            </div>
          ) : shown === null ? (
            <p class="text-sm text-neutral-400" role="status" aria-busy="true">
              Loading role…
            </p>
          ) : (
            <>
              {/* Instructions */}
              <div
                role="tabpanel"
                id="agent-panel-instructions"
                aria-labelledby="agent-tab-instructions"
                hidden={tab !== "instructions"}
                class="flex min-h-0 flex-1 flex-col"
              >
                {fixedRules ? (
                  <p class="mb-3 flex-none rounded-md border border-neutral-800 bg-neutral-950 px-3 py-2 text-xs leading-relaxed text-neutral-300">
                    {FIXED_RULE_NOTE}
                  </p>
                ) : null}
                <div class="flex min-h-0 flex-1 flex-col">
                  <MarkdownEditor
                    saved={shown.system_prompt}
                    draft={role.systemPrompt}
                    onDraft={(next) => patchRole({ systemPrompt: next })}
                    noun="Instructions"
                    mode={promptMode}
                    onMode={setPromptMode}
                    busy={busy}
                    fieldError={fieldError?.field === "system_prompt" ? fieldError.message : null}
                    fill
                  />
                </div>
              </div>

              {/* Skills */}
              <div
                role="tabpanel"
                id="agent-panel-skills"
                aria-labelledby="agent-tab-skills"
                hidden={tab !== "skills"}
                class="space-y-4"
              >
                <h3 class="text-xs font-semibold tracking-wide text-neutral-400 uppercase">
                  Skills ({skillList.length}/10)
                </h3>
                {/* The two columns: the skill list on the left (with "+ Add
                    skill" at its end) and the panel on the right, which shows
                    the selected skill or, when adding, the new skill's form. */}
                <div class="grid gap-4 lg:grid-cols-[250px_1fr]">
                  <div class="flex min-w-0 flex-col gap-2">
                    {skillList.length === 0 ? (
                      <p class="text-sm text-neutral-400">No skills on this role.</p>
                    ) : (
                      <ul class="flex flex-col gap-1">
                        {skillList.map((skill) => {
                          const draft = skills[skill.id];
                          if (draft === undefined) return null;
                          const active = skill.id === selectedSkillId && !addingSkill;
                          const changed = skillDraftChanged(skill, draft);
                          return (
                            <li key={skill.id}>
                              <button
                                type="button"
                                aria-current={active ? "true" : undefined}
                                onClick={() => {
                                  setState((previous) => ({
                                    ...previous,
                                    selectedSkillId: skill.id,
                                  }));
                                  setAddingSkill(false);
                                  setSkillMode("read");
                                  setConfirmDeleteId(null);
                                  setConfirmCancelSkill(false);
                                }}
                                class={`flex w-full items-center gap-2.5 rounded-md border px-2.5 py-2 text-left ${
                                  active
                                    ? "border-neutral-700 bg-neutral-800"
                                    : "border-transparent hover:bg-neutral-800"
                                }`}
                              >
                                <span
                                  aria-hidden="true"
                                  class={`inline-block h-2 w-2 flex-none rounded-full ${draft.enabled ? "bg-success-500" : "bg-neutral-600"}`}
                                />
                                <span class="min-w-0 flex-1 truncate text-[13px] font-medium text-neutral-100">
                                  {draft.name}
                                </span>
                                {changed ? (
                                  <span aria-hidden="true" class="inline-block h-1.5 w-1.5 flex-none rounded-full bg-warning-400" />
                                ) : null}
                                {changed ? <span class="sr-only">unsaved changes</span> : null}
                              </button>
                            </li>
                          );
                        })}
                      </ul>
                    )}
                    {/* "+ Add skill": opens the form in the right-hand panel.
                        It stays reachable until the role has 10 skills. */}
                    <button
                      type="button"
                      disabled={busy || skillList.length >= 10 || addingSkill}
                      aria-expanded={addingSkill}
                      aria-controls="agent-skill-add-form"
                      onClick={() => {
                        setAddingSkill(true);
                        setSkillMode("read");
                        setConfirmDeleteId(null);
                        setConfirmCancelSkill(false);
                      }}
                      class={`w-full rounded-md border border-dashed px-2.5 py-2 text-left text-[13px] font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 disabled:opacity-50 ${
                        addingSkill
                          ? "border-primary-600 bg-primary-900/20 text-primary-200"
                          : "border-neutral-700 text-neutral-200 hover:bg-neutral-800"
                      }`}
                    >
                      + Add skill
                    </button>
                    {skillList.length >= 10 ? (
                      <p class="text-xs text-neutral-400">A role holds at most 10 skills.</p>
                    ) : null}
                  </div>

                  <div class="min-w-0">
                    {addingSkill ? (
                      <form
                        id="agent-skill-add-form"
                        onSubmit={onCreateSkill}
                        class="space-y-2"
                      >
                        <div class="flex items-baseline justify-between gap-2">
                          <h4 class="text-sm font-semibold text-neutral-50">New skill</h4>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => {
                              setAddingSkill(false);
                              setNewSkillName("");
                              setNewSkillContent("");
                              setNewSkillPosition("0");
                            }}
                            class="rounded-md px-2 py-1 text-xs font-medium text-neutral-300 hover:bg-neutral-800 hover:text-neutral-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400 disabled:opacity-50"
                          >
                            Cancel
                          </button>
                        </div>
                        <div class="grid gap-2 sm:grid-cols-[1fr_90px]">
                          <label class={FIELD_LABEL_CLS}>
                            Name
                            <input
                              type="text"
                              required
                              value={newSkillName}
                              disabled={busy || skillList.length >= 10}
                              onInput={(e) => setNewSkillName(e.currentTarget.value)}
                              class={FIELD_CLS}
                            />
                          </label>
                          <label class={FIELD_LABEL_CLS}>
                            Position
                            <input
                              type="number"
                              value={newSkillPosition}
                              disabled={busy || skillList.length >= 10}
                              onInput={(e) => setNewSkillPosition(e.currentTarget.value)}
                              class={FIELD_CLS}
                            />
                          </label>
                        </div>
                        <label class={FIELD_LABEL_CLS}>
                          Content
                          <textarea
                            rows={8}
                            required
                            value={newSkillContent}
                            disabled={busy || skillList.length >= 10}
                            onInput={(e) => setNewSkillContent(e.currentTarget.value)}
                            class={`${FIELD_CLS} font-mono text-xs`}
                          />
                        </label>
                      </form>
                    ) : selectedSkill === null || selectedDraft === null ? (
                      <p class="text-sm text-neutral-400">Select a skill to read it.</p>
                    ) : (
                      <>
                        <div class="grid gap-2 sm:grid-cols-[1fr_90px]">
                          <label class={FIELD_LABEL_CLS}>
                            Name
                            <input
                              type="text"
                              value={selectedDraft.name}
                              disabled={busy}
                              onInput={(e) =>
                                patchSkillDraft(selectedSkill.id, {
                                  name: e.currentTarget.value,
                                })
                              }
                              class={FIELD_CLS}
                            />
                          </label>
                          <label class={FIELD_LABEL_CLS}>
                            Position
                            <input
                              type="number"
                              value={selectedDraft.position}
                              disabled={busy}
                              onInput={(e) =>
                                patchSkillDraft(selectedSkill.id, {
                                  position: skillPosition(e.currentTarget.value),
                                })
                              }
                              class={FIELD_CLS}
                            />
                          </label>
                        </div>
                        <label class="mt-2 inline-flex items-center gap-2 text-xs font-medium text-neutral-300">
                          <input
                            type="checkbox"
                            class="h-4 w-4"
                            checked={selectedDraft.enabled}
                            disabled={busy}
                            onChange={(e) =>
                              patchSkillDraft(selectedSkill.id, {
                                enabled: e.currentTarget.checked,
                              })
                            }
                          />
                          Enabled
                        </label>

                        <div class="mt-3">
                          {skillMode === "read" ? (
                            <MarkdownRead markdown={selectedSkill.content} />
                          ) : (
                            <MarkdownEditor
                              saved={selectedSkill.content}
                              draft={selectedDraft.content}
                              onDraft={(next) =>
                                patchSkillDraft(selectedSkill.id, { content: next })
                              }
                              noun={`Skill ${selectedSkill.name}`}
                              mode={skillMode}
                              onMode={setSkillMode}
                              busy={busy}
                              fieldError={
                                fieldError?.field === "content" ? fieldError.message : null
                              }
                            />
                          )}
                        </div>
                      </>
                    )}
                  </div>
                </div>
              </div>

              {/* Tools */}
              <div
                role="tabpanel"
                id="agent-panel-tools"
                aria-labelledby="agent-tab-tools"
                hidden={tab !== "tools"}
              >
                <ToolPermissions
                  key={shown.key}
                  roleKey={shown.key}
                  saved={shown.tools}
                  disabled={busy}
                  onScreen={tab === "tools"}
                  onSavingChange={setSavingTools}
                  onDirtyChange={setToolsDraftDirty}
                  onChange={setToolsStatus}
                  onCommands={(commands) => {
                    toolsCommandsRef.current = commands;
                  }}
                  onSaved={(savedKey, nextTools) => {
                    // An answer that lands after another role was opened belongs
                    // to the role it was saved for: drop it instead of painting
                    // its grants on the role now open.
                    if (savedKey !== roleKey || shown === null) return;
                    // The dialog's own ToolPermissions draft (inside the modal)
                    // is the one open; a refresh that throws must not surface
                    // as an unhandled rejection.
                    void afterSave({ ...shown, tools: nextTools }, "tools").catch(() => undefined);
                    // No dialog-level notice here: the Tools footer already says
                    // "1 tool saved." (ToolPermissions' own `notice`), and two
                    // lines for one save read as two things happening.
                  }}
                />
              </div>

              {/* Model & details */}
              <div
                role="tabpanel"
                id="agent-panel-model"
                aria-labelledby="agent-tab-model"
                hidden={tab !== "model"}
              >
                <form id="agent-model-form" onSubmit={onSaveModel} class="space-y-3">
                  <label class={FIELD_LABEL_CLS}>
                    Name
                    <input
                      type="text"
                      required
                      value={role.name}
                      disabled={busy}
                      aria-invalid={fieldError?.field === "name" ? true : undefined}
                      onInput={(e) => patchRole({ name: e.currentTarget.value })}
                      class={FIELD_CLS}
                    />
                  </label>
                  <label class={FIELD_LABEL_CLS}>
                    Description
                    <textarea
                      rows={3}
                      value={role.description}
                      disabled={busy}
                      aria-describedby="agent-description-hint"
                      onInput={(e) => patchRole({ description: e.currentTarget.value })}
                      class={FIELD_CLS}
                    />
                    <span id="agent-description-hint" class="mt-1 block text-xs text-neutral-400">
                      Shown on the map
                    </span>
                  </label>
                  <section class="border-t border-neutral-800 pt-3">
                    <h3 class="text-sm font-medium text-neutral-50">Model</h3>
                    <div class="mt-2">
                      <LlmFields
                        draft={role.llmDraft}
                        onDraft={(next) => patchRole({ llmDraft: next })}
                        saved={role.llmSaved}
                        providers={aiProviders}
                        defaults={aiDefaults}
                        routesError={aiRoutesError}
                        onRetry={() => void loadAiRoutes()}
                        fieldError={fieldError}
                      />
                    </div>
                  </section>
                  <section class="border-t border-neutral-800 pt-3" aria-label="Model in use">
                    <h3 class="text-sm font-medium text-neutral-50">In use</h3>
                    <p class="mt-1 text-xs text-neutral-300">
                      {routeSummary(shown, role.llmDraft, role.llmSaved)}
                    </p>
                    <p class="mt-0.5 text-[11px] text-neutral-400">
                      {routeSummaryDetail(shown)}
                    </p>
                  </section>
                  <p class="text-xs text-neutral-400">
                    Updated {formatTimestamp(shown.updated_at)}
                  </p>
                </form>
              </div>

              {/* Versions */}
              <div
                role="tabpanel"
                id="agent-panel-versions"
                aria-labelledby="agent-tab-versions"
                hidden={tab !== "versions"}
              >
                <RoleVersions
                  roleKey={shown.key}
                  currentVersion={shown.version}
                  versions={versions}
                  detail={shown}
                  unsaved={{
                    roleForm: dirty.model || dirty.instructions,
                    skills: skillsDirty,
                    tools: toolsDirty,
                  }}
                  scope={scope}
                  onRestored={onRestoredAnswer}
                  onBusyChange={setVersionsBusy}
                />
              </div>
            </>
          )}
        </div>

        {/* Footer: pinned, with the actions of the active tab. */}
        <div class="flex flex-none flex-wrap items-center gap-2 border-t border-neutral-800 bg-neutral-900 px-5 py-3">
          {footerActions ?? (
            <p class="mr-auto text-xs text-neutral-400">
              {loadError !== null ? "Could not load this role." : "Loading role…"}
            </p>
          )}

          {/* The success notice of this tab: a line in the pinned footer, the
              way the Tools tab already shows "1 tool saved.". It never pushes
              the tab body down and it is not in `.mr-auto`, so the buttons
              stay on the right. */}
          {footerNotice !== null && (
            <span role="status" class="mr-1 max-w-[360px] text-xs break-words text-neutral-300">
              {footerNotice}
            </span>
          )}

          {/* Discard confirmation: a nested native dialog in its own modal
              layer. It lives inside this footer so its node is never re-created
              by a tab change while it is open. */}
          <dialog
            ref={confirmRef}
            aria-labelledby="agent-discard-title"
            aria-describedby="agent-discard-body"
            class={CONFIRM_CLS}
            onClick={(e) => {
              if (e.target === e.currentTarget) setConfirmDiscard(false);
            }}
          >
            <div class="p-5">
              <h3 id="agent-discard-title" class="text-base font-semibold text-neutral-50">
                Discard changes?
              </h3>
              <p id="agent-discard-body" class="mt-1 text-sm text-neutral-400">
                This role has unsaved edits. Closing now loses them.
              </p>
              <div class="mt-4 flex justify-end gap-2">
                <button
                  ref={keepEditingRef}
                  type="button"
                  onClick={() => setConfirmDiscard(false)}
                  class={BTN_SECONDARY_CLS}
                >
                  Keep editing
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setConfirmDiscard(false);
                    onClose();
                  }}
                  class="rounded-md border border-danger-600 bg-danger-900/30 px-3 py-1.5 text-xs font-medium text-danger-200 hover:bg-danger-900/50"
                >
                  Discard changes
                </button>
              </div>
            </div>
          </dialog>
        </div>
      </div>
    </dialog>
  );
}

export type { SavedPart };

