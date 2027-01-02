/**
 * The pure part of the role dialog (`AgentDialog.tsx`): which edits are
 * unsaved, what a save sends, and how a fresh server answer is laid over the
 * drafts that were not sent. No DOM, no API, no Preact — the dialog owns the
 * state and calls these.
 *
 * "Saved" always means what the server last answered: a draft is dirty when it
 * differs from it. Saving one part of the dialog must never drop the draft of
 * another part: `mergeRoleDetail`, `mergeSkillDetail` and `mergeToolsDetail`
 * keep the drafts that the request did not carry, and return the saved
 * baseline moved to what the server just confirmed for the part that WAS sent.
 */

import type {
  AgentDetail,
  AgentSkill,
  AgentToolMode,
} from "../../api/agents/types.ts";
import type { LlmDraft } from "./llmFieldsModel.ts";
import {
  EMPTY_LLM,
  draftFromLlm,
  draftTouched,
  decideUpdate,
  type SaveBlock,
} from "./llmFieldsModel.ts";

/** The dialog's five tabs, in paint order. */
export const DIALOG_TABS = ["instructions", "skills", "tools", "model", "versions"] as const;

export type DialogTab = (typeof DIALOG_TABS)[number];

/**
 * Roles whose prompt the app extends with fixed rules of its own. The dialog
 * shows a note on those keys so nobody goes looking for those rules here.
 */
export const FIXED_RULE_KEYS: readonly string[] = ["orchestrator", "reviewer"];

export const FIXED_RULE_NOTE = "The app also adds fixed rules that are not edited here.";

export function hasFixedRules(key: string): boolean {
  return FIXED_RULE_KEYS.includes(key);
}

/** Next tab for a horizontal (ArrowRight/Left) or vertical (Down/Up) roving move; wraps. */
export function nextTab(current: DialogTab, delta: number): DialogTab {
  const index = DIALOG_TABS.indexOf(current);
  const count = DIALOG_TABS.length;
  const at = ((index < 0 ? 0 : index) + delta + count) % count;
  return DIALOG_TABS[at]!;
}

/** First (`Home`) or last (`End`) tab. */
export function edgeTab(which: "first" | "last"): DialogTab {
  return which === "first" ? DIALOG_TABS[0] : DIALOG_TABS[DIALOG_TABS.length - 1]!;
}

// ── Drafts ───────────────────────────────────────────────────────────────────

/**
 * The tool-permission draft the dialog edits. `tools` is the whole map being
 * edited; `saved` is what the server last confirmed. Keeping the two apart is
 * what lets `ToolPermissions` keep its own internal draft while the dialog
 * knows whether the tab has unsaved edits.
 */
export interface ToolsDraft {
  tools: Record<string, AgentToolMode>;
  saved: Record<string, AgentToolMode>;
}

export const EMPTY_TOOLS: ToolsDraft = { tools: {}, saved: {} };

function sameMap(
  left: Record<string, AgentToolMode>,
  right: Record<string, AgentToolMode>,
): boolean {
  const leftKeys = Object.keys(left);
  const rightKeys = Object.keys(right);
  if (leftKeys.length !== rightKeys.length) return false;
  return leftKeys.every((key) => right[key] === left[key]);
}

/** The tool drafts that differ from what the server holds. */
export function toolsDirty(draft: ToolsDraft): boolean {
  return !sameMap(draft.tools, draft.saved);
}

/** One skill as the dialog edits it (position/name/content); the id is the key. */
export type SkillDraft = Omit<AgentSkill, "agent_key">;

export function skillDraftOf(skill: AgentSkill): SkillDraft {
  return {
    id: skill.id,
    name: skill.name,
    content: skill.content,
    enabled: skill.enabled,
    position: skill.position,
  };
}

/** A skill draft differs from the saved skill (so a restore would drop it). */
export function skillDraftChanged(saved: AgentSkill, draft: SkillDraft): boolean {
  return (
    draft.name !== saved.name ||
    draft.content !== saved.content ||
    draft.enabled !== saved.enabled ||
    draft.position !== saved.position
  );
}

// ── What is unsaved ──────────────────────────────────────────────────────────

/** The fields the "Instructions" tab can send. */
export const INSTRUCTION_FIELDS = ["system_prompt"] as const;
/** The fields the "Model & details" tab can send. */
export const MODEL_FIELDS = ["name", "description", "llm"] as const;

export interface DialogDirty {
  /** The prompt of the Instructions tab differs from the saved one. */
  instructions: boolean;
  /** Some skill draft differs from its saved skill. */
  skills: boolean;
  /** The tool-permission draft differs from what the server holds. */
  tools: boolean;
  /** Name, description or the model differ from the saved role. */
  model: boolean;
  /** Anything at all: what closing with unsaved edits must ask about. */
  any: boolean;
}

/**
 * Which tabs carry unsaved edits. `enabled` lives in the header, not in a tab,
 * so it is in `any` but not in `model`: a toggle gives the header its own
 * marker instead of lighting a tab nobody edited.
 */
export function dialogDirty(input: {
  detail: AgentDetail | null;
  systemPrompt: string;
  name: string;
  description: string;
  enabled: boolean;
  llmDraft: LlmDraft;
  llmSaved: LlmDraft;
  skillDrafts: Record<number, SkillDraft>;
  tools: ToolsDraft;
}): DialogDirty {
  const { detail } = input;
  if (detail === null) {
    return { instructions: false, skills: false, tools: false, model: false, any: false };
  }
  const instructions = input.systemPrompt !== detail.system_prompt;
  const model =
    input.name !== detail.name ||
    input.description !== detail.description ||
    draftTouched(input.llmDraft, input.llmSaved);
  const skills = detail.skills.some((skill) => {
    const draft = input.skillDrafts[skill.id];
    return draft !== undefined && skillDraftChanged(skill, draft);
  });
  const tools = toolsDirty(input.tools);
  const enabled = input.enabled !== detail.enabled;
  return {
    instructions,
    skills,
    tools,
    model,
    any: instructions || skills || tools || model || enabled,
  };
}

/** Which tabs get the unsaved-changes dot (the header toggle, not a tab). */
export function dirtyTabs(dirty: DialogDirty): DialogTab[] {
  const tabs: DialogTab[] = [];
  if (dirty.instructions) tabs.push("instructions");
  if (dirty.skills) tabs.push("skills");
  if (dirty.tools) tabs.push("tools");
  if (dirty.model) tabs.push("model");
  return tabs;
}

// ── What a save sends ────────────────────────────────────────────────────────

/** The body of `PUT /agents/{key}` for one part of the dialog. */
export interface RoleSavePlan {
  /** The fields to send; empty when nothing of this part changed. */
  body: Record<string, unknown>;
  /** The refusal of the model rules (`decideUpdate`), when there is one. */
  block: SaveBlock | null;
}

/**
 * The body for the Instructions tab: only `system_prompt`, only when it
 * changed. Nothing about the model travels, so a `legacy_pin` survives.
 */
export function instructionSave(detail: AgentDetail, draft: string): string[] | null {
  if (draft === detail.system_prompt) return null;
  return [...INSTRUCTION_FIELDS];
}

/**
 * The body for the "Model & details" tab: name, description and — only when
 * the draft moved — the model. Untouched model → the PUT omits `llm`, which is
 * how the server keeps a `legacy_pin` intact.
 */
export function modelSave(
  detail: AgentDetail,
  fields: {
    name: string;
    description: string;
    llmDraft: LlmDraft;
    llmSaved: LlmDraft;
    enabled: boolean;
  },
): RoleSavePlan {
  const body: Record<string, unknown> = {};
  const name = fields.name.trim();
  if (name !== detail.name) body.name = name;
  if (fields.description !== detail.description) body.description = fields.description;
  if (fields.enabled !== detail.enabled) body.enabled = fields.enabled;
  const decision = decideUpdate(fields.llmDraft, fields.llmSaved);
  if (decision.block !== undefined) {
    return { body, block: decision.block };
  }
  if (decision.llm !== undefined) body.llm = decision.llm;
  return { body, block: null };
}

/** What the header's Enabled switch sends, on its own. */
export function enabledSave(detail: AgentDetail, enabled: boolean): { enabled: boolean } | null {
  return enabled === detail.enabled ? null : { enabled };
}

/** Whether a role save body has anything to send at all. */
export function roleBodyEmpty(body: Record<string, unknown>): boolean {
  return Object.keys(body).length === 0;
}

/** The body for one skill: the whole draft, trimmed name included. */
export function skillSave(draft: SkillDraft): {
  name: string;
  content: string;
  enabled: boolean;
  position: number;
} {
  return {
    name: draft.name.trim(),
    content: draft.content,
    enabled: draft.enabled,
    position: draft.position,
  };
}

// ── Merging a fresh answer without losing the other drafts ───────────────────

export interface RoleDraftState {
  name: string;
  description: string;
  systemPrompt: string;
  enabled: boolean;
  llmDraft: LlmDraft;
  llmSaved: LlmDraft;
}

/**
 * Lay a fresh role detail over the drafts. The part that was just saved comes
 * from the server; every other part keeps the user's draft untouched.
 *
 * `saved` names the part the server was asked for: `instructions` refreshes
 * only `systemPrompt`; `model` refreshes name, description and the model
 * (both the draft and its baseline, so an untouched model stays untouched);
 * `enabled` refreshes the switch. Anything else (a restore, a reload) refreshes
 * everything.
 */
export function mergeRoleDetail(
  previous: RoleDraftState,
  fresh: AgentDetail,
  saved: "instructions" | "model" | "enabled" | "all",
): RoleDraftState {
  const all = saved === "all";
  const next: RoleDraftState = { ...previous };
  if (all || saved === "instructions") next.systemPrompt = fresh.system_prompt;
  if (all || saved === "model") {
    next.name = fresh.name;
    next.description = fresh.description;
    const llm = draftFromLlm(fresh.llm ?? null, fresh.legacy_pin ?? null);
    next.llmSaved = llm;
    next.llmDraft = llm;
  }
  if (all || saved === "enabled") next.enabled = fresh.enabled;
  return next;
}

/**
 * Lay a fresh detail's skills over the drafts. The skill that was saved takes
 * the server's values; every other draft stays (`resetAll` drops them all: a
 * restore). A skill that no longer exists is dropped; a skill the server added
 * starts at its saved values.
 */
export function mergeSkillDetail(
  drafts: Record<number, SkillDraft>,
  freshSkills: AgentSkill[],
  savedId: number | null,
  options: { resetAll?: boolean } = {},
): Record<number, SkillDraft> {
  const next: Record<number, SkillDraft> = {};
  for (const skill of freshSkills) {
    const previous = drafts[skill.id];
    const keepDraft =
      options.resetAll !== true && previous !== undefined && skill.id !== savedId;
    next[skill.id] = keepDraft ? previous : skillDraftOf(skill);
  }
  return next;
}

/**
 * Lay a fresh tool map over the draft: only the role it was saved for keeps
 * the answer, and only when nothing else was touched in between. A dirty
 * draft stays dirty against its own baseline.
 */
export function mergeToolsDetail(
  previous: ToolsDraft,
  savedKey: string,
  selfKey: string,
  fresh: Record<string, AgentToolMode>,
): ToolsDraft {
  if (savedKey !== selfKey) return previous;
  return { tools: fresh, saved: fresh };
}

/** The skill a dialog should show after its list changed: the same id, else the first. */
export function selectedSkillAfter(input: {
  skills: AgentSkill[];
  currentId: number | null;
}): number | null {
  const { skills, currentId } = input;
  if (skills.length === 0) return null;
  if (currentId !== null && skills.some((skill) => skill.id === currentId)) return currentId;
  return skills[0]!.id;
}

/** The empty dialog state: nothing loaded, no drafts. */
export const EMPTY_DIALOG_STATE: DialogState = {
  detail: null,
  role: {
    name: "",
    description: "",
    systemPrompt: "",
    enabled: true,
    llmDraft: EMPTY_LLM,
    llmSaved: EMPTY_LLM,
  },
  skills: {},
  tools: EMPTY_TOOLS,
  selectedSkillId: null,
};

/**
 * The "Add a skill" form as a draft: it is unsaved work too, so it lights the
 * Skills tab and closing has to ask about it. Whitespace alone is not typing.
 */
export function newSkillFormDirty(form: { name: string; content: string }): boolean {
  return form.name.trim() !== "" || form.content.trim() !== "";
}

/** Clamp the "Add a skill" position to a whole number the server accepts. */
export function skillPosition(raw: string): number {
  const value = Number(raw);
  if (!Number.isFinite(value)) return 0;
  return Math.trunc(value);
}

// ── The state after a save ───────────────────────────────────────────────────

/**
 * Which part of the role a save was for. `all` is a restore (or the first load):
 * every draft back to the server's values.
 */
export type SavedPart =
  | "instructions"
  | "model"
  | "enabled"
  | "skill-saved"
  | "skill-added"
  | "skill-deleted"
  | "tools"
  | "all";

/** The whole dialog state: the detail shown and the drafts of every tab. */
export interface DialogState {
  detail: AgentDetail | null;
  role: RoleDraftState;
  skills: Record<number, SkillDraft>;
  tools: ToolsDraft;
  selectedSkillId: number | null;
}

const SKILL_PARTS: readonly SavedPart[] = ["skill-saved", "skill-added", "skill-deleted"];

/**
 * The dialog state after the server answered a save.
 *
 * `detail` becomes the fresh answer, so the read view, the version and the
 * skill list are the server's and not a guess. Only the part that was saved
 * gets its drafts reset to it; every other draft stays exactly as the person
 * left it. `skillId` names the skill the save was for (ignored by other parts).
 */
export function applySave(
  state: DialogState,
  fresh: AgentDetail,
  part: SavedPart,
  skillId: number | null = null,
): DialogState {
  const all = part === "all";
  const skillTouched = SKILL_PARTS.includes(part);

  // A skill or tools save says nothing about name/description/prompt/switch:
  // those drafts (and their baselines) stay as they are.
  const rolePart: "instructions" | "model" | "enabled" | "all" | null =
    part === "instructions" || part === "model" || part === "enabled" || all ? part : null;
  const role = rolePart === null ? state.role : mergeRoleDetail(state.role, fresh, rolePart);

  // A restore (`all`) takes every skill back to the server too; a skill save
  // refreshes only its own skill and leaves the other skill drafts alone.
  const skills =
    all || skillTouched
      ? mergeSkillDetail(state.skills, fresh.skills, part === "skill-saved" ? skillId : null, {
          resetAll: all,
        })
      : state.skills;

  const tools: ToolsDraft =
    all || part === "tools" ? { tools: fresh.tools, saved: fresh.tools } : state.tools;

  // A restore picks the first skill again; a skill save keeps the selection
  // if it still exists (the dialog then moves it to the skill just created).
  const selectedSkillId = all
    ? selectedSkillAfter({ skills: fresh.skills, currentId: null })
    : skillTouched
      ? selectedSkillAfter({ skills: fresh.skills, currentId: state.selectedSkillId })
      : state.selectedSkillId;

  return { detail: fresh, role, skills, tools, selectedSkillId };
}

/** First load of a role, or a restore: every draft back to the server's values. */
export function loadDetail(state: DialogState, fresh: AgentDetail): DialogState {
  return applySave(state, fresh, "all");
}

// ── A skill write that landed but whose re-read did not ──────────────────────

/** The three skill writes whose answer the dialog cannot build on its own. */
export type SkillWrite = "save" | "add" | "delete";

export interface SkillWriteTexts {
  /** What the write did, in the past tense: "Skill … saved." */
  done: string;
  /** What the write was called when it FAILED: "Failed to save the skill." */
  failed: string;
}

/**
 * Outcome of a skill write: `written` is false when the request itself failed
 * (nothing was saved); `detail` is whether the re-read that follows to get
 * the whole role answered.
 */
export type SkillWriteOutcome =
  | { written: false }
  | { written: true; detail: "fresh"; fresh: AgentDetail }
  | { written: true; detail: "stale" };

/**
 * The message of a skill write, said for what really happened.
 *
 * A write that FAILED says "Failed to …". A write that SUCCEEDED but whose
 * re-read failed must NOT say it failed — the skill is saved on the server —
 * so it says it was saved and that the role could not be reloaded, with the
 * one way to reload ("Retry" reads the role again; the write is not
 * repeated, so a retry never adds the same skill twice).
 */
export function skillWriteMessage(
  write: SkillWrite,
  outcome: SkillWriteOutcome,
  texts: SkillWriteTexts,
): string {
  if (!outcome.written) return texts.failed;
  if (outcome.detail === "fresh") return texts.done;
  const verb: Record<SkillWrite, string> = {
    save: "saved",
    add: "added",
    delete: "deleted",
  };
  return `The skill was ${verb[write]}, but the role could not be reloaded. Use Retry to read the role again.`;
}

/**
 * Whether a write that landed with a stale re-read leaves the Skills tab
 * marked as needing a reload: the drafts no longer match the server.
 */
export function skillReloadNeeded(outcome: SkillWriteOutcome): boolean {
  return outcome.written && outcome.detail === "stale";
}

// ── Notices ─────────────────────────────────────────────────────────────────

/**
 * How long a success notice stays on screen before it clears itself. The
 * same 4 s the Tools footer has always used (`ToolPermissions.NOTICE_MS`):
 * long enough to read, short enough not to linger over the next tab.
 */
export const NOTICE_MS = 4000;

/**
 * The notice a tab change keeps. A success notice belongs to the tab that
 * raised it (the footer's "Role saved (version 12)."), so moving to another
 * tab drops it; staying on the same tab keeps it. An error is not a notice:
 * it stays until the save or read that raised it is resolved.
 */
export function noticeAfterTabChange(
  notice: { tab: DialogTab; message: string } | null,
  next: DialogTab,
): { tab: DialogTab; message: string } | null {
  return notice !== null && notice.tab === next ? notice : null;
}

/** A success notice, tagged with the tab that raised it. */
export interface ScopedNotice {
  tab: DialogTab;
  message: string;
}

/** A fresh notice raised on `tab`. */
export function raiseNotice(tab: DialogTab, message: string): ScopedNotice {
  return { tab, message };
}

/** The notice to paint on `tab`: the one raised there, else nothing. */
export function noticeForTab(notice: ScopedNotice | null, tab: DialogTab): string | null {
  return notice !== null && notice.tab === tab ? notice.message : null;
}
