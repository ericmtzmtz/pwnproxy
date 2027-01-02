/**
 * Tests for the pure part of the role dialog (`agentDialogModel.ts`): which
 * tabs carry unsaved edits, what each save sends, and how a fresh server
 * answer is laid over the drafts that were NOT sent.
 *
 * Expected values come from the dialog contract, never from running the code:
 * only the changed fields travel; a save of one part never drops the draft of
 * another; an untouched model stays out of the PUT (that is what keeps a
 * `legacy_pin` alive); a save for another role is dropped.
 *
 * Invented roles and prompts only — nothing from the user's config, sessions
 * or purchases.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  DIALOG_TABS,
  EMPTY_DIALOG_STATE,
  EMPTY_TOOLS,
  FIXED_RULE_KEYS,
  FIXED_RULE_NOTE,
  NOTICE_MS,
  applySave,
  dirtyTabs,
  dialogDirty,
  edgeTab,
  enabledSave,
  hasFixedRules,
  instructionSave,
  loadDetail,
  mergeRoleDetail,
  mergeSkillDetail,
  mergeToolsDetail,
  modelSave,
  newSkillFormDirty,
  nextTab,
  noticeAfterTabChange,
  noticeForTab,
  raiseNotice,
  selectedSkillAfter,
  skillDraftOf,
  skillSave,
  skillPosition,
  skillReloadNeeded,
  skillWriteMessage,
  type DialogState,
  type RoleDraftState,
  type SkillDraft,
  type ToolsDraft,
} from "../src/components/pwnagent/agentDialogModel.ts";
import type { AgentDetail, AgentSkill } from "../src/api/agents/types.ts";
import type { LlmDraft } from "../src/components/pwnagent/llmFieldsModel.ts";

const LLM_A: LlmDraft = {
  provider: "acme",
  model: "acme-1",
  effort: "medium",
  thinking: "off",
  pinKept: null,
};
const LLM_B: LlmDraft = {
  provider: "acme",
  model: "acme-2",
  effort: "high",
  thinking: "on",
  pinKept: null,
};
const LLM_EMPTY: LlmDraft = {
  provider: null,
  model: null,
  effort: null,
  thinking: null,
  pinKept: null,
};
/** The draft of a role with an untranslatable pin: nothing chosen yet. */
const LLM_KEPT_PIN: LlmDraft = {
  provider: null,
  model: null,
  effort: null,
  thinking: null,
  pinKept: "old/pin#high",
};

const SKILL_1: AgentSkill = {
  id: 1,
  agent_key: "api-audit",
  name: "recon-notes",
  content: "Read the map first.",
  enabled: true,
  position: 0,
};
const SKILL_2: AgentSkill = {
  id: 2,
  agent_key: "api-audit",
  name: "report-format",
  content: "One claim per line.",
  enabled: false,
  position: 2,
};

function detail(overrides: Partial<AgentDetail> = {}): AgentDetail {
  return {
    key: "api-audit",
    name: "API Audit",
    description: "Audits an API surface.",
    system_prompt: "You audit APIs.",
    model: null,
    enabled: true,
    version: 6,
    updated_at: "2026-01-01T00:00:00Z",
    skills: [SKILL_1, SKILL_2],
    tools: { get_flow: "allow", trigger_scan: "ask" },
    llm: null,
    legacy_pin: null,
    ...overrides,
  };
}

function drafts(overrides: Partial<RoleDraftState> = {}): RoleDraftState {
  return {
    name: "API Audit",
    description: "Audits an API surface.",
    systemPrompt: "You audit APIs.",
    enabled: true,
    llmDraft: LLM_EMPTY,
    llmSaved: LLM_EMPTY,
    ...overrides,
  };
}

function skillsOf(list: AgentSkill[]): Record<number, SkillDraft> {
  return Object.fromEntries(list.map((skill) => [skill.id, skillDraftOf(skill)]));
}

// ── Tabs ────────────────────────────────────────────────────────────────────

test("the five tabs, in paint order, with arrows wrapping and Home/End at the ends", () => {
  assert.deepEqual([...DIALOG_TABS], ["instructions", "skills", "tools", "model", "versions"]);
  assert.equal(nextTab("instructions", 1), "skills");
  assert.equal(nextTab("versions", 1), "instructions");
  assert.equal(nextTab("instructions", -1), "versions");
  assert.equal(nextTab("model", -1), "tools");
  assert.equal(edgeTab("first"), "instructions");
  assert.equal(edgeTab("last"), "versions");
});

test("the fixed-rules note belongs to orchestrator and reviewer only", () => {
  assert.deepEqual([...FIXED_RULE_KEYS], ["orchestrator", "reviewer"]);
  assert.equal(
    FIXED_RULE_NOTE,
    "The app also adds fixed rules that are not edited here.",
  );
  assert.equal(hasFixedRules("orchestrator"), true);
  assert.equal(hasFixedRules("reviewer"), true);
  for (const key of ["api-audit", "web-vulns", "hunt-operator", "Orchestrator", ""]) {
    assert.equal(hasFixedRules(key), false, key);
  }
});

// ── Which tabs are dirty ────────────────────────────────────────────────────

test("no draft moved: no tab is dirty and closing would not have to ask", () => {
  const base = detail();
  const dirty = dialogDirty({
    detail: base,
    systemPrompt: base.system_prompt,
    name: base.name,
    description: base.description,
    enabled: base.enabled,
    llmDraft: LLM_EMPTY,
    llmSaved: LLM_EMPTY,
    skillDrafts: skillsOf(base.skills),
    tools: { tools: base.tools, saved: base.tools },
  });
  assert.deepEqual(dirty, {
    instructions: false,
    skills: false,
    tools: false,
    model: false,
    any: false,
  });
  assert.deepEqual(dirtyTabs(dirty), []);
});

test("one edit lights only its own tab, and any edit makes closing ask", () => {
  const base = detail();
  const dirty = dialogDirty({
    detail: base,
    systemPrompt: base.system_prompt,
    name: base.name,
    description: base.description,
    enabled: base.enabled,
    llmDraft: LLM_EMPTY,
    llmSaved: LLM_EMPTY,
    skillDrafts: { ...skillsOf(base.skills), 2: { ...skillDraftOf(SKILL_2), content: "changed" } },
    tools: { tools: base.tools, saved: base.tools },
  });
  assert.deepEqual(dirty, {
    instructions: false,
    skills: true,
    tools: false,
    model: false,
    any: true,
  });
  assert.deepEqual(dirtyTabs(dirty), ["skills"]);

  const prompt = dialogDirty({
    detail: base,
    systemPrompt: "You audit APIs. Be brief.",
    name: base.name,
    description: base.description,
    enabled: base.enabled,
    llmDraft: LLM_EMPTY,
    llmSaved: LLM_EMPTY,
    skillDrafts: skillsOf(base.skills),
    tools: { tools: base.tools, saved: base.tools },
  });
  assert.deepEqual(dirtyTabs(prompt), ["instructions"]);
  assert.equal(prompt.any, true);
});

test("an edited model lights Model & details; only the Enabled switch lights no tab", () => {
  const base = detail();
  const modelDirty = dialogDirty({
    detail: base,
    systemPrompt: base.system_prompt,
    name: base.name,
    description: "Shown on the map: audits APIs.",
    enabled: base.enabled,
    llmDraft: LLM_A,
    llmSaved: LLM_A,
    skillDrafts: skillsOf(base.skills),
    tools: { tools: base.tools, saved: base.tools },
  });
  assert.deepEqual(dirtyTabs(modelDirty), ["model"]);

  const toggleOnly = dialogDirty({
    detail: base,
    systemPrompt: base.system_prompt,
    name: base.name,
    description: base.description,
    enabled: false,
    llmDraft: LLM_EMPTY,
    llmSaved: LLM_EMPTY,
    skillDrafts: skillsOf(base.skills),
    tools: { tools: base.tools, saved: base.tools },
  });
  // The switch is in the header, not in a tab: no dot, but closing still asks.
  assert.deepEqual(dirtyTabs(toggleOnly), []);
  assert.equal(toggleOnly.any, true);
});

test("a tool draft lights Tools; the tools helper sees the same difference", () => {
  const base = detail();
  const tools: ToolsDraft = {
    tools: { get_flow: "allow", trigger_scan: "deny" },
    saved: base.tools,
  };
  const dirty = dialogDirty({
    detail: base,
    systemPrompt: base.system_prompt,
    name: base.name,
    description: base.description,
    enabled: base.enabled,
    llmDraft: LLM_EMPTY,
    llmSaved: LLM_EMPTY,
    skillDrafts: skillsOf(base.skills),
    tools,
  });
  assert.deepEqual(dirtyTabs(dirty), ["tools"]);
  assert.equal(EMPTY_TOOLS.saved && Object.keys(EMPTY_TOOLS.tools).length, 0);
});

test("with no detail yet, nothing is dirty", () => {
  assert.deepEqual(
    dialogDirty({
      detail: null,
      systemPrompt: "x",
      name: "y",
      description: "z",
      enabled: false,
      llmDraft: LLM_A,
      llmSaved: LLM_EMPTY,
      skillDrafts: { 1: { ...skillDraftOf(SKILL_1), content: "changed" } },
      tools: { tools: { a: "deny" }, saved: {} },
    }),
    { instructions: false, skills: false, tools: false, model: false, any: false },
  );
});

// ── What each save sends ────────────────────────────────────────────────────

test("saving the instructions sends only system_prompt, and nothing when it did not move", () => {
  const base = detail();
  assert.equal(instructionSave(base, base.system_prompt), null);
  assert.deepEqual(instructionSave(base, "You audit APIs, briefly."), ["system_prompt"]);
});

test("saving Model & details: only the changed fields, never `llm` when untouched", () => {
  const base = detail();
  // Description edited, model untouched → no `llm` key at all: the pin survives.
  const descriptionOnly = modelSave(detail({ legacy_pin: "old/pin#high" }), {
    name: base.name,
    description: "Audits an API surface, briefly.",
    llmDraft: LLM_EMPTY,
    llmSaved: LLM_EMPTY,
    enabled: base.enabled,
  });
  assert.deepEqual(descriptionOnly, {
    body: { description: "Audits an API surface, briefly." },
    block: null,
  });
  assert.equal("llm" in descriptionOnly.body, false);
  assert.equal("name" in descriptionOnly.body, false);
  assert.equal("enabled" in descriptionOnly.body, false);

  // A role whose pin could not be translated: the pin draft IS untouched, so
  // editing the description sends the description and nothing about the model.
  const keptPin = modelSave(detail({ legacy_pin: "old/pin#high" }), {
    name: base.name,
    description: "Audits an API surface, briefly.",
    llmDraft: LLM_KEPT_PIN,
    llmSaved: LLM_KEPT_PIN,
    enabled: base.enabled,
  });
  assert.deepEqual(keptPin, {
    body: { description: "Audits an API surface, briefly." },
    block: null,
  });

  // Nothing edited → an empty body; the caller has nothing to PUT.
  assert.deepEqual(
    modelSave(base, {
      name: "  API Audit  ",
      description: base.description,
      llmDraft: LLM_EMPTY,
      llmSaved: LLM_EMPTY,
      enabled: base.enabled,
    }),
    { body: {}, block: null },
  );

  // Model moved → the four llm fields travel (never `pinKept`, which is the
  // draft's own bookkeeping), alongside the name.
  const withModel = modelSave(base, {
    name: "API Auditor",
    description: base.description,
    llmDraft: LLM_B,
    llmSaved: LLM_A,
    enabled: true,
  });
  assert.deepEqual(withModel, {
    body: {
      name: "API Auditor",
      llm: { provider: "acme", model: "acme-2", effort: "high", thinking: "on" },
    },
    block: null,
  });
});

test("a half-chosen model is refused with its field and no `llm` travels", () => {
  const half: LlmDraft = {
    provider: "acme",
    model: null,
    effort: null,
    thinking: null,
    pinKept: null,
  };
  const plan = modelSave(detail(), {
    name: "API Audit",
    description: "Audits an API surface.",
    llmDraft: half,
    llmSaved: LLM_EMPTY,
    enabled: true,
  });
  assert.deepEqual(plan.body, {});
  assert.equal(plan.block?.reason, "incomplete_model");
  assert.equal(plan.block?.field, "model");

  // A kept pin with a half-chosen model: the pin rule speaks first and the
  // name that WAS edited still travels (nothing about the model does).
  const keptPlan = modelSave(detail({ legacy_pin: "old/pin#high" }), {
    name: "API Auditor",
    description: "Audits an API surface.",
    llmDraft: { ...half, pinKept: "old/pin#high" },
    llmSaved: LLM_KEPT_PIN,
    enabled: true,
  });
  assert.deepEqual(keptPlan.body, { name: "API Auditor" });
  assert.equal(keptPlan.block?.reason, "legacy_pin");
  assert.equal(keptPlan.block?.field, "provider");
});

test("the Enabled switch sends only enabled, and nothing when it did not move", () => {
  const base = detail();
  assert.equal(enabledSave(base, true), null);
  assert.deepEqual(enabledSave(base, false), { enabled: false });
});

test("a skill save sends its four fields, the name trimmed; positions are whole numbers", () => {
  assert.deepEqual(
    skillSave({
      id: 3,
      name: "  recon-notes  ",
      content: "Read the map first.",
      enabled: false,
      position: 4,
    }),
    { name: "recon-notes", content: "Read the map first.", enabled: false, position: 4 },
  );
  assert.deepEqual([skillPosition("3"), skillPosition("2.9"), skillPosition("-1"), skillPosition("x")], [3, 2, -1, 0]);
});

// ── Merging a fresh answer over the other drafts ────────────────────────────

test("saving the instructions keeps the name, description, model and switch drafts", () => {
  const before = drafts({
    name: "Name draft",
    description: "Description draft",
    systemPrompt: "Prompt draft",
    enabled: false,
    llmDraft: LLM_B,
    llmSaved: LLM_A,
  });
  const fresh = detail({ system_prompt: "Prompt draft", version: 7 });
  const after = mergeRoleDetail(before, fresh, "instructions");
  assert.deepEqual(after, {
    name: "Name draft",
    description: "Description draft",
    systemPrompt: "Prompt draft",
    enabled: false,
    llmDraft: LLM_B,
    llmSaved: LLM_A,
  });
});

test("saving the model keeps the prompt and the switch draft, and takes the server's model", () => {
  const before = drafts({
    name: "API Auditor",
    description: "New description.",
    systemPrompt: "Prompt draft, unsaved.",
    enabled: false,
    llmDraft: LLM_B,
    llmSaved: LLM_A,
  });
  const fresh = detail({
    name: "API Auditor",
    description: "New description.",
    system_prompt: "You audit APIs.",
    enabled: true,
    llm: {
      provider: "acme" as never,
      model: "acme-2",
      effort: "high" as never,
      thinking: "on" as never,
    },
    version: 7,
  });
  const after = mergeRoleDetail(before, fresh, "model");
  assert.deepEqual(after, {
    name: "API Auditor",
    description: "New description.",
    systemPrompt: "Prompt draft, unsaved.",
    enabled: false,
    llmDraft: LLM_B,
    llmSaved: LLM_B,
  });
  // `all` (a restore) takes everything back to the server's values.
  assert.deepEqual(mergeRoleDetail(before, fresh, "all"), {
    name: "API Auditor",
    description: "New description.",
    systemPrompt: "You audit APIs.",
    enabled: true,
    llmDraft: LLM_B,
    llmSaved: LLM_B,
  });
});

test("the Enabled save takes only the switch; the rest of a fresh detail is ignored", () => {
  // A full fresh detail answered the switch request; only `enabled` is taken,
  // so an unsaved prompt, name, description and model draft all survive.
  const before = drafts({
    name: "Name draft",
    description: "Description draft",
    systemPrompt: "Prompt draft",
    enabled: true,
    llmDraft: LLM_B,
    llmSaved: LLM_A,
  });
  const fresh = detail({
    name: "Server name",
    description: "Server description",
    system_prompt: "Server prompt",
    enabled: false,
    version: 7,
  });
  assert.deepEqual(mergeRoleDetail(before, fresh, "enabled"), {
    name: "Name draft",
    description: "Description draft",
    systemPrompt: "Prompt draft",
    enabled: false,
    llmDraft: LLM_B,
    llmSaved: LLM_A,
  });
});

test("a skill merge refreshes only the saved skill and drops a skill the server removed", () => {
  const draftsBefore: Record<number, SkillDraft> = {
    1: { id: 1, name: "recon-notes", content: "Read the map first. Changed.", enabled: true, position: 0 },
    2: { id: 2, name: "report-format", content: "One claim per line.", enabled: false, position: 9 },
  };
  const freshSkills: AgentSkill[] = [
    { ...SKILL_1, content: "Read the map first. Changed." },
    { ...SKILL_2, name: "report-format", content: "One claim per line.", enabled: false, position: 2 },
    { id: 3, agent_key: "api-audit", name: "brand-new", content: "New.", enabled: true, position: 5 },
  ];
  const after = mergeSkillDetail(draftsBefore, freshSkills, 1);
  // Skill 1 was saved: server values win. Skill 2 was not: the position-9 draft
  // stays. Skill 3 is new: it starts at its saved values.
  assert.deepEqual(after, {
    1: { id: 1, name: "recon-notes", content: "Read the map first. Changed.", enabled: true, position: 0 },
    2: { id: 2, name: "report-format", content: "One claim per line.", enabled: false, position: 9 },
    3: { id: 3, name: "brand-new", content: "New.", enabled: true, position: 5 },
  });

  // A skill the server no longer has is gone from the drafts too.
  const removed = mergeSkillDetail(draftsBefore, [freshSkills[0]!], 1);
  assert.deepEqual(Object.keys(removed).map(Number), [1]);
});

test("a tools answer lands only on its own role; a save for another role is dropped", () => {
  const fresh = { get_flow: "allow", trigger_scan: "deny" };
  const stale: ToolsDraft = { tools: { get_flow: "allow", trigger_scan: "ask" }, saved: { get_flow: "allow" } };
  // The answer is for web-vulns, the open role is api-audit: keep the draft.
  assert.deepEqual(mergeToolsDetail(stale, "web-vulns", "api-audit", fresh), stale);
  // Same role: the map and its baseline both move to what the server confirmed.
  assert.deepEqual(mergeToolsDetail(stale, "api-audit", "api-audit", fresh), {
    tools: fresh,
    saved: fresh,
  });
});

test("the selected skill stays when it exists, else the first one, else none", () => {
  assert.equal(selectedSkillAfter({ skills: [SKILL_1, SKILL_2], currentId: 2 }), 2);
  assert.equal(selectedSkillAfter({ skills: [SKILL_1, SKILL_2], currentId: 1 }), 1);
  assert.equal(selectedSkillAfter({ skills: [SKILL_1, SKILL_2], currentId: 99 }), 1);
  assert.equal(selectedSkillAfter({ skills: [SKILL_1, SKILL_2], currentId: null }), 1);
  assert.equal(selectedSkillAfter({ skills: [], currentId: 1 }), null);
});

// ── The state after a save (the dialog's transitions) ───────────────────────

/** A dialog state loaded from `base` with dirty drafts on every tab. */
function loadedWithDirtyDrafts(base: AgentDetail): DialogState {
  return {
    detail: base,
    role: {
      name: "Name draft",
      description: "Description draft",
      systemPrompt: "Prompt draft",
      enabled: false,
      llmDraft: LLM_B,
      llmSaved: LLM_A,
    },
    skills: {
      1: { id: 1, name: "recon-notes", content: "Skill content draft.", enabled: true, position: 0 },
      2: { id: 2, name: "report-format", content: "One claim per line.", enabled: false, position: 9 },
    },
    tools: { tools: { get_flow: "allow", trigger_scan: "deny" }, saved: base.tools },
    selectedSkillId: 1,
  };
}

test("saving the instructions: that part is clean, the skill and model drafts are untouched", () => {
  const base = detail();
  const state = loadedWithDirtyDrafts(base);
  const fresh = detail({
    system_prompt: "Prompt draft",
    version: 7,
    // The server's own values for the parts that were NOT sent.
    name: "API Audit",
    description: "Audits an API surface.",
  });

  const next = applySave(state, fresh, "instructions");

  // The detail is the fresh answer: new version, new prompt, same skills/tools.
  assert.equal(next.detail, fresh);
  assert.deepEqual([next.detail!.version, next.detail!.system_prompt], [7, "Prompt draft"]);
  // The prompt is clean: the draft equals the saved prompt, so nothing is dirty.
  const dirty = dialogDirty({
    detail: next.detail,
    systemPrompt: next.role.systemPrompt,
    name: next.role.name,
    description: next.role.description,
    enabled: next.role.enabled,
    llmDraft: next.role.llmDraft,
    llmSaved: next.role.llmSaved,
    skillDrafts: next.skills,
    tools: next.tools,
  });
  assert.deepEqual(dirty, {
    instructions: false,
    skills: true,
    tools: true,
    model: true,
    any: true,
  });
  // The skill draft and the model draft are exactly as they were.
  assert.deepEqual(next.skills[1], {
    id: 1,
    name: "recon-notes",
    content: "Skill content draft.",
    enabled: true,
    position: 0,
  });
  assert.deepEqual(next.role.llmDraft, LLM_B);
  assert.deepEqual(next.role.llmSaved, LLM_A);
  assert.deepEqual([next.role.name, next.role.description, next.role.enabled], [
    "Name draft",
    "Description draft",
    false,
  ]);
});

test("adding a skill: the server's list lands, the other drafts stay, the new skill is selected", () => {
  const base = detail();
  const state = loadedWithDirtyDrafts(base);
  const created = { ...SKILL_1, id: 3, name: "new-skill", content: "New content.", position: 5 };
  const fresh = detail({
    skills: [SKILL_1, SKILL_2, created],
    version: 7,
  });

  const next = applySave(state, fresh, "skill-added");

  // The new skill is in the list and picked; the unsaved draft of skill 1 and 2
  // are still there, unchanged.
  assert.deepEqual(
    next.detail!.skills.map((skill) => skill.id),
    [1, 2, 3],
  );
  assert.equal(next.selectedSkillId, 1); // the one that was selected, still there
  assert.equal(next.skills[1]!.content, "Skill content draft.");
  assert.equal(next.skills[2]!.position, 9);
  assert.deepEqual(next.skills[3], {
    id: 3,
    name: "new-skill",
    content: "New content.",
    enabled: true,
    position: 5,
  });
  // The role drafts (name, prompt, model, switch) were not touched.
  assert.deepEqual([next.role.name, next.role.systemPrompt, next.role.enabled], [
    "Name draft",
    "Prompt draft",
    false,
  ]);
  assert.deepEqual(next.role.llmDraft, LLM_B);
  // The tool draft survives too.
  assert.deepEqual(next.tools.tools, { get_flow: "allow", trigger_scan: "deny" });
});

test("deleting the selected skill: it leaves the list and the selection moves to the first one", () => {
  const base = detail();
  const state = loadedWithDirtyDrafts(base);
  const fresh = detail({ skills: [SKILL_2], version: 7 });

  const next = applySave(state, fresh, "skill-deleted", 1);

  assert.deepEqual(Object.keys(next.skills).map(Number), [2]);
  assert.deepEqual([next.skills[2]!.position], [9]); // its unsaved draft stays
  assert.equal(next.selectedSkillId, 2);
  assert.deepEqual(next.role.llmDraft, LLM_B);
  assert.deepEqual(next.tools.tools, { get_flow: "allow", trigger_scan: "deny" });
});

test("saving tools: only the tools draft moves; the role, skill and selection drafts stay", () => {
  const base = detail();
  const state = loadedWithDirtyDrafts(base);
  const tools = { get_flow: "allow", trigger_scan: "deny" };
  const fresh = detail({ tools, version: 7 });

  const next = applySave(state, fresh, "tools");

  assert.deepEqual(next.tools, { tools, saved: tools });
  assert.equal(dialogDirty({
    detail: next.detail,
    systemPrompt: next.role.systemPrompt,
    name: next.role.name,
    description: next.role.description,
    enabled: next.role.enabled,
    llmDraft: next.role.llmDraft,
    llmSaved: next.role.llmSaved,
    skillDrafts: next.skills,
    tools: next.tools,
  }).tools, false);
  assert.deepEqual(next.role, state.role);
  assert.deepEqual(next.skills, state.skills);
  assert.equal(next.selectedSkillId, 1);
  assert.equal(next.detail!.version, 7);
});

test("loading (or a restore) resets every draft to the server's values", () => {
  const base = detail();
  const state = loadedWithDirtyDrafts(base);
  const fresh = detail({
    name: "API Audit",
    description: "Audits an API surface.",
    system_prompt: "You audit APIs.",
    enabled: true,
    skills: [SKILL_1],
    tools: { get_flow: "allow" },
    version: 7,
  });

  const next = loadDetail(state, fresh);

  assert.deepEqual(next.role, {
    name: "API Audit",
    description: "Audits an API surface.",
    systemPrompt: "You audit APIs.",
    enabled: true,
    llmDraft: LLM_EMPTY,
    llmSaved: LLM_EMPTY,
  });
  assert.deepEqual(next.skills, { 1: skillDraftOf(SKILL_1) });
  assert.deepEqual(next.tools, { tools: { get_flow: "allow" }, saved: { get_flow: "allow" } });
  // A restore picks the first skill again (1 is the only one left).
  assert.equal(next.selectedSkillId, 1);
  assert.equal(next.detail, fresh);
});

test("the empty dialog state has no detail and no drafts", () => {
  assert.deepEqual(EMPTY_DIALOG_STATE, {
    detail: null,
    role: {
      name: "",
      description: "",
      systemPrompt: "",
      enabled: true,
      llmDraft: LLM_EMPTY,
      llmSaved: LLM_EMPTY,
    },
    skills: {},
    tools: { tools: {}, saved: {} },
    selectedSkillId: null,
  });
});

test("the Add-a-skill form counts as unsaved for a name or a content, never for blanks", () => {
  assert.equal(newSkillFormDirty({ name: "", content: "" }), false);
  assert.equal(newSkillFormDirty({ name: "   ", content: "\n" }), false);
  assert.equal(newSkillFormDirty({ name: "recon-notes", content: "" }), true);
  assert.equal(newSkillFormDirty({ name: "", content: "Some text." }), true);
  assert.equal(newSkillFormDirty({ name: "a", content: "b" }), true);
});

// ── A skill write that landed, whose re-read did not ────────────────────────

const SAVE_TEXTS = { done: 'Skill "recon-notes" saved.', failed: "Failed to save the skill." };
const ADD_TEXTS = { done: "Skill added.", failed: "Failed to add the skill." };
const DELETE_TEXTS = { done: 'Skill "report-format" deleted.', failed: "Failed to delete the skill." };

test("a failed skill write keeps the failure wording", () => {
  assert.equal(skillWriteMessage("save", { written: false }, SAVE_TEXTS), "Failed to save the skill.");
  assert.equal(skillWriteMessage("add", { written: false }, ADD_TEXTS), "Failed to add the skill.");
  assert.equal(
    skillWriteMessage("delete", { written: false }, DELETE_TEXTS),
    "Failed to delete the skill.",
  );
});

test("a skill write that landed and was re-read says it is done", () => {
  const fresh = detail();
  assert.equal(
    skillWriteMessage("save", { written: true, detail: "fresh", fresh }, SAVE_TEXTS),
    'Skill "recon-notes" saved.',
  );
  assert.equal(skillWriteMessage("add", { written: true, detail: "fresh", fresh }, ADD_TEXTS), "Skill added.");
  assert.equal(
    skillWriteMessage("delete", { written: true, detail: "fresh", fresh }, DELETE_TEXTS),
    'Skill "report-format" deleted.',
  );
});

test("a skill write that landed but whose re-read failed never says it failed; it says what to do", () => {
  const expected = {
    save: "The skill was saved, but the role could not be reloaded. Use Retry to read the role again.",
    add: "The skill was added, but the role could not be reloaded. Use Retry to read the role again.",
    delete: "The skill was deleted, but the role could not be reloaded. Use Retry to read the role again.",
  };
  for (const write of ["save", "add", "delete"] as const) {
    const message = skillWriteMessage(
      write,
      { written: true, detail: "stale" },
      write === "save" ? SAVE_TEXTS : write === "add" ? ADD_TEXTS : DELETE_TEXTS,
    );
    // Exactly the "reload failed" wording: no "Failed" anywhere in it.
    assert.equal(message, expected[write]);
    assert.equal(message.includes("Failed"), false, write);
    assert.equal(message.includes("Retry"), true, write);
  }
});

test("only a write that landed with a stale re-read needs the reload", () => {
  assert.equal(skillReloadNeeded({ written: false }), false);
  assert.equal(skillReloadNeeded({ written: true, detail: "fresh", fresh: detail() }), false);
  assert.equal(skillReloadNeeded({ written: true, detail: "stale" }), true);
});


// ── Notices ────────────────────────────────────────────────────────────────

test("a success notice clears itself 4 s after it appears", () => {
  assert.equal(NOTICE_MS, 4000);
});

test("a notice stays only on the tab that raised it; another tab drops it", () => {
  const onTools = raiseNotice("tools", "1 tool saved.");
  assert.deepEqual(noticeForTab(onTools, "tools"), "1 tool saved.");
  assert.equal(noticeForTab(onTools, "model"), null);
  assert.equal(noticeForTab(null, "tools"), null);
  // Staying on the same tab keeps it; moving to any other tab clears it.
  assert.deepEqual(noticeAfterTabChange(onTools, "tools"), onTools);
  for (const next of DIALOG_TABS) {
    if (next === "tools") continue;
    assert.equal(noticeAfterTabChange(onTools, next), null, next);
  }
  assert.equal(noticeAfterTabChange(null, "tools"), null);
  // A notice is caught only by a change made AFTER it was raised: a notice
  // raised on instructions is gone on skills, etc.
  const onInstructions = raiseNotice("instructions", "Instructions saved (version 5).");
  assert.deepEqual(noticeForTab(onInstructions, "instructions"), "Instructions saved (version 5).");
  assert.equal(noticeForTab(onInstructions, "skills"), null);
});
