/**
 * Behaviour tests for `llmFieldsModel.ts` (the pure logic behind `LlmFields`)
 * and `modelActions.ts` (the per-provider model list fetches).
 *
 * Expected values come from the contract
 * (`openspec/changes/pwnagent-framework-gaps/contracts/role-models-api.md`) and
 * from the confirmed server notes — never from what the implementation returns.
 * Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  EMPTY_LLM,
  KEPT_PIN_VALUE,
  DEFAULTS_SCREEN_DEFAULT,
  activeIndexForModel,
  capabilityView,
  capabilitySource,
  capabilityValueLabel,
  capabilityControls,
  capabilityList,
  capabilityModelId,
  capabilityProviderId,
  cardRouteLine,
  chooseModel,
  chooseProvider,
  comboHasRows,
  comboRowCount,
  comboRows,
  decideCreate,
  decideUpdate,
  defaultEffortLabel,
  defaultThinkingLabel,
  defaultsScreenFallbackText,
  draftFromLlm,
  draftTouched,
  filterModelOptions,
  inheritedModelValue,
  modelFieldAcceptsTyping,
  modelFieldShowsList,
  modelListNote,
  modelListNotice,
  moveActiveIndex,
  pinKept,
  providerInheritsText,
  providerOptions,
  providerSelectValue,
  providerWarning,
  reconcileModelChange,
  routeIgnoredText,
  routeIsStale,
  routeOriginText,
  routeText,
  saveBlock,
  typedModelEntry,
  type CapabilityLook,
} from "../src/components/pwnagent/llmFieldsModel.ts";
import { createModelActions, type ProviderListState } from "../src/components/pwnagent/modelActions.ts";
import type { AiModelsResponse, AiProvider, AiProviderId, ModelRoute } from "../src/api/ai/types.ts";
import { formatTimestamp } from "../src/utils/formatTimestamp.ts";

const PROVIDERS: AiProvider[] = [
  { id: "openai", label: "OpenAI-compatible", service: "openrouter.ai", configured: true, reason: null },
  { id: "anthropic", label: "Anthropic", service: "api.anthropic.com", configured: false, reason: "No API key configured" },
  { id: "ollama", label: "Ollama", service: "127.0.0.1:11434", configured: false, reason: "Not named in [ai]" },
];

const EFFECTIVE = { provider: "openai" as const, model: "vendor/model-a", effort: "low" as const, thinking: null };

function listOf(overrides: Partial<AiModelsResponse> = {}, provider: AiProviderId = "openai"): AiModelsResponse {
  return {
    provider,
    models: [
      {
        id: "vendor/model-a",
        name: "Model A",
        effort: { support: "yes", values: ["none", "low", "medium", "high"] },
        thinking: { support: "unknown", values: ["off"] },
      },
      {
        id: "vendor/model-b",
        name: "Model B",
        effort: { support: "no", values: [] },
        thinking: { support: "unknown", values: ["off", "on"] },
      },
    ],
    fetched_at: "2026-12-31T10:00:00+00:00",
    stale: false,
    error: null,
    manual_capabilities: {
      effort: { support: "unknown", values: ["none", "minimal", "low", "medium", "high", "xhigh"] },
      thinking: { support: "unknown", values: ["off"] },
    },
    ...overrides,
  };
}

const ROUTE: ModelRoute = {
  provider: "openai",
  model: "vendor/model-a",
  effort: "low",
  thinking: null,
  sources: { model: "agent_default", effort: "role", thinking: "none" },
  usable: true,
  reason: null,
  listed: true,
  ignored: [],
};

const MODEL_A = { id: "vendor/model-a", name: "Model A" };
const MODEL_B = { id: "vendor/model-b", name: "Model B" };

function lookOf(over: Partial<CapabilityLook> = {}): CapabilityLook {
  return {
    draft: EMPTY_LLM,
    saved: EMPTY_LLM,
    effective: EFFECTIVE,
    lists: {},
    defaultsScreen: false,
    ...over,
  };
}

// --- Provider options and Default text (item 5) ---------------------------

test("provider options: 'Default' first (word alone), then the three providers; the disabled one carries its reason in the option", () => {
  const options = providerOptions(PROVIDERS);
  assert.deepEqual(
    options.map((o) => [o.value, o.label, o.disabled, o.reason]),
    [
      ["", "Default", false, null],
      ["openai", "OpenAI-compatible", false, null],
      ["anthropic", "Anthropic — No API key configured", true, "No API key configured"],
      ["ollama", "Ollama — Not named in [ai]", true, "Not named in [ai]"],
    ],
  );
  // The service is never inside the option label: the field shows it below.
  assert.equal(options[1].service, "openrouter.ai");
  assert.equal(options[1].label.includes("openrouter.ai"), false);
  // No truncation risk: nothing in the Default option beyond the word.
  assert.equal(options[0].label.length, "Default".length);
});

test("the inherited model is said UNDER the Provider field: 'Inherits openai (openrouter.ai) · vendor/model-a'", () => {
  assert.equal(
    providerInheritsText(EFFECTIVE, PROVIDERS),
    "Inherits openai (openrouter.ai) · vendor/model-a",
  );
  // No model: provider only
  assert.equal(
    providerInheritsText({ provider: "openai", model: null }, PROVIDERS),
    "Inherits openai (openrouter.ai)",
  );
  // No effective yet -> no line at all (never a made-up default)
  assert.equal(providerInheritsText(null, PROVIDERS), null);
  assert.equal(providerInheritsText({ provider: null, model: null }, PROVIDERS), null);
});

test("the disabled Model field shows the inherited model, not 'Choose a provider'", () => {
  // Provider/Model on Default, role screen: the field reads effective.model
  assert.equal(inheritedModelValue(EMPTY_LLM, EFFECTIVE, false), "vendor/model-a");
  // Nothing inherited (effective null): no value — the placeholder says to choose
  assert.equal(inheritedModelValue(EMPTY_LLM, null, false), null);
  // On the defaults screen there is no effective to show: never the inherited model
  assert.equal(inheritedModelValue(EMPTY_LLM, EFFECTIVE, true), null);
  // A pinned draft owns its own model: not the inherited one
  const pinned = draftFromLlm({ provider: "openai", model: "vendor/model-b", effort: null, thinking: null });
  assert.equal(inheritedModelValue(pinned, EFFECTIVE, false), null);
  // A kept pin: nothing shown as inherited
  const kept = draftFromLlm(EMPTY_LLM, "vendor/x#low");
  assert.equal(inheritedModelValue(kept, EFFECTIVE, false), null);
});

test("on the defaults screen Default reads 'From config.toml' under the field", () => {
  assert.equal(defaultsScreenFallbackText(EMPTY_LLM), "From config.toml");
  assert.equal(DEFAULTS_SCREEN_DEFAULT, "from config.toml");
  // Not while the Provider is pinned or a kept pin is in place
  const pinned = draftFromLlm({ provider: "openai", model: "vendor/model-a", effort: null, thinking: null });
  assert.equal(defaultsScreenFallbackText(pinned), null);
  assert.equal(defaultsScreenFallbackText(draftFromLlm(EMPTY_LLM, "vendor/x#low")), null);
});

test("a kept pin never reads Default and is offered its own 'Unrecognized pin' entry", () => {
  const kept = draftFromLlm(EMPTY_LLM, "vendor/untranslatable#low");
  assert.equal(providerSelectValue(kept), KEPT_PIN_VALUE);
  const options = providerOptions(PROVIDERS, kept.pinKept);
  assert.deepEqual(options[0], {
    value: "__kept_pin__",
    label: "Unrecognized pin: vendor/untranslatable#low",
    service: null,
    disabled: true,
    reason: null,
  });
  assert.equal(options[1].label, "Default");
  assert.equal(options[1].disabled, false);
});

test("Default effort/thinking labels from effective: null is 'provider default', not loaded says so", () => {
  assert.equal(defaultEffortLabel({ provider: null, model: null, effort: null, thinking: null }), "provider default");
  assert.equal(defaultEffortLabel(EFFECTIVE), "low");
  assert.equal(defaultThinkingLabel(EFFECTIVE), "provider default");
  assert.equal(defaultEffortLabel(null), "not loaded");
  assert.equal(defaultThinkingLabel(null), "not loaded");
  // Thinking uses effective.thinking, never the effort
  const withThinking = { ...EFFECTIVE, thinking: "off" as const };
  assert.equal(defaultThinkingLabel(withThinking), "off");
  const thinkingView = capabilityView("thinking", null, null, defaultThinkingLabel(withThinking), false);
  assert.equal(thinkingView.defaultLabel, "Default (off)");
  assert.equal(thinkingView.defaultLabel.includes("low"), false);
});

test("a saved provider that is not configured stays selected with a warning", () => {
  const draft = draftFromLlm({ provider: "ollama", model: "llama3", effort: null, thinking: null });
  assert.equal(providerSelectValue(draft), "ollama");
  assert.equal(
    providerWarning(draft, PROVIDERS),
    'The saved provider "Ollama" is not configured (Not named in [ai]). It stays selected until you change it, but the role cannot run with it.',
  );
  assert.equal(draftTouched(draft, draftFromLlm({ provider: "ollama", model: "llama3", effort: null, thinking: null })), false);
});

// --- Provider changes ----------------------------------------------------

test("choosing Default puts provider and model on null, keeps effort/thinking", () => {
  const draft = { provider: "openai", model: "vendor/model-a", effort: "high", thinking: "off", pinKept: null };
  assert.deepEqual(chooseProvider(draft, ""), {
    provider: null,
    model: null,
    effort: "high",
    thinking: "off",
    pinKept: null,
  });
});

test("changing provider clears the model", () => {
  const draft = { provider: "openai", model: "vendor/model-a", effort: null, thinking: null, pinKept: null };
  assert.deepEqual(chooseProvider(draft, "anthropic"), {
    provider: "anthropic",
    model: null,
    effort: null,
    thinking: null,
    pinKept: null,
  });
  // same provider again changes nothing (keeps the model)
  assert.deepEqual(chooseProvider(draft, "openai"), draft);
});

// --- Unrecognized pin (legacy_pin) ---------------------------------------

test("legacy pin: llm all null + legacy_pin is NOT shown as Default", () => {
  const saved = draftFromLlm(EMPTY_LLM, "vendor/untranslatable#high");
  assert.equal(pinKept(saved), true);
  assert.equal(providerSelectValue(saved), KEPT_PIN_VALUE);
  assert.equal(
    providerWarning(saved, PROVIDERS),
    'This role still has the old pin "vendor/untranslatable#high", which cannot be translated to a provider and model. Choose a provider and model above to replace it, or Default to inherit.',
  );
  assert.deepEqual(saveBlock(saved), {
    reason: "legacy_pin",
    field: "provider",
    message:
      "This role still has an old pin that cannot be translated. Choose a provider and model — or Default to replace it.",
  });
});

test("legacy pin untouched -> update omits llm (pin survives a description edit)", () => {
  const saved = draftFromLlm(EMPTY_LLM, "vendor/x#low");
  assert.deepEqual(decideUpdate(saved, saved), {});
});

test("legacy pin + only effort/thinking touched -> refused next to provider (no silent pin drop)", () => {
  const saved = draftFromLlm(EMPTY_LLM, "vendor/x#low");
  const draft = { ...saved, effort: "high" };
  assert.deepEqual(decideUpdate(draft, saved), {
    block: {
      reason: "legacy_pin",
      field: "provider",
      message:
        "This role still has an old pin that cannot be translated. Choosing effort or thinking alone would drop it — choose a provider and model, or Default, first.",
    },
  });
});

test("legacy pin + choosing Default on purpose -> sends all four null", () => {
  const saved = draftFromLlm(EMPTY_LLM, "vendor/x#low");
  const draft = chooseProvider(saved, "");
  assert.equal(pinKept(draft), false);
  assert.deepEqual(decideUpdate(draft, saved), {
    llm: { provider: null, model: null, effort: null, thinking: null },
  });
});

test("legacy pin + choosing Default AND effort -> sends the chosen effort with null provider/model", () => {
  const saved = draftFromLlm(EMPTY_LLM, "vendor/x#low");
  const draft = { ...chooseProvider(saved, ""), effort: "low" };
  assert.deepEqual(decideUpdate(draft, saved), {
    llm: { provider: null, model: null, effort: "low", thinking: null },
  });
});

test("legacy pin + choosing a provider and model replaces the pin", () => {
  const saved = draftFromLlm(EMPTY_LLM, "vendor/x#low");
  const chosen = chooseProvider(saved, "openai");
  assert.equal(chosen.pinKept, null);
  const withModel = chooseModel(chosen, "vendor/model-a", capabilitySource(listOf(), "vendor/model-a")).next;
  assert.deepEqual(decideUpdate(withModel, saved), {
    llm: { provider: "openai", model: "vendor/model-a", effort: null, thinking: null },
  });
});

// --- Saving: untouched / touched -----------------------------------------

test("update untouched: no llm in the body", () => {
  const saved = draftFromLlm({ provider: "openai", model: "vendor/model-a", effort: "low", thinking: null });
  assert.deepEqual(decideUpdate(saved, saved), {});
});

test("update touched: llm carries all four fields", () => {
  const saved = draftFromLlm({ provider: "openai", model: "vendor/model-a", effort: "low", thinking: null });
  const draft = { ...saved, thinking: "off" };
  assert.deepEqual(decideUpdate(draft, saved), {
    llm: { provider: "openai", model: "vendor/model-a", effort: "low", thinking: "off" },
  });
});

test("provider without model is refused next to the model field", () => {
  const saved = draftFromLlm({ provider: "openai", model: "vendor/model-a", effort: null, thinking: null });
  const draft = chooseProvider(saved, "anthropic");
  assert.deepEqual(saveBlock(draft), {
    reason: "incomplete_model",
    field: "model",
    message: "Pick a model for this provider, or set the provider to Default.",
  });
});

test("model without provider is refused next to the provider field", () => {
  const draft = { provider: null, model: "vendor/model-a", effort: null, thinking: null, pinKept: null };
  assert.deepEqual(saveBlock(draft), {
    reason: "incomplete_model",
    field: "provider",
    message: "Pick the provider this model belongs to, or clear the model.",
  });
});

test("create untouched omits llm; touched sends all four", () => {
  assert.deepEqual(decideCreate(EMPTY_LLM), {});
  const draft = { ...EMPTY_LLM, effort: "high" };
  assert.deepEqual(decideCreate(draft), {
    llm: { provider: null, model: null, effort: "high", thinking: null },
  });
});

// --- Capabilities: which model they come from (item 2) --------------------

test("role on Default with effort 'low': capabilities come from effective.model in effective.provider's list", () => {
  const draft = draftFromLlm({ provider: null, model: null, effort: "low", thinking: null });
  const look = lookOf({ draft, saved: draft, lists: { openai: listOf() } });
  assert.equal(capabilityModelId(look), "vendor/model-a");
  assert.equal(capabilityProviderId(look), "openai");
  assert.equal(capabilityList(look), look.lists.openai);
  const origin = capabilityControls(look);
  assert.equal(origin.kind, "listed");
  assert.deepEqual(origin.capabilities?.effort, { support: "yes", values: ["none", "low", "medium", "high"] });
  const effort = capabilityView("effort", origin.capabilities?.effort ?? null, draft.effort, "low", false);
  assert.deepEqual(
    effort.options.map((o) => [o.value, o.label]),
    [
      ["", "Default (low)"],
      ["none", "None (no reasoning)"],
      ["low", "Low"],
      ["medium", "Medium"],
      ["high", "High"],
    ],
  );
});

test("a role saved with a pin, then Default chosen: the selects describe EFFECTIVE, never the saved model", () => {
  // The role saved anthropic/claude with effort `max` (its own list). The
  // visitor puts the role on Default: what a role on Default uses is
  // `effective` (openai/vendor/model-a, effort support yes). `saved` never
  // decides anything on a role.
  const saved = draftFromLlm({ provider: "anthropic", model: "claude-x", effort: "low", thinking: null });
  const draft = chooseProvider(saved, "");
  assert.deepEqual(draft, { provider: null, model: null, effort: "low", thinking: null, pinKept: null });
  const look = lookOf({
    draft,
    saved,
    lists: {
      openai: listOf({
        models: [
          { id: "vendor/model-a", name: "Model A", effort: { support: "yes", values: ["none", "low", "medium", "high"] }, thinking: { support: "unknown", values: ["off"] } },
          { id: "vendor/model-b", name: "Model B", effort: { support: "no", values: [] }, thinking: { support: "unknown", values: ["off", "on"] } },
        ],
      }),
      anthropic: listOf(
        {
          models: [
            { id: "claude-x", name: "Claude X", effort: { support: "yes", values: ["max"] }, thinking: { support: "unknown", values: ["off"] } },
          ],
        },
        "anthropic",
      ),
    },
  });
  assert.equal(capabilityModelId(look), "vendor/model-a");
  assert.equal(capabilityProviderId(look), "openai");
  const origin = capabilityControls(look);
  assert.equal(origin.kind, "listed");
  assert.deepEqual(origin.capabilities?.effort, { support: "yes", values: ["none", "low", "medium", "high"] });
  // And the saved model's `max` never shows up as an effort option.
  const effort = capabilityView("effort", origin.capabilities?.effort ?? null, draft.effort, "low", false);
  assert.equal(effort.options.some((o) => o.value === "max"), false);
});

test("a role on Default with NO saved model: `effective` too (never a saved model)", () => {
  const draft = draftFromLlm({ provider: null, model: null, effort: null, thinking: null });
  const look = lookOf({ draft, saved: draft, lists: { openai: listOf() } });
  assert.equal(capabilityModelId(look), "vendor/model-a");
  assert.equal(capabilityProviderId(look), "openai");
});

test("a chosen provider with an EMPTY model: no capabilities — never the saved model's", () => {
  // A role saved openai/vendor/model-b. The visitor picks anthropic (which
  // clears the model) and has not picked a model yet.
  const saved = draftFromLlm({ provider: "openai", model: "vendor/model-b", effort: null, thinking: null });
  const draft = chooseProvider(saved, "anthropic");
  assert.deepEqual(draft, { provider: "anthropic", model: null, effort: null, thinking: null, pinKept: null });
  const look = lookOf({
    draft,
    saved,
    lists: {
      openai: listOf(),
      anthropic: listOf(
        {
          models: [
            { id: "claude-x", name: "Claude X", effort: { support: "yes", values: ["low", "high"] }, thinking: { support: "unknown", values: ["off"] } },
          ],
        },
        "anthropic",
      ),
    },
  });
  assert.equal(capabilityModelId(look), null);
  assert.equal(capabilityProviderId(look), "anthropic");
  assert.deepEqual(capabilityControls(look), { kind: "none", capabilities: null });
  // Default selectable, nothing else: the model is not picked yet.
  const effort = capabilityView("effort", null, draft.effort, "low", false);
  assert.deepEqual(effort.options.map((o) => [o.value, o.label]), [["", "Default (low)"]]);
  assert.equal(effort.note, "Not verified for this model.");
});

test("an unsaved role with a provider chosen and a model typed by hand: capabilities from the list's manual_capabilities", () => {
  const draft = { provider: "openai", model: "vendor/typed", effort: "medium", thinking: null, pinKept: null };
  const look = lookOf({ draft, saved: EMPTY_LLM, lists: { openai: listOf() } });
  assert.equal(capabilityModelId(look), "vendor/typed");
  const origin = capabilityControls(look);
  assert.equal(origin.kind, "manual");
  assert.deepEqual(origin.capabilities?.effort, {
    support: "unknown",
    values: ["none", "minimal", "low", "medium", "high", "xhigh"],
  });
});

test("agent-defaults screen, Default chosen and CON a saved model: manual_capabilities of the effective provider's list", () => {
  // The defaults screen saved openai/vendor/model-b; `effective` (what a role
  // inherits) is vendor/model-010 — on this screen `effective` describes what
  // was saved there, not the config.toml fallback. Picking Default (draft
  // provider/model null, saved still model-b) must NOT describe model-b:
  // it uses manual_capabilities of the effective provider's list.
  const saved = draftFromLlm({ provider: "openai", model: "vendor/model-b", effort: null, thinking: null });
  const effective = { provider: "openai" as const, model: "vendor/model-010", effort: "low" as const, thinking: null };
  const draft = chooseProvider(saved, "");
  const look = lookOf({
    draft,
    saved,
    effective,
    lists: {
      openai: listOf({
        models: [
          { id: "vendor/model-b", name: "Model B", effort: { support: "no", values: [] }, thinking: { support: "unknown", values: ["off", "on"] } },
          { id: "vendor/model-010", name: "Model 010", effort: { support: "yes", values: ["none", "low", "high"] }, thinking: { support: "unknown", values: ["off"] } },
        ],
      }),
    },
    defaultsScreen: true,
  });
  assert.equal(capabilityModelId(look), "vendor/model-010");
  assert.equal(capabilityProviderId(look), "openai");
  const origin = capabilityControls(look);
  assert.equal(origin.kind, "manual");
  assert.deepEqual(origin.capabilities?.effort, {
    support: "unknown",
    values: ["none", "minimal", "low", "medium", "high", "xhigh"],
  });
  const effort = capabilityView("effort", origin.capabilities?.effort ?? null, null, "low", origin.kind === "manual");
  assert.deepEqual(
    effort.options.map((o) => [o.value, o.label]),
    [
      ["", "Default (low)"],
      ["none", "None (no reasoning)"],
      ["minimal", "Minimal"],
      ["low", "Low"],
      ["medium", "Medium"],
      ["high", "High"],
      ["xhigh", "Xhigh"],
    ],
  );
  assert.equal(effort.note, "Typed by hand — capabilities are assumed.");
});

test("agent-defaults screen, a saved model with a model chosen in the draft: that draft model's own capabilities", () => {
  const saved = draftFromLlm({ provider: "openai", model: "vendor/model-b", effort: null, thinking: null });
  const effective = { provider: "openai" as const, model: "vendor/model-010", effort: "low" as const, thinking: null };
  const draft = draftFromLlm({ provider: "openai", model: "vendor/model-b", effort: null, thinking: null });
  const look = lookOf({
    draft,
    saved,
    effective,
    lists: {
      openai: listOf({
        models: [
          { id: "vendor/model-b", name: "Model B", effort: { support: "no", values: [] }, thinking: { support: "unknown", values: ["off", "on"] } },
          { id: "vendor/model-010", name: "Model 010", effort: { support: "yes", values: ["none", "low", "high"] }, thinking: { support: "unknown", values: ["off"] } },
        ],
      }),
    },
    defaultsScreen: true,
  });
  assert.equal(capabilityModelId(look), "vendor/model-b");
  const origin = capabilityControls(look);
  assert.equal(origin.kind, "listed");
  assert.deepEqual(origin.capabilities?.effort, { support: "no", values: [] });
});

test("agent-defaults screen, Default chosen and NOTHING saved: `effective` is config.toml — use it", () => {
  // Nothing was saved on the screen: `effective` is the `[ai]` of config.toml
  // (openai/vendor/model-010 here). The selects must offer its capabilities
  // from the list that holds it.
  const effective = { provider: "openai" as const, model: "vendor/model-010", effort: "low" as const, thinking: null };
  const look = lookOf({
    draft: EMPTY_LLM,
    saved: EMPTY_LLM,
    effective,
    lists: {
      openai: listOf({
        models: [
          { id: "vendor/model-010", name: "Model 010", effort: { support: "yes", values: ["none", "low", "medium", "high"] }, thinking: { support: "unknown", values: ["off"] } },
        ],
      }),
    },
    defaultsScreen: true,
  });
  assert.equal(capabilityModelId(look), "vendor/model-010");
  assert.equal(capabilityProviderId(look), "openai");
  const origin = capabilityControls(look);
  assert.equal(origin.kind, "listed");
  assert.deepEqual(origin.capabilities?.effort, { support: "yes", values: ["none", "low", "medium", "high"] });
  const effort = capabilityView("effort", origin.capabilities?.effort ?? null, null, "from config.toml", false);
  assert.deepEqual(
    effort.options.map((o) => [o.value, o.label]),
    [
      ["", "Default (from config.toml)"],
      ["none", "None (no reasoning)"],
      ["low", "Low"],
      ["medium", "Medium"],
      ["high", "High"],
    ],
  );
});

test("role on Default, no saved pin: a model not in the list falls back to manual_capabilities", () => {
  const draft = draftFromLlm({ provider: null, model: null, effort: "low", thinking: null });
  const effective = { ...EFFECTIVE, model: "vendor/not-listed" };
  const look = lookOf({ draft, saved: draft, effective, lists: { openai: listOf() } });
  const origin = capabilityControls(look);
  assert.equal(origin.kind, "manual");
  assert.deepEqual(origin.capabilities?.effort.values, ["none", "minimal", "low", "medium", "high", "xhigh"]);
  // list not loaded at all: nothing known, the control stays usable
  const unknownLook = lookOf({ draft, saved: draft, effective, lists: {} });
  assert.equal(capabilityControls(unknownLook).kind, "none");
  const effortUnknown = capabilityView("effort", null, draft.effort, "low", false);
  assert.deepEqual(
    effortUnknown.options.map((o) => [o.value, o.label]),
    [["", "Default (low)"], ["low", "Low"]],
  );
  assert.equal(effortUnknown.note, "Not verified for this model.");
});

test("a role pinning its own model uses that model's capabilities; a kept pin keeps them disabled", () => {
  const pinned = draftFromLlm({ provider: "openai", model: "vendor/model-b", effort: null, thinking: null });
  const look = lookOf({ draft: pinned, saved: pinned, lists: { openai: listOf() } });
  assert.equal(capabilityModelId(look), "vendor/model-b");
  const origin = capabilityControls(look);
  assert.equal(origin.kind, "listed");
  assert.deepEqual(origin.capabilities?.effort, { support: "no", values: [] });
  const kept = draftFromLlm(EMPTY_LLM, "vendor/x#low");
  const keptLook = lookOf({ draft: kept, saved: kept, lists: { openai: listOf() } });
  assert.equal(capabilityModelId(keptLook), null);
  assert.equal(capabilityProviderId(keptLook), null);
  assert.deepEqual(capabilityControls(keptLook), { kind: "none", capabilities: null });
});

// --- Capabilities: the select always shows the draft's value -------------

test("support:no leaves Default selectable and shows a draft value as '(not supported by this model)'", () => {
  const originB = capabilitySource(listOf(), "vendor/model-b");
  const effort = capabilityView("effort", originB.capabilities?.effort ?? null, "high", "low", false);
  assert.equal(effort.value, "high");
  assert.deepEqual(
    effort.options.map((o) => [o.value, o.label]),
    [
      ["", "Default (low)"],
      ["high", "High (not supported by this model)"],
    ],
  );
  assert.equal(effort.note, "This model does not support it.");
});

test("a chosen value outside values is an extra option, never Default", () => {
  const originA = capabilitySource(listOf(), "vendor/model-a");
  const effort = capabilityView("effort", originA.capabilities?.effort ?? null, "xhigh", "low", false);
  assert.equal(effort.value, "xhigh");
  assert.deepEqual(
    effort.options.map((o) => [o.value, o.label]),
    [
      ["", "Default (low)"],
      ["none", "None (no reasoning)"],
      ["low", "Low"],
      ["medium", "Medium"],
      ["high", "High"],
      ["xhigh", "Xhigh (not supported by this model)"],
    ],
  );
});

test("unknown capabilities offer the listed values plus the draft's own value, Default usable", () => {
  const originB = capabilitySource(listOf(), "vendor/model-b");
  const thinking = capabilityView("thinking", originB.capabilities?.thinking ?? null, "on", "low", false);
  assert.deepEqual(
    thinking.options.map((o) => [o.value, o.label]),
    [
      ["", "Default (low)"],
      ["off", "Off"],
      ["on", "On"],
    ],
  );
  assert.equal(thinking.note, "Not verified for this model.");
});

test("effort 'none' is labelled 'None (no reasoning)', distinct from Default", () => {
  const originA = capabilitySource(listOf(), "vendor/model-a");
  const effort = capabilityView("effort", originA.capabilities?.effort ?? null, "none", "low", false);
  assert.equal(effort.value, "none");
  assert.equal(capabilityValueLabel("effort", "none"), "None (no reasoning)");
  assert.equal(
    effort.options.some((o) => o.value === "" && o.label === "Default (low)"),
    true,
  );
});

test("manual model (typed by hand or provider error) uses manual_capabilities and says capacities are assumed", () => {
  const errorList = listOf({
    models: [],
    error: { reason: "unreachable", message: "The provider did not answer the model list request" },
  });
  const origin = capabilitySource(errorList, "typed-by-hand");
  assert.equal(origin.kind, "manual");
  assert.deepEqual(origin.capabilities?.effort.values, ["none", "minimal", "low", "medium", "high", "xhigh"]);
  const effort = capabilityView("effort", origin.capabilities?.effort ?? null, "medium", "low", true);
  assert.equal(effort.note, "Typed by hand — capabilities are assumed.");
});

test("provider failing is 200 with error + models:[] OR stale list — both handled, not an HTTP error", () => {
  const failed = listOf({ models: [], error: { reason: "unauthorized", message: "The provider rejected the API key" }, fetched_at: null });
  assert.equal(modelListNotice(failed), "The provider rejected the API key");
  assert.equal(capabilitySource(failed, "anything").kind, "manual");
  assert.equal(modelFieldAcceptsTyping(failed), true);
  assert.equal(modelFieldShowsList(failed), false);
  const stale = listOf({ stale: true });
  // The project's date format, not the raw ISO string:
  assert.equal(
    modelListNotice(stale),
    `Showing the last list the server cached (from ${formatTimestamp("2026-12-31T10:00:00+00:00")}).`,
  );
  assert.equal(modelListNotice(stale)?.includes("2026-12-31T10:00:00"), false);
  assert.equal(capabilitySource(stale, "vendor/model-a").kind, "listed");
  assert.equal(modelListNote(stale, "vendor/gone", false), "This model is not in the provider's list.");
  assert.equal(modelListNote(stale, "vendor/model-a", false), null);
  // stale + error: the list can be picked from AND an id typed
  const staleError = listOf({ stale: true, error: { reason: "unreachable", message: "The provider did not answer the model list request" } });
  assert.equal(modelFieldShowsList(staleError), true);
  assert.equal(modelFieldAcceptsTyping(staleError), true);
  // a failed HTTP request (no list at all): typing only
  assert.equal(modelFieldAcceptsTyping(null), true);
  assert.equal(modelFieldShowsList(null), false);
  const ok = listOf();
  assert.equal(modelFieldShowsList(ok), true);
  assert.equal(modelFieldAcceptsTyping(ok), false);
});

test("a saved model not in the list is kept and reads 'not in the provider's list'", () => {
  const list = listOf();
  assert.equal(modelListNote(list, "vendor/gone", false), "This model is not in the provider's list.");
  assert.equal(modelListNote(list, "vendor/gone", true), null);
  assert.equal(modelListNote(null, "vendor/model-a", false), "This model could not be checked against the provider's list.");
});

test("changing model reconciles effort/thinking and announces the reset", () => {
  const draft = { provider: "openai", model: "vendor/model-a", effort: "none", thinking: null, pinKept: null };
  const originB = capabilitySource(listOf(), "vendor/model-b");
  const result = reconcileModelChange(draft, "vendor/model-b", originB.capabilities);
  assert.deepEqual(result.next, { ...draft, model: "vendor/model-b", effort: null });
  assert.equal(result.notice, 'effort "none" is not supported by this model — reset to Default.');
});

test("changing model keeps the effort when the new model offers it (no notice)", () => {
  const draft = { provider: "openai", model: "vendor/model-a", effort: "high", thinking: null, pinKept: null };
  const originA = capabilitySource(listOf(), "vendor/model-a");
  const result = reconcileModelChange(draft, "vendor/model-a", originA.capabilities);
  assert.deepEqual(result, { next: draft, notice: null });
});

// --- Combobox --------------------------------------------------------------

test("combobox: the whole list until the visitor types, then id/name matches", () => {
  const models = [
    { id: "vendor/model-a", name: "Model A" },
    { id: "vendor/model-b", name: "Model B" },
    { id: "vendor/model-001", name: "Model 001" },
  ];
  assert.deepEqual(filterModelOptions(models, null).map((m) => m.id), [
    "vendor/model-a",
    "vendor/model-b",
    "vendor/model-001",
  ]);
  assert.deepEqual(filterModelOptions(models, "  ").map((m) => m.id), [
    "vendor/model-a",
    "vendor/model-b",
    "vendor/model-001",
  ]);
  assert.deepEqual(filterModelOptions(models, "001").map((m) => m.id), ["vendor/model-001"]);
  assert.deepEqual(filterModelOptions(models, "Model B").map((m) => m.id), ["vendor/model-b"]);
  assert.deepEqual(filterModelOptions(models, "zzz"), []);
  assert.equal(activeIndexForModel(models, "vendor/model-b"), 1);
  assert.equal(activeIndexForModel(models, "not-here"), 0);
  assert.equal(activeIndexForModel([], "vendor/model-a"), -1);
});

test("combobox arrows move and clamp; the row count includes the trailing Use entry", () => {
  assert.equal(moveActiveIndex(0, 1, 3), 1);
  assert.equal(moveActiveIndex(2, 1, 3), 2);
  assert.equal(moveActiveIndex(0, -1, 3), 0);
  assert.equal(moveActiveIndex(-1, 1, 3), 0);
  assert.equal(moveActiveIndex(-1, -1, 3), 2);
  assert.equal(moveActiveIndex(0, 1, 0), -1);
  // 2 models + the Use entry: the arrows reach index 2 (the Use entry)
  assert.equal(moveActiveIndex(1, 1, 3), 2);
  assert.equal(moveActiveIndex(2, 1, 3), 2);
});

test("stale + error with the list visible: a typed id is committed by the trailing Use entry", () => {
  const list = listOf({
    stale: true,
    error: { reason: "unreachable", message: "The provider did not answer the model list request" },
  });
  const models = [
    { id: "vendor/model-a", name: "Model A" },
    { id: "vendor/model-b", name: "Model B" },
  ];
  const shows = modelFieldShowsList(list);
  const types = modelFieldAcceptsTyping(list);
  assert.equal(shows, true);
  assert.equal(types, true);
  // Nothing typed: no entry
  assert.equal(typedModelEntry(null, shows, types, models), null);
  // Blank text: nothing to use
  assert.equal(typedModelEntry("   ", shows, types, models), null);
  // A partial id that matches no id exactly: the Use entry
  assert.deepEqual(typedModelEntry("vendor/custo", shows, types, models), {
    kind: "use",
    text: "vendor/custo",
    label: 'Use "vendor/custo"',
  });
  // Padded text is trimmed before it becomes the id
  assert.deepEqual(typedModelEntry("  vendor/custo  ", shows, types, models), {
    kind: "use",
    text: "vendor/custo",
    label: 'Use "vendor/custo"',
  });
  // An exact id (in the list) never gets a Use entry: Enter picks the model
  assert.equal(typedModelEntry("vendor/model-a", shows, types, models), null);
  // Full list (typing NOT allowed): no entry — Enter picks from the list only
  const ok = listOf();
  assert.equal(typedModelEntry("vendor/custo", modelFieldShowsList(ok), modelFieldAcceptsTyping(ok), models), null);
  // Error with no list shown: the plain input commits what is typed; no list entry
  const failed = listOf({ models: [], error: { reason: "unauthorized", message: "The provider rejected the API key" } });
  assert.equal(typedModelEntry("vendor/custo", modelFieldShowsList(failed), modelFieldAcceptsTyping(failed), models), null);
});

test("the Use entry is the last row of the combobox and reachable with the arrows", () => {
  const models = [MODEL_A, MODEL_B];
  const matches = filterModelOptions(models, "vendor/custo");
  const entry = typedModelEntry("vendor/custo", true, true, models);
  assert.deepEqual(matches, []);
  assert.equal(comboRowCount(matches, entry), 1);
  assert.deepEqual(comboRows(matches, entry), [{ kind: "use", index: 0, entry: entry! }]);
  assert.equal(comboHasRows(matches, entry), true);
  // With matches too: the entry goes after them
  const matched = filterModelOptions(models, "model");
  assert.equal(comboRowCount(matched, entry), 3);
  const rows = comboRows(matched, entry);
  assert.deepEqual(
    rows.map((r) => (r.kind === "use" ? "use" : r.option.id)),
    ["vendor/model-a", "vendor/model-b", "use"],
  );
  // Index 2 is the Use entry: moving from 1 with ArrowDown lands on it
  assert.equal(moveActiveIndex(1, 1, 3), 2);
  // Nothing at all: no rows, the "No model matches." line shows
  assert.equal(comboHasRows([], null), false);
});

// --- model_route ---------------------------------------------------------

test("route text: what will be used, its origin, and ignored inherited values", () => {
  assert.equal(
    routeText(ROUTE),
    "Will use: openai/vendor/model-a · effort low · thinking provider default",
  );
  assert.equal(
    routeOriginText(ROUTE),
    "model from PwnAgent default · effort from role · thinking from provider default",
  );
  assert.deepEqual(
    routeIgnoredText({
      ...ROUTE,
      ignored: [{ field: "effort", value: "high", reason: "Not supported by this model" }],
    }),
    ['effort "high" will not be sent: Not supported by this model'],
  );
  assert.equal(
    routeIsStale(ROUTE, { provider: "openai", model: "vendor/model-a", effort: "high", thinking: null, pinKept: null }, draftFromLlm({ provider: "openai", model: "vendor/model-a", effort: "low", thinking: null })),
    true,
  );
  assert.equal(routeIsStale(ROUTE, draftFromLlm(ROUTE), draftFromLlm(ROUTE)), false);
});

test("card line: the model of model_route, a mark and a title when not usable", () => {
  assert.deepEqual(cardRouteLine(ROUTE), { model: "vendor/model-a", mark: null, title: null });
  const broken = { ...ROUTE, usable: false, reason: "The model is not offered by the provider" };
  assert.deepEqual(cardRouteLine(broken), {
    model: "vendor/model-a",
    mark: "Not usable",
    title: "The model is not offered by the provider",
  });
  assert.deepEqual(cardRouteLine(null), { model: null, mark: null, title: null });
});

// --- modelActions: per-provider lists (item 1) ----------------------------

interface Deferred<T> {
  promise: Promise<T>;
  resolve(value: T): void;
  reject(reason: unknown): void;
}

function deferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

/** A transport where every call parks until the test resolves it. */
function parkedTransport(): {
  calls: Array<{ provider: AiProviderId; refresh: boolean; signal: AbortSignal; done: Deferred<AiModelsResponse> }>;
  fetchList: (provider: AiProviderId, refresh: boolean, signal: AbortSignal) => Promise<AiModelsResponse>;
} {
  const calls: Array<{ provider: AiProviderId; refresh: boolean; signal: AbortSignal; done: Deferred<AiModelsResponse> }> = [];
  const fetchList = (provider: AiProviderId, refresh: boolean, signal: AbortSignal): Promise<AiModelsResponse> => {
    const done = deferred<AiModelsResponse>();
    calls.push({ provider, refresh, signal, done });
    return done.promise;
  };
  return { calls, fetchList };
}

function actionsFor(fetchList: (p: AiProviderId, refresh: boolean, signal: AbortSignal) => Promise<AiModelsResponse>) {
  let snapshot: Record<string, ProviderListState> = {};
  const actions = createModelActions({
    fetchList,
    onChange: (states) => {
      snapshot = states;
    },
    errorText: (err) => (err instanceof Error ? err.message : "The model list could not be loaded."),
  });
  return { actions, current: (): Record<string, ProviderListState> => snapshot };
}

function flush(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

const LIST_A = listOf({}, "openai");
const LIST_B = listOf(
  {
    models: [
      { id: "claude-x", name: "Claude X", effort: { support: "yes", values: ["low", "high"] }, thinking: { support: "unknown", values: ["off"] } },
    ],
  },
  "anthropic",
);

test("A -> B -> A: B arriving while A is in flight does not cancel A, and A's answer still lands in A's slot", async () => {
  const { calls, fetchList } = parkedTransport();
  const { actions, current } = actionsFor(fetchList);
  // Role opens on openai: its list is asked for (slow provider).
  actions.ensure("openai");
  assert.deepEqual(calls.map((c) => [c.provider, c.refresh]), [["openai", false]]);
  assert.equal(calls[0].signal.aborted, false);
  // Visitor moves to anthropic before openai answers.
  actions.ensure("anthropic");
  assert.deepEqual(calls.map((c) => [c.provider, c.refresh]), [["openai", false], ["anthropic", false]]);
  // openai's request was NOT aborted by the move
  assert.equal(calls[0].signal.aborted, false);
  // B answers first: B's slot has B's list, openai is still loading
  calls[1].done.resolve(LIST_B);
  await flush();
  assert.deepEqual(Object.keys(current()).sort(), ["anthropic", "openai"]);
  assert.equal(current().anthropic.list, LIST_B);
  assert.equal(current().anthropic.loading, false);
  assert.equal(current().openai.list, null);
  assert.equal(current().openai.loading, true);
  // openai answers (late): it lands in openai's slot
  calls[0].done.resolve(LIST_A);
  await flush();
  assert.equal(current().openai.list, LIST_A);
  assert.equal(current().openai.loading, false);
  assert.equal(current().openai.error, null);
  // Back to openai: no new request — the list is there.
  actions.ensure("openai");
  actions.ensure("anthropic");
  assert.equal(calls.length, 2);
  assert.equal(current().openai.list?.models.length, 2);
  assert.equal(current().anthropic.list?.models.length, 1);
});

test("A -> B -> A before A answers: A is asked ONLY ONCE and its slot still fills", async () => {
  const { calls, fetchList } = parkedTransport();
  const { actions, current } = actionsFor(fetchList);
  actions.ensure("openai");
  actions.ensure("anthropic");
  // Back to openai while its first request is still in flight: no second asks.
  actions.ensure("openai");
  assert.deepEqual(calls.map((c) => c.provider), ["openai", "anthropic"]);
  assert.equal(calls[0].signal.aborted, false);
  calls[0].done.resolve(LIST_A);
  await flush();
  assert.equal(current().openai.list, LIST_A);
  assert.equal(current().openai.loading, false);
  assert.equal(current().openai.error, null);
  actions.ensure("openai");
  assert.equal(calls.length, 2);
});

test("a provider that failed is asked AGAIN when the visitor comes back to it", async () => {
  const { calls, fetchList } = parkedTransport();
  const { actions, current } = actionsFor(fetchList);
  actions.ensure("openai");
  // Transport failure
  calls[0].done.reject(new TypeError("Failed to fetch"));
  await flush();
  assert.deepEqual(current().openai, {
    list: null,
    error: "Failed to fetch",
    loading: false,
  });
  // Leaves and comes back: one new request
  actions.ensure("anthropic");
  actions.ensure("openai");
  assert.deepEqual(calls.map((c) => c.provider), ["openai", "anthropic", "openai"]);
  calls[2].done.resolve(LIST_A);
  await flush();
  assert.deepEqual(current().openai, { list: LIST_A, error: null, loading: false });
  // And now a good answer: coming back no longer asks
  actions.ensure("anthropic");
  actions.ensure("openai");
  assert.equal(calls.length, 3);
});

test("a 200 with error+empty list KEEPS the answer (manual_capabilities) and shows its error; coming back retries", async () => {
  const { calls, fetchList } = parkedTransport();
  const { actions, current } = actionsFor(fetchList);
  actions.ensure("openai");
  const failed = listOf({
    models: [],
    fetched_at: null,
    error: { reason: "unauthorized", message: "The provider rejected the API key" },
  });
  calls[0].done.resolve(failed);
  await flush();
  // The contract (lines 81-93): that answer still carries `manual_capabilities`,
  // so the list stays and its error is shown; a typed id gets capabilities.
  assert.deepEqual(current().openai, {
    list: failed,
    error: "The provider rejected the API key",
    loading: false,
  });
  assert.equal(current().openai.list?.models.length, 0);
  assert.deepEqual(current().openai.list?.manual_capabilities.effort.values, [
    "none",
    "minimal",
    "low",
    "medium",
    "high",
    "xhigh",
  ]);
  // Coming back to the provider retries it (its answer failed)
  actions.ensure("anthropic");
  actions.ensure("openai");
  assert.deepEqual(calls.map((c) => c.provider), ["openai", "anthropic", "openai"]);
  // While that retry is in flight, no second request for the same provider
  actions.retry("openai");
  assert.equal(calls.length, 3);
  // It fails again: retry asks again
  calls[2].done.resolve(failed);
  await flush();
  const before = calls.length;
  actions.retry("openai");
  assert.equal(calls.length, before + 1);
});

test("a network failure (throw) after a good list keeps the list visible with the error", async () => {
  const { calls, fetchList } = parkedTransport();
  const { actions, current } = actionsFor(fetchList);
  actions.ensure("openai");
  calls[0].done.resolve(LIST_A);
  await flush();
  assert.equal(current().openai.list, LIST_A);
  // Refresh fails at the transport level: the good list stays on screen.
  actions.refresh("openai");
  calls[1].done.reject(new TypeError("Failed to fetch"));
  await flush();
  assert.deepEqual(current().openai, {
    list: LIST_A,
    error: "Failed to fetch",
    loading: false,
  });
});

test("a 200 with a stale list and an error keeps the list offered AND shows its error", async () => {
  const { calls, fetchList } = parkedTransport();
  const { actions, current } = actionsFor(fetchList);
  actions.ensure("openai");
  const stale = listOf({
    stale: true,
    error: { reason: "unreachable", message: "The provider did not answer the model list request" },
  });
  calls[0].done.resolve(stale);
  await flush();
  assert.deepEqual(current().openai, {
    list: stale,
    error: "The provider did not answer the model list request",
    loading: false,
  });
  // The list it answered is still offered (its models are there)
  assert.equal(modelFieldShowsList(current().openai.list), true);
  // Coming back: the answer was a failure, so it asks again
  actions.ensure("anthropic");
  actions.ensure("openai");
  assert.equal(calls.length, 3);
});

test("retry asks again for that provider only; refresh always asks (skips the cache)", async () => {
  const { calls, fetchList } = parkedTransport();
  const { actions, current } = actionsFor(fetchList);
  actions.ensure("openai");
  calls[0].done.reject(new Error("boom"));
  await flush();
  actions.retry("openai");
  assert.deepEqual(calls.map((c) => [c.provider, c.refresh]), [["openai", false], ["openai", false]]);
  calls[1].done.resolve(LIST_A);
  await flush();
  assert.equal(current().openai.list, LIST_A);
  // Refresh goes with refresh=true and replaces the list
  actions.refresh("openai");
  assert.deepEqual(calls.map((c) => [c.provider, c.refresh]), [
    ["openai", false],
    ["openai", false],
    ["openai", true],
  ]);
  const refreshed = listOf({ fetched_at: "2026-12-31T11:00:00+00:00" });
  calls[2].done.resolve(refreshed);
  await flush();
  assert.equal(current().openai.list?.fetched_at, "2026-12-31T11:00:00+00:00");
});

test("two asks for the same provider at the same time produce ONE request", async () => {
  const { calls, fetchList } = parkedTransport();
  const { actions } = actionsFor(fetchList);
  actions.ensure("openai");
  actions.ensure("openai");
  actions.retry("openai");
  assert.equal(calls.length, 1);
});

test("unmount cancels every request in flight and no late answer changes anything", async () => {
  const { calls, fetchList } = parkedTransport();
  const { actions, current } = actionsFor(fetchList);
  actions.ensure("openai");
  actions.ensure("anthropic");
  assert.equal(calls.length, 2);
  actions.cancelAll();
  assert.equal(calls[0].signal.aborted, true);
  assert.equal(calls[1].signal.aborted, true);
  const before = JSON.stringify(current());
  calls[0].done.resolve(LIST_A);
  calls[1].done.resolve(LIST_B);
  await flush();
  assert.equal(JSON.stringify(current()), before);
  // No new request after cancel
  actions.ensure("openai");
  actions.refresh("openai");
  actions.retry("openai");
  assert.equal(calls.length, 2);
});

test("only the three providers of the contract are asked for; empty and kept-pin values are ignored", () => {
  const { calls, fetchList } = parkedTransport();
  const { actions } = actionsFor(fetchList);
  actions.ensure(null);
  actions.ensure("");
  actions.ensure(KEPT_PIN_VALUE);
  actions.ensure("unknown-provider");
  assert.equal(calls.length, 0);
});
