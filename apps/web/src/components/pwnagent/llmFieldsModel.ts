/**
 * Pure logic of the role model fields (`LlmFields`): the provider options, the
 * "Default (...)" labels, the capability labels, reconciling the form when the
 * model changes, and what gets sent on save.
 *
 * Contract: `openspec/changes/pwnagent-framework-gaps/contracts/role-models-api.md`.
 * The server decides — every option here is built from a response, never from
 * a list in the source. That is why the responses arrive as arguments.
 */

import type {
  AgentDefaultsResponse,
  AiModelsResponse,
  AiProvider,
  CapabilityValues,
  LlmEffort,
  LlmSettings,
  LlmThinking,
  ModelRoute,
} from "../../api/ai/types.ts";
import { formatTimestamp } from "../../utils/formatTimestamp.ts";

/** The four fields, in the order the contract lists them. */
export interface LlmDraft {
  /** `null` = Default (or the kept pin, see `pinKept`). */
  provider: string | null;
  model: string | null;
  effort: string | null;
  thinking: string | null;
  /**
   * Text of an untranslatable `legacy_pin` while it is still in place and the
   * visitor has not chosen a provider or Default for it yet. The Provider
   * control shows this instead of "Default" — the screen never says a pin
   * that cannot run is "Default".
   */
  pinKept: string | null;
}

/** What is known about the capabilities of the model the form points at. */
export interface CapabilitySource {
  effort: CapabilityValues;
  thinking: CapabilityValues;
}

/** The `null` draft: everything inherited, no kept pin. */
export const EMPTY_LLM: LlmDraft = {
  provider: null,
  model: null,
  effort: null,
  thinking: null,
  pinKept: null,
};

/** Provider control value while the untranslatable pin is kept. */
export const KEPT_PIN_VALUE = "__kept_pin__";

/**
 * `LlmSettings` (+ `legacy_pin`) → `LlmDraft`. A `legacy_pin` arrives with the
 * four fields on `null`; the draft then keeps the pin text and starts with the
 * Provider control on its own "Unrecognized pin" entry — never as "Default".
 */
export function draftFromLlm(
  llm: LlmSettings | null | undefined,
  legacyPin: string | null | undefined = null,
): LlmDraft {
  const base = {
    provider: llm?.provider ?? null,
    model: llm?.model ?? null,
    effort: llm?.effort ?? null,
    thinking: llm?.thinking ?? null,
  };
  if (legacyPin) return { ...base, pinKept: legacyPin };
  return { ...base, pinKept: null };
}

/** `LlmDraft` → the object sent as `llm` (all four fields, always). */
export function llmFromDraft(draft: LlmDraft): LlmSettings {
  return {
    provider: draft.provider as LlmSettings["provider"],
    model: draft.model,
    effort: draft.effort as LlmSettings["effort"],
    thinking: draft.thinking as LlmSettings["thinking"],
  };
}

/** Whether the visitor touched any of the four model fields (or the kept pin). */
export function draftTouched(draft: LlmDraft, saved: LlmDraft): boolean {
  return (
    draft.provider !== saved.provider ||
    draft.model !== saved.model ||
    draft.effort !== saved.effort ||
    draft.thinking !== saved.thinking ||
    draft.pinKept !== saved.pinKept
  );
}

/** Whether the draft still carries an untranslatable pin the visitor did not replace. */
export function pinKept(draft: LlmDraft): boolean {
  return draft.pinKept !== null;
}

/** Why a draft cannot be sent as it stands, and where to show it. */
export interface SaveBlock {
  reason: "incomplete_model" | "legacy_pin";
  field: "provider" | "model";
  message: string;
}

export interface SaveDecision {
  /** The `llm` to send; `undefined` means omit the key. */
  llm?: LlmSettings;
  /** When present the panel refuses to send and shows this next to the field. */
  block?: SaveBlock;
}

const KEPT_PIN_MESSAGE =
  "This role still has an old pin that cannot be translated. Choose a provider and model — or Default to replace it.";
const KEPT_PIN_TOUCH_MESSAGE =
  "This role still has an old pin that cannot be translated. Choosing effort or thinking alone would drop it — choose a provider and model, or Default, first.";

/**
 * The draft the form refuses to send: provider and model go together
 * (contract section 0: one without the other is `422 incomplete_model`), and a
 * kept pin needs an explicit choice before anything else can be saved.
 */
export function saveBlock(draft: LlmDraft, touched = false): SaveBlock | null {
  if (pinKept(draft)) {
    return {
      reason: "legacy_pin",
      field: "provider",
      message: touched ? KEPT_PIN_TOUCH_MESSAGE : KEPT_PIN_MESSAGE,
    };
  }
  const hasProvider = draft.provider !== null && draft.provider !== "";
  const hasModel = draft.model !== null && draft.model !== "";
  if (hasProvider && !hasModel) {
    return {
      reason: "incomplete_model",
      field: "model",
      message: "Pick a model for this provider, or set the provider to Default.",
    };
  }
  if (!hasProvider && hasModel) {
    return {
      reason: "incomplete_model",
      field: "provider",
      message: "Pick the provider this model belongs to, or clear the model.",
    };
  }
  return null;
}

/**
 * What `PUT /agents/{key}` sends.
 *
 * Untouched → no `llm` at all: the server keeps whatever the role has, which
 * is how saving the description of a role with a `legacy_pin` preserves the
 * pin. Touched → all four fields, unless the draft cannot be sent yet.
 */
export function decideUpdate(draft: LlmDraft, saved: LlmDraft): SaveDecision {
  const touched = draftTouched(draft, saved);
  if (!touched) return {};
  const block = saveBlock(draft, true);
  if (block) return { block };
  return { llm: llmFromDraft(draft) };
}

/**
 * What `POST /agents` sends: untouched → no `llm` (the role is all Default,
 * the contract says omitting it equals all four `null`); touched → all four.
 */
export function decideCreate(draft: LlmDraft): SaveDecision {
  if (!draftTouched(draft, EMPTY_LLM)) return {};
  const block = saveBlock(draft, true);
  if (block) return { block };
  return { llm: llmFromDraft(draft) };
}

// --- Provider options ----------------------------------------------------

export interface ProviderOption {
  /** `""` is the "Default" entry, `KEPT_PIN_VALUE` the kept pin, else a provider id. */
  value: string;
  label: string;
  /** Host:port the provider talks to, or `null` for Default / kept pin. */
  service: string | null;
  disabled: boolean;
  /** Why it cannot be picked, ready to show under the control. */
  reason: string | null;
}

export const DEFAULT_PROVIDER_VALUE = "";

/**
 * Provider options as the selector offers them: "Default" first (the word
 * alone — the inherited value is said UNDER the field, see
 * `providerInheritsText`, never squeezed into the option where it got cut),
 * then the providers exactly as the server sent them (order included). An
 * unconfigured provider stays in the list, disabled, with its `reason` inside
 * the option text ("Anthropic — No API key configured"): the option is the
 * only place that reason is visible. The `service` is not in the option; the
 * field shows it underneath. A kept pin adds its own entry at the top,
 * selected and marked, so the control never reads "Default" for it.
 */
export function providerOptions(
  providers: AiProvider[],
  keptPin: string | null = null,
): ProviderOption[] {
  const options: ProviderOption[] = [];
  if (keptPin !== null) {
    options.push({
      value: KEPT_PIN_VALUE,
      label: `Unrecognized pin: ${keptPin}`,
      service: null,
      disabled: true,
      reason: null,
    });
  }
  options.push({
    value: DEFAULT_PROVIDER_VALUE,
    label: "Default",
    service: null,
    disabled: false,
    reason: null,
  });
  for (const provider of providers) {
    const reason = provider.configured ? null : (provider.reason ?? "Not configured");
    options.push({
      value: provider.id,
      label: reason === null ? provider.label : `${provider.label} — ${reason}`,
      service: provider.service,
      disabled: !provider.configured,
      reason,
    });
  }
  return options;
}

/** The value the Provider select must show for a draft. */
export function providerSelectValue(draft: LlmDraft): string {
  if (draft.pinKept !== null) return KEPT_PIN_VALUE;
  return draft.provider === null ? DEFAULT_PROVIDER_VALUE : draft.provider;
}

/**
 * The warning under the Provider control when its value cannot be picked right
 * now: the kept pin, or a saved provider that is not configured.
 */
export function providerWarning(draft: LlmDraft, providers: AiProvider[]): string | null {
  if (draft.pinKept !== null) {
    return `This role still has the old pin "${draft.pinKept}", which cannot be translated to a provider and model. Choose a provider and model above to replace it, or Default to inherit.`;
  }
  if (draft.provider === null || draft.provider === "") return null;
  const match = providers.find((provider) => provider.id === draft.provider);
  if (!match || match.configured) return null;
  const why = match.reason ?? "Not configured";
  return `The saved provider "${match.label}" is not configured (${why}). It stays selected until you change it, but the role cannot run with it.`;
}

/**
 * Line under the Provider control while it is on Default: what the default
 * provider IS — "Inherits openai (openrouter.ai)". The option says only
 * "Default"; a long list of provider and model inside the option was cut by
 * the width of the select. `null` when the Provider is not on Default, a kept
 * pin is in place, or `defaults` has not arrived.
 *
 * `defaults` is the `GET /ai/agent-defaults` answer of this screen; on the
 * agent-defaults screen pass the server's own `llm`, because there the saved
 * defaults are not an inheritance. `inherits.provider` / `...model` is then
 * `null` and the line says the config.toml fallback instead.
 */
export function providerInheritsText(
  inherits: { provider: string | null; model: string | null } | null,
  provs: AiProvider[],
): string | null {
  if (inherits === null) return null;
  if (inherits.provider === null || inherits.provider === "") return null;
  const service = provs.find((entry) => entry.id === inherits.provider)?.service ?? null;
  const provider = service ? `${inherits.provider} (${service})` : inherits.provider;
  const model = inherits.model ?? "";
  return model === "" ? `Inherits ${provider}` : `Inherits ${provider} · ${model}`;
}

/**
 * The line under the Provider control on the agent-defaults screen while it
 * is on Default: there the fallback is `[ai]` in config.toml, so it says so
 * instead of repeating the screen's own saved value. `null` when the Provider
 * is not on Default or a kept pin is in place.
 */
export function defaultsScreenFallbackText(draft: LlmDraft): string | null {
  if (draft.pinKept !== null) return null;
  if (draft.provider !== null && draft.provider !== "") return null;
  return `From config.toml`;
}

/**
 * The model shown INSIDE the Model field while it is disabled (no provider
 * chosen, or the provider is the Default that inherits): the model that would
 * be used. The field says `Choose a provider` only until there is an inherited
 * model to show. `null` when the field has no value to show disabled.
 */
export function inheritedModelValue(
  draft: LlmDraft,
  effective: AgentDefaultsResponse["effective"] | null,
  defaultsScreen: boolean,
): string | null {
  if (draft.pinKept !== null) return null;
  if (draft.provider !== null && draft.provider !== "") return null;
  if (defaultsScreen) return null;
  const model = effective?.model ?? null;
  return model === null || model === "" ? null : model;
}

// --- Default text for effort / thinking ----------------------------------

const NOT_LOADED = "not loaded";

function joinParts(parts: Array<string | null>): string {
  const clean = parts.filter((part): part is string => part !== null && part !== "");
  return clean.length === 0 ? "provider default" : clean.join(" · ");
}

function providerText(provider: string | null, provs: AiProvider[]): string | null {
  if (provider === null) return null;
  const service = provs.find((entry) => entry.id === provider)?.service ?? null;
  return service ? `${provider} (${service})` : provider;
}

/**
 * The "Default" text of the provider and model controls in a plain sentence:
 * what a role with everything on Default inherits, from `effective` of
 * `GET /ai/agent-defaults` (contract section 4). Kept for the inherit lines;
 * the Provider option itself says only "Default".
 */
export function defaultLabel(
  effective: AgentDefaultsResponse["effective"] | null,
  provs: AiProvider[],
): string {
  if (effective === null) return NOT_LOADED;
  return joinParts([providerText(effective.provider, provs), effective.model]);
}

/**
 * The Effort "Default" entry: the `effective.effort` (contract section 4).
 * `null` there reads "provider default".
 */
export function defaultEffortLabel(effective: AgentDefaultsResponse["effective"] | null): string {
  if (effective === null) return NOT_LOADED;
  return effective.effort === null ? "provider default" : effective.effort;
}

/**
 * The Thinking "Default" entry: the `effective.thinking` — never the effort.
 * `null` reads "provider default".
 */
export function defaultThinkingLabel(effective: AgentDefaultsResponse["effective"] | null): string {
  if (effective === null) return NOT_LOADED;
  return effective.thinking === null ? "provider default" : effective.thinking;
}

/**
 * What the agent-defaults screen says instead of `effective`: there `effective`
 * already includes what was saved on that screen, so the fallback is
 * `[ai]` in config.toml.
 */
export const DEFAULTS_SCREEN_DEFAULT = "from config.toml";

// --- Capability options (effort / thinking) ------------------------------

export interface CapabilityOption {
  /** `""` is the "Default" entry; a value is one of `values` or the draft's own. */
  value: string;
  label: string;
}

export interface CapabilityView {
  options: CapabilityOption[];
  /** The "Default (…)" entry text. */
  defaultLabel: string;
  disabled: boolean;
  /** Under the control: why it is disabled, unverified, assumed or unsupported. */
  note: string | null;
  /** The value the select must show: always the draft's own value. */
  value: string;
}

export const UNKNOWN_CAPABILITY_NOTE = "Not verified for this model.";
export const MANUAL_CAPABILITY_NOTE = "Typed by hand — capabilities are assumed.";
export const NOT_SUPPORTED_NOTE = "This model does not support it.";

/** Text of one capability value: `none` is a real choice, not "Default". */
export function capabilityValueLabel(field: "effort" | "thinking", value: string): string {
  if (field === "effort" && value === "none") return "None (no reasoning)";
  if (field === "thinking" && value === "on") return "On";
  if (field === "thinking" && value === "off") return "Off";
  return value.charAt(0).toUpperCase() + value.slice(1);
}

/** Whether the capabilities say the model refuses `selected`. */
function capabilityRefuses(capabilities: CapabilityValues | null, selected: string | null): boolean {
  if (capabilities === null || selected === null || selected === "") return false;
  return capabilities.support === "no" || !capabilities.values.includes(selected);
}

/**
 * The capability selector: "Default (…)" plus the server's `values`.
 *
 * The control ALWAYS shows the draft's own value: a chosen value outside
 * `values` (or with `support: "no"`) is added as its own option — "High (not
 * supported by this model)" — so the select never reads "Default" while the
 * draft keeps something else. "Default" stays selectable even with
 * `support: "no"`; that support only describes the model, not the draft.
 *
 * `capabilities === null` (list loading, failed, or no model to look at) means
 * the values are not known: the select is enabled, offers Default plus the
 * draft's own value, and says the capabilities are unknown.
 */
export function capabilityView(
  field: "effort" | "thinking",
  capabilities: CapabilityValues | null,
  selected: string | null,
  defaultLabelText: string,
  manual: boolean,
): CapabilityView {
  const defaultLabel = `Default (${defaultLabelText})`;
  const chosen = selected === null || selected === "" ? null : selected;
  const known = capabilities !== null;
  const values = capabilities?.values ?? [];
  const refused = capabilityRefuses(capabilities, chosen);
  const options: CapabilityOption[] = [{ value: "", label: defaultLabel }];
  for (const value of values) options.push({ value, label: capabilityValueLabel(field, value) });
  if (chosen !== null && !values.includes(chosen)) {
    const base = capabilityValueLabel(field, chosen);
    options.push({
      value: chosen,
      label: refused ? `${base} (not supported by this model)` : base,
    });
  }
  let note: string | null = null;
  if (manual) note = MANUAL_CAPABILITY_NOTE;
  else if (!known || capabilities.support === "unknown") note = UNKNOWN_CAPABILITY_NOTE;
  else if (capabilities.support === "no") note = NOT_SUPPORTED_NOTE;
  else if (refused) note = "This model does not admit the chosen value.";
  return {
    options,
    defaultLabel,
    disabled: false,
    note,
    value: chosen ?? "",
  };
}

// --- Finding the model ---------------------------------------------------

export type ModelSourceKind = "listed" | "manual" | "none";

export interface CapabilityOrigin {
  kind: ModelSourceKind;
  /** Where the capabilities came from; `null` when they are not known yet. */
  capabilities: CapabilitySource | null;
}

/**
 * Where the capabilities of the model the form points at come from.
 *
 * A provider that fails is still `200` with `error` (`models: []` or the last
 * list with `stale: true`); it is not an HTTP error. A model found in the list
 * is `listed`; one that is not there uses `manual_capabilities` of that list.
 * With no list at all (request failed) nothing is known: `none`.
 */
export function capabilitySource(list: AiModelsResponse | null, model: string | null): CapabilityOrigin {
  if (model === null || model === "") return { kind: "none", capabilities: null };
  if (!list) return { kind: "none", capabilities: null };
  const found = list.models.find((entry) => entry.id === model);
  if (found) {
    return { kind: "listed", capabilities: { effort: found.effort, thinking: found.thinking } };
  }
  return { kind: "manual", capabilities: list.manual_capabilities };
}

/**
 * What the capability selects (effort / thinking) look at.
 *
 * - `draft`: the form as it is now; it decides first.
 * - `saved`: the form as it was saved. On the agent-defaults screen it says
 *   whether the screen has its own saved default; on a role it never decides
 *   anything (Default means `effective`).
 * - `effective`: what a role on Default inherits, from `GET /ai/agent-defaults`;
 *   `null` until it arrives. On the agent-defaults screen it is the saved
 *   default when there is one and the config.toml fallback when there is none.
 * - `lists`: the model list of each provider, by provider id.
 * - `defaultsScreen`: the agent-defaults screen (`saved` matters there).
 */
export interface CapabilityLook {
  draft: LlmDraft;
  saved: LlmDraft;
  effective: AgentDefaultsResponse["effective"] | null;
  lists: Record<string, AiModelsResponse | null>;
  defaultsScreen: boolean;
}

/**
 * The model the capability selects describe.
 *
 * - a kept pin → nothing;
 * - the draft pins a model → that model;
 * - the draft has a provider chosen but no model yet → nothing (the model is
 *   not picked; the provider's list does not describe another model);
 * - the draft is on Default → `effective.model` on BOTH screens: on a role
 *   that is what a role on Default uses today; on the agent-defaults screen
 *   `effective` is the config.toml fallback only when nothing was saved there
 *   (see `capabilityControls` for the saved case);
 * - a draft with a model but no provider → the model only.
 */
export function capabilityModelId(look: CapabilityLook): string | null {
  if (look.draft.pinKept !== null) return null;
  const hasProvider = look.draft.provider !== null && look.draft.provider !== "";
  const hasModel = look.draft.model !== null && look.draft.model !== "";
  if (hasModel) return look.draft.model;
  if (hasProvider) return null;
  return look.effective?.model ?? null;
}

/** The provider whose list holds the capabilities' model (same order as `capabilityModelId`). */
export function capabilityProviderId(look: CapabilityLook): string | null {
  if (look.draft.pinKept !== null) return null;
  const hasProvider = look.draft.provider !== null && look.draft.provider !== "";
  const hasModel = look.draft.model !== null && look.draft.model !== "";
  if (hasProvider) return look.draft.provider;
  if (hasModel) return null;
  return look.effective?.provider ?? null;
}

/**
 * The agent-defaults screen with the draft on Default and something SAVED:
 * there `effective` already describes the saved default, so its capabilities
 * cannot be told apart from `effective` — the contract's `manual_capabilities`
 * of the `effective` provider's list are used, with the "not verified" note.
 */
function defaultsScreenManual(look: CapabilityLook): boolean {
  if (!look.defaultsScreen) return false;
  if (look.draft.pinKept !== null) return false;
  if (look.draft.provider !== null && look.draft.provider !== "") return false;
  if (look.draft.model !== null && look.draft.model !== "") return false;
  const saved = look.saved;
  return saved.pinKept === null && (saved.provider !== null || saved.model !== null);
}

/**
 * Capabilities for the capability selects, from the list of
 * `capabilityProviderId` and the model `capabilityModelId` (see there).
 */
export function capabilityControls(look: CapabilityLook): CapabilityOrigin {
  const model = capabilityModelId(look);
  if (model === null) return { kind: "none", capabilities: null };
  const provider = capabilityProviderId(look);
  const list = provider === null ? null : (look.lists[provider] ?? null);
  if (defaultsScreenManual(look)) {
    return list === null
      ? { kind: "none", capabilities: null }
      : { kind: "manual", capabilities: list.manual_capabilities };
  }
  return capabilitySource(list, model);
}

/**
 * The list the capabilities of `capabilityModelId` come from — the list of
 * `capabilityProviderId`, or `null` when there is no provider to ask.
 */
export function capabilityList(look: CapabilityLook): AiModelsResponse | null {
  const provider = capabilityProviderId(look);
  return provider === null ? null : (look.lists[provider] ?? null);
}

/**
 * The note under the model field when the model is not in the provider's list.
 * `typedByHand` is an id the visitor just typed — that is `manual`, not "not
 * in the list". A saved model outside the list, or one that could not be
 * checked because the request itself failed, is said so.
 */
export function modelListNote(
  list: AiModelsResponse | null,
  model: string | null,
  typedByHand: boolean,
): string | null {
  if (model === null || model === "" || typedByHand) return null;
  if (list === null) return "This model could not be checked against the provider's list.";
  if (capabilitySource(list, model).kind === "listed") return null;
  return "This model is not in the provider's list.";
}

/**
 * The error/stale/empty notes of the model field. `null` when all is well.
 * With `stale` the last list is still offered (and a typed id is allowed).
 */
export function modelListNotice(list: AiModelsResponse | null): string | null {
  if (!list) return null;
  const parts: string[] = [];
  if (list.error !== null) parts.push(list.error.message);
  else if (list.models.length === 0) parts.push("The provider returned an empty model list.");
  if (list.stale) {
    parts.push(
      list.fetched_at
        ? `Showing the last list the server cached (from ${formatTimestamp(list.fetched_at)}).`
        : "Showing the last list the server cached.",
    );
  }
  return parts.length === 0 ? null : parts.join(" ");
}

/**
 * Whether the model field accepts a free-text id: the provider failed (`error`)
 * or nothing could be loaded (empty list). With a `stale` list the visitor can
 * both pick from the list and type an id.
 */
export function modelFieldAcceptsTyping(list: AiModelsResponse | null): boolean {
  if (list === null) return true;
  return list.error !== null || list.models.length === 0;
}

/** Whether the model field offers the list as a combobox. */
export function modelFieldShowsList(list: AiModelsResponse | null): boolean {
  return list !== null && list.models.length > 0;
}

// --- Reconciling when the model changes ----------------------------------

export interface ReconcileResult {
  next: LlmDraft;
  /** Set when a chosen value was no longer offered and went back to Default. */
  notice: string | null;
}

/** The reason a chosen capability value cannot stay, or `null` when it can. */
function capabilityRefusal(
  field: "effort" | "thinking",
  chosen: string,
  capabilities: CapabilitySource | null,
): string | null {
  const cap = capabilities?.[field] ?? null;
  if (cap === null) return null;
  if (cap.support === "no" || !cap.values.includes(chosen)) {
    return `${field} "${chosen}" is not supported by this model`;
  }
  return null;
}

/**
 * Apply a newly chosen model: keep `effort`/`thinking` when the new model can
 * take them, otherwise move them back to Default and say so — never silently.
 */
export function reconcileModelChange(
  draft: LlmDraft,
  model: string | null,
  capabilities: CapabilitySource | null,
): ReconcileResult {
  const next: LlmDraft = { ...draft, model, pinKept: null };
  const dropped: string[] = [];
  for (const field of ["effort", "thinking"] as const) {
    const chosen = draft[field];
    if (chosen === null) continue;
    const refusal = capabilityRefusal(field, chosen, capabilities);
    if (refusal !== null) {
      next[field] = null;
      dropped.push(refusal);
    }
  }
  if (dropped.length === 0) return { next, notice: null };
  return {
    next,
    notice: `${dropped.join(" and ")} — reset to Default.`,
  };
}

/**
 * Apply a provider change. Default puts provider and model on `null` (and
 * replaces a kept pin: Default is an explicit choice); any other provider
 * clears the model and the kept pin. Choosing the same provider changes nothing.
 */
export function chooseProvider(draft: LlmDraft, value: string): LlmDraft {
  const nextProvider = value === "" ? null : value;
  if (draft.pinKept !== null) return { ...draft, pinKept: null, provider: nextProvider, model: null };
  if (nextProvider === draft.provider) return draft;
  return { ...draft, provider: nextProvider, model: null };
}

/** Apply a model picked from the list or typed by hand. */
export function chooseModel(
  draft: LlmDraft,
  model: string | null,
  capabilities: CapabilitySource | null,
): ReconcileResult {
  const trimmed = model === null ? null : model.trim();
  const nextModel = trimmed === "" ? null : trimmed;
  return reconcileModelChange(draft, nextModel, capabilities);
}

// --- Combobox ------------------------------------------------------------

/** One entry of the model list, as the combobox shows it. */
export interface ModelOption {
  id: string;
  name: string;
}

/**
 * The list the combobox shows: the whole list until the visitor types, then
 * the entries whose `id` or `name` contains the text (case-insensitive). The
 * current model is marked by the caller, never by filtering.
 * `typedText === null` means "nothing typed yet" (show everything).
 */
export function filterModelOptions(
  models: ModelOption[],
  typedText: string | null,
): ModelOption[] {
  if (typedText === null) return models;
  const needle = typedText.trim().toLowerCase();
  if (needle.length === 0) return models;
  return models.filter(
    (m) => m.id.toLowerCase().includes(needle) || m.name.toLowerCase().includes(needle),
  );
}

/**
 * Index of the current model inside `options`, or `0` (or `-1` when empty).
 * `count` lets the index include the trailing "Use" row: the list is
 * highlighted on its first row when the current model is not among the
 * matches.
 */
export function activeIndexForModel(
  options: ModelOption[],
  currentModel: string | null,
  count: number = options.length,
): number {
  if (count === 0) return -1;
  const index = options.findIndex((option) => option.id === currentModel);
  return index >= 0 ? index : 0;
}

/** Arrow navigation over `options`, clamped to its ends. */
export function moveActiveIndex(current: number, delta: -1 | 1, count: number): number {
  if (count === 0) return -1;
  if (current < 0) return delta > 0 ? 0 : count - 1;
  return Math.max(0, Math.min(count - 1, current + delta));
}

// --- "Use "<text>"" entry (stale + error, typed id) -----------------------

/**
 * The trailing entry of the combobox that commits the typed text as the model
 * id: `{ kind: "use", text }` — shown as `Use "<text>"` — or `null` when there
 * is no such entry.
 *
 * Only when the list is on screen AND typing is allowed (`stale` + `error`,
 * the case the contract names): with the list visible the input only filters,
 * so without this entry the visitor cannot commit an id by hand. It never
 * shows when the typed text is empty or already an exact model id (that one
 * is in the list), so Enter on an exact match still picks the model.
 */
export interface UseTypedEntry {
  kind: "use";
  text: string;
  label: string;
}

/**
 * The combobox's row count: the matching models plus the "Use" entry when it
 * exists. `moveActiveIndex` and `activeIndexForModel` take this count.
 */
export function comboRowCount(matches: ModelOption[], entry: UseTypedEntry | null): number {
  return matches.length + (entry === null ? 0 : 1);
}

export function typedModelEntry(
  typedText: string | null,
  shownList: boolean,
  acceptsTyping: boolean,
  models: ModelOption[],
): UseTypedEntry | null {
  if (typedText === null || !shownList || !acceptsTyping) return null;
  const text = typedText.trim();
  if (text === "") return null;
  if (models.some((m) => m.id === text)) return null;
  return { kind: "use", text, label: `Use "${text}"` };
}

/** The rows of the open list: the matching models, then the "Use" entry (if any). */
export type ComboRow =
  | { kind: "model"; index: number; option: ModelOption }
  | { kind: "use"; index: number; entry: UseTypedEntry };

export function comboRows(matches: ModelOption[], entry: UseTypedEntry | null): ComboRow[] {
  const rows: ComboRow[] = matches.map((option, index) => ({ kind: "model", index, option }));
  if (entry !== null) rows.push({ kind: "use", index: rows.length, entry });
  return rows;
}

/** "No model matches." only when neither a model nor the "Use" entry is shown. */
export function comboHasRows(matches: ModelOption[], entry: UseTypedEntry | null): boolean {
  return matches.length > 0 || entry !== null;
}

// --- model_route notices -------------------------------------------------

const SOURCE_TEXT: Record<string, string> = {
  role: "role",
  agent_default: "PwnAgent default",
  ai_config: "config.toml",
  none: "provider default",
};

/** "role" / "PwnAgent default" / "config.toml" / "provider default". */
export function sourceLabel(source: string): string {
  return SOURCE_TEXT[source] ?? source;
}

/** The provider/model the role will use. */
export function routeModelText(route: ModelRoute): string {
  return `${route.provider}/${route.model}`;
}

/** One line: what will be used and where each part came from. */
export function routeText(route: ModelRoute): string {
  const effort = route.effort === null ? "provider default" : route.effort;
  const thinking = route.thinking === null ? "provider default" : route.thinking;
  return `Will use: ${routeModelText(route)} · effort ${effort} · thinking ${thinking}`;
}

export function routeOriginText(route: ModelRoute): string {
  return `model from ${sourceLabel(route.sources.model)} · effort from ${sourceLabel(route.sources.effort)} · thinking from ${sourceLabel(route.sources.thinking)}`;
}

export function routeIgnoredText(route: ModelRoute): string[] {
  return route.ignored.map(
    (entry) => `${entry.field} "${entry.value}" will not be sent: ${entry.reason}`,
  );
}

/** The card line: the model that will be used, and a mark when not usable. */
export function cardRouteLine(route: ModelRoute | null | undefined): {
  model: string | null;
  /** Short text for the mark; `null` when the route is fine. */
  mark: string | null;
  /** Long text for the `title` attribute. */
  title: string | null;
} {
  if (!route) return { model: null, mark: null, title: null };
  const model = route.model ? route.model : null;
  if (route.usable) return { model, mark: null, title: null };
  return {
    model,
    mark: "Not usable",
    title: route.reason ?? "Not usable as configured",
  };
}

/**
 * The "Will use" line describes what is saved. When the draft has changes the
 * line still shows the saved route, flagged so nobody reads it as the new one.
 */
export function routeIsStale(
  route: ModelRoute | null | undefined,
  draft: LlmDraft,
  saved: LlmDraft,
): boolean {
  return Boolean(route) && draftTouched(draft, saved);
}

export type { LlmEffort, LlmThinking };
