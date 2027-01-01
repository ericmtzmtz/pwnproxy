/** @jsxImportSource preact */
import { useEffect, useState } from "preact/hooks";
import { getAgentDefaults, listAiProviders, putAgentDefaults } from "@/api/ai/calls";
import { LlmRequestError } from "@/api/ai/errorDetail";
import { whoAmI } from "@/api/auth/calls";
import type { AgentDefaultsResponse, AiProvider } from "@/api/ai/types";
import { LlmFields } from "./LlmFields";
import {
  EMPTY_LLM,
  DEFAULTS_SCREEN_DEFAULT,
  decideUpdate,
  draftFromLlm,
  draftTouched,
  llmFromDraft,
  sourceLabel,
  type LlmDraft,
} from "./llmFieldsModel";

/**
 * "Agent model defaults" in Settings: the four model fields a PwnAgent role
 * inherits when its own are on Default (contract section 4). Read with any
 * token; written with `PUT /ai/agent-defaults`, `full` scope only (`403`
 * otherwise — the form then says so and keeps the Save disabled).
 *
 * On this screen the Default entries say `from config.toml`, NOT the
 * `effective` value: `effective` already includes what is saved here, so it is
 * not "what I inherit if I pick Default".
 *
 * A change applies to tasks that START after saving (section 6).
 */

function errorText(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback;
}

function routesUnavailable(err: unknown): string {
  if (err instanceof LlmRequestError) return `The model routes answered: ${err.message}`;
  if (err instanceof Error && err.name === "TypeError") {
    return "Could not reach the API to read the model options.";
  }
  return errorText(err, "The model options are not available.");
}

export function AgentDefaultsSection() {
  const [providers, setProviders] = useState<AiProvider[] | null>(null);
  const [defaults, setDefaults] = useState<AgentDefaultsResponse | null>(null);
  const [routesError, setRoutesError] = useState<string | null>(null);
  const [draft, setDraft] = useState<LlmDraft>(EMPTY_LLM);
  const [saved, setSaved] = useState<LlmDraft>(EMPTY_LLM);
  const [scope, setScope] = useState<"full" | "agent" | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [fieldError, setFieldError] = useState<{ field: string | null; message: string } | null>(null);
  const [loaded, setLoaded] = useState(false);

  async function load(): Promise<void> {
    setRoutesError(null);
    try {
      const [providerList, answer] = await Promise.all([listAiProviders(), getAgentDefaults()]);
      setProviders(providerList.providers);
      setDefaults(answer);
      const start = draftFromLlm(answer.llm);
      setSaved(start);
      setDraft(start);
    } catch (err) {
      setProviders(null);
      setDefaults(null);
      setRoutesError(routesUnavailable(err));
    } finally {
      setLoaded(true);
    }
  }

  useEffect(() => {
    void load();
    // Scope read once, like the plugin config panel does; a new token reloads
    // the page.
    whoAmI()
      .then((answer) => setScope(answer.scope))
      .catch(() => setScope(null));
  }, []);

  async function onSave(ev: Event): Promise<void> {
    ev.preventDefault();
    const decision = decideUpdate(draft, saved);
    if (decision.block) {
      setFieldError({ field: decision.block.field, message: decision.block.message });
      setError(null);
      return;
    }
    setFieldError(null);
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      // The body is the `llm` object directly, all four fields: untouched sends
      // the saved four (nothing changes); touched sends the edited four.
      const answer = await putAgentDefaults(decision.llm ?? llmFromDraft(saved));
      setDefaults(answer);
      const start = draftFromLlm(answer.llm);
      setSaved(start);
      setDraft(start);
      setNotice(
        "Defaults saved. They apply to the tasks that start after this — a task already running keeps the model it started with.",
      );
    } catch (err) {
      if (err instanceof LlmRequestError) {
        if (err.status === 403) {
          setScope("agent");
          setError(
            "Saving agent defaults needs an API token of scope “full”. The stored token can read them but not write them.",
          );
        } else {
          if (err.field !== null) setFieldError({ field: err.field, message: err.message });
          setError(err.message);
        }
      } else {
        setError(errorText(err, "Failed to save the agent defaults."));
      }
    } finally {
      setSaving(false);
    }
  }

  const canWrite = scope !== "agent";
  // The defaults screen is not a role: its effective values are what a role
  // on Default inherits. Shown as a sentence of the server's answer, not as a
  // role route (no `model_route` exists here).
  const effectiveLine =
    defaults === null
      ? null
      : `A role on Default inherits ${defaults.effective.provider ?? "no provider"}${
          defaults.effective.model ? `/${defaults.effective.model}` : ""
        } · effort ${defaults.effective.effort ?? "provider default"} · thinking ${
          defaults.effective.thinking ?? "provider default"
        }.`;
  const effectiveOrigin =
    defaults === null
      ? null
      : `model from ${sourceLabel(defaults.sources.model)} · effort from ${sourceLabel(defaults.sources.effort)} · thinking from ${sourceLabel(defaults.sources.thinking)}`;
  const stale = defaults !== null && draftTouched(draft, saved);

  return (
    <section id="agent-models" class="scroll-mt-6">
      <h2 class="text-sm font-semibold text-neutral-50">Agent model defaults</h2>
      <p class="mt-1 max-w-prose text-xs text-muted-500">
        The model, effort and thinking a PwnAgent role inherits when its own field is on Default.
        They do not affect the Cartographer, triage or reports (those follow{" "}
        <span class="font-mono">[ai]</span> in config.toml). Stored in the agents catalog; the UI
        never writes config.toml.
      </p>

      {!loaded ? (
        <p class="mt-2 text-xs text-muted-500" role="status" aria-busy="true">
          Loading…
        </p>
      ) : routesError !== null ? (
        <div role="alert" class="mt-2 rounded-md border border-warning-800/60 bg-warning-900/20 px-3 py-2">
          <p class="text-xs font-medium text-warning-300">Model defaults unavailable</p>
          <p class="mt-0.5 text-xs text-neutral-300">{routesError}</p>
          <button
            type="button"
            onClick={() => void load()}
            class="mt-1.5 rounded-md border border-neutral-700 px-2.5 py-1 text-xs font-medium text-neutral-200 hover:bg-neutral-800"
          >
            Retry
          </button>
        </div>
      ) : (
        <form onSubmit={onSave} class="mt-3 space-y-3">
          {error !== null ? (
            <p
              role="alert"
              class="rounded-md border border-danger-800 bg-danger-900/20 px-3 py-2 text-xs text-danger-300"
            >
              {error}
            </p>
          ) : null}
          {notice !== null ? (
            <p
              role="status"
              class="rounded-md border border-neutral-800 bg-neutral-900 px-3 py-2 text-xs text-neutral-300"
            >
              {notice}
            </p>
          ) : null}

          <LlmFields
            draft={draft}
            onDraft={setDraft}
            saved={saved}
            providers={providers}
            defaults={defaults}
            routesError={null}
            onRetry={() => void load()}
            fieldError={fieldError}
            defaultFallbackLabel={DEFAULTS_SCREEN_DEFAULT}
          />

          {effectiveLine !== null ? (
            <div class="rounded-md border border-neutral-800 bg-neutral-900 px-3 py-2">
              <p class="text-xs text-neutral-300">
                {effectiveLine}
                {stale ? " (unsaved changes — saving changes this.)" : ""}
              </p>
              {effectiveOrigin !== null ? (
                <p class="mt-0.5 text-[11px] text-neutral-400">{effectiveOrigin}</p>
              ) : null}
              {defaults && !defaults.usable ? (
                <p class="mt-0.5 text-[11px] text-warning-300">
                  Not usable: {defaults.reason ?? "no reason given"}
                </p>
              ) : null}
            </div>
          ) : null}

          {!canWrite ? (
            <p class="text-xs text-warning-300">
              Saving agent defaults needs a token of scope “full”; the stored token only reads them.
            </p>
          ) : null}
          <button
            type="submit"
            disabled={saving || !canWrite}
            class="rounded-md bg-solid px-3 py-1.5 text-xs font-medium text-white hover:bg-solid-hover disabled:opacity-50"
          >
            {saving ? "Saving…" : "Save defaults"}
          </button>
        </form>
      )}
    </section>
  );
}
