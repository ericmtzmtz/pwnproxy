/**
 * Per-provider model list fetches for `LlmFields`: list, loading, error and
 * the in-flight request of EACH provider, kept apart.
 *
 * A provider asked once and answered well is not asked again during the
 * opening; a failed or cancelled one is asked again when the visitor comes
 * back; unmount cancels everything in flight.
 *
 * Contract: `openspec/changes/pwnagent-framework-gaps/contracts/role-models-api.md`
 * section 2. The transport is injected (`fetchList`).
 */

import type { AiModelsResponse, AiProviderId } from "../../api/ai/types.ts";

/** What is known about one provider's list right now. */
export interface ProviderListState {
  /** Last good answer, or a `200` with `error` (its `manual_capabilities` counts); `null` until one lands. */
  list: AiModelsResponse | null;
  /** Why it failed, ready to show; `null` when all is well. */
  error: string | null;
  loading: boolean;
}

const EMPTY_STATE: ProviderListState = { list: null, error: null, loading: false };

/** `listAiModels`'s shape: (provider, refresh, signal) => promise. */
export type FetchModelList = (
  provider: AiProviderId,
  refresh: boolean,
  signal: AbortSignal,
) => Promise<AiModelsResponse>;

export interface ModelActionsOptions {
  fetchList: FetchModelList;
  /** Called with the whole snapshot after every change. */
  onChange: (states: Record<string, ProviderListState>) => void;
  /** Turns a thrown value into the text to show. */
  errorText?: (err: unknown) => string;
}

export interface ModelActions {
  /** Provider the list is needed for now; `null` when none. */
  ensure(provider: string | null): void;
  /** Explicit Refresh (skips the server cache): always one new request. */
  refresh(provider: string): void;
  /** Retry a provider whose last answer failed: one new request. */
  retry(provider: string): void;
  /** Cancel everything in flight; no answer after this changes anything. */
  cancelAll(): void;
}

interface Entry {
  state: ProviderListState;
  /** Ticket of the request that owns the slot, `0` when none is in flight. */
  ticket: number;
  controller: AbortController | null;
}

/** The three providers of contract section 1; only they have a models route. */
const PROVIDER_IDS: readonly string[] = ["openai", "anthropic", "ollama"];

function isProviderId(provider: string): provider is AiProviderId {
  return PROVIDER_IDS.includes(provider);
}

export function createModelActions(options: ModelActionsOptions): ModelActions {
  const { fetchList, onChange, errorText = defaultErrorText } = options;
  const entries = new Map<string, Entry>();
  let nextTicket = 0;
  let cancelled = false;

  function publish(): void {
    const states: Record<string, ProviderListState> = {};
    for (const [provider, entry] of entries) states[provider] = entry.state;
    onChange(states);
  }

  function entryFor(provider: string): Entry {
    let entry = entries.get(provider);
    if (!entry) {
      entry = { state: EMPTY_STATE, ticket: 0, controller: null };
      entries.set(provider, entry);
    }
    return entry;
  }

  function start(provider: string, refresh: boolean): void {
    if (cancelled || provider === "") return;
    const entry = entryFor(provider);
    // One request per provider at a time.
    if (entry.ticket !== 0) return;
    nextTicket += 1;
    const ticket = nextTicket;
    const controller = new AbortController();
    entry.ticket = ticket;
    entry.controller = controller;
    entry.state = { ...entry.state, loading: true, error: null };
    publish();

    fetchList(provider as AiProviderId, refresh, controller.signal).then(
      (answer) => {
        if (cancelled || entry.ticket !== ticket) return;
        entry.ticket = 0;
        entry.controller = null;
        // A `200` with `error` still carries `manual_capabilities` (contract
        // lines 81-93): the answer stays as the list, and its error is shown.
        entry.state = {
          list: answer,
          error: answer.error === null ? null : answer.error.message,
          loading: false,
        };
        publish();
      },
      (err: unknown) => {
        if (cancelled || entry.ticket !== ticket) return;
        entry.ticket = 0;
        entry.controller = null;
        // Keep the last good list if there was one: the visitor still has
        // something to pick from while the failure is on screen.
        entry.state = {
          list: entry.state.list,
          error: errorText(err),
          loading: false,
        };
        publish();
      },
    );
  }

  return {
    ensure(provider: string | null): void {
      if (provider === null || !isProviderId(provider)) return;
      const entry = entries.get(provider);
      // In flight: nothing to do. Asked once and answered well (no error):
      // no second request. A provider whose last answer failed is asked again.
      if (entry !== undefined && entry.ticket !== 0) return;
      if (entry !== undefined && entry.state.error === null) return;
      start(provider, false);
    },
    refresh(provider: string): void {
      if (!isProviderId(provider)) return;
      start(provider, true);
    },
    retry(provider: string): void {
      if (!isProviderId(provider)) return;
      start(provider, false);
    },
    cancelAll(): void {
      cancelled = true;
      for (const entry of entries.values()) {
        entry.ticket = 0;
        entry.controller?.abort();
        entry.controller = null;
      }
    },
  };
}

function defaultErrorText(err: unknown): string {
  if (err instanceof Error && err.message) return err.message;
  return "The model list could not be loaded.";
}
