/** @jsxImportSource preact */
import { useEffect, useRef, useState } from "preact/hooks";
import {
  getNotificationSettings,
  patchNotificationSettings,
  testNotifications,
} from "@/api/notifications/calls";
import { NotificationRequestError } from "@/api/notifications/errorDetail";
import type {
  ChannelName,
  NotificationSettings,
  NotificationSettingsPatch,
} from "@/api/notifications/types";
import { whoAmI } from "@/api/auth/calls";
import {
  BTN,
  BTN_DANGER,
  BTN_PRIMARY,
  FIELD_LABEL_CLS,
  INPUT_CLS,
} from "@/components/agents/agentsUi";
import {
  CHANNEL_SPECS,
  ENABLED_FIELD,
  EVENT_LABELS,
  EVENT_NAMES,
  SECRET_FIELD,
  canRemoveSecret,
  canSendTest,
  canWrite,
  changesFromDraft,
  draftAfterSecretRemoval,
  draftFromSettings,
  draftTouched,
  errorSlot,
  fieldIsPlainText,
  fieldIsSecret,
  fieldPath,
  fieldText,
  rateLimitedMessage,
  readTestResults,
  removeSecretPatch,
  secretLabel,
  secretPresence,
  setChannelSwitch,
  setFieldText,
  textFieldValue,
  touchTextField,
  type FieldError,
  type NotificationDraft,
  type TestResultView,
} from "./notificationsModel";

/**
 * "Notifications" in Settings: the outbound alerts of design D10 (Telegram,
 * Discord, Slack, generic `https` webhook). Contract: `docs/api.md`,
 * "Notifications (outbound alerts)".
 *
 * Read with any token; `PATCH` and `POST /test` need `full` (`403` with an
 * `agent` token, which then disables every control and says why).
 *
 * Nothing here computes its own state: `ready`, `reason` and `{set}` come
 * from the server. A secret is never shown back — its input is always empty,
 * is sent only when something new was typed, and its value is cleared from the
 * state as soon as the server confirms the save. A `422` names a field and is
 * painted next to that input; after an error the typed text stays where it is.
 */

type Scope = "full" | "agent" | null;

function errorText(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback;
}

export function NotificationsSection() {
  const [settings, setSettings] = useState<NotificationSettings | null>(null);
  const [draft, setDraft] = useState<NotificationDraft | null>(null);
  const [scope, setScope] = useState<Scope>(null);
  const [loaded, setLoaded] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fieldError, setFieldError] = useState<FieldError | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [testing, setTesting] = useState<ChannelName | null>(null);
  const [testResults, setTestResults] = useState<TestResultView[] | null>(null);
  const [testError, setTestError] = useState<string | null>(null);
  const [confirmRemove, setConfirmRemove] = useState<ChannelName | null>(null);

  // Load and save share this ticket; the test has its own so a save never
  // cancels an in-flight test, and a test never cancels a save.
  const actionTicket = useRef(0);
  const testTicket = useRef(0);
  const closed = useRef(false);

  async function load(): Promise<void> {
    const mine = actionTicket.current + 1;
    actionTicket.current = mine;
    setLoadError(null);
    try {
      const answer = await getNotificationSettings();
      if (closed.current || actionTicket.current !== mine) return;
      setSettings(answer);
      setDraft(draftFromSettings(answer));
    } catch (err) {
      if (closed.current || actionTicket.current !== mine) return;
      setSettings(null);
      setDraft(null);
      setLoadError(errorText(err, "Could not read the notification settings."));
    } finally {
      if (!closed.current && actionTicket.current === mine) setLoaded(true);
    }
  }

  useEffect(() => {
    void load();
    whoAmI()
      .then((answer) => {
        if (!closed.current) setScope(answer.scope);
      })
      .catch(() => {
        if (!closed.current) setScope(null);
      });
    return () => {
      closed.current = true;
    };
  }, []);

  function edit(next: NotificationDraft): void {
    setDraft(next);
    setNotice(null);
    setTestResults(null);
    setTestError(null);
  }

  function clearFieldErrorFor(field: string | null): void {
    setFieldError((prev) => (prev !== null && prev.field === field ? null : prev));
  }

  function onField(channel: ChannelName, field: string, value: string): void {
    if (draft === null) return;
    let next: NotificationDraft = {
      ...draft,
      channels: setFieldText(draft.channels, channel, field, value),
    };
    if (fieldIsPlainText(channel, field)) next = touchTextField(next, channel, field);
    clearFieldErrorFor(fieldPath(channel, field));
    edit(next);
  }

  function onChannelSwitch(channel: ChannelName, enabled: boolean): void {
    if (draft === null) return;
    clearFieldErrorFor(fieldPath(channel, ENABLED_FIELD));
    edit(setChannelSwitch(draft, channel, enabled));
  }

  async function onSave(ev: Event): Promise<void> {
    ev.preventDefault();
    if (draft === null || settings === null) return;
    const patch: NotificationSettingsPatch = changesFromDraft(draft, settings);
    if (Object.keys(patch).length === 0) return;
    setSaving(true);
    setError(null);
    setFieldError(null);
    setNotice(null);
    const mine = actionTicket.current + 1;
    actionTicket.current = mine;
    try {
      const saved = await patchNotificationSettings(patch);
      if (closed.current || actionTicket.current !== mine) return;
      setSettings(saved);
      // The draft comes straight from the server's answer: a saved secret never
      // stays in the state, and the inputs are disabled while saving so there
      // is no text typed during the request to keep.
      setDraft(draftFromSettings(saved));
      // A test whose answer predates this save no longer describes what is
      // stored, so it is dropped.
      testTicket.current += 1;
      setTesting(null);
      setTestResults(null);
      setTestError(null);
      setNotice("Saved. The change applies to the next alert, with no restart.");
    } catch (err) {
      if (closed.current || actionTicket.current !== mine) return;
      if (err instanceof NotificationRequestError) {
        if (err.status === 403) {
          setScope("agent");
          setError(
            "Saving notification settings needs an API token of scope “full”. The stored token can read them but not write them.",
          );
        } else {
          const slot = errorSlot(err.field);
          if (slot.kind === "channel" && err.field !== null) {
            setFieldError({ field: err.field, message: err.message });
          } else {
            setError(err.message);
          }
        }
      } else {
        setError(errorText(err, "Failed to save the notification settings."));
      }
    } finally {
      if (!closed.current && actionTicket.current === mine) setSaving(false);
    }
  }

  async function onTest(channel: ChannelName): Promise<void> {
    const mine = testTicket.current + 1;
    testTicket.current = mine;
    setTesting(channel);
    setTestError(null);
    setTestResults(null);
    setError(null);
    try {
      const answer = await testNotifications(channel);
      if (closed.current || testTicket.current !== mine) return;
      const results = readTestResults(answer);
      if (results === null) {
        setTestError("The test answer did not have the expected shape.");
        return;
      }
      setTestResults(results);
    } catch (err) {
      if (closed.current || testTicket.current !== mine) return;
      if (err instanceof NotificationRequestError) {
        if (err.status === 403) {
          setScope("agent");
          setTestError(
            "Sending a test notification needs an API token of scope “full”. The stored token can read the settings but not send a test.",
          );
        } else if (err.status === 429) {
          setTestError(rateLimitedMessage(err.retryAfterSeconds));
        } else {
          setTestError(err.message);
        }
      } else {
        setTestError(errorText(err, "Failed to send the test notification."));
      }
    } finally {
      if (!closed.current && testTicket.current === mine) setTesting(null);
    }
  }

  async function onRemoveSecret(channel: ChannelName): Promise<void> {
    setConfirmRemove(null);
    setSaving(true);
    setError(null);
    setFieldError(null);
    setNotice(null);
    const mine = actionTicket.current + 1;
    actionTicket.current = mine;
    try {
      const saved = await patchNotificationSettings(removeSecretPatch(channel));
      if (closed.current || actionTicket.current !== mine) return;
      setSettings(saved);
      setDraft((prev) =>
        prev === null ? draftFromSettings(saved) : draftAfterSecretRemoval(prev, channel),
      );
      testTicket.current += 1;
      setTesting(null);
      setTestResults(null);
      setNotice("Saved.");
    } catch (err) {
      if (closed.current || actionTicket.current !== mine) return;
      if (err instanceof NotificationRequestError && err.status === 403) {
        setScope("agent");
        setError(
          "Removing a stored secret needs an API token of scope “full”. The stored token can read the settings but not write them.",
        );
      } else {
        setError(errorText(err, "Failed to remove the stored secret."));
      }
    } finally {
      if (!closed.current && actionTicket.current === mine) setSaving(false);
    }
  }

  const writable = canWrite(scope);
  const touched = draft !== null && settings !== null && draftTouched(draft, settings);
  const testable = canSendTest(touched, saving);

  return (
    <section id="notifications" class="scroll-mt-6">
      <h2 class="text-sm font-semibold text-neutral-50">Notifications</h2>
      <p class="mt-1 max-w-prose text-xs text-muted-500">
        Outbound alerts for the PwnAgent runs: Telegram, Discord, Slack and a generic{" "}
        <span class="font-mono">https</span> webhook. Stored globally, not per session. Nothing is
        sent until the global switch, the channel switch, the channel being ready and the event are
        all on.
      </p>

      {!loaded ? (
        <p class="mt-2 text-xs text-muted-500" role="status" aria-busy="true">
          Loading…
        </p>
      ) : loadError !== null ? (
        <div
          role="alert"
          class="mt-2 rounded-md border border-warning-800/60 bg-warning-900/20 px-3 py-2"
        >
          <p class="text-xs font-medium text-warning-300">Notifications unavailable</p>
          <p class="mt-0.5 text-xs text-neutral-300">{loadError}</p>
          <button type="button" onClick={() => void load()} class={`mt-1.5 ${BTN}`}>
            Retry
          </button>
        </div>
      ) : settings === null || draft === null ? null : (
        <form onSubmit={onSave} class="mt-3 space-y-4">
          {!writable ? (
            <p class="rounded-md border border-warning-800/60 bg-warning-900/20 px-3 py-2 text-xs text-warning-300">
              The stored API token only reads these settings. Saving, removing a secret and sending
              a test need a token of scope “full”.
            </p>
          ) : null}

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

          <div class="space-y-2">
            <label class="flex items-center gap-2 text-xs font-medium text-neutral-100">
              <input
                type="checkbox"
                checked={draft.enabled}
                disabled={!writable || saving}
                onChange={(ev) => edit({ ...draft, enabled: ev.currentTarget.checked })}
              />
              Notifications on
            </label>
            <label class="flex items-start gap-2 text-xs font-medium text-neutral-100">
              <input
                type="checkbox"
                class="mt-0.5"
                checked={draft.includeDetails}
                disabled={!writable || saving}
                onChange={(ev) => edit({ ...draft, includeDetails: ev.currentTarget.checked })}
              />
              <span>
                Include details
                <span class="mt-0.5 block max-w-prose text-[11px] font-normal text-muted-500">
                  Adds the title of the task or candidate to the alert. A title is written by a
                  model and may name the host, a path or the vulnerability — that text leaves for a
                  third-party service. Evidence, requests, responses, headers, question text and
                  secrets are never sent.
                </span>
              </span>
            </label>
          </div>

          <fieldset class="space-y-2">
            <legend class="text-xs font-semibold text-neutral-100">Events</legend>
            {EVENT_NAMES.map((name) => {
              const meta = EVENT_LABELS[name];
              return (
                <label key={name} class="flex items-start gap-2 text-xs text-neutral-200">
                  <input
                    type="checkbox"
                    class="mt-0.5"
                    checked={draft.events[name]}
                    disabled={!writable || saving}
                    onChange={(ev) =>
                      edit({
                        ...draft,
                        events: { ...draft.events, [name]: ev.currentTarget.checked },
                      })
                    }
                  />
                  <span>
                    <span class="font-medium text-neutral-100">{meta.label}</span>
                    <span class="mt-0.5 block text-[11px] text-muted-500">{meta.hint}</span>
                  </span>
                </label>
              );
            })}
          </fieldset>

          <div class="space-y-3">
            {CHANNEL_SPECS.map((spec) => {
              const entry = settings.channels[spec.name];
              const hasSecret = secretPresence(spec.name, settings);
              const switchError =
                fieldError !== null && fieldError.field === fieldPath(spec.name, ENABLED_FIELD)
                  ? fieldError.message
                  : null;
              const fieldErrorFor = (fieldName: string): string | null =>
                fieldError !== null && fieldError.field === fieldPath(spec.name, fieldName)
                  ? fieldError.message
                  : null;
              return (
                <div key={spec.name} class="rounded-md border border-neutral-800 bg-neutral-900 p-3">
                  <div class="flex flex-wrap items-center gap-2">
                    <label class="flex items-center gap-2 text-xs font-medium text-neutral-100">
                      <input
                        type="checkbox"
                        checked={draft.channelEnabled[spec.name] ?? false}
                        disabled={!writable || saving}
                        onChange={(ev) => onChannelSwitch(spec.name, ev.currentTarget.checked)}
                      />
                      {spec.label}
                    </label>
                    <span
                      class={
                        entry.ready
                          ? "rounded border border-success-800 bg-success-900/20 px-1.5 py-0.5 text-[11px] text-success-300"
                          : "rounded border border-warning-800/60 bg-warning-900/20 px-1.5 py-0.5 text-[11px] text-warning-300"
                      }
                    >
                      {entry.ready ? "ready" : "not ready"}
                    </span>
                    {entry.reason !== null ? (
                      <span class="text-[11px] text-muted-500">{entry.reason}</span>
                    ) : null}
                  </div>
                  {switchError !== null ? (
                    <p role="alert" class="mt-1 text-xs text-danger-300">
                      {switchError}
                    </p>
                  ) : null}

                  <div class="mt-2 space-y-2">
                    {spec.fields.map((field) => {
                      const message = fieldErrorFor(field.field);
                      const id = `notif-${spec.name}-${field.field}`;
                      if (fieldIsSecret(spec.name, field.field)) {
                        const typed = fieldText(draft.channels, spec.name, field.field);
                        return (
                          <div key={field.field}>
                            <div class="flex items-center justify-between gap-2">
                              <label class={FIELD_LABEL_CLS} for={id}>
                                {field.label}
                              </label>
                              <span class="text-[11px] text-muted-500">
                                {secretLabel(hasSecret)}
                              </span>
                            </div>
                            <div class="mt-1 flex items-center gap-2">
                              <input
                                id={id}
                                type="password"
                                autocomplete="new-password"
                                class={INPUT_CLS}
                                placeholder={hasSecret ? "Type to replace" : field.placeholder}
                                value={typed}
                                disabled={!writable || saving}
                                onInput={(ev) =>
                                  onField(spec.name, field.field, ev.currentTarget.value)
                                }
                              />
                              {canRemoveSecret(spec.name, settings) ? (
                                confirmRemove === spec.name ? (
                                  <span class="flex flex-none items-center gap-1">
                                    <button
                                      type="button"
                                      class={BTN_DANGER}
                                      disabled={saving}
                                      onClick={() => void onRemoveSecret(spec.name)}
                                    >
                                      Confirm remove
                                    </button>
                                    <button
                                      type="button"
                                      class={BTN}
                                      onClick={() => setConfirmRemove(null)}
                                    >
                                      Cancel
                                    </button>
                                  </span>
                                ) : (
                                  <button
                                    type="button"
                                    class={BTN}
                                    disabled={!writable || saving}
                                    onClick={() => setConfirmRemove(spec.name)}
                                  >
                                    Remove
                                  </button>
                                )
                              ) : null}
                            </div>
                            {message !== null ? (
                              <p role="alert" class="mt-1 text-xs text-danger-300">
                                {message}
                              </p>
                            ) : null}
                          </div>
                        );
                      }
                      return (
                        <div key={field.field}>
                          <label class={FIELD_LABEL_CLS} for={id}>
                            {field.label}
                          </label>
                          <input
                            id={id}
                            type="text"
                            autocomplete="off"
                            class={`mt-1 ${INPUT_CLS}`}
                            placeholder={field.placeholder}
                            value={textFieldValue(draft, spec.name, field.field, settings)}
                            disabled={!writable || saving}
                            onInput={(ev) => onField(spec.name, field.field, ev.currentTarget.value)}
                          />
                          {message !== null ? (
                            <p role="alert" class="mt-1 text-xs text-danger-300">
                              {message}
                            </p>
                          ) : null}
                        </div>
                      );
                    })}
                  </div>

                  <div class="mt-2 flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      class={BTN}
                      disabled={!writable || saving || !testable || testing !== null}
                      onClick={() => void onTest(spec.name)}
                    >
                      {testing === spec.name ? "Sending…" : "Send test"}
                    </button>
                    {!testable ? (
                      <span class="text-[11px] text-muted-500">
                        Save first — the test uses the stored settings.
                      </span>
                    ) : null}
                  </div>

                  {testResults !== null
                    ? testResults
                        .filter((result) => result.channel === spec.name)
                        .map((result) => (
                          <p
                            key={result.channel}
                            role={result.ok ? "status" : "alert"}
                            class={`mt-1 text-xs ${
                              result.ok ? "text-success-300" : "text-danger-300"
                            }`}
                          >
                            {result.ok
                              ? "Test sent."
                              : `Test failed: ${result.error ?? "no reason given"}`}
                          </p>
                        ))
                    : null}
                </div>
              );
            })}
          </div>

          {testError !== null ? (
            <p
              role="alert"
              class="rounded-md border border-danger-800 bg-danger-900/20 px-3 py-2 text-xs text-danger-300"
            >
              {testError}
            </p>
          ) : null}
          {testResults !== null && testResults.length === 0 ? (
            <p
              role="status"
              class="rounded-md border border-neutral-800 bg-neutral-900 px-3 py-2 text-xs text-neutral-300"
            >
              No active channel to test.
            </p>
          ) : null}

          <button type="submit" disabled={saving || !writable || !touched} class={BTN_PRIMARY}>
            {saving ? "Saving…" : "Save"}
          </button>
        </form>
      )}
    </section>
  );
}
