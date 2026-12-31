/** @jsxImportSource preact */
/**
 * Command palette (Ctrl+K / Cmd+K, or the sidebar Search button).
 *
 * Mounted ONCE in Base.astro with `transition:persist`, so the ClientRouter
 * never leaves a second <dialog> or a second keydown listener behind after
 * navigating. The dialog itself is a native <dialog> opened with showModal():
 * the page behind is inert, focus is contained, and closing restores the
 * element that had focus before.
 *
 * Pattern: combobox + listbox. The input keeps focus the whole time, the
 * active option is announced with aria-activedescendant, arrows wrap, Enter
 * runs the active command, Escape closes and returns the focus.
 *
 * What it does: go to any section (read from nav.ts), set the theme, and —
 * with text typed — search the traffic or open a flow by number. Nothing in
 * here launches traffic, deletes, starts/stops the proxy or switches session.
 *
 * All matching, ordering and the open guard are pure and live in
 * src/navigation/commandPalette.ts; where a choice navigates to lives in
 * src/navigation/paletteNavigation.ts.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { navigate } from "astro:transitions/client";
import {
  buildCommands,
  filterCommands,
  groupResults,
  visibleCommands,
  guardStateFrom,
  isComposingKey,
  moveActive,
  paletteGuard,
  type PageGateFacts,
  type PaletteCommand,
} from "@/navigation/commandPalette";
import { paletteNavigationPlan } from "@/navigation/paletteNavigation";
import { otherModalOpen } from "@/navigation/modalGate";
import { THEME_STORAGE_KEY, colorSchemeForPreference, parseThemePreference } from "@/theme/theme";

/** The event the sidebar Search button dispatches to open the dialog. */
const PALETTE_OPEN_EVENT = "pwnproxy:command-palette";

const OPTION_ID_PREFIX = "cmdk-option-";

function currentTheme(): string {
  try {
    return parseThemePreference(localStorage.getItem(THEME_STORAGE_KEY));
  } catch {
    return "system";
  }
}

/** Same writes as ThemeToggle: the meta drives color-scheme, the radios mirror it. */
function applyTheme(preference: string): void {
  const pref = parseThemePreference(preference);
  try {
    localStorage.setItem(THEME_STORAGE_KEY, pref);
  } catch {
    // Storage blocked: this page only, exactly like ThemeToggle.
  }
  const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  if (meta) meta.content = colorSchemeForPreference(pref);
  document
    .querySelectorAll<HTMLInputElement>('input[name="pwnproxy-theme"]')
    .forEach((radio) => {
      radio.checked = radio.value === pref;
    });
}

/** What the DOM says about whether the page can take a palette command now. */
function pageGate(ours: HTMLDialogElement | null, paletteOpen: boolean): PageGateFacts {
  const html = document.documentElement;
  const tokenDialog = document.querySelector('dialog[open][aria-labelledby="token-gate-title"]');
  let hasStoredSession = false;
  try {
    hasStoredSession = Boolean(localStorage.getItem("session-active"));
  } catch {
    hasStoredSession = false;
  }
  return {
    tokenGate: html.classList.contains("needs-token") || tokenDialog !== null,
    needsSession: html.classList.contains("needs-session"),
    // Without a stored session the app shows the session prompt (or is still
    // reading stored state): the page behind it is not usable yet.
    sessionPrompt: !hasStoredSession,
    otherDialog: otherModalOpen(ours),
    paletteOpen,
  };
}

export function CommandPalette() {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const listRef = useRef<HTMLDivElement | null>(null);
  const returnFocusRef = useRef<HTMLElement | null>(null);
  const openRef = useRef(false);
  const activeRef = useRef(0);

  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const [theme, setTheme] = useState("system");

  const commands = useMemo(() => buildCommands(), []);
  const results = useMemo(() => filterCommands(commands, query), [commands, query]);
  const groups = useMemo(() => groupResults(results), [results]);
  // The active index is a position on screen (grouped order), not in the
  // scoring order: the arrow keys and aria-activedescendant walk these rows.
  const visible = useMemo(() => visibleCommands(groups), [groups]);
  const activeCommand: PaletteCommand | undefined = visible[active];

  openRef.current = open;
  activeRef.current = active;

  const close = useCallback(() => {
    const dialog = dialogRef.current;
    if (dialog?.open) dialog.close();
    setOpen(false);
    setQuery("");
    setActive(0);
    const target = returnFocusRef.current;
    returnFocusRef.current = null;
    if (target && target.isConnected) target.focus();
  }, []);

  const openPalette = useCallback(() => {
    const dialog = dialogRef.current;
    if (!dialog || dialog.open) return;
    const focused = document.activeElement;
    returnFocusRef.current =
      focused instanceof HTMLElement && focused !== document.body ? focused : null;
    setQuery("");
    setActive(0);
    setTheme(currentTheme());
    dialog.showModal();
    setOpen(true);
    inputRef.current?.focus();
  }, []);

  /** Run a palette choice: theme writes, everything else navigates. */
  const run = useCallback(
    (command: PaletteCommand | undefined) => {
      if (!command) return;
      if (command.prefer === "theme" && command.preference) {
        applyTheme(command.preference);
        setTheme(command.preference);
        close();
        return;
      }
      if (command.prefer === "goto" && typeof command.href === "string") {
        const origin = window.location.origin;
        const current = `${origin}${window.location.pathname}${window.location.search}`;
        const steps = paletteNavigationPlan(current, `${origin}${command.href}`);
        close();
        for (const step of steps) {
          if (step.kind === "history") {
            // A real history entry that keeps the router's own state, so Back
            // returns to what was on screen and the router still understands it.
            const state = { ...(window.history.state ?? {}) };
            if (step.mode === "replace") window.history.replaceState(state, "", step.href);
            else window.history.pushState(state, "", step.href);
          } else if (step.kind === "event") {
            window.dispatchEvent(new Event(step.name));
          } else {
            void navigate(step.href);
          }
        }
      }
    },
    [close],
  );

  // Global keyboard: Ctrl+K / Cmd+K opens it (and never toggles it closed).
  // Registered once in the persisted instance; `paletteGuard` decides, and
  // preventDefault only runs when the guard says "open".
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const decision = paletteGuard(
        {
          key: event.key,
          ctrl: event.ctrlKey,
          meta: event.metaKey,
          alt: event.altKey,
          shift: event.shiftKey,
          composing: isComposingKey(event),
        },
        guardStateFrom(pageGate(dialogRef.current, openRef.current)),
      );
      if (decision !== "open") return;
      event.preventDefault();
      openPalette();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [openPalette]);

  // The sidebar Search button asks for the palette through a plain event (the
  // sidebar persists across navigations too, so its listener is bound once).
  useEffect(() => {
    const onRequest = () => {
      const state = guardStateFrom(pageGate(dialogRef.current, openRef.current));
      if (state.tokenBlocked || state.sessionBlocked || state.sessionPending) return;
      if (state.otherDialog) return;
      openPalette();
    };
    window.addEventListener(PALETTE_OPEN_EVENT, onRequest);
    return () => window.removeEventListener(PALETTE_OPEN_EVENT, onRequest);
  }, [openPalette]);

  // Navigating closes it: the palette is persisted, so without this it would
  // stay open over the new section, with the previous section's list.
  useEffect(() => {
    const onSwap = () => {
      if (openRef.current) close();
      else setQuery("");
    };
    document.addEventListener("astro:before-swap", onSwap);
    return () => document.removeEventListener("astro:before-swap", onSwap);
  }, [close]);

  // Escape (cancel): close and hand focus back to what had it. The dialog is
  // topmost, so this only fires when nothing inside swallowed the key first.
  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    const onCancel = (event: Event) => {
      event.preventDefault();
      event.stopPropagation();
      close();
    };
    dialog.addEventListener("cancel", onCancel);
    return () => dialog.removeEventListener("cancel", onCancel);
  }, [close]);

  // Keep the active option visible in the list without moving the input focus.
  useEffect(() => {
    if (!open) return;
    const el = listRef.current?.querySelector<HTMLElement>(`#${OPTION_ID_PREFIX}${active}`);
    el?.scrollIntoView({ block: "nearest" });
  }, [active, open, query]);

  const onInputKeyDown = (event: KeyboardEvent) => {
    // IME composition: Enter commits the candidate; it must not run a command.
    if (isComposingKey(event)) return;
    const key = event.key;
    if (key === "ArrowDown" || key === "ArrowUp") {
      event.preventDefault();
      setActive(moveActive(activeRef.current, visible.length, key));
      return;
    }
    if (key === "Home" || key === "End") {
      // With a caret inside text, Home/End belong to the text field: leave
      // them untouched. They move the selection only when the box is empty.
      const input = inputRef.current;
      if (input && input.value.length > 0) return;
      event.preventDefault();
      setActive(moveActive(activeRef.current, visible.length, key));
      return;
    }
    if (key === "Enter") {
      event.preventDefault();
      if (visible.length > 0) run(visible[activeRef.current] ?? visible[0]);
      else close();
      return;
    }
  };

  return (
    <dialog
      ref={dialogRef}
      id="command-palette"
      aria-labelledby="command-palette-title"
      class="m-auto w-full max-w-lg overflow-hidden rounded-lg border border-neutral-700 bg-neutral-900 p-0 text-neutral-200 shadow-xl backdrop:bg-black/50"
      onClick={(event) => {
        // A click on the backdrop (the dialog element itself) closes it.
        if (event.target === event.currentTarget) close();
      }}
      onKeyDown={(event) => {
        // Keep Escape inside the dialog: a page-level handler (the Proxy
        // detail panel, the sidebar drawer) must not act on the same stroke.
        if (event.key === "Escape") {
          event.stopPropagation();
          if (event.target === event.currentTarget) {
            event.preventDefault();
            close();
          }
        }
      }}
    >
      <h2 id="command-palette-title" class="sr-only">
        Command palette
      </h2>
      <div class="flex items-center gap-2 border-b border-neutral-800 px-3 py-2">
        <svg
          xmlns="http://www.w3.org/2000/svg"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          stroke-width="2"
          stroke-linecap="round"
          stroke-linejoin="round"
          class="h-4 w-4 shrink-0 text-muted-500"
          aria-hidden="true"
        >
          <circle cx="11" cy="11" r="8" />
          <path d="m21 21-4.3-4.3" />
        </svg>
        <input
          ref={inputRef}
          id="command-palette-input"
          type="text"
          role="combobox"
          aria-expanded="true"
          aria-controls="command-palette-list"
          aria-autocomplete="list"
          aria-activedescendant={activeCommand ? `${OPTION_ID_PREFIX}${active}` : undefined}
          aria-label="Search commands"
          placeholder="Go to, set theme, search traffic, open flow #…"
          autocomplete="off"
          autocapitalize="off"
          spellcheck={false}
          value={query}
          onInput={(event) => {
            setQuery((event.target as HTMLInputElement).value);
            setActive(0);
          }}
          onKeyDown={onInputKeyDown}
          class="min-w-0 flex-1 bg-transparent text-sm text-neutral-100 placeholder:text-muted-600 focus:outline-none"
        />
        <kbd class="rounded border border-neutral-700 px-1.5 py-0.5 font-mono text-[10px] text-muted-500">
          Esc
        </kbd>
      </div>

      <div ref={listRef} class="max-h-[60vh] overflow-y-auto p-1.5">
        <div id="command-palette-list" role="listbox" aria-label="Commands" class="space-y-0.5">
          {groups.map((group) => (
            <div key={group.group} role="group" aria-label={group.group}>
              <p class="px-2 pb-1 pt-2 text-[11px] font-semibold uppercase tracking-wider text-muted-500">
                {group.group}
              </p>
              {group.items.map(({ command, index }) => {
                const selected = index === active;
                return (
                  <div
                    key={command.id}
                    id={`${OPTION_ID_PREFIX}${index}`}
                    role="option"
                    aria-selected={selected}
                    onMouseMove={() => {
                      if (activeRef.current !== index) setActive(index);
                    }}
                    onClick={() => run(command)}
                    class={`flex cursor-pointer items-center gap-2 rounded-md px-2 py-1.5 text-sm transition-colors ${
                      selected ? "bg-primary-800/40 text-primary-200" : "text-neutral-300"
                    }`}
                  >
                    <span class="min-w-0 flex-1 truncate">{command.label}</span>
                    {command.prefer === "theme" && command.preference === theme && (
                      <span class="shrink-0 text-xs text-muted-500">current</span>
                    )}
                    {command.href && command.href.startsWith("/proxy") && (
                      <span class="shrink-0 font-mono text-[11px] text-muted-500">
                        {command.href}
                      </span>
                    )}
                  </div>
                );
              })}
            </div>
          ))}
        </div>
      </div>
    </dialog>
  );
}
