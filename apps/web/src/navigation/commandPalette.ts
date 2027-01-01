/**
 * Command palette: pure logic only (no DOM, no fetch).
 *
 * The dialog component renders whatever this module decides, so every rule —
 * which commands exist, how a query matches, the order, the guard for
 * opening, the key positions — is testable in Node without a browser.
 *
 * Safety rule: the palette only navigates, sets the theme, and with a typed
 * query opens a traffic search or a flow by id. It never launches traffic,
 * never deletes, never starts or stops the proxy and never switches sessions.
 */
import { NAV_ITEMS } from "./nav.ts";
import type { ThemePreference } from "../theme/theme.ts";

export type PaletteGroup = "Go to" | "Theme" | "Traffic";

export type PaletteCommand = {
  /** Unique, stable id: used as option id and for tests. */
  id: string;
  /** Visible label. */
  label: string;
  /** Where the command belongs in the list. */
  group: PaletteGroup;
  /** What choosing it does. */
  prefer: "goto" | "theme";
  /** Target path (goto commands only). */
  href?: string;
  /** Theme to store (theme commands only). */
  preference?: ThemePreference;
  /** Search terms in addition to the label (synonyms). */
  keywords: string;
};

/** Extra sections that are pages but not top-level nav items. */
const EXTRA_GOTO: Array<{ href: string; label: string; group: string }> = [
  { href: "/agents/roles", label: "Agent roles", group: "Agents" },
  { href: "/agents/lessons", label: "Agent lessons", group: "Agents" },
  { href: "/agents/schedules", label: "Agent schedules", group: "Agents" },
];

export const THEME_COMMANDS: ReadonlyArray<{ preference: ThemePreference; label: string }> = [
  { preference: "light", label: "Theme: Light" },
  { preference: "dark", label: "Theme: Dark" },
  { preference: "system", label: "Theme: System" },
];

/**
 * Short synonyms so a word the person thinks of reaches the right section
 * even when the label does not contain it.
 */
const SYNONYMS: Record<string, string[]> = {
  "/": ["home", "overview", "dashboard", "start", "main"],
  "/scope": ["target", "targets", "in scope", "out of scope", "allowlist", "rules", "hosts", "host"],
  "/crawler": ["crawl", "spider", "discovered", "discovered urls", "urls", "seeds"],
  "/cartographer": ["map", "app map", "javascript", "js", "endpoints", "ghost fields", "chunks", "boundaries"],
  "/proxy": ["traffic", "flows", "flows list", "http history", "requests", "history", "search traffic", "intercept history"],
  "/interceptor": ["intercept", "pending", "paused", "queue", "requests"],
  "/repeater": ["repeat", "replay", "tabs", "requests", "resend"],
  "/intruder": ["attack", "attacks", "fuzz", "fuzzer", "payloads", "positions"],
  "/scanners": ["scan", "scanner", "scans", "checks", "vulnerabilities", "plugins", "sqli", "xss"],
  "/bruteforce": ["brute", "brute force", "dirs", "directory", "content discovery", "wordlist"],
  "/agents": ["agent", "agents", "pwnagent", "hunt", "runs", "workspace", "activity"],
  "/reports": ["report", "reports", "export", "sarif", "findings", "results"],
  // No "theme": it would make "theme" open Settings ahead of the Theme rows.
  "/settings": ["settings", "config", "configuration", "preferences", "options"],
  "/agents/roles": ["roles", "role", "agent roles", "agents roles", "catalog", "skills", "specialists"],
  "/agents/lessons": ["lessons", "lesson", "memory", "learned"],
  "/agents/schedules": ["schedules", "schedule", "cron", "timer", "recurring"],
};

/** The static command list: nav items in display order + the Agent settings pages + themes. */
export function buildCommands(): PaletteCommand[] {
  const goto: PaletteCommand[] = NAV_ITEMS.map((item) => ({
    id: `goto:${item.href}`,
    label: item.label,
    group: "Go to",
    prefer: "goto",
    href: item.href,
    keywords: (SYNONYMS[item.href] ?? []).join(" "),
  }));
  for (const extra of EXTRA_GOTO) {
    if (goto.some((c) => c.href === extra.href)) continue;
    goto.push({
      id: `goto:${extra.href}`,
      label: extra.label,
      group: "Go to",
      prefer: "goto",
      href: extra.href,
      keywords: [extra.group, ...(SYNONYMS[extra.href] ?? [])].join(" "),
    });
  }
  const themes: PaletteCommand[] = THEME_COMMANDS.map((t) => ({
    id: `theme:${t.preference}`,
    label: t.label,
    group: "Theme",
    prefer: "theme",
    preference: t.preference,
    // No "scheme": word-start matching would let "sc" reach all three themes.
    keywords: `appearance color mode ${t.preference}`,
  }));
  return [...goto, ...themes];
}

export function normalizeQuery(raw: string): string {
  return raw.toLowerCase().trim().replace(/\s+/g, " ");
}

/** A positive, safe integer typed as the whole query, or null. */
export function parseFlowQuery(raw: string): number | null {
  const text = raw.trim();
  if (!/^[1-9]\d*$/.test(text)) return null;
  const n = Number(text);
  if (!Number.isSafeInteger(n) || n <= 0) return null;
  return n;
}

export function trafficSearchHref(query: string): string {
  return `/proxy?q=${encodeURIComponent(query.trim())}`;
}

export function flowHref(id: number): string {
  return `/proxy?flow=${id}`;
}

/** Query-dependent actions: search always with text; flow when it is a number. */
function trafficCommands(rawQuery: string): PaletteCommand[] {
  const text = rawQuery.trim();
  if (text === "") return [];
  const out: PaletteCommand[] = [];
  const flow = parseFlowQuery(text);
  if (flow !== null) {
    out.push({
      id: "traffic:flow",
      label: `Open flow #${flow}`,
      group: "Traffic",
      prefer: "goto",
      href: flowHref(flow),
      keywords: "flow id open finding request",
    });
  }
  out.push({
    id: "traffic:search",
    label: `Search traffic for \u201c${text}\u201d`,
    group: "Traffic",
    prefer: "goto",
    href: trafficSearchHref(text),
    keywords: "proxy flows url q",
  });
  return out;
}

/**
 * Every word of the query must match the command's haystack (label +
 * keywords), case-insensitive, but only by WORD START, never by a buried
 * substring ("heme" does not reach "Theme"). Words are compared against word
 * beginnings (split on space, colon, slash). -1 means the command did not
 * match.
 *
 * Rank: a section whose label starts with the query is the best match; the
 * label phrase, the level of the label word and whether a keyword starts the
 * word follow. A label match always beats a keyword-only match.
 */
function scoreCommand(command: PaletteCommand, words: string[], phrase: string): number {
  const label = normalizeQuery(command.label);
  const labelWords = label.split(/[\s:/]+/).filter((t) => t !== "");
  const keywordWords = normalizeQuery(command.keywords).split(/[\s:/]+/).filter((t) => t !== "");
  const allWords = [...labelWords, ...keywordWords];

  // Every query word must start at least one word of the haystack (label or
  // keywords). A word that is not a prefix of any word is a miss.
  for (const w of words) {
    if (!allWords.some((t) => t.startsWith(w))) return -1;
  }

  let score = 0;
  // Label phrase prefix: the best possible match ("pro" -> Proxy).
  if (label.startsWith(phrase)) score += 100;
  // Each query word: where it starts in the label (whole word > interior of a
  // label word > keyword word). A keyword that merely CONTAINS the text never
  // scores - it was already rejected above.
  for (const w of words) {
    if (labelWords.some((t) => t === w)) score += 30;
    else if (labelWords.some((t) => t.startsWith(w))) score += 20;
    else if (keywordWords.some((t) => t === w)) score += 10;
    else if (keywordWords.some((t) => t.startsWith(w))) score += 6;
  }
  if (command.prefer === "goto") score += 3;
  return score;
}

type Scored = { command: PaletteCommand; score: number; order: number };

/**
 * Where the typed-text traffic actions sit relative to the static matches:
 * a flow number goes above everything (Enter on "42" opens flow 42); any other
 * text keeps every static match above the traffic search, so a matching
 * section takes the first row and the search closes the list (or stays the
 * only row when nothing matched).
 */
const TRAFFIC_ON_TOP = 1000;
/** Below every static match (the weakest label/keyword match scores >= 6 + 3). */
const TRAFFIC_BELOW_STATIC = -2;

export function filterCommands(commands: PaletteCommand[], rawQuery: string): PaletteCommand[] {
  const raw = rawQuery.trim();
  if (normalizeQuery(raw) === "") return commands.slice();
  const words = normalizeQuery(raw).split(" ").filter((w) => w !== "");
  const phrase = normalizeQuery(raw);
  const flow = parseFlowQuery(raw);

  const scored: Scored[] = [];
  for (const [index, command] of commands.entries()) {
    const score = scoreCommand(command, words, phrase);
    if (score >= 0) scored.push({ command, score, order: index });
  }

  const traffic = trafficCommands(raw);
  // The flow row (when the query is a positive integer) leads; otherwise every
  // static match - a section first - keeps its place above the traffic search.
  const rank = flow !== null ? TRAFFIC_ON_TOP : TRAFFIC_BELOW_STATIC;
  const entries: Scored[] = [
    ...scored,
    ...traffic.map((command, i) => ({
      command,
      score: rank - i * 0.001,
      order: commands.length + i,
    })),
  ];
  entries.sort((a, b) => b.score - a.score || a.order - b.order);
  return entries.map((s) => s.command);
}

export type PaletteResult = { command: PaletteCommand; index: number };
export type PaletteGroupResult = { group: PaletteGroup; items: PaletteResult[] };

/**
 * The on-screen group order for every query except a flow number: the
 * sections ("Go to") first, themes behind them, the typed-text Traffic actions
 * last. A flow number ("42") puts Traffic first instead.
 */
const GROUP_ORDER: PaletteGroup[] = ["Go to", "Theme", "Traffic"];

/**
 * Group the results and number every position in the order the rows appear on
 * screen (the sorted groups). The index is the aria-activedescendant id and the
 * arrow-key cursor, so it must walk the same order a sighted person sees - a
 * scoring order that differs from the screen order would move the highlight
 * over the wrong rows.
 *
 * A flow number ("42") opens flow 42 with Enter and its Traffic group leads;
 * every other query keeps Go to, Theme, Traffic.
 */
export function groupResults(commands: PaletteCommand[]): PaletteGroupResult[] {
  const bundles = new Map<PaletteGroup, PaletteCommand[]>();
  for (const command of commands) {
    let bucket = bundles.get(command.group);
    if (!bucket) {
      bucket = [];
      bundles.set(command.group, bucket);
    }
    bucket.push(command);
  }
  const flowFirst = commands.some((c) => c.id === "traffic:flow");
  const order = flowFirst ? (["Traffic", "Go to", "Theme"] as PaletteGroup[]) : GROUP_ORDER;
  const ordered = [...bundles.entries()].sort(
    (a, b) => order.indexOf(a[0]) - order.indexOf(b[0]),
  );
  const groups: PaletteGroupResult[] = [];
  let index = 0;
  for (const [group, items] of ordered) {
    groups.push({ group, items: items.map((command) => ({ command, index: index++ })) });
  }
  return groups;
}

/** The rows in the order the dialog renders them - what the active index points into. */
export function visibleCommands(groups: PaletteGroupResult[]): PaletteCommand[] {
  return groups.flatMap((g) => g.items.map((i) => i.command));
}

/** Arrow/Home/End movement with wrap-around; an empty list stays at -1. */
export function moveActive(
  current: number,
  count: number,
  key: "ArrowDown" | "ArrowUp" | "Home" | "End",
): number {
  if (count <= 0) return -1;
  if (key === "Home") return 0;
  if (key === "End") return count - 1;
  if (current < 0) return key === "ArrowDown" ? 0 : count - 1;
  const step = key === "ArrowDown" ? 1 : -1;
  return (current + step + count) % count;
}

export interface PaletteKeyInput {
  key: string;
  ctrl: boolean;
  meta: boolean;
  alt: boolean;
  shift: boolean;
  composing?: boolean;
}

export interface PageGateFacts {
  /** html.needs-token or an open token-gate dialog. */
  tokenGate: boolean;
  /** html.needs-session: no session chosen yet, the page is hidden. */
  needsSession: boolean;
  /** session-active is not stored yet, so the app shows its session prompt. */
  sessionPrompt: boolean;
  /** Any other modal (native <dialog>, role="dialog" or aria-modal) is open. */
  otherDialog: boolean;
  /** Ours is already open. */
  paletteOpen: boolean;
}

export interface PaletteGuardState {
  /** The API-token gate is showing (html.needs-token). */
  tokenBlocked: boolean;
  /** No session chosen yet (html.needs-session). */
  sessionBlocked: boolean;
  /** The session prompt is still loading or modal. */
  sessionPending: boolean;
  /** Any other modal (native <dialog>, role="dialog" or aria-modal) is open. */
  otherDialog: boolean;
  /** The palette itself is open (a second trigger is swallowed, not a toggle). */
  paletteOpen: boolean;
  /** Composing text (IME) never opens it. */
  composing?: boolean;
}

/**
 * What the DOM says about whether the page can be used right now. The
 * session prompt (no session stored yet) and the needs-session flag both keep
 * the palette closed: without a session every command would lead to a page
 * that cannot load.
 */
export function guardStateFrom(facts: PageGateFacts): PaletteGuardState {
  return {
    tokenBlocked: facts.tokenGate,
    sessionBlocked: facts.needsSession || facts.sessionPrompt,
    sessionPending: facts.sessionPrompt,
    otherDialog: facts.otherDialog,
    paletteOpen: facts.paletteOpen,
  };
}

export type PaletteGuard = "open" | "ignore";

/**
 * The one keyboard rule: Ctrl+K / Cmd+K opens the palette (never toggles it
 * closed). There is no "/" shortcut: it was not asked for and it would steal
 * the key from every page that uses it. "ignore" means the event is not ours:
 * never call preventDefault on it - on a blocked page the key keeps its
 * browser behaviour (e.g. Ctrl+K focusing the address bar).
 */
export function paletteGuard(input: PaletteKeyInput, state: PaletteGuardState): PaletteGuard {
  if (state.tokenBlocked || state.sessionBlocked || state.sessionPending) return "ignore";
  if (state.otherDialog) return "ignore";
  if (input.composing || state.composing) return "ignore";
  const key = input.key.toLowerCase();
  const mod = input.ctrl || input.meta;
  if (mod && !input.alt && !input.shift && key === "k") return state.paletteOpen ? "ignore" : "open";
  return "ignore";
}

/** An Enter/Arrow key that belongs to an IME composition never executes anything. */
export function isComposingKey(event: { isComposing?: boolean; keyCode?: number }): boolean {
  return event.isComposing === true || event.keyCode === 229;
}
