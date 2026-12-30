/**
 * Theme preference: "light" | "dark" | "system" (default).
 *
 * Pure logic only; the DOM side effects live in the inline script in
 * Base.astro (no-flash, before paint) and in the ThemeToggle script.
 * Any divergence between the two is guarded by tests/theme.test.ts,
 * which asserts the inline script uses this key and these values.
 */

export const THEME_STORAGE_KEY = "pwnproxy-theme";

export type ThemePreference = "light" | "dark" | "system";

const VALID: readonly ThemePreference[] = ["light", "dark", "system"];

/** Stored value -> preference. Anything invalid, missing, or non-string is System. */
export function parseThemePreference(value: unknown): ThemePreference {
  return typeof value === "string" && (VALID as readonly string[]).includes(value)
    ? (value as ThemePreference)
    : "system";
}

/** Preference -> value for <meta name="color-scheme">. */
export function colorSchemeForPreference(preference: ThemePreference): string {
  return preference === "system" ? "light dark" : preference;
}

/** Read a stored preference from a Storage-like object; a throwing storage means System. */
export function readStoredTheme(storage: { getItem: (key: string) => string | null } | null | undefined): ThemePreference {
  try {
    return parseThemePreference(storage?.getItem(THEME_STORAGE_KEY) ?? null);
  } catch {
    return "system";
  }
}
