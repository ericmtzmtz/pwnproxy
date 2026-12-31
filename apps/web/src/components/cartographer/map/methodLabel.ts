/**
 * How the map and the Endpoints table paint a route's HTTP method.
 *
 * `UNKNOWN` is the value the server publishes when the JS slicer could not
 * deduce the method from the code; it is not a method word, so the UI reads
 * it as a discreet "Method unknown" — never a method chip, never an error.
 *
 * The VALUE itself is untouched: filters, selection keys and the request sent
 * to Repeater keep using `entry.method` verbatim. The outgoing request's
 * method is inferred by `buildEndpointRequest` (cartographerActions.ts): an
 * unknown or missing method with observed body keys is POST, otherwise GET.
 */

/** The wire value the server publishes for a method it could not deduce. */
export const METHOD_UNKNOWN = "UNKNOWN";

/** The discreet words painted in place of `UNKNOWN`. */
export const METHOD_UNKNOWN_LABEL = "Method unknown";

function isUnknownMethod(value: string | null | undefined): boolean {
  if (value === null || value === undefined) return true;
  const trimmed = value.trim();
  if (trimmed.length === 0) return true;
  return trimmed.toUpperCase() === METHOD_UNKNOWN;
}

/** "GET", "POST", … for a real method; "Method unknown" for UNKNOWN/missing. */
export function methodLabel(value: string | null | undefined): string {
  if (isUnknownMethod(value)) return METHOD_UNKNOWN_LABEL;
  return (value as string).trim();
}

/**
 * Whether the method cell renders as a method chip ("method") or as discreet
 * text ("unknown"). Colors and borders belong only to the chip kind.
 */
export function methodChipKind(value: string | null | undefined): "method" | "unknown" {
  return isUnknownMethod(value) ? "unknown" : "method";
}

/** The legend sentence that explains the value. */
export function methodUnknownHint(): string {
  return "Seen in the JavaScript, but no call or traffic said which method it uses.";
}
