/**
 * Pure presentation helpers for the cartographer view: enums become readable
 * English words here, never raw `snake_case` in the DOM, and asset paths are
 * shortened for tables (the full value stays in the `title` attribute).
 */

/** Last two path segments of an asset path/URL, for compact table cells. */
export function shortAsset(value: string): string {
  if (!value) return "—";
  const parts = value.split(/[\\/]/).filter(Boolean);
  const short = parts.slice(-2).join("/") || value;
  return short.length > 48 ? `${short.slice(0, 45)}…` : short;
}

/** Fallback for unknown enum values: "some_thing" -> "Some thing". */
export function humanize(value: string): string {
  if (!value) return "—";
  const spaced = value.replace(/_/g, " ").trim();
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

const BOUNDARY_TYPE_LABELS: Record<string, string> = {
  postmessage: "PostMessage",
  chrome_runtime_on_message: "Chrome runtime message",
  shared_worker: "SharedWorker",
  ipc_bridge: "IPC bridge",
  custom_event_bridge: "Custom event bridge",
};

export function boundaryTypeLabel(value: string): string {
  return BOUNDARY_TYPE_LABELS[value] ?? humanize(value);
}

const DIRECTION_LABELS: Record<string, string> = {
  unsent_entity_field: "Unsent entity field",
  blind_write_field: "Blind write field",
};

export function ghostDirectionLabel(value: string): string {
  return DIRECTION_LABELS[value] ?? humanize(value);
}

const KIND_LABELS: Record<string, string> = {
  shadow: "Shadow",
  blocked: "Blocked in traffic",
  observed: "Observed",
};

/** What each kind proves about the route, for the badge `title`. An unknown
 *  kind gets no title: its word comes from `humanize`, never from another
 *  value's explanation. */
const KIND_TITLES: Record<string, string> = {
  shadow: "In the JavaScript; no response has confirmed it",
  blocked: "It exists, but every useful response denied access",
  observed: "Seen answering in the captured traffic",
};

export function endpointKindLabel(value: string): string {
  return KIND_LABELS[value] ?? humanize(value);
}

export function endpointKindTitle(value: string): string | undefined {
  return KIND_TITLES[value];
}

/** The `access_varies` flag: some requests got in and others were denied. */
export function accessVariesLabel(): string {
  return "Access varies";
}

export function accessVariesTitle(): string {
  return "Some requests got in and others were denied";
}

const EVIDENCE_LABELS: Record<string, string> = {
  generic_block: "Shared block page",
  not_found: "Only not found",
  inconclusive: "No useful answer",
  none: "Not seen in traffic",
};

const EVIDENCE_TITLES: Record<string, string> = {
  generic_block: "The same block page answers many routes: it says nothing about this one",
  not_found: "Every response was 404 or 410",
  inconclusive: "Rate limits, gateway errors, no response, or only OPTIONS",
};

/**
 * The word for one `evidence` value. `confirmed` carries no word: it is the
 * normal case and the observed statuses already say it. An unknown value goes
 * through `humanize`, never through another value's word.
 */
export function evidenceLabel(value?: string): string {
  if (!value || value === "confirmed") return "";
  return EVIDENCE_LABELS[value] ?? humanize(value);
}

/** The explanation for one `evidence` value, for the chip `title`. */
export function evidenceTitle(value?: string): string | undefined {
  if (!value || value === "confirmed") return undefined;
  return EVIDENCE_TITLES[value];
}

/** Thousands-separated count for the filter bar, cards and pagination line. */
export function formatCount(value: number): string {
  return value.toLocaleString("en-US");
}

export function sourcemapLabel(fetched: boolean, status: string): string {
  if (fetched) return "Fetched";
  if (!status || status === "none") return "None";
  return "Unavailable";
}

/** "Loaded" / "Hidden lazy chunk", with " · Truncated" when the body was cut. */
export function trafficStatusLabel(loaded: boolean, truncated: boolean): string {
  const base = loaded ? "Loaded" : "Hidden lazy chunk";
  return truncated ? `${base} · Truncated` : base;
}