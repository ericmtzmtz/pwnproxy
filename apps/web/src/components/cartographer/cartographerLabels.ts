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

export function endpointKindLabel(value: string): string {
  if (value === "blocked") return "Blocked in traffic";
  if (value === "shadow") return "Shadow";
  if (value === "observed") return "Observed";
  return humanize(value);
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