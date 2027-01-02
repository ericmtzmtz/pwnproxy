/**
 * Which agent reported a finding, for the Dashboard's expanded row.
 *
 * A finding saved by a PwnAgent specialist carries `scanner = "pwnagent"`
 * and, in `extra`, the role key that reported it (`reported_by`, e.g.
 * `"web-vulns"`) and sometimes the scanner name the model chose for itself
 * (`reported_scanner`). Everything here is a value a language model wrote, so
 * it is validated, trimmed and bounded; anything empty, of the wrong type or
 * over the bound is treated as absent. A finding of any other scanner gives
 * `null`, even when its `extra` happens to hold those keys.
 *
 * Pure module: no DOM, no network. The component renders every returned
 * string as JSX text.
 */
import type { Finding } from "../../api/findings/types.ts";
import { humanizeToken } from "../agents/agentsState.ts";

/** The scanner value PwnAgent findings are stored under. */
export const PWNAGENT_SCANNER = "pwnagent";

/** Longest value shown for a model-written name; the rest is dropped. */
const MAX_NAME_CHARS = 80;

/**
 * Role keys whose readable wording `roleLabel` already knows — the same map
 * `agentsState.roleLabel` uses. The PwnAgent catalog also has specialist
 * keys (e.g. `web-vulns`) that `roleLabel` does not know: it answers
 * "Unknown role" for them, which is never shown, so those go through
 * `humanizeToken` instead.
 */
const KNOWN_ROLE_LABELS: Record<string, string> = {
  orchestrator: "Orchestrator",
  discovery: "Discovery",
  checker: "Checker",
  scorer: "Scorer",
  chain_builder: "Chain builder",
  impact: "Impact",
  reporter: "Reporter",
  system: "System",
};

/** A model-written name: a non-empty trimmed string, at most 80 chars; else null. */
function modelName(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  return trimmed.length > MAX_NAME_CHARS ? trimmed.slice(0, MAX_NAME_CHARS) : trimmed;
}

/** Readable wording for a role key; a known role label first, else humanized. */
function agentLabel(roleKey: string): string {
  return KNOWN_ROLE_LABELS[roleKey] ?? humanizeToken(roleKey);
}

export interface FindingSource {
  /** Readable name of the agent that reported the finding (never "Unknown role"). */
  reportedBy: string;
  /** Name the model gave its scanner, when it sent one; else null. */
  reportedScanner: string | null;
}

/**
 * Who reported a finding, or `null` when it was not a PwnAgent specialist
 * (any scanner other than `pwnagent`) or it named no reporter at all.
 */
export function findingSource(finding: Finding): FindingSource | null {
  if ((finding.scanner ?? "").trim() !== PWNAGENT_SCANNER) return null;
  const extra = finding.extra;
  if (!extra || typeof extra !== "object") return null;
  const roleKey = modelName((extra as Record<string, unknown>).reported_by);
  if (!roleKey) return null;
  return {
    reportedBy: agentLabel(roleKey),
    reportedScanner: modelName((extra as Record<string, unknown>).reported_scanner),
  };
}
