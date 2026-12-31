/**
 * Purely cosmetic grouping of roles for the cards' color badge. The backend has
 * no `category` field: a role is only a slug, a name and its prompt, so the
 * bucket is derived from the key here and anything unknown falls back to
 * `custom` (a user can create a role with any slug from "New role").
 *
 * Every class comes from the `@theme` tokens already defined in `style.css`
 * (`rawPalette.test.ts` requires the token to exist; `contrast.test.ts`
 * measures each `text-… on bg-…/NN` pair composited over neutral-900). No
 * solid badge with white text: that would break `rawPalette.test.ts` and is
 * inconsistent with the translucent chips used elsewhere in the app.
 */

export type RoleCategoryId =
  | "offensive"
  | "infra"
  | "recon"
  | "report"
  | "orchestration"
  | "custom";

export interface RoleCategoryInfo {
  id: RoleCategoryId;
  label: string;
  /** Translucent chip: background and text of the same hue. */
  badgeClass: string;
  /** Background utility for the card's top accent bar. */
  accentClass: string;
}

const CATEGORIES: Record<RoleCategoryId, RoleCategoryInfo> = {
  offensive: {
    id: "offensive",
    label: "Offensive",
    // Pink, not red: a red badge reads as an error next to the danger tones.
    badgeClass: "bg-pink-900/40 text-pink-400",
    accentClass: "bg-pink-400",
  },
  infra: {
    id: "infra",
    label: "Infrastructure",
    badgeClass: "bg-blue-900/40 text-blue-400",
    accentClass: "bg-blue-400",
  },
  recon: {
    id: "recon",
    label: "Reconnaissance",
    badgeClass: "bg-purple-900/40 text-purple-400",
    accentClass: "bg-purple-400",
  },
  report: {
    id: "report",
    label: "Report & triage",
    badgeClass: "bg-green-900/40 text-green-400",
    accentClass: "bg-green-400",
  },
  orchestration: {
    id: "orchestration",
    label: "Orchestration",
    badgeClass: "bg-amber-900/40 text-amber-400",
    accentClass: "bg-amber-400",
  },
  custom: {
    id: "custom",
    label: "Custom",
    badgeClass: "bg-neutral-800 text-neutral-400",
    accentClass: "bg-neutral-700",
  },
};

const ROLE_CATEGORY: Record<string, RoleCategoryId> = {
  "web-vulns": "offensive",
  "api-audit": "offensive",
  "auth-tester": "offensive",
  "ai-security-researcher": "offensive",

  "binary-auditor": "infra",
  "cloud-auditor": "infra",
  "mobile-auditor": "infra",
  "network-auditor": "infra",

  "pentest-discovery": "recon",
  "taxonomy-planner": "recon",
  "chain-builder": "recon",

  "pentest-report": "report",
  "triage-finder": "report",
  "exploit-validator": "report",

  "hunt-operator": "orchestration",
  pwnproxy: "orchestration",
  "pwnproxy-scope": "orchestration",
};

/** Category of a role key; any key not in the table is `custom`. */
export function categoryOf(key: string): RoleCategoryInfo {
  const id = Object.prototype.hasOwnProperty.call(ROLE_CATEGORY, key)
    ? ROLE_CATEGORY[key]
    : "custom";
  return CATEGORIES[id ?? "custom"];
}

/** Two-letter initials of a role slug, for the card's round badge. */
export function roleInitials(key: string): string {
  const letters = key.replace(/[^a-z0-9]/gi, "");
  return (letters.slice(0, 2) || "??").toUpperCase();
}
