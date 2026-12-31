/**
 * Tests for the cosmetic role grouping (`rolesCategory.ts`): every listed key
 * lands in its bucket, and anything else — including the empty string and a
 * slug a user typed by hand in "New role" — is `custom`, never `undefined`
 * and never a throw.
 *
 * Run with `npm test` (node --test, type stripping). Expected values come
 * from the mapping table in the redesign brief, never from the
 * implementation. Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  categoryOf,
  roleInitials,
} from "../src/components/pwnagent/rolesCategory.ts";
import type { RoleCategoryId } from "../src/components/pwnagent/rolesCategory.ts";

const TABLE: Array<[RoleCategoryId, string[]]> = [
  ["offensive", ["web-vulns", "api-audit", "auth-tester", "ai-security-researcher"]],
  ["infra", ["binary-auditor", "cloud-auditor", "mobile-auditor", "network-auditor"]],
  ["recon", ["pentest-discovery", "taxonomy-planner", "chain-builder"]],
  ["report", ["pentest-report", "triage-finder", "exploit-validator"]],
  ["orchestration", ["hunt-operator", "pwnproxy", "pwnproxy-scope"]],
];

test("every listed key of the table lands in its bucket", () => {
  for (const [id, keys] of TABLE) {
    for (const key of keys) {
      assert.equal(categoryOf(key).id, id, key);
    }
  }
});

test("an unlisted key is custom, never undefined and never a throw", () => {
  for (const key of ["my-custom-role", "", "wizard", "API-AUDIT"]) {
    const info = categoryOf(key);
    assert.equal(info.id, "custom", JSON.stringify(key));
    assert.equal(info.badgeClass, "bg-neutral-800 text-neutral-400");
    assert.equal(info.accentClass, "bg-neutral-700");
  }
});

test("badge and accent classes come from the documented table", () => {
  // Offensive is pink (not red: red reads as an error next to the danger tones).
  assert.equal(categoryOf("web-vulns").badgeClass, "bg-pink-900/40 text-pink-400");
  assert.equal(categoryOf("web-vulns").accentClass, "bg-pink-400");
  assert.equal(categoryOf("binary-auditor").badgeClass, "bg-blue-900/40 text-blue-400");
  assert.equal(categoryOf("binary-auditor").accentClass, "bg-blue-400");
  assert.equal(categoryOf("taxonomy-planner").badgeClass, "bg-purple-900/40 text-purple-400");
  assert.equal(categoryOf("taxonomy-planner").accentClass, "bg-purple-400");
  assert.equal(categoryOf("triage-finder").badgeClass, "bg-green-900/40 text-green-400");
  assert.equal(categoryOf("triage-finder").accentClass, "bg-green-400");
  assert.equal(categoryOf("hunt-operator").badgeClass, "bg-amber-900/40 text-amber-400");
  assert.equal(categoryOf("hunt-operator").accentClass, "bg-amber-400");
});

test("initials are two uppercase letters derived from the slug", () => {
  assert.equal(roleInitials("api-audit"), "AP");
  assert.equal(roleInitials("hunt-operator"), "HU");
  assert.equal(roleInitials("my-custom-role"), "MY");
  assert.equal(roleInitials(""), "??");
});
