/**
 * The `/reports` page headings (`pages/reports/index.astro`).
 *
 * The page used to say "Saved agent reports" (card title) and, right below it,
 * "Agent reports" (the section's own heading): the same thing twice. One
 * heading is enough; the Refresh button and the count live on its line, in
 * the island itself.
 *
 * Expected values come from the brief. Runs with `npm test`.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

test("/reports has a single saved-reports heading, no duplicated card title", () => {
  const source = readFileSync(ROOT + "/src/pages/reports/index.astro", "utf8");
  const titles = [...source.matchAll(/<div slot="title">([^<]*)<\/div>/g)].map((m) => m[1]?.trim());
  assert.ok(!titles.includes("Saved agent reports"), `card titles: ${JSON.stringify(titles)}`);
  // The island sits directly in the card (no second heading above it).
  assert.ok(/<Card[^>]*>\s*\n\s*<SavedReports client:load \/>/.test(source), "SavedReports is the card's content");
  assert.ok(titles.includes("Generate report"), "the generator card keeps its title");
});
