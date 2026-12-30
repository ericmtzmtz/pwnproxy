import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Raw Tailwind palette classes are allowed again, but only through the
 * @theme tokens in src/style.css: each used `--color-<family>-<step>`
 * must be defined as `light-dark(<light>, <dark>)` and the dark side
 * must be byte-identical to the value in the installed
 * node_modules/tailwindcss/theme.css (so the dark theme is unchanged).
 */

const RAW = /\b(?:text|bg|border|ring|fill|stroke|from|to|via|divide|outline|placeholder|accent|caret|decoration)-((?:red|orange|amber|yellow|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|pink|rose|lime|stone|gray|grey|slate|zinc)-\d{2,3})(?:\/\d+)?/g;

function walk(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    const p = join(dir, entry);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (/\.(tsx?|astro)$/.test(entry)) out.push(p);
  }
  return out;
}

const srcDir = fileURLToPath(new URL("../src", import.meta.url));
const used = new Set<string>();
for (const file of walk(srcDir)) {
  for (const m of readFileSync(file, "utf8").matchAll(RAW)) used.add(m[1]);
}

test("every raw palette class used in src has a light-dark token", () => {
  assert.ok(used.size > 30, `expected many raw classes, got ${used.size}`);
  const css = readFileSync(new URL("../src/style.css", import.meta.url), "utf8");
  const missing: string[] = [];
  for (const name of [...used].sort()) {
    const re = new RegExp(`--color-${name.replace(/-/g, "-")}:\\s*light-dark\\((hsl\\([^)]+\\)|oklch\\([^)]+\\)|#[0-9a-f]+|rgba\\([^)]+\\))\\s*,\\s*(hsl\\([^)]+\\)|oklch\\([^)]+\\)|#[0-9a-f]+|rgba\\([^)]+\\))\\s*\\);`);
    if (!re.test(css)) missing.push(name);
  }
  assert.deepEqual(missing, []);
});

test("dark side of each raw token matches the installed Tailwind theme.css verbatim", () => {
  const css = readFileSync(new URL("../src/style.css", import.meta.url), "utf8");
  const tailwind = readFileSync(new URL("../node_modules/tailwindcss/theme.css", import.meta.url), "utf8");
  const mismatches: string[] = [];
  for (const name of [...used].sort()) {
    const ours = new RegExp(`--color-${name}:\\s*light-dark\\((?:hsl\\([^)]+\\)|oklch\\([^)]+\\)|#[0-9a-f]+|rgba\\([^)]+\\))\\s*,\\s*(hsl\\([^)]+\\)|oklch\\([^)]+\\)|#[0-9a-f]+|rgba\\([^)]+\\))\\s*\\);`).exec(css);
    const theirs = new RegExp(`--color-${name}:\\s*([^;]+);`).exec(tailwind);
    assert.ok(ours, `missing token ${name} in style.css`);
    assert.ok(theirs, `missing ${name} in installed tailwindcss/theme.css`);
    if (ours[1].trim() !== theirs[1].trim()) {
      mismatches.push(`${name}: style.css=${ours[1].trim()} tailwind=${theirs[1].trim()}`);
    }
  }
  assert.deepEqual(mismatches, []);
});

test("text-white only appears on non-inverting solid fills", () => {
  const offenders: string[] = [];
  for (const file of walk(srcDir)) {
    for (const [i, line] of readFileSync(file, "utf8").split("\n").entries()) {
      if (!/\btext-white\b/.test(line)) continue;
      if (!/(bg-solid|bg-danger-solid|bg-danger-900|bg-primary-800|bg-primary-900|bg-neutral-900)\b/.test(line)) {
        offenders.push(`${file}:${i + 1}: ${line.trim()}`);
      }
    }
  }
  assert.deepEqual(offenders, []);
});
