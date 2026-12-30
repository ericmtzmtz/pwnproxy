import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Exhaustive contrast audit, computed from the real tokens in src/style.css
 * (hsl, oklch, rgba and hex, in both light-dark() sides).
 *
 * Every `text-<color>-<step>` class used in src (except `disabled:` variants)
 * is measured against neutral-950 and neutral-900 in both themes. Every
 * quoted class string that combines a `text-…` with a translucent
 * `bg-…/NN` is measured composited over neutral-900.
 *
 * All light failures were fixed in the light token. Dark failures below
 * pre-date this change: their dark values are the original tokens / the
 * installed Tailwind palette verbatim, and fixing them would move the dark
 * theme. They stay as commented exceptions with their measured ratio;
 * the threshold is never lowered. If a dark token is fixed, remove its
 * exception here.
 */

type Rgb = [number, number, number];

function hslToRgb(h: number, s: number, l: number): Rgb {
  const c = (1 - Math.abs(2 * l - 1)) * s;
  const x = c * (1 - Math.abs(((h / 60) % 2) - 1));
  const m = l - c / 2;
  let rgb: [number, number, number];
  if (h < 60) rgb = [c, x, 0];
  else if (h < 120) rgb = [x, c, 0];
  else if (h < 180) rgb = [0, c, x];
  else if (h < 240) rgb = [0, x, c];
  else if (h < 300) rgb = [x, 0, c];
  else rgb = [c, 0, x];
  return rgb.map((v) => Math.round((v + m) * 255)) as Rgb;
}

function oklchToRgb(L: number, C: number, hDeg: number): Rgb {
  const hr = (hDeg * Math.PI) / 180;
  const a = C * Math.cos(hr), b = C * Math.sin(hr);
  const l_ = L + 0.3963377774 * a + 0.2158037573 * b;
  const m_ = L - 0.1055613458 * a - 0.0638531880 * b;
  const s_ = L - 0.0638541728 * a - 0.7187777913 * b;
  const [l, m, s] = [l_ ** 3, m_ ** 3, s_ ** 3];
  const r = 4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s;
  const g = -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s;
  const bl = -0.0041960863 * l - 0.7034186147 * m + 1.7076147010 * s;
  const gam = (v: number) => (v <= 0.0031308 ? 12.92 * v : 1.055 * v ** (1 / 2.4) - 0.055);
  return [r, g, bl].map((v) => Math.round(gam(Math.min(1, Math.max(0, v))) * 255)) as Rgb;
}

function parseColor(v: string): Rgb {
  const t = v.trim();
  let m = /^oklch\(([\d.]+)%\s+([\d.]+)\s+([\d.]+)\)$/.exec(t);
  if (m) return oklchToRgb(Number(m[1]) / 100, Number(m[2]), Number(m[3]));
  m = /^hsl\((\d+),\s*([\d.]+)%,\s*([\d.]+)%\)$/.exec(t);
  if (m) return hslToRgb(Number(m[1]), Number(m[2]) / 100, Number(m[3]) / 100);
  m = /^rgba\((\d+),\s*(\d+),\s*(\d+),\s*[\d.]+\)$/.exec(t);
  if (m) return [Number(m[1]), Number(m[2]), Number(m[3])];
  if (/^#[0-9a-f]{6}$/.test(t)) return [parseInt(t.slice(1, 3), 16), parseInt(t.slice(3, 5), 16), parseInt(t.slice(5, 7), 16)];
  throw new Error(`unparsable color: ${v}`);
}

function luminance([r, g, b]: Rgb): number {
  const lin = (v: number) => { const c = v / 255; return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4; };
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}
const ratio = (a: Rgb, b: Rgb) => { const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x); return (hi + 0.05) / (lo + 0.05); };
const mix = (fg: Rgb, bg: Rgb, a: number): Rgb => fg.map((v, i) => Math.round(v * a + bg[i] * (1 - a))) as Rgb;

const css = readFileSync(new URL("../src/style.css", import.meta.url), "utf8");
const tokens: Record<string, { light: Rgb; dark: Rgb }> = {};
for (const m of css.matchAll(/--color-([\w-]+):\s*light-dark\((hsl\([^)]+\)|oklch\([^)]+\)|#[0-9a-f]+|rgba\([^)]+\))\s*,\s*(hsl\([^)]+\)|oklch\([^)]+\)|#[0-9a-f]+|rgba\([^)]+\))\s*\);/g)) {
  tokens[m[1]] = { light: parseColor(m[2]), dark: parseColor(m[3]) };
}
for (const name of ["solid", "danger-solid", "on-solid", "knob", "target-canvas"]) {
  const m = new RegExp(`--color-${name}:\\s*(hsl\\([^)]+\\)|#[0-9a-f]+);`).exec(css);
  assert.ok(m, `fixed token ${name} missing`);
  tokens[name] = { light: parseColor(m[1]), dark: parseColor(m[1]) };
}
for (const name of ["solid-hover", "danger-solid-hover"]) {
  const m = new RegExp(`--color-${name}:\\s*light-dark\\((hsl\\([^)]+\\)|#[0-9a-f]+)\\s*,\\s*(hsl\\([^)]+\\)|#[0-9a-f]+)\\);`).exec(css);
  assert.ok(m, `light-dark token ${name} missing`);
  tokens[name] = { light: parseColor(m[1]), dark: parseColor(m[2]) };
}
const tok = (name: string, scheme: "light" | "dark"): Rgb => {
  assert.ok(tokens[name], `missing token ${name}`);
  return tokens[name][scheme];
};

const srcDir = fileURLToPath(new URL("../src", import.meta.url));
const files: string[] = [];
const walk = (dir: string) => { for (const e of readdirSync(dir)) { const p = join(dir, e); if (statSync(p).isDirectory()) walk(p); else if (/\.(tsx?|astro)$/.test(e)) files.push(p); } };
walk(srcDir);
const sources = files.map((f) => readFileSync(f, "utf8"));

// Pre-existing dark failures (dark values unchanged by the theme work).
// Key: `text <token> on <bg>` or `combo <fg> on <bg>/<alpha>`, with the
// ratio measured on 29-dic-2026. Light equivalents all pass.
const EXCEPTIONS: Array<[string, number]> = [
  ["text danger-400 on neutral-950", 3.89],
  ["text danger-400 on neutral-900", 3.57],
  ["text danger-500 on neutral-950", 2.97],
  ["text danger-500 on neutral-900", 2.72],
  ["text info-500 on neutral-900", 4.28],
  ["text primary-400 on neutral-900", 4.34],
  ["text primary-500 on neutral-950", 3.52],
  ["text primary-500 on neutral-900", 3.23],
  ["text primary-600 on neutral-950", 2.69],
  ["text primary-600 on neutral-900", 2.47],
  ["combo danger-400 on danger-900/20", 3.6],
  ["combo danger-500 on red-900/20", 2.58],
  ["combo danger-500 on red-900/40", 2.38],
  ["combo info-500 on blue-900/40", 3.53],
  ["combo neutral-400 on neutral-700/40", 3.98],
  ["combo neutral-400 on red-800/40", 3.83],
  ["combo neutral-400 on red-900/40", 3.99],
  ["combo primary-400 on primary-900/20", 4.27],
  ["combo primary-400 on primary-900/30", 4.24],
  ["combo primary-400 on primary-900/40", 4.2],
  ["combo warning-500 on yellow-900/40", 3.84],
];

test("every used text color meets 4.5:1 on neutral-950/900, both themes", () => {
  const used = new Set<string>();
  for (const src of sources) {
    // `disabled:` variants are dimmed by design and excluded.
    for (const m of src.matchAll(/(?<![\w:-])(?<!disabled:)text-([a-z]+-\d{2,3})\b/g)) {
      if (m[1] !== "white") used.add(m[1]);
    }
  }
  assert.ok(used.size > 30, `expected many text classes, got ${used.size}`);
  const failures: Array<[string, number]> = [];
  for (const name of [...used].sort()) {
    assert.ok(tokens[name], `used text class text-${name} has no token`);
    for (const scheme of ["light", "dark"] as const) {
      for (const bg of ["neutral-950", "neutral-900"]) {
        const r = ratio(tok(name, scheme), tok(bg, scheme));
        if (r < 4.5) failures.push([`text ${name} on ${bg}`, r]);
      }
    }
  }
  const expected = EXCEPTIONS.filter(([k]) => k.startsWith("text "));
  assert.deepEqual(
    failures.map(([k, r]) => [k, Math.round(r * 100) / 100]).sort(),
    expected.map(([k, r]) => [k, r]).sort(),
    "dark text failures must be exactly the documented exceptions (and no light failures)",
  );
});

test("light neutral scale is monotonic in contrast and muted-500 >= muted-600", () => {
  const steps = [50, 100, 200, 300, 400, 500, 600, 700, 800];
  const luminances = steps.map((step) => luminance(tok(`neutral-${step}`, "light")));
  for (let i = 1; i < luminances.length; i++) {
    assert.ok(
      luminances[i] > luminances[i - 1],
      `neutral-${steps[i]} light luminance ${luminances[i]} must exceed neutral-${steps[i - 1]} ${luminances[i - 1]}`,
    );
  }
  const page = tok("neutral-950", "light");
  assert.ok(
    ratio(tok("muted-500", "light"), page) >= ratio(tok("muted-600", "light"), page),
    "muted-500 light contrast on neutral-950 must be >= muted-600",
  );
  assert.ok(ratio(tok("muted-500", "light"), page) >= 4.5, "muted-500 light on neutral-950 >= 4.5:1");
  assert.ok(ratio(tok("muted-600", "light"), page) >= 4.5, "muted-600 light on neutral-950 >= 4.5:1");
});

test("translucent text+background combinations meet 4.5:1 over neutral-900", () => {
  const combos = new Set<string>();
  for (const src of sources) {
    for (const q of src.matchAll(/"([^"]*)"|`([^`]*)`|'([^']*)'/g)) {
      const s = q[1] ?? q[2] ?? q[3] ?? "";
      const tm = /\btext-([a-z]+-\d{2,3})\b/.exec(s);
      const bm = /\bbg-([a-z]+-\d{2,3})\/(\d+)/.exec(s);
      if (tm && bm) combos.add(`${tm[1]}|${bm[1]}|${bm[2]}`);
    }
  }
  assert.ok(combos.size > 30, `expected many combos, got ${combos.size}`);
  const failures: Array<[string, number]> = [];
  for (const combo of [...combos].sort()) {
    const [fg, bg, alpha] = combo.split("|");
    for (const scheme of ["light", "dark"] as const) {
      const composite = mix(tok(bg, scheme), tok("neutral-900", scheme), Number(alpha) / 100);
      const r = ratio(tok(fg, scheme), composite);
      if (r < 4.5) failures.push([`combo ${fg} on ${bg}/${alpha}`, r]);
    }
  }
  const expected = EXCEPTIONS.filter(([k]) => k.startsWith("combo "));
  assert.deepEqual(
    failures.map(([k, r]) => [k, Math.round(r * 100) / 100]).sort(),
    expected.map(([k, r]) => [k, r]).sort(),
    "dark combo failures must be exactly the documented exceptions (and no light failures)",
  );
});
