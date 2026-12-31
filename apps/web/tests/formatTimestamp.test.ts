/**
 * Tests for `utils/formatTimestamp.ts`: a timestamp that ALREADY carries an
 * offset (`Z`, `+00:00`, `-06:00`) keeps its instant; one without any offset
 * is read as UTC (as before). Comparisons go through `new Date(...)` and the
 * same locale call, never a fixed-language string.
 *
 * Run with `npm test` (node --test, type stripping; no extra dependencies).
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import { formatDateTimeShort, formatTimestamp } from "../src/utils/formatTimestamp.ts";

const SAME_INSTANT = [
  "2026-12-28T06:12:03.123456Z", // explicit Z
  "2026-12-28T06:12:03.123456+00:00", // explicit +00:00 (the tested field's shape)
  "2026-12-28T06:12:03.123456", // no offset: read as UTC
];

/** What the contract says: exactly what `new Date(instant)` renders. */
function expectedLocal(ts: string): string {
  return new Date(ts).toLocaleString();
}

function expectedShort(ts: string): string {
  return new Date(ts).toLocaleString(undefined, {
    day: "2-digit",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

test("all three spellings of one instant render identically", () => {
  for (const ts of SAME_INSTANT) {
    assert.equal(formatTimestamp(ts), expectedLocal(SAME_INSTANT[0]));
    assert.equal(formatDateTimeShort(ts), expectedShort(SAME_INSTANT[0]));
  }
});

test("a non-UTC offset gives its own correct instant", () => {
  // 2026-12-27T18:12:03-06:00 IS 2026-12-28T00:12:03Z.
  const z = "2026-12-28T00:12:03Z";
  const minusSix = "2026-12-27T18:12:03-06:00";
  assert.equal(new Date(minusSix).getTime(), new Date(z).getTime());
  assert.equal(formatTimestamp(minusSix), expectedLocal(z));
  assert.equal(formatDateTimeShort(minusSix), expectedShort(z));
});

test("invalid text comes back verbatim, empty stays an em dash", () => {
  assert.equal(formatTimestamp("not-a-date"), "not-a-date");
  assert.equal(formatDateTimeShort("not-a-date"), "not-a-date");
  assert.equal(formatTimestamp(""), "—");
  assert.equal(formatTimestamp(null), "—");
  assert.equal(formatTimestamp(undefined), "—");
  assert.equal(formatDateTimeShort(""), "—");
});

/**
 * The module-level Intl formatters must render exactly what the old
 * per-call toLocaleString did: same string for the process locale, over
 * instants that exercise midnight, leap day, a year change, a single-digit
 * minute, both an explicit offset and a naive timestamp (read as UTC).
 */
test("reused Intl formatters match toLocaleString on every tricky instant", () => {
  const instants = [
    "2026-12-28T06:12:03.123Z",
    "2021-01-05T00:00:00Z", // midnight
    "2020-02-29T23:59:59Z", // leap day, last second
    "1999-12-31T12:00:00Z", // year change
    "2026-07-01T09:05:00Z", // single-digit minute
    "2026-12-28T06:12:03.123456+05:30", // explicit non-UTC offset
    "2026-12-28T06:12:03.123456", // naive: read as UTC
  ];
  const shortOptions = {
    day: "2-digit" as const,
    month: "short" as const,
    hour: "2-digit" as const,
    minute: "2-digit" as const,
    second: "2-digit" as const,
  };
  for (const ts of instants) {
    const d = new Date(ts.endsWith("Z") || /[+-]\d{2}:?\d{2}$/.test(ts) ? ts : `${ts}+00:00`);
    assert.equal(formatTimestamp(ts), d.toLocaleString(), ts);
    assert.equal(formatDateTimeShort(ts), d.toLocaleString(undefined, shortOptions), ts);
  }
});

test("the numeric shape equals toLocaleString() in other locales too", () => {
  // The helper builds with the process locale; the same field set rendered
  // in another locale must equal that locale's toLocaleString() for the
  // same instant (proves the option set is the right one, not a coincidence
  // of one locale).
  const numeric = {
    year: "numeric" as const,
    month: "numeric" as const,
    day: "numeric" as const,
    hour: "numeric" as const,
    minute: "numeric" as const,
    second: "numeric" as const,
  };
  const d = new Date("2026-12-28T06:12:03.000Z");
  for (const locale of ["en-US", "es-MX", "ja-JP", "de-DE", "fr-FR"]) {
    assert.equal(new Intl.DateTimeFormat(locale, numeric).format(d), d.toLocaleString(locale), locale);
  }
});

test("N calls build no Intl.DateTimeFormat and never call toLocaleString", () => {
  // No clock: what makes the cached formatters fast is that no call builds a
  // new formatter or falls back to the per-call toLocaleString. Spy on both
  // and restore them in `finally`, so a failure cannot leak the spies.
  const RealDateTimeFormat = Intl.DateTimeFormat;
  const realToLocaleString = Date.prototype.toLocaleString;
  let constructed = 0;
  let localized = 0;
  Intl.DateTimeFormat = new Proxy(RealDateTimeFormat, {
    construct(target, args, newTarget) {
      constructed += 1;
      return Reflect.construct(target, args, newTarget) as Intl.DateTimeFormat;
    },
    apply() {
      constructed += 1;
      return RealDateTimeFormat();
    },
  });
  Date.prototype.toLocaleString = function (this: Date, ...args: unknown[]) {
    localized += 1;
    return realToLocaleString.apply(this, args as []);
  };
  try {
    const timestamps = Array.from({ length: 210 }, (_, i) => `2026-12-28T06:12:${String(i % 60).padStart(2, "0")}Z`);
    for (const ts of timestamps) {
      formatTimestamp(ts);
      formatDateTimeShort(ts);
      formatTimestamp(null);
      formatDateTimeShort("");
    }
    assert.deepEqual({ constructed, localized }, { constructed: 0, localized: 0 });
  } finally {
    Intl.DateTimeFormat = RealDateTimeFormat;
    Date.prototype.toLocaleString = realToLocaleString;
  }
});
