/**
 * Pure model of the Scanners page: the launch summary under the New Scan
 * form and the client-side launch checks. No DOM, no fetch — the node
 * tests (`tests/scannersModel.test.ts`) load this file directly.
 *
 * What the summary may promise comes from the server contract, not from
 * wishes (see `pwnproxy/transport/rest/plugins.py` `launch_scan` and
 * `pwnproxy/plugins/core/catalog.py` `build_scan_loader`):
 *
 * - `scanners=""` ("All scanners") runs every plugin the server reports as
 *   enabled; disabled and broken plugins are silently left out;
 * - naming one scanner never turns it on: a disabled one is reported skipped
 *   (its coverage entry says so), a broken one fails the scan, and one that
 *   is not in the catalog is rejected;
 * - `detection_depth` is one of `fast|standard|deep|hunt` (400 otherwise);
 *   `hunt` is the manual mode with no time ceiling.
 */

import type { DetectionDepth } from "../../api/scan/types.ts";

/** Minimal plugin shape the summary reads (the server's `GET /plugins`). */
export interface SummaryPlugin {
  name: string;
  enabled: boolean;
  error: string | null;
}

/** The form starts empty: no example target is ever fired by accident. */
export const DEFAULT_TARGET_URL = "";

const DEPTH_WORDS: Record<DetectionDepth, string> = {
  fast: "Fast",
  standard: "Standard",
  deep: "Deep",
  hunt: "Hunt",
};

function depthWords(depth: DetectionDepth | "" | undefined): string {
  if (!depth || !(depth in DEPTH_WORDS)) return "";
  if (depth === "hunt") return "Hunt depth (manual, no time cap)";
  return `${DEPTH_WORDS[depth]} depth`;
}

/**
 * One line saying what the server will really run, from the plugin catalog
 * and the form state. `null` when the catalog is not loaded (a failed load
 * passes `catalogError`), so no number is invented; and for a chosen scanner
 * that is disabled or broken the line says it will not run instead of
 * painting a count that would be a lie.
 */
export function scanSummary(
  plugins: readonly SummaryPlugin[],
  selectedScanner: string,
  depth: DetectionDepth | "" | undefined,
  catalogError?: string | null,
): string | null {
  if (catalogError !== undefined && catalogError !== null) return null;
  if (plugins.length === 0) return null;

  const depthText = depthWords(depth);
  const withDepth = (line: string): string => (depthText ? `${line} · ${depthText}` : line);

  const chosen = selectedScanner.trim();
  if (chosen) {
    const plugin = plugins.find((p) => p.name === chosen);
    if (!plugin) {
      return `${chosen.toUpperCase()} is not in the plugin catalog — pick another scanner`;
    }
    if (plugin.error !== null && plugin.error.length > 0) {
      return `${plugin.name.toUpperCase()} will not run: it failed to load (${plugin.error})`;
    }
    if (!plugin.enabled) {
      return `${plugin.name.toUpperCase()} will not run: it is disabled — turn it on under Plugins`;
    }
    return withDepth(`Will run ${plugin.name.toUpperCase()} only`);
  }

  const broken = plugins.filter((p) => p.error !== null && p.error.length > 0);
  const disabled = plugins.filter((p) => p.error === null || p.error.length === 0).filter((p) => !p.enabled);
  const enabled = plugins.length - broken.length - disabled.length;
  if (broken.length === 0 && disabled.length === 0) {
    const noun = enabled === 1 ? "scanner" : "scanners";
    return withDepth(`Will run ${enabled} enabled ${noun}`);
  }
  const leftOut: string[] = [];
  if (broken.length > 0) leftOut.push(`broken: ${broken.map((p) => p.name).join(", ")}`);
  if (disabled.length > 0) leftOut.push(`disabled: ${disabled.map((p) => p.name).join(", ")}`);
  // "1 of 1 scanners" never happens (broken/disabled would be listed), and the
  // denominator is a total count, so the plural stays.
  return withDepth(`Will run ${enabled} of ${plugins.length} scanners (${leftOut.join("; ")})`);
}

/**
 * Client-side launch check. Returns the message to show for a bad form, or
 * the server's own refusal verbatim (`serverError`), or `null` when a scan
 * may be launched. A blank URL is rejected here, before any request; the
 * scheme check catches the obvious typo early (the server's own scope gate
 * still refuses anything out of scope with its exact detail, shown as-is).
 */
export function scanLaunchError(rawUrl: string, serverError?: string | null): string | null {
  const url = rawUrl.trim();
  if (!url) return "Enter a target URL before launching a scan";
  if (serverError !== undefined && serverError !== null && serverError.length > 0) return serverError;
  if (!/^https?:\/\//i.test(url)) return "Target URL must start with http:// or https://";
  return null;
}
