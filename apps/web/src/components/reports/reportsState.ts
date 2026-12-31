/**
 * Filter buttons for the Raw findings table, built from what the session
 * actually holds (`findings_by_scanner`), never from the plugin catalog.
 *
 * A scanner with no stored findings gets no filter, so every button stands
 * for the rows that exist behind it and carries their real count. "All" sums
 * the same counts, which equals the session's finding total.
 */
import type { ScannerCount } from "../../api/stats/types.ts";

export interface ScannerFilter {
  /** `"all"` or a scanner name, exactly as the server spells it. */
  scanner: string;
  /** Button text without the count. */
  label: string;
  count: number;
}

export function scannerFilters(byScanner: ScannerCount[]): ScannerFilter[] {
  const total = byScanner.reduce((sum, entry) => sum + entry.count, 0);
  return [
    { scanner: "all", label: "All", count: total },
    ...byScanner.map((entry) => ({
      scanner: entry.scanner,
      label: entry.scanner,
      count: entry.count,
    })),
  ];
}
