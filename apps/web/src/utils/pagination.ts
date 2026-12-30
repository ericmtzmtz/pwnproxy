/**
 * Page arithmetic for tables that paginate on the server.
 *
 * Every number comes from the row count the server reported; nothing is
 * inferred from the length of the page in hand (a full page of 50 rows does
 * not mean there are more rows).
 */
export interface PageRange {
  /** The page actually shown: an out-of-range request falls back to the last page. */
  page: number;
  totalPages: number;
  /** First row shown, 1-based; 0 when there are no rows. */
  from: number;
  /** Last row shown, inclusive; 0 when there are no rows. */
  to: number;
  total: number;
}

export function pageRange(page: number, perPage: number, total: number): PageRange {
  if (total <= 0 || perPage <= 0) {
    return { page: 1, totalPages: 1, from: 0, to: 0, total: Math.max(0, total) };
  }
  const totalPages = Math.max(1, Math.ceil(total / perPage));
  const requested = Number.isFinite(page) ? Math.floor(page) : 1;
  const safePage = Math.min(Math.max(1, requested), totalPages);
  const from = (safePage - 1) * perPage + 1;
  const to = Math.min(safePage * perPage, total);
  return { page: safePage, totalPages, from, to, total };
}

/** "Showing 1–50 of 512", or "" when there is nothing to show. */
export function pageRangeLabel(range: PageRange): string {
  if (range.total <= 0) return "";
  return `Showing ${range.from}–${range.to} of ${range.total}`;
}
