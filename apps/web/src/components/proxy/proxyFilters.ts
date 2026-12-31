/**
 * Proxy page filters: the shape of the active filter set, the mapping
 * filter <-> URL query string, and the matching rule the live traffic feed
 * uses.
 *
 * The filters live in the query string so a reload, a back/forward step or
 * a shared link restores exactly the same view. They never carry captured
 * data: only the text the person typed and the method/status/class they
 * chose.
 */

/** Which status band is kept: any, or the hundreds digit (2, 3, 4, 5). */
export type StatusClass = 2 | 3 | 4 | 5;

/** The active filter set. Empty string / null means "not filtering". */
export interface ProxyFilters {
  q: string;
  method: string;
  statusClass: StatusClass | null;
  host: string;
  /** An exact status code, when set from the band chips. */
  status: number | null;
}

export const EMPTY_FILTERS: ProxyFilters = {
  q: "",
  method: "",
  statusClass: null,
  host: "",
  status: null,
};

const STATUS_CLASSES: readonly StatusClass[] = [2, 3, 4, 5];

function parseStatusClass(raw: string | null): StatusClass | null {
  if (!raw) return null;
  const n = Number(raw);
  return (STATUS_CLASSES as readonly number[]).includes(n) ? (n as StatusClass) : null;
}

function parsePositiveInt(raw: string | null): number | null {
  if (!raw) return null;
  if (!/^\d+$/.test(raw)) return null;
  const n = Number(raw);
  return Number.isSafeInteger(n) && n >= 100 ? n : null;
}

function parseMethod(raw: string | null): string {
  if (!raw) return "";
  const upper = raw.trim().toUpperCase();
  return /^[A-Z]+$/.test(upper) ? upper : "";
}

/**
 * Read the filters out of a query string. Unknown or malformed values are
 * dropped (never thrown): a hand-edited URL must not break the page.
 */
export function readProxyFilters(search: string): ProxyFilters {
  const params = new URLSearchParams(search);
  return {
    q: (params.get("q") ?? "").trim(),
    method: parseMethod(params.get("method")),
    statusClass: parseStatusClass(params.get("status_class")),
    host: (params.get("host") ?? "").trim(),
    status: parsePositiveInt(params.get("status")),
  };
}

/**
 * Serialise the filters to a query string (with a leading `?`, or empty when
 * nothing is filtering). Keys are written in one fixed order so the URL is
 * stable and repeated writes do not churn history.
 */
export function writeProxyFilters(filters: ProxyFilters): string {
  const params = new URLSearchParams();
  const q = filters.q.trim();
  if (q !== "") params.set("q", q);
  if (filters.method !== "") params.set("method", filters.method.toUpperCase());
  if (filters.statusClass !== null) params.set("status_class", String(filters.statusClass));
  if (filters.status !== null) params.set("status", String(filters.status));
  const host = filters.host.trim();
  if (host !== "") params.set("host", host);
  const text = params.toString();
  return text === "" ? "" : `?${text}`;
}

/** Whether two filter sets mean the same view. Compared field by field so a
 *  fresh object with the same values (popstate) does not reload the list. */
export function filtersEqual(a: ProxyFilters, b: ProxyFilters): boolean {
  return (
    a.q === b.q &&
    a.method === b.method &&
    a.statusClass === b.statusClass &&
    a.host === b.host &&
    a.status === b.status
  );
}

/** The filter set after a chip, method or Clear patch. Search text that is
 *  still waiting for its debounce is folded in (unless the patch itself sets
 *  `q`), so clicking a filter never throws away what the person typed. */
export function applyFilterPatch(
  current: ProxyFilters,
  patch: Partial<ProxyFilters>,
  searchText: string,
): ProxyFilters {
  return {
    ...current,
    ...patch,
    q: patch.q !== undefined ? patch.q.trim() : searchText.trim(),
  };
}

/** Whether any filter is active (used to show Clear and the empty state). */
export function hasActiveFilters(filters: ProxyFilters): boolean {
  return (
    filters.q.trim() !== "" ||
    filters.method !== "" ||
    filters.statusClass !== null ||
    filters.status !== null ||
    filters.host.trim() !== ""
  );
}

/** The query the server receives for the current filters (no before_id). */
export interface FlowQueryParams {
  q?: string;
  method?: string;
  status_class?: StatusClass;
  status_code?: number;
  host?: string;
}

export function flowQueryParams(filters: ProxyFilters): FlowQueryParams {
  const out: FlowQueryParams = {};
  const q = filters.q.trim();
  if (q !== "") out.q = q;
  if (filters.method !== "") out.method = filters.method.toUpperCase();
  if (filters.statusClass !== null) out.status_class = filters.statusClass;
  if (filters.status !== null) out.status_code = filters.status;
  const host = filters.host.trim();
  if (host !== "") out.host = host;
  return out;
}

/**
 * Whether a flow that arrived over the live socket should be shown under
 * these filters. Mirrors the server: every active filter must hold; `q`,
 * `host` and `method` are case-insensitive substrings, statuses are exact
 * or by band. Flows without a status never match a status filter.
 */
export function flowMatchesFilters(
  flow: { method: string; url: string; status_code: number | null },
  filters: ProxyFilters,
): boolean {
  const q = filters.q.trim().toLowerCase();
  const url = flow.url.toLowerCase();
  if (q !== "" && !url.includes(q)) return false;
  const host = filters.host.trim().toLowerCase();
  if (host !== "" && !hostnameOf(url).includes(host)) return false;
  if (filters.method !== "" && flow.method.toUpperCase() !== filters.method.toUpperCase()) {
    return false;
  }
  if (filters.status !== null && flow.status_code !== filters.status) return false;
  if (
    filters.statusClass !== null &&
    (flow.status_code === null || Math.floor(flow.status_code / 100) !== filters.statusClass)
  ) {
    return false;
  }
  return true;
}

function hostnameOf(url: string): string {
  const match = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]+)/i.exec(url);
  if (!match) return "";
  const authority = match[1] ?? "";
  // Drop userinfo and port: the server matches the hostname only.
  const at = authority.lastIndexOf("@");
  const hostPort = at >= 0 ? authority.slice(at + 1) : authority;
  const colon = hostPort.lastIndexOf(":");
  const host = colon >= 0 ? hostPort.slice(0, colon) : hostPort;
  return host.toLowerCase();
}

/** Human label for a status band chip ("2xx"). */
export function statusClassLabel(value: StatusClass): string {
  return `${value}xx`;
}

/** The status bands offered as chips, in the order they are drawn. */
export const STATUS_CLASS_CHOICES: readonly StatusClass[] = STATUS_CLASSES;
