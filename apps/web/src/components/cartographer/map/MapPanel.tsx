/**
 * Detail panel of the node map ("Map" tab): one node (group, host or branch)
 * or one route (all of its rows). Everything rendered here comes from the
 * server payloads as plain text (never HTML), and endpoints of one route are
 * listed row by row so none of them is lost when several share a method.
 * The discard actions live in the shared `DiscardControls` the map hands
 * down (reason menu, proposal decision, Undo); a node that may not be
 * discarded gets nothing.
 */
import type { ComponentChildren } from "preact";
import { useState } from "preact/hooks";
import { CaptureFlowDialog } from "../CaptureFlowDialog";
import type {
  CartographerConnectionSide,
  CartographerTreeEndpoint,
  CartographerTreeEndpointFull,
  CartographerTreeLevel,
  CartographerTreeNode,
} from "@/api/cartographer/types";
import {
  sendEndpointToRepeater,
  sendEndpointToScanner,
  targetUnavailableMessage,
} from "../cartographerActions";
import {
  accessVariesLabel,
  accessVariesTitle,
  endpointKindLabel,
  endpointKindTitle,
  evidenceLabel,
  evidenceTitle,
  formatCount,
  shortAsset,
} from "../cartographerLabels";
import { Notes, RiskBadge, Snippet, TestedMark, categoryLabel } from "../cartographerBits";
import { TESTED_LEGEND_NOTE } from "./MapLegend";
import { formatTimestamp } from "../../../utils/formatTimestamp";
import { testedBadgeText, testedDetailText, testedLine } from "../testedText";
import { DiscardCardTrigger, DiscardControls } from "./discardControls";
import type { DiscardApi } from "./discardControls";
import { rowsForRouteCard } from "./treeState";
import type { RouteSelection } from "./treeState";
import { methodChipKind, methodLabel, methodUnknownHint } from "./methodLabel";

const sectionLabelCls = "text-[11px] font-semibold uppercase tracking-wide text-neutral-300";
const chipCls =
  "inline-block rounded border border-neutral-700 bg-neutral-950 px-1.5 py-0.5 font-mono text-[11px] text-neutral-200";

function Section({ title, children }: { title: string; children: ComponentChildren }) {
  return (
    <section class="mt-4">
      <h3 class={sectionLabelCls}>{title}</h3>
      <div class="mt-1.5">{children}</div>
    </section>
  );
}

function KeyLine({ label, keys }: { label: string; keys?: string[] }) {
  return (
    <p class="text-xs">
      <span class="text-muted-500">{label}: </span>
      {keys && keys.length > 0 ? (
        <span class="font-mono text-[11px] text-neutral-200">{keys.join(", ")}</span>
      ) : (
        <span class="text-muted-500">—</span>
      )}
    </p>
  );
}

export interface OpenTrailRequest {
  trail: readonly string[] | null | undefined;
  host: string;
  pathTemplate: string;
  /** Set on banner jumps only (never on panel connections): the discard's id,
   *  so a node compression folded away as a card is still found — by the
   *  covered card or row carrying that id. */
  discardId?: number;
}

function TrailButton({
  request,
  label,
  text = "Open",
  onOpenTrail,
}: {
  request: OpenTrailRequest;
  label: string;
  /** Visible button text; ghost fields say which side each button opens. */
  text?: string;
  onOpenTrail: (request: OpenTrailRequest) => void;
}) {
  if (!request.trail || request.trail.length === 0) {
    return (
      <span class="text-[11px] text-muted-500" title="This route is not in the current view">
        Not in this view
      </span>
    );
  }
  return (
    <button
      type="button"
      class="rounded-md border border-neutral-700 bg-neutral-800 px-2 py-1 text-[11px] font-medium text-neutral-100 transition-colors hover:border-neutral-500 focus-visible:outline-2 focus-visible:outline-primary-200"
      onClick={() => onOpenTrail(request)}
      aria-label={`${text}: ${label}`}
    >
      {text}
    </button>
  );
}

function sideRouteText(side: CartographerConnectionSide): string {
  // A side with no method (the usual read side) prints nothing; an UNKNOWN
  // one prints the same discreet words the cards use, never the raw value.
  const method = side.method ? `${methodLabel(side.method)} ` : "";
  return `${method}${side.host}${side.path_template}`.trim();
}

/** Ghost-field sentence in words, from the two sides the server published. */
function entitySentence(
  direction: string,
  fieldKey: string,
  write: CartographerConnectionSide,
  read: CartographerConnectionSide,
): string {
  if (direction === "blind_write_field") {
    return `"${fieldKey}" is sent by ${sideRouteText(write)} but never read back`;
  }
  // unsent entity field (and any other direction): read, never sent.
  const writeMethod = write.method ? `${methodLabel(write.method)} ` : "";
  return `"${fieldKey}" is read in ${sideRouteText(read)}, never sent by ${writeMethod}${write.host}${write.path_template}`;
}

export interface BranchPanelProps {
  node: CartographerTreeNode;
  /** The node's opened level (its connections), or null when not loaded. */
  level: CartographerTreeLevel | null;
  /** The applied tested filter (`undefined` = off): shapes the count line. */
  tested?: boolean;
  onOpenTrail: (request: OpenTrailRequest) => void;
  /** The discard control for this node, or null when it may not be
   *  discarded (a category group). */
  discardApi: DiscardApi | null;
  /** When a HIGHER card answers for this node's discard: the coverage
   *  sentence («This proposal/discard covers …») painted above the block. */
  coverageNote?: string | null;
}

export function BranchPanel({ node, level, tested, onOpenTrail, discardApi, coverageNote = null }: BranchPanelProps) {
  const kindWord =
    node.level === "category" ? categoryLabel(node.category) : node.level === "host" ? "Host" : "Branch";
  const title = node.level === "category" ? categoryLabel(node.category) : node.label;
  const subtitle = node.level === "path" && node.host ? node.host : null;
  const kindCounts = Object.entries(node.kind_counts ?? {}).filter(([, value]) => typeof value === "number");
  const riskCounts = Object.entries(node.risk_counts ?? {}).filter(([, value]) => typeof value === "number");
  const connections = level?.connections;
  // The count line the server's numbers allow under this filter (a missing
  // `tested_count` drops the tested part, never fakes a zero).
  const routesLine = testedLine(
    { endpoint_count: node.endpoint_count, tested_count: node.tested_count },
    tested,
    formatCount,
  );
  const entities = connections?.entities ?? [];
  const shared = connections?.shared_id_keys ?? [];
  const assets = connections?.source_assets ?? [];

  return (
    <div>
      <p class="text-[11px] font-semibold uppercase tracking-wide text-neutral-300">{kindWord}</p>
      <h2 class="mt-1 break-all font-mono text-base font-semibold leading-snug text-neutral-50" title={title}>
        {title}
      </h2>
      {subtitle && (
        <p class="mt-0.5 break-all font-mono text-[11px] text-neutral-300" title={subtitle}>
          {subtitle}
        </p>
      )}

      <Section title="Routes">
        <p class="text-xs text-neutral-300">
          {routesLine.lead}
          {routesLine.tail !== null && (
            <>
              {" · "}
              {/* The tail stays whole: a number never parts from its word. */}
              <span class="whitespace-nowrap">{routesLine.tail}</span>
            </>
          )}
        </p>
        {kindCounts.length > 0 && (
          <p class="mt-1.5 flex flex-wrap gap-1">
            {kindCounts.map(([kind, count]) => (
              <span key={kind} class="inline-block rounded-full bg-neutral-800 px-2 py-0.5 text-[10px] font-semibold text-neutral-300" title={endpointKindTitle(kind)}>
                {endpointKindLabel(kind)}: {formatCount(count as number)}
              </span>
            ))}
          </p>
        )}
        {riskCounts.length > 0 && (
          <p class="mt-1.5 flex flex-wrap items-center gap-1">
            {riskCounts.map(([risk, count]) => (
              <span key={risk} class="inline-flex items-center gap-1">
                <RiskBadge risk={risk} />
                <span class="text-[11px] text-neutral-300">× {formatCount(count as number)}</span>
              </span>
            ))}
          </p>
        )}
      </Section>

      <Section title="Source JavaScript">
        {level === null ? (
          <p class="text-xs text-muted-500">Open this branch to see where its routes come from.</p>
        ) : assets.length === 0 ? (
          <p class="text-xs text-muted-500">No source asset recorded for these routes.</p>
        ) : (
          <ul class="space-y-1">
            {assets.map((asset) => (
              <li key={asset.asset} class="flex items-baseline justify-between gap-2 text-xs">
                <span class="min-w-0 truncate font-mono text-[11px] text-neutral-200" title={asset.asset}>
                  {shortAsset(asset.asset)}
                </span>
                <span class="whitespace-nowrap text-neutral-300">
                  {formatCount(asset.endpoint_count)} {asset.endpoint_count === 1 ? "route" : "routes"}
                </span>
              </li>
            ))}
          </ul>
        )}
      </Section>

      {entities.length > 0 && (
        <Section title="Ghost fields">
          <ul class="space-y-2">
            {entities.map((entity, index) => (
              <li key={`${entity.entity_family}:${entity.field_key}:${index}`}>
                <p class="text-xs leading-relaxed text-neutral-200">
                  <span class={chipCls}>{entity.field_key}</span>{" "}
                  {entitySentence(entity.direction, entity.field_key, entity.write, entity.read)}
                </p>
                <p class="mt-1 flex flex-wrap items-center gap-2">
                  <TrailButton
                    request={{ trail: entity.write.trail, host: entity.write.host, pathTemplate: entity.write.path_template }}
                    label={`${entity.write.method ? methodLabel(entity.write.method) : ""} ${entity.write.host}${entity.write.path_template}`.trim()}
                    text="Open writer"
                    onOpenTrail={onOpenTrail}
                  />
                  <TrailButton
                    request={{ trail: entity.read.trail, host: entity.read.host, pathTemplate: entity.read.path_template }}
                    label={`${entity.read.host}${entity.read.path_template}`}
                    text="Open reader"
                    onOpenTrail={onOpenTrail}
                  />
                </p>
              </li>
            ))}
          </ul>
        </Section>
      )}

      {shared.length > 0 && (
        <Section title="Shares an identifier with">
          <ul class="space-y-2">
            {shared.map((group) => (
              <li key={group.key}>
                <p class="flex flex-wrap items-center gap-1.5 text-xs text-neutral-300">
                  <span class={chipCls}>{group.key}</span>
                  <span>
                    inside × {formatCount(group.inside_count)}
                  </span>
                </p>
                <ul class="mt-1 space-y-1">
                  {group.outside.map((outside, index) => (
                    <li key={`${outside.host}${outside.path_template}:${index}`} class="flex items-center justify-between gap-2">
                      <span class="min-w-0 truncate font-mono text-[11px] text-neutral-300" title={`${outside.host}${outside.path_template}`}>
                        {outside.host}
                        {outside.path_template}
                      </span>
                      <TrailButton
                        request={{ trail: outside.trail, host: outside.host, pathTemplate: outside.path_template }}
                        label={`${outside.host}${outside.path_template}`}
                        onOpenTrail={onOpenTrail}
                      />
                    </li>
                  ))}
                </ul>
              </li>
            ))}
          </ul>
        </Section>
      )}

      {coverageNote !== null && coverageNote !== "" && (
        <p class="mt-3 text-xs leading-snug text-neutral-300">{coverageNote}</p>
      )}
      {discardApi !== null && (
        <>
          {discardApi.targetNodeId !== null && discardApi.annotation === null && (
            <div class="mt-3">
              <DiscardCardTrigger api={discardApi} label={title} panel />
            </div>
          )}
          <DiscardControls api={discardApi} label={title} />
        </>
      )}
    </div>
  );
}

const METHOD_CLASSES: Record<string, string> = {
  GET: "border-neutral-500 text-neutral-100",
  POST: "border-success-700 text-success-300",
  PUT: "border-warning-700 text-warning-300",
  PATCH: "border-info-700 text-info-300",
  DELETE: "border-danger-700 text-danger-300",
};

function methodChipClass(method: string): string {
  return METHOD_CLASSES[method.toUpperCase()] ?? "border-neutral-700 text-neutral-200";
}

type PanelRow = CartographerTreeEndpointFull | CartographerTreeEndpoint;

function rowIsFull(row: PanelRow): row is CartographerTreeEndpointFull {
  return Array.isArray((row as CartographerTreeEndpointFull).body_keys);
}

function RouteRow({
  row,
  selected,
  onPick,
  onCapture,
}: {
  row: PanelRow;
  selected: boolean;
  onPick: (row: PanelRow) => void;
  onCapture: (row: PanelRow) => void;
}) {
  const full = rowIsFull(row) ? row : null;
  const unavailable = full ? targetUnavailableMessage(full) : "Full route details are not available";
  const canAct = full !== null && unavailable === null;
  const actionCls =
    "rounded-md border border-primary-700 px-2 py-1 text-[11px] font-medium text-primary-300 transition-colors hover:bg-primary-900/30 hover:text-primary-200 focus-visible:outline-2 focus-visible:outline-primary-200 disabled:cursor-not-allowed disabled:opacity-50";
  const evidence = evidenceLabel(row.evidence);
  // The field may be absent entirely (an older server): then no tested UI.
  const tested = "tested" in row ? row.tested : undefined;
  const testedBadge = testedBadgeText(tested, formatCount);
  const testedDetail = testedDetailText(tested, formatTimestamp);

  return (
    <div class={`rounded-md border p-2 ${selected ? "border-primary-500 bg-neutral-950/60" : "border-neutral-800"}`}>
      <button
        type="button"
        class="flex w-full flex-wrap items-center gap-1.5 text-left focus-visible:outline-2 focus-visible:outline-primary-200"
        aria-pressed={selected}
        onClick={() => onPick(row)}
      >
        {methodChipKind(row.method) === "method" ? (
          <span class={`rounded border px-1.5 py-0.5 font-mono text-[11px] font-semibold ${methodChipClass(row.method)}`}>
            {methodLabel(row.method)}
          </span>
        ) : (
          // UNKNOWN is not a method: discreet text, no chip border, no error
          // look. `row.method` itself is untouched for selection and actions.
          <span class="text-[11px] text-neutral-400" title={methodUnknownHint()}>
            {methodLabel(row.method)}
          </span>
        )}
        {row.operation_key && (
          <span class="font-mono text-[11px] text-neutral-200" title={row.operation_key}>
            {row.operation_key}
          </span>
        )}
        <span
          class={`inline-block rounded-full px-2 py-0.5 text-[10px] font-semibold ${
            row.kind === "blocked"
              ? "bg-red-900/40 text-red-400"
              : row.kind === "observed"
                ? "bg-neutral-800 text-neutral-300"
                : "bg-blue-900/40 text-blue-400"
          }`}
          title={endpointKindTitle(row.kind)}
        >
          {endpointKindLabel(row.kind)}
        </span>
        <RiskBadge risk={row.risk} />
        {selected && <span class="text-[10px] font-semibold uppercase text-primary-300">Selected row</span>}
      </button>

      <p class="mt-1.5 text-xs text-neutral-300">
        {row.hit_count > 0 ? (
          <>
            Seen {formatCount(row.hit_count)}×
            {row.observed_statuses.length > 0 && (
              <span class="font-mono text-[11px] text-neutral-300"> · {row.observed_statuses.join(", ")}</span>
            )}
          </>
        ) : (
          // What the traffic proves about the row; with no evidence at all the
          // same label the table uses stands in (the field speaks of captured
          // traffic, never of the probes).
          evidence || evidenceLabel("none")
        )}
        {row.access_varies === true && (
          <span
            class="ml-1.5 inline-block rounded bg-neutral-800 px-1.5 py-0.5 text-[10px] text-neutral-300"
            title={accessVariesTitle()}
          >
            {accessVariesLabel()}
          </span>
        )}
        {evidence && row.hit_count > 0 && (
          <span class="ml-1.5 inline-block rounded bg-neutral-800 px-1.5 py-0.5 text-[10px] text-neutral-300" title={evidenceTitle(row.evidence)}>
            {evidence}
          </span>
        )}
      </p>
      {testedBadge !== null && (
        <>
          <p class="mt-1 flex items-center gap-1 text-[11px] font-medium text-success-300" title={TESTED_LEGEND_NOTE}>
            {/* The same check the map cards paint, with the legend's sentence
                as its hover title. */}
            <TestedMark size={11} title={TESTED_LEGEND_NOTE} />
            <span>{testedBadge}</span>
          </p>
          {testedDetail !== null && <p class="text-[11px] text-neutral-400">{testedDetail}</p>}
        </>
      )}

      {full && (
        <>
          <div class="mt-1.5 space-y-0.5">
            <KeyLine label="Body parameters" keys={full.body_keys} />
            <KeyLine label="Query parameters" keys={full.query_keys} />
            <KeyLine label="Permissions" keys={full.required_gates} />
            <KeyLine label="Dangerous destinations" keys={full.sink_tags} />
          </div>
          {full.candidate_hosts && full.candidate_hosts.length > 1 && (
            <p class="mt-1 text-[11px] text-neutral-400">
              Candidate hosts: <span class="font-mono">{full.candidate_hosts.join(", ")}</span>
            </p>
          )}
          {full.source_asset && (
            <p class="mt-1 truncate font-mono text-[11px] text-neutral-400" title={full.source_asset}>
              Source: {shortAsset(full.source_asset)}
            </p>
          )}
          <Notes text={full.semantic_notes} />
          <Snippet text={full.slice_snippet} />
        </>
      )}

      <p class="mt-2 flex flex-wrap items-center gap-1.5">
        <button
          type="button"
          class={actionCls}
          disabled={!canAct}
          title={unavailable ?? undefined}
          onClick={() => full && sendEndpointToRepeater(full)}
        >
          Send to Repeater
        </button>
        <button
          type="button"
          class={actionCls}
          disabled={!canAct}
          title={unavailable ?? undefined}
          onClick={() => full && sendEndpointToScanner(full)}
        >
          Scan
        </button>
        <button
          type="button"
          class={actionCls}
          disabled={!canAct}
          title={unavailable ?? "Send one request and capture the answer"}
          onClick={() => full && onCapture(full)}
        >
          Capture flow
        </button>
      </p>
      {!canAct && unavailable && <p class="mt-1 text-[11px] text-warning-300">{unavailable}</p>}
    </div>
  );
}

export interface RoutePanelProps {
  selection: RouteSelection;
  /** Compact rows of the card (always present while the card is on screen). */
  compactRows: CartographerTreeEndpoint[];
  /** Complete rows of the OWNER branch once loaded (every route of it);
   *  null while loading or failed. The panel narrows them to this card. */
  fullRows: CartographerTreeEndpointFull[] | null;
  fullLoading: boolean;
  fullError: string;
  onRetryFull: () => void;
  onPickRow: (selection: RouteSelection) => void;
  /** The discard control for the branch this route's rows name, or null
   *  (the rows name none: the whole-branch case below covers it). */
  discardApi: DiscardApi | null;
  /** Every row of this card belongs to the opened node: discarding "this
   *  route" would take the WHOLE branch, daughters included. The panel
   *  offers it by name and count — the card itself stays silent. Null when
   *  the rows name their own branch (`discardApi` covers that). */
  wholeBranch?: { label: string; routeCount: number; api: DiscardApi } | null;
  /** When a HIGHER card answers for this route's discard (its opened branch
   *  carries the same id): the coverage sentence («This proposal/discard
   *  covers … and everything under it: N routes.») painted above the block,
   *  which then acts on the covering item. */
  coverageNote?: string | null;
  /** A capture landed: reload the map keeping selection, zoom and filters. */
  onCaptured?: () => void;
}

export function RoutePanel({
  selection,
  compactRows,
  fullRows,
  fullLoading,
  fullError,
  onRetryFull,
  onPickRow,
  discardApi,
  wholeBranch = null,
  coverageNote = null,
  onCaptured,
}: RoutePanelProps) {
  const [captureEntry, setCaptureEntry] = useState<CartographerTreeEndpointFull | null>(null);
  // The complete read returns every row of the owner branch: narrow it to
  // the chosen card before painting or acting, and fall back to the card's
  // compact rows when no complete row of this card came back. Title and
  // host always come from the selection, never from a row.
  const fullForCard = fullRows ? rowsForRouteCard(fullRows, selection.cardKey) : [];
  const rows: PanelRow[] = fullForCard.length > 0 ? fullForCard : compactRows;
  const cardParts = selection.cardKey.split("\u0000");
  const host = cardParts[0] ?? "";
  const pathTemplate = cardParts[1] ?? "";

  function pick(row: PanelRow): void {
    onPickRow({
      ownerId: selection.ownerId,
      cardKey: selection.cardKey,
      method: row.method || null,
      operationKey: row.operation_key ?? "",
    });
  }

  function isSelected(row: PanelRow): boolean {
    if (selection.method === null) return false;
    if (row.method !== selection.method) return false;
    if (selection.operationKey === undefined || selection.operationKey === null) return true;
    return (row.operation_key ?? "") === selection.operationKey;
  }

  return (
    <div>
      <p class="text-[11px] font-semibold uppercase tracking-wide text-neutral-300">Route</p>
      <h2 class="mt-1 break-all font-mono text-base font-semibold leading-snug text-neutral-50" title={pathTemplate}>
        {pathTemplate || "—"}
      </h2>
      {host && (
        <p class="mt-0.5 break-all font-mono text-[11px] text-neutral-300" title={host}>
          {host}
        </p>
      )}

      {fullLoading && <p class="mt-3 text-xs text-neutral-400">Loading route details…</p>}
      {fullError && (
        <div class="mt-3 rounded-md border border-red-800 bg-red-900/20 px-3 py-2 text-xs text-red-300" role="alert">
          <p>{fullError}</p>
          <button
            type="button"
            class="mt-1.5 rounded border border-red-700 px-2 py-1 text-[11px] font-medium hover:bg-red-900/40 focus-visible:outline-2 focus-visible:outline-primary-200"
            onClick={onRetryFull}
          >
            Retry
          </button>
        </div>
      )}

      <div class="mt-3 space-y-2">
        {rows.map((row, index) => (
          <RouteRow
            key={`${row.method}:${row.operation_key}:${index}`}
            row={row}
            selected={isSelected(row)}
            onPick={pick}
            onCapture={(picked) => {
              if (rowIsFull(picked)) setCaptureEntry(picked);
            }}
          />
        ))}
        {rows.length === 0 && !fullLoading && <p class="text-xs text-muted-500">This route has no rows in the current view.</p>}
      </div>

      {coverageNote !== null && coverageNote !== "" && (
        <p class="mt-4 text-xs leading-snug text-neutral-300">{coverageNote}</p>
      )}

      {wholeBranch !== null && (
        <section class="mt-4">
          {/* The count is the FILTERED view's own number; whatever the view
              hides (another filter, a discard) rides along without being
              counted here — the sentence says so instead of guessing. */}
          <p class="text-xs leading-snug text-neutral-300">
            This route has no branch of its own. Discarding it takes{" "}
            <span class="font-mono text-[11px] text-neutral-100">{wholeBranch.label}</span> and everything under
            it: {formatCount(wholeBranch.routeCount)} {wholeBranch.routeCount === 1 ? "route" : "routes"} in this
            view, plus any the view hides.
          </p>
          <div class="mt-1.5">
            <DiscardCardTrigger api={wholeBranch.api} label={wholeBranch.label} panel />
            <DiscardControls api={wholeBranch.api} label={wholeBranch.label} />
          </div>
        </section>
      )}

      {discardApi !== null && (
        <>
          {discardApi.targetNodeId !== null && discardApi.annotation === null && (
            <div class="mt-3">
              <DiscardCardTrigger api={discardApi} label={pathTemplate} panel />
            </div>
          )}
          <DiscardControls api={discardApi} label={pathTemplate} />
        </>
      )}

      {captureEntry && (
        <CaptureFlowDialog
          entry={captureEntry}
          onCaptured={() => onCaptured?.()}
          onClose={() => setCaptureEntry(null)}
        />
      )}
    </div>
  );
}
