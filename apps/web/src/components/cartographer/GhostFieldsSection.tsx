import { useState } from "preact/hooks";
import type { GhostFieldEntry } from "@/api/cartographer/types";
import {
  sendGhostReadToRepeater,
  sendGhostWriteToRepeater,
  sendGhostWriteToScanner,
} from "./cartographerActions";
import { ghostDirectionLabel, humanize } from "./cartographerLabels";
import { DiscardedBadge, discardedRowClass } from "./cartographerDiscards";
import { DataTable, EmptySection, RiskBadge } from "./cartographerBits";

type GhostAction = "write-repeater" | "write-scanner" | "read-repeater";

function actionButton(label: string, onClick: () => void, busy: boolean, secondary = false): preact.JSX.Element {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={busy}
      class={`rounded border px-2 py-1 text-[11px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${
        secondary
          ? "border-neutral-700 text-neutral-300 hover:bg-neutral-800 hover:text-neutral-100"
          : "border-primary-700 text-primary-300 hover:bg-primary-900/30 hover:text-primary-200"
      }`}
    >
      {label}
    </button>
  );
}

/**
 * Ghost fields: entity fields the JS writes but the captured traffic never
 * sent (or blind writes with no observable read). The write can be replayed
 * against the real captured request; the paired read opens a second Repeater
 * tab so Write -> Read can be verified by hand.
 */
export function GhostFieldsSection({ entries }: { entries: GhostFieldEntry[] }) {
  const [busyKey, setBusyKey] = useState<string | null>(null);

  if (entries.length === 0) {
    return <EmptySection text="No ghost fields recorded for these filters." />;
  }

  async function run(entry: GhostFieldEntry, action: GhostAction, key: string) {
    setBusyKey(key);
    try {
      if (action === "write-repeater") await sendGhostWriteToRepeater(entry);
      else if (action === "write-scanner") await sendGhostWriteToScanner(entry);
      else await sendGhostReadToRepeater(entry);
    } finally {
      setBusyKey(null);
    }
  }

  const hasRead = (entry: GhostFieldEntry) => Boolean(entry.read_host && entry.read_path_template);

  return (
    <DataTable headers={["Risk", "Field", "Direction", "Write target", "Paired read", "Actions"]}>
      {entries.map((entry, index) => {
        const rowKey = `${entry.entity_family}:${entry.field_key}:${index}`;
        // Server flag (D19): hidden by an active discard whose write side
        // covers this branch; listed only when `Show discarded` is on.
        const discarded = entry.discarded === true;
        return (
          <tr key={rowKey} class={`border-t border-neutral-800 align-top${discardedRowClass(discarded)}`}>
            <td class="px-3 py-2">
              <RiskBadge risk={entry.classification} />
            </td>
            <td class="px-3 py-2">
              <span class={`font-mono text-[11px] ${discarded ? "text-neutral-300" : "text-neutral-200"}`}>
                {entry.field_key}
              </span>
              <span class="ml-1.5 inline-block rounded bg-neutral-800 px-1.5 py-0.5 text-[10px] text-neutral-400">
                {humanize(entry.inferred_value_type)}
              </span>
              {discarded && (
                <span class="mt-1 block">
                  <DiscardedBadge />
                </span>
              )}
            </td>
            <td class="px-3 py-2 text-neutral-300">{ghostDirectionLabel(entry.direction)}</td>
            <td class="px-3 py-2 font-mono text-[11px] text-neutral-400">
              {entry.write_method || "POST"} {entry.write_host}
              {entry.write_path_template}
            </td>
            <td class="px-3 py-2 font-mono text-[11px] text-neutral-400">
              {hasRead(entry) ? (
                <>GET {entry.read_host}{entry.read_path_template}</>
              ) : (
                <span class="text-neutral-600">—</span>
              )}
            </td>
            <td class="px-3 py-2">
              <span class="flex flex-wrap gap-1.5">
                {actionButton("Repeater", () => run(entry, "write-repeater", `${rowKey}:write-repeater`), busyKey === `${rowKey}:write-repeater`)}
                {actionButton("Scan", () => run(entry, "write-scanner", `${rowKey}:write-scanner`), busyKey === `${rowKey}:write-scanner`)}
                {hasRead(entry) &&
                  actionButton(
                    "Read tab",
                    () => run(entry, "read-repeater", `${rowKey}:read-repeater`),
                    busyKey === `${rowKey}:read-repeater`,
                    true,
                  )}
              </span>
            </td>
          </tr>
        );
      })}
    </DataTable>
  );
}