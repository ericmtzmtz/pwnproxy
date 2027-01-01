/** @jsxImportSource preact */
import { SEG_OFF, SEG_ON } from "@/components/agents/agentsUi";

/** The three Agent settings pages, in the order they are shown. */
export const CATALOG_TABS = [
  { id: "roles", href: "/agents/roles", label: "Roles" },
  { id: "lessons", href: "/agents/lessons", label: "Lessons" },
  { id: "schedules", href: "/agents/schedules", label: "Schedules" },
] as const;

export type CatalogTabId = (typeof CATALOG_TABS)[number]["id"];

interface CatalogTabsProps {
  /** The page being shown: only its link carries `aria-current="page"`. */
  current: CatalogTabId;
}

/**
 * The Agent settings switcher (Roles / Lessons / Schedules) as a real
 * navigation landmark: three anchors, so each page is reachable by URL,
 * bookmark and the ClientRouter, and the current one is marked with
 * `aria-current="page"`. The segment styling is the Agents page's own.
 */
export function CatalogTabs({ current }: CatalogTabsProps) {
  return (
    <nav aria-label="Agent settings" class="mb-4">
      <div class="inline-flex overflow-hidden rounded-md border border-neutral-700">
        {CATALOG_TABS.map((tab) => {
          const active = tab.id === current;
          return (
            <a
              key={tab.id}
              href={tab.href}
              aria-current={active ? "page" : undefined}
              class={active ? SEG_ON : SEG_OFF}
            >
              {tab.label}
            </a>
          );
        })}
      </div>
    </nav>
  );
}
