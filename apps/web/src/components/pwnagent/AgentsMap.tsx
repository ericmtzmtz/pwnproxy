/** @jsxImportSource preact */
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "preact/hooks";

import {
  MIN_ZOOM,
  MAX_ZOOM,
  ROOT_KEYS,
  cardAriaLabel,
  cardFooter,
  cardWidth,
  descriptionLine,
  edgesOf,
  fitView,
  groupAgents,
  layoutMap,
  matchesSearch,
  panBy,
  popoverPosition,
  scrollIntoViewPan,
  zoomAt,
  type MapAgent,
  type MapBox,
  type MapView,
} from "./agentsMapModel";
import { categoryOf } from "./rolesCategory";

/**
 * The Roles map: the approved mockup's canvas as a Preact island. All geometry
 * lives in `agentsMapModel.ts` (pure, tested); this file measures the real
 * card heights, paints, and wires pointer/wheel/keyboard input.
 *
 * - Fills its container (height and width); the parent only gives it a box.
 * - The zoom controls float bottom-right: − / % / + / Fit.
 * - Cards and the two system nodes are real <button>s. «You» and «Shared
 *   board» are native popovers with a short explanation.
 * - Drag the background to pan (a press on a node never starts a drag); Ctrl +
 *   wheel zooms towards the cursor, a plain wheel pans; + − 0 and the arrows
 *   only act while the canvas has focus; Tab into an off-screen node brings it
 *   back into view (only for :focus-visible focus, never for a click).
 * - One fit: whenever the layout bounds or the viewport size change, and only
 *   while the person has not moved the map themselves.
 * - Card heights are the real ones (ResizeObserver on hidden probes at each
 *   card's own width — the system row at 292 / 255, the columns at their card
 *   width): no fixed height can clip a description.
 */

interface AgentsMapProps {
  agents: MapAgent[];
  query: string;
  onOpen: (key: string) => void;
}

/** Copy of the two nodes that are part of the system, not roles in the catalog. */
const SYSTEM_INFO: Record<"you" | "board", { title: string; body: string }> = {
  you: {
    title: "You",
    body: "You set the goal, answer questions and decide the approvals that need a person.",
  },
  board: {
    title: "Shared board",
    body: "Agents exchange work only here. The orchestrator creates tasks, specialists take them and return results, and the reviewer checks finished work.",
  },
};

const KEY_STEP = 60;
const KEY_STEP_SHIFT = 120;
const ZOOM_STEP = 1.15;
const WHEEL_ZOOM_STEP = 1.12;
/** A focused node must sit at least this far inside the viewport. */
const FOCUS_MARGIN = 24;

const VIEW_CLASS =
  "absolute inset-0 h-full w-full cursor-grab touch-none select-none overflow-hidden rounded-lg border border-neutral-800 bg-neutral-950 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-primary-400";
/** No `will-change`: a permanent compositing layer keeps the text blurry at a zoom that is not 1. */
const WORLD_CLASS = "absolute top-0 left-0 h-0 w-0 origin-top-left";
const EDGE_SVG_CLASS = "pointer-events-none absolute top-0 left-0 h-px w-px overflow-visible";
/**
 * The edge line color as a text-* token (EDGE_COLOR_CLASS), with the path
 * painting its stroke in currentColor and the arrowhead its fill in the
 * same currentColor: one token, two painters, so they can never diverge
 * between themes. (A stroke-neutral-600 path with a fill-neutral-600
 * polygon did diverge: the polygon fill computed to black — fill-* on an
 * SVG is not what the Tailwind neutral-600 token themed — while the line
 * was grey.) neutral-400 rather than neutral-600 because the contrast
 * audit reads every text-* token as text and neutral-600 is under 4.5:1
 * on neutral-900/950 in dark. No backticks or apostrophes in this comment
 * on purpose: the audit pairs a text-* token with a bg- color token that
 * carries an alpha, found in the same quoted span, and one stray quote here
 * made a single span cover the class constants below, reporting a false
 * neutral-600 on neutral-900/55.
 */
const EDGE_COLOR_CLASS = "text-neutral-400";
const EDGE_LINE_CLASS =
  "fill-none stroke-current [stroke-width:1.5] [stroke-linecap:round] [stroke-linejoin:round]";
const DIM_CLASS = "opacity-40";
const EDGE_LABEL_CLASS =
  "pointer-events-none absolute -translate-x-1/2 -translate-y-1/2 rounded-sm bg-neutral-950 px-1.5 py-px text-center text-xs leading-tight whitespace-nowrap text-muted-500";
const GROUP_CLASS = "absolute rounded-[10px] border border-neutral-800 bg-neutral-900/55";
const GROUP_HEAD_CLASS = "relative z-[1] flex h-[25px] items-baseline gap-1.5 pt-[9px] pr-[9px] pl-[9px]";
const GROUP_NAME_CLASS =
  "overflow-hidden text-xs font-semibold tracking-[0.02em] text-ellipsis whitespace-nowrap text-neutral-200";
const GROUP_COUNT_CLASS = "flex-none font-mono text-xs text-muted-500";
const GROUP_STRIP_CLASS = "absolute inset-x-[9px] top-[3px] z-0 h-0.5 rounded-sm opacity-90";

const CARD_CLASS =
  "flex flex-col overflow-hidden rounded-lg border border-neutral-800 bg-neutral-900 p-0 text-left shadow-sm transition-[background-color,border-color] duration-150 hover:border-neutral-700 hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400";
const CARD_HIT_CLASS = "border-primary-500 hover:border-primary-500";
const CARD_BODY_CLASS = "flex min-h-0 flex-1 flex-col gap-1 px-[9px] py-2";
const ROOT_CARD_BODY_CLASS = "flex min-h-0 flex-1 flex-col gap-1 px-[11px] py-[9px]";
const CARD_NAME_CLASS =
  "overflow-hidden text-[13px] font-semibold leading-tight text-ellipsis whitespace-nowrap text-neutral-50";
const CARD_DESC_CLASS = "line-clamp-3 text-xs leading-[1.35] text-neutral-400";
/** The muted bar a card shows while its detail is being read (no words, aria-hidden). */
const CARD_LOADING_BAR_CLASS =
  "block h-3 w-3/4 animate-pulse rounded-sm bg-neutral-800 motion-reduce:animate-none";
const CARD_FOOT_CLASS = "mt-auto flex items-center gap-[5px] text-xs leading-[1.3] whitespace-nowrap text-muted-500";
const CARD_COUNTS_CLASS = "overflow-hidden text-ellipsis";
const CARD_OFF_CLASS = "ml-auto font-semibold text-neutral-300";

const SYS_NODE_CLASS =
  "absolute flex flex-col gap-0.5 rounded-lg border border-dashed border-primary-600 bg-primary-900/35 p-[9px] pr-[11px] text-left hover:bg-primary-900/55 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400";
const SYS_NAME_CLASS = "text-[13.5px] font-semibold text-primary-100";
const SYS_KIND_CLASS = "text-xs leading-[1.35] tracking-[0.01em] text-muted-500";

/**
 * `position: fixed` (inset 0 auto auto 0: the UA popover centering is
 * overridden) so the top-layer popover is placed by `popoverPosition` beside
 * its node at any zoom and pan. It is not anchor-positioned: the model owns the
 * arithmetic and the browser only paints the coordinates.
 */
const POPOVER_CLASS =
  "fixed inset-0 m-0 h-fit w-[320px] rounded-lg border border-neutral-700 bg-neutral-900 p-3 text-xs text-neutral-200 break-words shadow-xl";
const POPOVER_TITLE_CLASS = "text-sm font-semibold text-neutral-50";
const POPOVER_BODY_CLASS = "text-xs leading-relaxed text-neutral-300";
const POPOVER_NOTE_CLASS = "text-xs text-muted-500";

const ZOOM_GROUP_CLASS = "inline-flex items-center overflow-hidden rounded border border-neutral-700";
const ZOOM_BTN_CLASS =
  "px-2 py-1.5 text-xs font-semibold text-neutral-200 hover:bg-neutral-800 disabled:cursor-not-allowed disabled:text-neutral-400 focus-visible:outline-2 focus-visible:outline-primary-400";
const ZOOM_VAL_CLASS = "min-w-[52px] px-1 text-center font-mono text-xs text-neutral-300";
const FIT_BTN_CLASS =
  "rounded border border-neutral-700 px-2 py-1.5 text-xs font-semibold text-neutral-200 hover:bg-neutral-800 focus-visible:outline-2 focus-visible:outline-primary-400";

/** Tailwind v4 keeps arbitrary descendant selectors in the sheet; this turns the hover transitions off. */
const REDUCED_MOTION_CSS = `@media (prefers-reduced-motion: reduce) {
  [data-agents-map] * { transition-duration: 0s !important; animation: none !important; }
}`;

export function AgentsMap({ agents, query, onOpen }: AgentsMapProps) {
  const viewportRef = useRef<HTMLDivElement | null>(null);
  const worldRef = useRef<HTMLDivElement | null>(null);
  const probeRef = useRef<HTMLDivElement | null>(null);

  const [viewport, setViewport] = useState({ w: 0, h: 0 });
  const [view, setView] = useState<MapView>({ zoom: 1, panX: 0, panY: 0 });
  const [heights, setHeights] = useState<Record<string, number>>({});

  const viewRef = useRef(view);
  viewRef.current = view;
  /** True once the person panned, zoomed or dragged: never re-fit under their hands. */
  const movedRef = useRef(false);
  const dragRef = useRef<{ id: number; x: number; y: number } | null>(null);
  const layoutRef = useRef<ReturnType<typeof layoutMap> | null>(null);

  const groups = useMemo(() => groupAgents(agents), [agents]);
  const layout = useMemo(() => layoutMap(groups, heights), [groups, heights]);
  layoutRef.current = layout;
  const edges = useMemo(() => edgesOf(layout), [layout]);

  const searching = query.trim() !== "";
  const matches = useMemo(() => {
    const out = new Set<string>();
    for (const a of agents) if (matchesSearch(a, query)) out.add(a.key);
    return out;
  }, [agents, query]);
  const none = searching && matches.size === 0;

  const cardByKey = useMemo(() => new Map(layout.cards.map((c) => [c.key, c])), [layout]);
  const nodeByKey = useMemo(() => new Map(layout.nodes.map((n) => [n.key, n])), [layout]);
  const agentByKey = useMemo(() => new Map(agents.map((a) => [a.key, a])), [agents]);
  /** Group id -> its agents (the layout only carries the counts). */
  const groupAgentsById = useMemo(() => new Map(groups.map((g) => [g.id, g.agents])), [groups]);

  /** Apply a view; `user` marks it as the person's own move (stops the auto fit). */
  const applyView = useCallback((next: MapView, user: boolean) => {
    if (user) movedRef.current = true;
    viewRef.current = next;
    setView(next);
  }, []);

  /* A drag gives the canvas the focus (pointerdown on a div focuses the nearest
     focusable ancestor or nothing). If Tab lands inside after a drag, that focus
     is not a "bring into view" request. */
  const onPointerDownCapture = useCallback((ev: PointerEvent): void => {
    const target = ev.target instanceof Element ? ev.target : null;
    if (target && target.closest("button, a, input")) return;
    const vp = viewportRef.current;
    if (!vp) return;
    ev.preventDefault();
    vp.focus({ preventScroll: true });
  }, []);

  /* The one fit: on mount, whenever the layout bounds change (catalog, measured
     heights, the system row growing), and whenever the viewport changes size —
     while the person has not moved the map. Fit, 0 and a real resize bring it
     back to automatic. */
  const lastFitKey = useRef("");
  const fitViewNow = useCallback((): void => {
    const vp = viewportRef.current;
    const lay = layoutRef.current;
    if (!vp || !lay) return;
    const rect = vp.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    lastFitKey.current = `${lay.bounds.w}|${lay.bounds.h}|${rect.width}|${rect.height}`;
    const next = fitView(lay.bounds, rect.width, rect.height);
    viewRef.current = next;
    setView(next);
  }, []);

  useLayoutEffect(() => {
    const vp = viewportRef.current;
    if (!vp) return;
    const read = (): void => {
      const rect = vp.getBoundingClientRect();
      setViewport((prev) => (prev.w === rect.width && prev.h === rect.height ? prev : { w: rect.width, h: rect.height }));
      if (movedRef.current) return;
      const lay = layoutRef.current;
      if (!lay || rect.width <= 0 || rect.height <= 0) return;
      const key = `${lay.bounds.w}|${lay.bounds.h}|${rect.width}|${rect.height}`;
      if (key === lastFitKey.current) return;
      lastFitKey.current = key;
      const next = fitView(lay.bounds, rect.width, rect.height);
      viewRef.current = next;
      setView(next);
    };
    read();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(read);
    ro.observe(vp);
    return () => ro.disconnect();
  }, [layout.bounds.h, layout.bounds.w]);

  /* Measure each card's real height with a hidden probe at that card's own
     width (the system row at 292 / 255, the columns at their card width).
     offsetHeight is untransformed: the probes sit outside the scaled world. */
  useLayoutEffect(() => {
    const probe = probeRef.current;
    if (!probe || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver((entries) => {
      setHeights((prev) => {
        let next: Record<string, number> | null = null;
        for (const entry of entries) {
          const target = entry.target as HTMLElement;
          const key = target.dataset.probeKey;
          if (!key) continue;
          const h = target.offsetHeight;
          if (h <= 0 || prev[key] === h) continue;
          next ??= { ...prev };
          next[key] = h;
        }
        return next ?? prev;
      });
    });
    for (const el of probe.querySelectorAll<HTMLElement>("[data-probe-key]")) ro.observe(el);
    return () => ro.disconnect();
  }, [agents, groups]);

  /* Pointer drag on the background: capture; a press on a node never starts one. */
  useEffect(() => {
    const vp = viewportRef.current;
    if (!vp) return;

    const fromNode = (target: EventTarget | null): boolean =>
      target instanceof Element && target.closest("button, a, input, [data-sys-node]") !== null;

    const onDown = (ev: PointerEvent): void => {
      if (ev.button !== 0 || fromNode(ev.target)) return;
      dragRef.current = { id: ev.pointerId, x: ev.clientX, y: ev.clientY };
      try {
        vp.setPointerCapture(ev.pointerId);
      } catch {
        /* the pointer may already be gone */
      }
      vp.dataset.grabbing = "true";
    };
    const onMove = (ev: PointerEvent): void => {
      const d = dragRef.current;
      if (!d || d.id !== ev.pointerId) return;
      const dx = ev.clientX - d.x;
      const dy = ev.clientY - d.y;
      if (dx === 0 && dy === 0) return;
      d.x = ev.clientX;
      d.y = ev.clientY;
      applyView(panBy(viewRef.current, dx, dy), true);
    };
    const onUp = (ev: PointerEvent): void => {
      const d = dragRef.current;
      if (!d || d.id !== ev.pointerId) return;
      dragRef.current = null;
      delete vp.dataset.grabbing;
      try {
        vp.releasePointerCapture(ev.pointerId);
      } catch {
        /* already released */
      }
    };

    vp.addEventListener("pointerdown", onDown);
    vp.addEventListener("pointermove", onMove);
    vp.addEventListener("pointerup", onUp);
    vp.addEventListener("pointercancel", onUp);
    return () => {
      vp.removeEventListener("pointerdown", onDown);
      vp.removeEventListener("pointermove", onMove);
      vp.removeEventListener("pointerup", onUp);
      vp.removeEventListener("pointercancel", onUp);
      delete vp.dataset.grabbing;
    };
  }, [applyView]);

  /* Wheel: Ctrl zooms towards the cursor (non-passive: it must preventDefault); the rest pans. */
  useEffect(() => {
    const vp = viewportRef.current;
    if (!vp) return;
    const onWheel = (ev: WheelEvent): void => {
      ev.preventDefault();
      if (ev.ctrlKey) {
        const rect = vp.getBoundingClientRect();
        const factor = ev.deltaY < 0 ? WHEEL_ZOOM_STEP : 1 / WHEEL_ZOOM_STEP;
        applyView(zoomAt(viewRef.current, ev.clientX - rect.left, ev.clientY - rect.top, factor), true);
        return;
      }
      applyView(panBy(viewRef.current, -ev.deltaX, -ev.deltaY), true);
    };
    vp.addEventListener("wheel", onWheel, { passive: false });
    return () => vp.removeEventListener("wheel", onWheel);
  }, [applyView]);

  /** Zoom around the viewport's centre (the buttons and the keys). */
  const zoomBy = useCallback(
    (factor: number): void => {
      const vp = viewportRef.current;
      if (!vp) return;
      const r = vp.getBoundingClientRect();
      applyView(zoomAt(viewRef.current, r.width / 2, r.height / 2, factor), true);
    },
    [applyView],
  );

  /* Keyboard, only while the focus is inside the canvas. */
  const onKeyDown = useCallback(
    (ev: KeyboardEvent): void => {
      const step = ev.shiftKey ? KEY_STEP_SHIFT : KEY_STEP;
      switch (ev.key) {
        case "ArrowLeft":
          applyView(panBy(viewRef.current, step, 0), true);
          break;
        case "ArrowRight":
          applyView(panBy(viewRef.current, -step, 0), true);
          break;
        case "ArrowUp":
          applyView(panBy(viewRef.current, 0, step), true);
          break;
        case "ArrowDown":
          applyView(panBy(viewRef.current, 0, -step), true);
          break;
        case "+":
        case "=":
          zoomBy(ZOOM_STEP);
          break;
        case "-":
        case "_":
          zoomBy(1 / ZOOM_STEP);
          break;
        case "0":
          movedRef.current = false;
          lastFitKey.current = "";
          fitViewNow();
          break;
        default:
          return;
      }
      ev.preventDefault();
    },
    [applyView, fitViewNow, zoomBy],
  );

  /* Tab onto a node out of view brings it back — but only a keyboard focus
     (:focus-visible). A click also fires focusin, between mousedown and
     mouseup; panning there would move the node under the pointer and the click
     can land on nothing. Capture: focus does not bubble. */
  const onFocusIn = useCallback(
    (ev: FocusEvent): void => {
      const vp = viewportRef.current;
      const el = ev.target instanceof HTMLElement ? ev.target : null;
      if (!vp || !el) return;
      if (!el.matches(":focus-visible")) return;
      const key = el.dataset.agentKey ?? el.dataset.sysKey;
      if (!key) return;
      const box: MapBox | undefined = cardByKey.get(key) ?? nodeByKey.get(key);
      if (!box) return;
      const rect = vp.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      const next = scrollIntoViewPan(viewRef.current, box, rect.width, rect.height, FOCUS_MARGIN);
      if (next) applyView(next, true);
    },
    [applyView, cardByKey, nodeByKey],
  );

  const you = nodeByKey.get("you");
  const board = nodeByKey.get("board");
  const roots = ROOT_KEYS.map((key) => ({ key, box: nodeByKey.get(key), agent: agentByKey.get(key) }));
  const zoomPct = Math.round(view.zoom * 100);

  /* The two system popovers are placed beside their node at any zoom and pan.
     `toggle` fires on every open and close (beforepaint phase): read the
     popover's real size and the viewport rectangle, ask the model where the
     corner goes, and keep it there when the node moves under it (the popover
     stays open while the map pans or zooms). */
  const popoverRefs = useRef<Record<"you" | "board", HTMLDivElement | null>>({ you: null, board: null });
  const placedRef = useRef<Record<"you" | "board", boolean>>({ you: false, board: false });
  const placePopover = useCallback(
    (id: "you" | "board"): void => {
      const pop = popoverRefs.current[id];
      const vp = viewportRef.current;
      const box = id === "you" ? nodeByKey.get("you") : nodeByKey.get("board");
      if (!pop || !vp || !box) return;
      const vr = vp.getBoundingClientRect();
      const pr = pop.getBoundingClientRect();
      if (pr.width <= 0 || vr.width <= 0) return;
      // The popover is `position: fixed`, so its corner is a screen coordinate:
      // the model works in the viewport's own coordinates and the viewport's
      // on-screen origin is added on top.
      const at = popoverPosition(viewRef.current, box, pr.width, pr.height, vr.width, vr.height);
      pop.style.left = `${vr.left + at.x}px`;
      pop.style.top = `${vr.top + at.y}px`;
    },
    [nodeByKey],
  );
  /** A popover opened or closed (`toggle` fires for both). */
  const onPopoverToggle = useCallback(
    (id: "you" | "board", ev: Event): void => {
      const open = (ev.target as HTMLElement).matches(":popover-open");
      placedRef.current[id] = open;
      if (open) placePopover(id);
    },
    [placePopover],
  );
  // A pan, zoom or relayout moves the node: keep an open popover on it.
  useEffect(() => {
    for (const id of ["you", "board"] as const) {
      if (placedRef.current[id]) placePopover(id);
    }
  }, [view, layout, placePopover]);

  return (
    <div class="relative h-full min-h-0 w-full">
      <style>{REDUCED_MOTION_CSS}</style>
      <div
        ref={viewportRef}
        data-agents-map=""
        role="region"
        aria-label="Role map. Drag the background to pan, Ctrl plus wheel to zoom, arrow keys to pan."
        class={VIEW_CLASS}
        tabIndex={0}
        onKeyDown={onKeyDown}
        onFocusIn={onFocusIn}
        onPointerDownCapture={onPointerDownCapture}
      >
        <div
          ref={worldRef}
          class={WORLD_CLASS}
          style={{ transform: `translate(${view.panX}px, ${view.panY}px) scale(${view.zoom})` }}
        >
          {/* Lines first: they sit under the cards */}
          <svg class={EDGE_SVG_CLASS} aria-hidden="true">
            {edges.map((edge) => (
              <g key={edge.id}>
                <path
                  d={edge.d}
                  class={`${EDGE_COLOR_CLASS} ${EDGE_LINE_CLASS}${searching ? ` ${DIM_CLASS}` : ""}`}
                />
                {edge.arrow ? (
                  // The same `color` as the line's own stroke (see
                  // EDGE_LINE_CLASS), via `fill-current`/`stroke-current`: the
                  // head takes the line's token in both themes. Any other
                  // neutral — or inheriting black, which is what an unstyled
                  // polygon did — is invisible on the dark canvas.
                  <polygon
                    points={edge.arrow.points}
                    class={`${EDGE_COLOR_CLASS} fill-current${searching ? ` ${DIM_CLASS}` : ""}`}
                  />
                ) : null}
              </g>
            ))}
          </svg>

          {edges.map((edge) =>
            edge.label ? (
              <span
                key={`label-${edge.id}`}
                class={`${EDGE_LABEL_CLASS}${searching ? ` ${DIM_CLASS}` : ""}`}
                style={{ left: `${edge.label.x}px`, top: `${edge.label.y}px` }}
              >
                {edge.label.text}
              </span>
            ) : null,
          )}

          {/* Column containers */}
          {layout.groups.map((group) => {
            const groupAgentsHere = groupAgentsById.get(group.id) ?? [];
            const hit = searching && groupAgentsHere.some((a) => matches.has(a.key));
            return (
              <div
                key={group.id}
                data-group={group.id}
                class={`${GROUP_CLASS}${searching && !hit ? ` ${DIM_CLASS}` : ""}`}
                style={{
                  left: `${group.x}px`,
                  top: `${group.y}px`,
                  width: `${group.w}px`,
                  height: `${group.h}px`,
                }}
              >
                <span
                  class={`${GROUP_STRIP_CLASS} ${categoryOf(groupAgentsHere[0]!.key).accentClass}`}
                  aria-hidden="true"
                />
                <div class={GROUP_HEAD_CLASS}>
                  <span class={GROUP_NAME_CLASS}>{group.label}</span>
                  <span class={GROUP_COUNT_CLASS}>{group.count}</span>
                </div>
              </div>
            );
          })}

          {/* Specialist cards */}
          {layout.cards.map((card) => {
            const agent = agentByKey.get(card.key);
            if (!agent) return null;
            return (
              <button
                key={card.key}
                type="button"
                data-agent-key={card.key}
                class={`${CARD_CLASS}${searching ? (matches.has(card.key) ? ` ${CARD_HIT_CLASS}` : " opacity-22") : ""}`}
                style={{
                  position: "absolute",
                  left: `${card.x}px`,
                  top: `${card.y}px`,
                  width: `${card.w}px`,
                  height: `${card.h}px`,
                }}
                aria-label={cardAriaLabel(agent)}
                onClick={() => onOpen(agent.key)}
              >
                <CardBody agent={agent} root={false} />
              </button>
            );
          })}

          {/* System row */}
          {you ? (
            <button
              type="button"
              data-sys-node="you"
              data-sys-key="you"
              popovertarget="agents-map-you-pop"
              aria-haspopup="dialog"
              class={SYS_NODE_CLASS}
              style={boxStyle(you)}
            >
              <span class={SYS_NAME_CLASS}>You</span>
              <span class={SYS_KIND_CLASS}>goals · approvals</span>
            </button>
          ) : null}
          {board ? (
            <button
              type="button"
              data-sys-node="board"
              data-sys-key="board"
              popovertarget="agents-map-board-pop"
              aria-haspopup="dialog"
              class={SYS_NODE_CLASS}
              style={boxStyle(board)}
            >
              <span class={SYS_NAME_CLASS}>Shared board</span>
              <span class={SYS_KIND_CLASS}>tasks · results</span>
            </button>
          ) : null}
          {roots.map(({ key, box, agent }) => {
            if (!box || !agent) return null;
            return (
              <button
                key={key}
                type="button"
                data-agent-key={key}
                class={`${CARD_CLASS}${searching ? (matches.has(key) ? ` ${CARD_HIT_CLASS}` : " opacity-22") : ""}`}
                style={{ position: "absolute", ...boxStyle(box) }}
                aria-label={cardAriaLabel(agent)}
                onClick={() => onOpen(agent.key)}
              >
                <CardBody agent={agent} root />
              </button>
            );
          })}

        </div>

        {/* Hidden probes: one per card, at the card's own width. The observer
            reads their real height; the placed card uses it. They sit OUTSIDE
            the transformed world so the measurement is never scaled by the
            zoom (offsetHeight is untransformed, but the observer still fires
            at the right times only when the probe is unstyled by the view). */}
        <div ref={probeRef} aria-hidden="true" class="pointer-events-none invisible absolute top-0 left-[-9999px]">
          {agents.map((a) => (
            <div
              key={`probe-${a.key}`}
              data-probe-key={a.key}
              class={CARD_CLASS}
              style={{ position: "relative", width: `${cardWidth(a.key, groups)}px` }}
            >
              <CardBody agent={a} root={ROOT_KEYS.includes(a.key as "orchestrator" | "reviewer")} />
            </div>
          ))}
        </div>

        {/* An empty search result is said out loud: never a blank map. */}
        {none ? (
          <div
            role="status"
            class="pointer-events-none absolute bottom-4 left-4 rounded-md border border-neutral-800 bg-neutral-900/95 px-3 py-2 text-xs text-neutral-300"
          >
            No agent matches
          </div>
        ) : null}

        {/* Zoom controls, floating bottom-right */}
        <div class="absolute right-3 bottom-3 flex items-center gap-2" role="group" aria-label="Map zoom">
          <div class={ZOOM_GROUP_CLASS}>
            <button
              type="button"
              class={ZOOM_BTN_CLASS}
              aria-label="Zoom out"
              disabled={view.zoom <= MIN_ZOOM}
              onClick={() => zoomBy(1 / ZOOM_STEP)}
            >
              −
            </button>
            <span class={ZOOM_VAL_CLASS} aria-live="polite" aria-atomic="true">
              {zoomPct}%
            </span>
            <button
              type="button"
              class={ZOOM_BTN_CLASS}
              aria-label="Zoom in"
              disabled={view.zoom >= MAX_ZOOM}
              onClick={() => zoomBy(ZOOM_STEP)}
            >
              +
            </button>
          </div>
          <button
            type="button"
            class={FIT_BTN_CLASS}
            onClick={() => {
              movedRef.current = false;
              fitViewNow();
            }}
          >
            Fit
          </button>
        </div>
      </div>

      {/* Native popovers: light dismiss, Escape, top layer; the position is
          ours (beside the node), native anchor positioning is not used. */}
      <div
        ref={(el) => {
          popoverRefs.current.you = el;
        }}
        id="agents-map-you-pop"
        popover="auto"
        aria-label="You"
        class={POPOVER_CLASS}
        onToggle={(e) => onPopoverToggle("you", e)}
      >
        <PopoverBody id="you" />
      </div>
      <div
        ref={(el) => {
          popoverRefs.current.board = el;
        }}
        id="agents-map-board-pop"
        popover="auto"
        aria-label="Shared board"
        class={POPOVER_CLASS}
        onToggle={(e) => onPopoverToggle("board", e)}
      >
        <PopoverBody id="board" />
      </div>
    </div>
  );
}

/** Box of a system node, from its world rectangle. */
function boxStyle(box: MapBox): Record<string, string> {
  return {
    left: `${box.x}px`,
    top: `${box.y}px`,
    width: `${box.w}px`,
    height: `${box.h}px`,
  };
}

function CardBody({ agent, root }: { agent: MapAgent; root: boolean }) {
  const line = descriptionLine(agent);
  return (
    <span class={root ? ROOT_CARD_BODY_CLASS : CARD_BODY_CLASS}>
      <span class={CARD_NAME_CLASS}>{agent.name}</span>
      {line.kind === "loading" ? (
        // No words while the detail is missing: "No description yet" would
        // claim this role has no description before anyone read it.
        <span aria-hidden="true" class={`${CARD_DESC_CLASS} text-muted-500`}>
          <span class={CARD_LOADING_BAR_CLASS} />
        </span>
      ) : (
        <span
          class={`${CARD_DESC_CLASS}${line.kind === "text" ? "" : " text-muted-500"}`}
          title={line.kind === "text" ? line.text : undefined}
        >
          {line.text}
        </span>
      )}
      <span class={CARD_FOOT_CLASS}>
        <span class={CARD_COUNTS_CLASS}>{cardFooter(agent)}</span>
        {agent.enabled ? null : <span class={CARD_OFF_CLASS}>Disabled</span>}
      </span>
    </span>
  );
}

function PopoverBody({ id }: { id: "you" | "board" }) {
  const info = SYSTEM_INFO[id];
  return (
    <div class="flex flex-col gap-2">
      <strong class={POPOVER_TITLE_CLASS}>{info.title}</strong>
      <p class={POPOVER_BODY_CLASS}>{info.body}</p>
      <p class={POPOVER_NOTE_CLASS}>This is part of the app, not an agent you can edit.</p>
    </div>
  );
}
