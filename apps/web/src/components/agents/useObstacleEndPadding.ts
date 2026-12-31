import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import { endPaddingForObstacle, type Rect } from "./scrollObstacle";

/** The client box of an element, or null. */
export function rectOfElement(element: Element | null): Rect | null {
  if (element === null) return null;
  const rect = element.getBoundingClientRect();
  return { left: rect.left, top: rect.top, right: rect.right, bottom: rect.bottom };
}

/**
 * Height of the scroller's content WITHOUT the extra padding.
 *
 * `scrollHeight` never reports less than `clientHeight`, so for short content
 * the real end of the last child is used instead: the child's bottom from the
 * scroller's top plus the scroll offset. Only when the scroller is ACTUALLY
 * overflowing (`scrollHeight > clientHeight`) is `scrollHeight` the truth —
 * then minus the padding this hook applied.
 */
function contentHeightOf(scroller: HTMLElement, currentPadding: number): number {
  const scrollerRect = scroller.getBoundingClientRect();
  const last = scroller.lastElementChild;
  let fromChild = 0;
  if (last !== null) {
    const lastRect = last.getBoundingClientRect();
    if (lastRect.height > 0) {
      fromChild = lastRect.bottom - scrollerRect.top + scroller.scrollTop;
    }
  }
  if (scroller.scrollHeight > scroller.clientHeight) {
    return Math.max(scroller.scrollHeight - currentPadding, fromChild);
  }
  return fromChild;
}

export interface ObstacleEndPadding<T extends HTMLElement> {
  /** Callback ref for the scroller. */
  ref: (node: T | null) => void;
  /** Padding (px) to add at the bottom of the scroller. */
  endPadding: number;
}

/**
 * Bottom padding for a scroll container under a floating obstacle (the ask
 * notice over the task board): `endPaddingForObstacle` applied with the real
 * boxes of the scroller and the obstacle. Re-measures on resize of either,
 * on child changes (cards added or removed), on window resize.
 *
 * The padding only grows the scrollable end; it never creates a scrollbar
 * where there was none (the pure rule decides that).
 */
export function useObstacleEndPadding<T extends HTMLElement>(
  obstacle: Element | null,
): ObstacleEndPadding<T> {
  const paddingRef = useRef(0);
  const [endPadding, setEndPadding] = useState(0);
  const [node, setNode] = useState<T | null>(null);

  const ref = useCallback((next: T | null): void => {
    setNode(next);
  }, []);

  useEffect(() => {
    const scroller = node;
    if (scroller === null) return undefined;
    let frame = 0;
    const measure = (): void => {
      frame = 0;
      const next = endPaddingForObstacle({
        scroller: rectOfElement(scroller)!,
        contentHeight: contentHeightOf(scroller, paddingRef.current),
        obstacle: rectOfElement(obstacle),
      });
      if (next !== paddingRef.current) {
        paddingRef.current = next;
        setEndPadding(next);
      }
    };
    const schedule = (): void => {
      if (frame !== 0) return;
      frame = requestAnimationFrame(measure);
    };
    measure();
    let observer: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      observer = new ResizeObserver(schedule);
      observer.observe(scroller);
      if (obstacle !== null) observer.observe(obstacle);
      for (const child of Array.from(scroller.children)) observer.observe(child);
    }
    const mutation =
      typeof MutationObserver !== "undefined" ? new MutationObserver(schedule) : null;
    mutation?.observe(scroller, { childList: true, subtree: true, characterData: true });
    window.addEventListener("resize", schedule);
    return () => {
      if (frame !== 0) cancelAnimationFrame(frame);
      observer?.disconnect();
      mutation?.disconnect();
      window.removeEventListener("resize", schedule);
    };
  }, [node, obstacle, endPadding]);

  return { ref, endPadding };
}

/** Reports an element's box when it mounts or resizes (null when unmounted). */
export function useElementBox<T extends HTMLElement>(
  onChange: (box: { width: number; height: number } | null) => void,
): (node: T | null) => void {
  const [node, setNode] = useState<T | null>(null);
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;
  const ref = useCallback((next: T | null): void => {
    setNode(next);
  }, []);
  useEffect(() => {
    if (node === null) {
      onChangeRef.current(null);
      return undefined;
    }
    const report = (): void => {
      const rect = node.getBoundingClientRect();
      onChangeRef.current({ width: Math.round(rect.width), height: Math.round(rect.height) });
    };
    report();
    if (typeof ResizeObserver === "undefined") return undefined;
    const observer = new ResizeObserver(report);
    observer.observe(node);
    return () => observer.disconnect();
  }, [node]);
  return ref;
}
