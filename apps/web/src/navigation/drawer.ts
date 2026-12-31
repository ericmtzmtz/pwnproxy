/**
 * The narrow-viewport sidebar drawer's state, pure and testable in Node.
 *
 * Below `lg` (Tailwind's 64rem breakpoint) the sidebar is an off-canvas drawer
 * that overlays the page. While it is there and OPEN it has to behave like a
 * modal: the panel names itself as a dialog (`role="dialog"` + `aria-modal`),
 * the rest of the document goes `inert`, and the panel itself stays
 * focusable. While it is there and CLOSED it is off-screen — no role at all (a
 * `role="dialog"` element would trip the palette's "another modal is open"
 * gate even though nothing is on screen) and the panel itself goes `inert` so
 * Tab cannot land on controls that are out of view.
 *
 * At `lg` and up it is the normal sidebar again: no role, nothing inert on
 * either side.
 *
 * `narrow` is what `matchMedia("(max-width: 63.99rem)")` reports (the same
 * cut as the CSS); `open` is the drawer's own `data-open`. The DOM half
 * (Base.astro) applies the three booleans in the order the requirements
 * dictate: clear `inert` before focusing inside, and clear the background's
 * `inert` before returning focus to the hamburger.
 */

export interface DrawerInputs {
  /** Viewport is below the `lg` breakpoint (the sidebar is the drawer). */
  narrow: boolean;
  /** The drawer is opened (its `data-open="true"`). */
  open: boolean;
}

export interface DrawerState {
  /** The panel is a modal dialog right now: gets `role="dialog"` + `aria-modal`. */
  modal: boolean;
  /** The panel itself must be `inert` (closed and off-screen under `lg`). */
  sidebarInert: boolean;
  /** Everything the drawer overlays must be `inert` (drawer open under `lg`). */
  backgroundInert: boolean;
}

export function drawerState({ narrow, open }: DrawerInputs): DrawerState {
  if (!narrow) return { modal: false, sidebarInert: false, backgroundInert: false };
  if (open) return { modal: true, sidebarInert: false, backgroundInert: true };
  return { modal: false, sidebarInert: true, backgroundInert: false };
}
