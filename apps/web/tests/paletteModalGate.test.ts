import { test } from "node:test";
import assert from "node:assert/strict";

import { modalBlocksPalette, type ModalCandidate } from "../src/navigation/modalGate.ts";

/**
 * The palette must never open on top of another modal. The previous version
 * only looked at `dialog[open]`; the sidebar session modals are plain
 * `<div role="dialog" aria-modal="true">` (#modal-switch / #modal-new), NOT a
 * `<dialog>`, and a role="dialog" menu/panel elsewhere in the app counts too.
 * These tests drive the pure rule with the exact shapes the DOM produces.
 */

const none: ModalCandidate[] = [];

test("no candidates: the palette may open", () => {
  assert.equal(modalBlocksPalette(none), false);
  // A hidden (display:none / [hidden]) session modal does not block either.
  assert.equal(
    modalBlocksPalette([
      { openDialog: false, marked: true, shown: false, isOurs: false },
    ]),
    false,
  );
});

test("the palette's own dialog never blocks itself", () => {
  assert.equal(
    modalBlocksPalette([
      { openDialog: true, marked: false, shown: true, isOurs: true },
      { openDialog: false, marked: true, shown: true, isOurs: true },
    ]),
    false,
  );
});

test("the sidebar session modals (div role=dialog aria-modal) block the palette", () => {
  // Switch session: a plain div with role="dialog" aria-modal="true" that is
  // on screen. The old dialog[open]-only rule missed it.
  assert.equal(
    modalBlocksPalette([
      { openDialog: false, marked: true, shown: true, isOurs: false },
    ]),
    true,
  );
  // Same for New session, and for any other role="dialog" / aria-modal element
  // that is visible (a panel, a menu, the token gate).
  assert.equal(
    modalBlocksPalette([
      { openDialog: false, marked: true, shown: true, isOurs: false },
      { openDialog: false, marked: true, shown: false, isOurs: false },
    ]),
    true,
  );
});

test("a native <dialog open> (ConfirmDialog, run panel, TokenGate) blocks even when a marked div is hidden", () => {
  assert.equal(
    modalBlocksPalette([
      { openDialog: true, marked: false, shown: true, isOurs: false },
    ]),
    true,
  );
});

test("only the palette's own subtree is ignored: a marked element outside it still blocks", () => {
  // A candidate nested inside the palette (isOurs) is ignored, but the
  // sibling modal outside it still blocks.
  assert.equal(
    modalBlocksPalette([
      { openDialog: false, marked: true, shown: true, isOurs: true },
      { openDialog: false, marked: true, shown: true, isOurs: false },
    ]),
    true,
  );
});
