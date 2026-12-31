import { test } from "node:test";
import assert from "node:assert/strict";

import { clickAction } from "../src/navigation/delegatedClick.ts";

/**
 * A fake DOM element that knows only what the decision reads: its id, its
 * closest() walk and its parentElement. A real click's target is the deepest
 * node (the <svg>/<line> inside the hamburger, the <button> inside the Retry
 * wrapper), never the element that carries the id.
 */
class FakeEl {
  id: string;
  tag: string;
  parentElement: FakeEl | null;
  constructor(tag: string, id = "", parent: FakeEl | null = null) {
    this.tag = tag;
    this.id = id;
    this.parentElement = parent;
  }
  closest(selector: string): FakeEl | null {
    const wantTag = selector.toUpperCase();
    let node: FakeEl | null = this;
    while (node) {
      if (node.tag.toUpperCase() === wantTag) return node;
      node = node.parentElement;
    }
    return null;
  }
}

function el(tag: string, id: string, parent: FakeEl | null = null): FakeEl {
  return new FakeEl(tag, id, parent);
}

test("a click on the <svg>/<line> inside the hamburger opens the drawer", () => {
  const button = el("button", "menu-btn");
  const svg = el("svg", "", button);
  const line = el("line", "", svg);
  assert.equal(clickAction(line), "open-sidebar");
  // ...and the button itself still does too.
  assert.equal(clickAction(button), "open-sidebar");
});

test("a click on the <button> inside the Retry wrapper retries the list", () => {
  // The id sits on the <button> itself; the click target is that button (or
  // any node drawn inside it), never the wrapping <div>.
  const button = el("button", "modal-switch-retry");
  assert.equal(clickAction(button), "retry-list");
  assert.equal(clickAction(el("span", "", button)), "retry-list");
});

test("a click inside a dialog is no action (the backdrop is the wrapper itself)", () => {
  const backdrop = el("div", "modal-switch");
  const dialog = el("div", "", backdrop);
  const title = el("h3", "", el("div", "", dialog));
  assert.equal(clickAction(title), "none");
  assert.equal(clickAction(dialog), "none");
  assert.equal(clickAction(el("div", "some-unrelated-div")), "none");
});

test("a click on the backdrop (the wrapper itself) closes that modal", () => {
  assert.equal(clickAction(el("div", "modal-switch")), "close-switch");
  assert.equal(clickAction(el("div", "modal-new")), "close-new");
});

test("a click on the mobile backdrop closes the drawer (plain div, not a button)", () => {
  assert.equal(clickAction(el("div", "backdrop")), "close-sidebar");
});

test("the modal buttons and menu entries map to their actions from any inner node", () => {
  assert.equal(clickAction(el("button", "sidebar-session-switch")), "open-switch");
  assert.equal(clickAction(el("span", "", el("button", "sidebar-session-switch"))), "open-switch");
  assert.equal(clickAction(el("button", "sidebar-session-new")), "open-new");
  assert.equal(clickAction(el("span", "", el("button", "modal-switch-go"))), "submit-switch");
  assert.equal(clickAction(el("span", "", el("button", "modal-new-go"))), "submit-new");
  assert.equal(clickAction(el("svg", "", el("button", "modal-switch-close"))), "close-switch");
  assert.equal(clickAction(el("button", "modal-new-close")), "close-new");
  assert.equal(clickAction(el("span", "", el("button", "menu-btn"))), "open-sidebar");
});

test("clicks outside every control are ignored", () => {
  assert.equal(clickAction(null), "none");
  assert.equal(clickAction(el("a", "whatever")), "none");
  assert.equal(clickAction(el("input", "modal-switch-input")), "none");
  assert.equal(clickAction(el("svg", "", el("div", "modal-switch-list"))), "none");
  assert.equal(clickAction(el("div", "modal-switch-error")), "none");
});
