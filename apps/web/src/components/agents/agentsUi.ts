/** Shared class strings for the Agents page controls (single source per control style). */

const FOCUS = "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400";

export const INPUT_CLS =
  "w-full rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-sm text-neutral-100 outline-none focus:border-primary-500";

export const INLINE_INPUT_CLS =
  "rounded-md border border-neutral-700 bg-neutral-800 px-2.5 py-1.5 text-xs text-neutral-100 outline-none focus:border-primary-500";

export const SELECT_CLS =
  "rounded-md border border-neutral-700 bg-neutral-800 px-2 py-1.5 text-xs text-neutral-100 outline-none focus:border-primary-500";

export const BTN_PRIMARY = `rounded-md bg-solid px-3 py-1.5 text-xs font-medium text-white hover:bg-solid-hover disabled:opacity-50 ${FOCUS}`;

export const BTN = `rounded-md border border-neutral-700 px-3 py-1.5 text-xs font-medium text-neutral-200 hover:bg-neutral-800 disabled:opacity-50 ${FOCUS}`;

export const BTN_DANGER = `rounded-md border border-danger-700 px-3 py-1.5 text-xs font-medium text-danger-300 hover:bg-danger-900/30 disabled:opacity-50 ${FOCUS}`;

export const LINK_BTN = `rounded text-xs font-medium text-primary-300 hover:underline ${FOCUS}`;

export const DIALOG_CLS =
  "m-auto max-h-[85vh] w-[92vw] max-w-md overflow-y-auto rounded-xl border border-neutral-800 bg-neutral-900 p-5 text-neutral-100 backdrop:bg-neutral-950/70";

export const FIELD_LABEL_CLS = "block text-xs font-medium text-neutral-300";

export const SEG_ON = `bg-solid px-3.5 py-1.5 text-xs font-semibold text-white ${FOCUS}`;

export const SEG_OFF = `bg-neutral-900 px-3.5 py-1.5 text-xs text-neutral-300 hover:bg-neutral-800 ${FOCUS}`;

export const PANEL_CLS = "rounded-lg border border-neutral-800 bg-neutral-900 p-3";

export const PANE_HEAD_CLS =
  "flex flex-none items-center gap-2 border-b border-neutral-800 px-3 py-2";

export const CHIP_CLS = "rounded bg-neutral-800 px-1.5 py-0.5 text-[11px] text-neutral-300";
