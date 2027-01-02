/**
 * Pure state for the proxy header of the Proxy page: the words for the
 * proxy state, which buttons are shown and the failure reason written
 * next to them. The server is the only source of truth for the state
 * itself; this module only decides how a status answer, a pending
 * action and a failed action are presented, so each rule can be tested
 * without a browser.
 */
import type { AutoScanResult, ProxyStatus } from "../../api/proxy/types.ts";

/** What the header says about the proxy, in words a person reads. */
export type ProxyPhase = "checking" | "running" | "starting" | "stopped";

/** A failed Start or Stop action, as the calls layer resolved it. */
export interface ProxyActionFailure {
  /**
   * The server's reply code, or null when the request never got one
   * (a network failure). A start answered with the conflict code means
   * Stop won over the start on purpose, so it is not shown as a failure.
   */
  status: number | null;
  /**
   * The sentence to show: the server's own detail when it sent one,
   * otherwise the fixed fallback of the calls layer. Never an internal
   * key or a code.
   */
  message: string;
}

/** Everything the header needs to draw itself, decided here. */
export interface ProxyUiState {
  /** Last status answer applied, or null before the first one arrives. */
  status: ProxyStatus | null;
  /** This tab's Start request is still in flight. */
  startPending: boolean;
  /** This tab's Stop request is still in flight. */
  stopPending: boolean;
  /**
   * Failure sentence of this tab's last failed action. It stays until a
   * good start or a Stop clears it: polling an older server, which
   * reports no stored reason, must not erase a failure the user has
   * not been given a way past yet.
   */
  actionError: string | null;
  /**
   * Sequence of the newest status answer applied. Status requests are
   * numbered when issued, so a slow answer that was asked for before a
   * newer one cannot overwrite it when it finally arrives.
   */
  appliedStatusSeq: number;
  /** This tab's auto-scan switch request is still in flight. */
  autoScanPending: boolean;
  /**
   * Failure sentence of this tab's last failed auto-scan change. It stays
   * until a good change clears it, and the status the switch showed is the
   * one the server last reported: a failure never invents a new value.
   */
  autoScanError: string | null;
}

/** The tone the auto-scan switch paints: neutral while unknown or off,
 *  success when the server is really scanning, warning when it cannot. */
export type AutoScanTone = "neutral" | "success" | "warning";

/** What the auto-scan switch shows, decided from the server's own answer. */
export interface AutoScanView {
  /** State of the switch, or null while unknown. */
  checked: boolean | null;
  /** The switch cannot be moved. */
  disabled: boolean;
  /** A change is in flight: the switch is locked but keeps its words. */
  busy: boolean;
  tone: AutoScanTone;
  /** Plain label for the state. */
  label: string;
  /** The server's own sentence for a paused scan, verbatim, or null. */
  reason: string | null;
  /** Failure sentence of this tab's last failed change, or null. */
  error: string | null;
}

/** What the header shows: one state word, the buttons and the reason. */
export interface ProxyView {
  phase: ProxyPhase;
  /** Plain label for the phase: "Running", "Starting…", "Stopped". */
  label: string;
  /** "host:port" exactly as the status reported it, or null if none yet. */
  address: string | null;
  /** Start is offered only while the proxy is stopped. */
  showStart: boolean;
  /** Stop is offered while running and while starting, so a start in
   *  flight can always be called off from this page. */
  showStop: boolean;
  /** Stop cannot be pressed twice while its request is in flight. */
  stopDisabled: boolean;
  /**
   * Failure reason to write next to the buttons, or null. The reason of
   * this tab's failed action wins over the one the server stores,
   * because it is the newest thing the user just tried.
   */
  message: string | null;
}

export const initialProxyUiState: ProxyUiState = {
  status: null,
  startPending: false,
  stopPending: false,
  actionError: null,
  appliedStatusSeq: 0,
  autoScanPending: false,
  autoScanError: null,
};

/** The reason the server stores, when it reports one. An older server
 *  sends no such field at all, which reads as "no stored reason". */
function serverError(status: ProxyStatus | null): string | null {
  const reason = status?.last_error;
  return typeof reason === "string" && reason.length > 0 ? reason : null;
}

/**
 * Apply a status answer. Answers carry the sequence given when the
 * request was issued: anything not newer than the last applied answer
 * is a late old response and is dropped, never painted.
 *
 * A running proxy is a good start, whoever launched it, so it clears
 * this tab's stored failure sentence: the server clears its own stored
 * reason at the same moment, and leaving the local copy behind would
 * keep blaming a proxy that is already up.
 */
export function applyStatus(
  state: ProxyUiState,
  status: ProxyStatus,
  seq: number,
): ProxyUiState {
  if (seq <= state.appliedStatusSeq) return state;
  return {
    ...state,
    status,
    appliedStatusSeq: seq,
    actionError: status.running === true ? null : state.actionError,
  };
}

/** This tab asked for a start. Until it settles the header reads as
 *  starting even if the last status answer still says stopped: the
 *  request itself is the newest truth the user has. */
export function startRequested(state: ProxyUiState): ProxyUiState {
  return { ...state, startPending: true };
}

/** The start succeeded. A good start clears the failure reason; the
 *  status answer that follows paints the running proxy. */
export function startSucceeded(state: ProxyUiState): ProxyUiState {
  return { ...state, startPending: false, actionError: null };
}

/**
 * The start failed. The conflict answer is the exception: it means the
 * user stopped the proxy while it was starting, on purpose, so it is
 * not a failure to show — and like a Stop it clears any older reason.
 * Any other failure keeps its sentence on the page until a good start
 * or a Stop.
 */
export function startFailed(
  state: ProxyUiState,
  failure: ProxyActionFailure,
): ProxyUiState {
  if (failure.status === 409) {
    return { ...state, startPending: false, actionError: null };
  }
  return { ...state, startPending: false, actionError: failure.message };
}

/** This tab asked for a stop. */
export function stopRequested(state: ProxyUiState): ProxyUiState {
  return { ...state, stopPending: true };
}

/** The stop succeeded. A Stop clears the failure reason, so nothing
 *  from before the deliberate stop stays written on the page. */
export function stopSucceeded(state: ProxyUiState): ProxyUiState {
  return { ...state, stopPending: false, actionError: null };
}

/** The stop failed. Its sentence is shown in the same place as a
 *  failed start, and the status stays whatever the server last said. */
export function stopFailed(
  state: ProxyUiState,
  failure: ProxyActionFailure,
): ProxyUiState {
  return { ...state, stopPending: false, actionError: failure.message };
}

/**
 * Decide what the header shows. The server decides running and
 * starting; a start request still in flight in this tab also reads as
 * starting. With no status answer yet the header only says it is
 * checking and offers neither button, because acting on an unknown
 * state could start a proxy that is already running.
 */
export function proxyView(state: ProxyUiState): ProxyView {
  const { status } = state;
  let phase: ProxyPhase;
  if (status?.running === true) {
    phase = "running";
  } else if (status?.starting === true || state.startPending) {
    phase = "starting";
  } else if (status === null) {
    phase = "checking";
  } else {
    phase = "stopped";
  }
  const label =
    phase === "running"
      ? "Running"
      : phase === "starting"
        ? "Starting…"
        : phase === "stopped"
          ? "Stopped"
          : "Checking...";
  const address =
    status !== null &&
    typeof status.host === "string" &&
    status.host.length > 0 &&
    typeof status.port === "number"
      ? `${status.host}:${status.port}`
      : null;
  return {
    phase,
    label,
    address,
    showStart: phase === "stopped",
    showStop: phase === "running" || phase === "starting",
    stopDisabled: state.stopPending,
    message: state.actionError ?? serverError(status),
  };
}

/** This tab asked the server to change the auto-scan switch. */
export function autoScanRequested(state: ProxyUiState): ProxyUiState {
  return { ...state, autoScanPending: true, autoScanError: null };
}

/**
 * The change failed. Its sentence is shown next to the switch and the
 * status stays whatever the server last said: a failed change never
 * paints a value the server did not keep.
 */
export function autoScanFailed(
  state: ProxyUiState,
  failure: ProxyActionFailure,
): ProxyUiState {
  return { ...state, autoScanPending: false, autoScanError: failure.message };
}

/**
 * The change succeeded. The server's answer carries the state it kept
 * and the sentence for why it is allowed or paused, and it is written
 * into the status the switch paints from.
 *
 * The answer is the newest truth there is, so it is numbered like a
 * status answer: a status read that was asked for before the change
 * and arrives after it cannot paint the state the user already left.
 * The numbers are shared with `appliedStatusSeq` for that reason.
 */
export function autoScanSucceeded(
  state: ProxyUiState,
  result: AutoScanResult,
  seq: number,
): ProxyUiState {
  if (state.status === null) {
    return { ...state, autoScanPending: false, autoScanError: null };
  }
  if (seq <= state.appliedStatusSeq) {
    return { ...state, autoScanPending: false, autoScanError: null };
  }
  return {
    ...state,
    status: {
      ...state.status,
      auto_scan_enabled: result.enabled,
      auto_scan_allowed: result.allowed,
      auto_scan_blocked_reason: result.blocked_reason,
    },
    appliedStatusSeq: seq,
    autoScanPending: false,
    autoScanError: null,
  };
}

/**
 * Decide what the auto-scan switch shows. Only the server's own fields
 * are read: an older server sends no switch fields and starts no scan
 * of its own control, so its flows keep being scanned by the old
 * behaviour and the switch is refused rather than drawn as off.
 *
 * The pause reason is the server's sentence verbatim and it never moves
 * the switch: only a scan the server says it will run right now reads
 * as success, everything else with the switch on is paused.
 */
export function autoScanView(state: ProxyUiState): AutoScanView {
  const { status } = state;
  const error = state.autoScanError;
  let checked: boolean | null;
  let disabled: boolean;
  let tone: AutoScanTone;
  let label: string;
  let reason: string | null;

  if (status === null) {
    checked = null;
    disabled = true;
    tone = "neutral";
    label = "Checking...";
    reason = null;
  } else if (typeof status.auto_scan_enabled !== "boolean") {
    checked = null;
    disabled = true;
    tone = "warning";
    label = "Unavailable";
    reason = "Restart the server to use this switch.";
  } else if (status.auto_scan_enabled === false) {
    checked = false;
    disabled = false;
    tone = "neutral";
    label = "Off - captured flows are kept, not scanned";
    // Off is off: a reason the server sends for a paused scan describes
    // the scope, not this switch, so it is never shown against it.
    reason = null;
  } else if (status.auto_scan_allowed === true) {
    checked = true;
    disabled = false;
    tone = "success";
    label = "On";
    reason = null;
  } else {
    // On, with the server saying it will not scan. The sentence is the
    // server's and never interpreted here: the switch stays usable for
    // every reason the server may give.
    checked = true;
    disabled = false;
    tone = "warning";
    label = "On, but paused";
    const blocked = status.auto_scan_blocked_reason;
    reason = typeof blocked === "string" ? blocked : null;
  }

  if (state.autoScanPending) {
    disabled = true;
  }
  return {
    checked,
    disabled,
    busy: state.autoScanPending,
    tone,
    label,
    reason,
    error,
  };
}
