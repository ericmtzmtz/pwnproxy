/**
 * Pure wording for the shared empty block (`EmptyState.tsx` next to this
 * file). The block renders the empty case only; its one pure decision is what
 * the Interceptor's empty queue means.
 */

/**
 * What the Interceptor's empty queue means. A paused interceptor is not
 * waiting for anything: saying "waiting" while it is paused would be untrue.
 */
export function interceptorEmptyText(enabled: boolean): string {
  return enabled
    ? "Interception is on and waiting. Requests will appear here as they arrive."
    : "Interception is paused. It is not watching traffic right now.";
}
