import { Component } from "preact";
import type { ComponentChildren } from "preact";

interface ErrorBoundaryProps {
  children?: ComponentChildren;
  /** Finding the wrapped subtree belongs to, named in the fallback when available. */
  findingId?: number;
}

interface ErrorBoundaryState {
  hasError: boolean;
}

/**
 * Last-resort guard for a subtree: a throw during render shows a small
 * inline fallback for that subtree instead of leaving the Preact tree
 * inconsistent, which would freeze every later re-render of it. The
 * fallback is a table row because the current use wraps a `<tr>` detail
 * row inside a `<tbody>`; place the boundary accordingly.
 */
export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { hasError: false };

  componentDidCatch(error: Error) {
    console.error("ErrorBoundary caught a render error", error);
    this.setState({ hasError: true });
  }

  componentDidUpdate(previousProps: ErrorBoundaryProps) {
    if (previousProps.findingId !== this.props.findingId && this.state.hasError) {
      this.setState({ hasError: false });
    }
  }

  render() {
    if (this.state.hasError) {
      const suffix =
        this.props.findingId !== undefined ? ` (id ${this.props.findingId})` : "";
      return (
        <tr class="bg-neutral-900">
          <td colspan={8} class="px-6 py-3">
            <div class="text-xs text-red-400">
              {"Couldn't render this finding's details" + suffix + "."}
            </div>
          </td>
        </tr>
      );
    }
    return this.props.children ?? null;
  }
}
