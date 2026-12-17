import { Component, type ErrorInfo, type ReactNode } from "react";

// Without a boundary, one render error unmounts the whole tree and the page
// goes blank. Each boundary keeps the failure inside its own region.
export class ErrorBoundary extends Component<
  { fallback: (error: Error, reset: () => void) => ReactNode; resetKey?: unknown; children: ReactNode },
  { error: Error | null }
> {
  state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("[pwnterm] render error", error, info.componentStack);
  }

  componentDidUpdate(prev: { resetKey?: unknown }) {
    if (this.state.error && prev.resetKey !== this.props.resetKey) this.setState({ error: null });
  }

  reset = () => this.setState({ error: null });

  render() {
    return this.state.error ? this.props.fallback(this.state.error, this.reset) : this.props.children;
  }
}
