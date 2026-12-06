import { Component, type ErrorInfo, type ReactNode } from "react";

interface Props {
  paneName: string;
  resetKey?: string | number;
  onReset?: () => void;
  children: ReactNode;
}

interface State {
  hasError: boolean;
  message: string;
}

export class PaneErrorBoundary extends Component<Props, State> {
  override state: State = { hasError: false, message: "" };

  static getDerivedStateFromError(error: unknown): State {
    const raw = error instanceof Error ? error.message : String(error ?? "Unknown error");
    return { hasError: true, message: raw.trim() || "Unexpected pane error" };
  }

  override componentDidCatch(error: Error, info: ErrorInfo) {
    console.error(`[Penta:${this.props.paneName}]`, error, info.componentStack);
  }

  override componentDidUpdate(prevProps: Props) {
    if (
      this.state.hasError &&
      (prevProps.resetKey !== this.props.resetKey || prevProps.paneName !== this.props.paneName)
    ) {
      this.setState({ hasError: false, message: "" });
    }
  }

  private handleReset = () => {
    this.setState({ hasError: false, message: "" });
    this.props.onReset?.();
  };

  override render() {
    if (this.state.hasError) {
      return (
        <div className="wb-empty" role="alert">
          <strong>{this.props.paneName} encountered an error</strong>
          <span className="mono">{this.state.message}</span>
          <button type="button" className="wb-btn" onClick={this.handleReset}>
            Reload pane
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}
