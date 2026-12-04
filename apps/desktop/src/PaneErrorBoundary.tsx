import { Component, type ErrorInfo, type ReactNode } from "react";

interface Props {
  paneName: string;
  children: ReactNode;
}

interface State {
  hasError: boolean;
  message: string;
}

export class PaneErrorBoundary extends Component<Props, State> {
  override state: State = { hasError: false, message: "" };

  static getDerivedStateFromError(error: Error): State {
    return { hasError: true, message: error.message || "Unexpected pane error" };
  }

  override componentDidCatch(error: Error, info: ErrorInfo) {
    console.error(`[Penta:${this.props.paneName}]`, error, info.componentStack);
  }

  override render() {
    if (this.state.hasError) {
      return (
        <div className="wb-empty">
          <strong>{this.props.paneName} encountered an error</strong>
          <span className="mono">{this.state.message}</span>
          <button
            type="button"
            className="wb-btn"
            onClick={() => this.setState({ hasError: false, message: "" })}
          >
            Reload pane
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}
