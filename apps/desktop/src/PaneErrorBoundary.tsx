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
  public override state: State = { hasError: false, message: "" };

  public static getDerivedStateFromError(error: Error): State {
    return { hasError: true, message: error.message };
  }

  public override componentDidCatch(error: Error, info: ErrorInfo) {
    console.error(`[Penta:${this.props.paneName}]`, error, info.componentStack);
  }

  public override render() {
    if (this.state.hasError) {
      return (
        <div className="penta-error-boundary">
          <strong>{this.props.paneName} encountered an error</strong>
          <p>{this.state.message}</p>
        </div>
      );
    }
    return this.props.children;
  }
}
