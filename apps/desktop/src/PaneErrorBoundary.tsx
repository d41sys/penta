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
    return { hasError: true, message: error.message };
  }

  override componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error(`[Penta:${this.props.paneName}]`, error, info.componentStack);
  }

  override render(): ReactNode {
    if (this.state.hasError) {
      return (
        <div
          role="alert"
          style={{
            padding: "1rem",
            border: "1px solid rgba(30,41,59,0.16)",
            borderRadius: "6px",
            background: "#ffffff",
            color: "#1e293b",
          }}
        >
          <strong>{this.props.paneName} recovered from an error</strong>
          <p style={{ color: "#475569", marginTop: "0.5rem" }}>{this.state.message}</p>
        </div>
      );
    }
    return this.props.children;
  }
}
