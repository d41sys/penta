import "@fontsource-variable/geist";
import "@fontsource-variable/geist-mono";
import "@fontsource-variable/geist-mono/wght-italic.css";
import { SolarProvider } from "@solar-icons/react/lib/SolarProvider";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { WorkspaceGate } from "./components/WorkspaceGate";
import "./styles.css";

const rootEl = document.getElementById("root");
if (rootEl) {
  createRoot(rootEl).render(
    <StrictMode>
      <SolarProvider size={15} strokeWidth={1.8} color="currentColor">
        <WorkspaceGate>
          <App />
        </WorkspaceGate>
      </SolarProvider>
    </StrictMode>,
  );
}
