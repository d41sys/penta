import { SolarProvider } from "@solar-icons/react/lib/SolarProvider";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import "./styles.css";

const rootEl = document.getElementById("root");
if (rootEl) {
  createRoot(rootEl).render(
    <StrictMode>
      <SolarProvider size={15} strokeWidth={1.6} secondaryOpacity={0.4} color="currentColor">
        <App />
      </SolarProvider>
    </StrictMode>,
  );
}
