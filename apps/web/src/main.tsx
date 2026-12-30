import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";

const root = document.getElementById("root");

if (!root) {
  throw new Error("SecureFlow could not initialize the dashboard root.");
}

createRoot(root).render(
  <StrictMode>
    <App />
  </StrictMode>
);
