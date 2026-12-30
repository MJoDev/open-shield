import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import "@fontsource-variable/onest/wght.css";
import "./styles.css";

const root = document.getElementById("root");
if (!root) {
  throw new Error("no se encontró #root");
}

createRoot(root).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
