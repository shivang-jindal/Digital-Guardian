import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { HashRouter } from "react-router-dom";
import { App } from "./App";
import { installMockBridgeIfNeeded } from "./lib/mockBridge";
import "./index.css";

/**
 * When opened in a plain browser during development, supply sample-shaped data
 * so the interface can be reviewed without launching Electron. This compiles out
 * entirely in production builds.
 */
installMockBridgeIfNeeded();

/**
 * HashRouter, not BrowserRouter.
 *
 * The packaged app is served from `file://`, where a path-based router cannot
 * resolve `/detect` - there is no server to answer it. Hash routing works
 * identically in development, in the packaged app, and in the browser preview.
 */
const container = document.getElementById("root");
if (!container) throw new Error("Root element missing from index.html");

createRoot(container).render(
  <StrictMode>
    <HashRouter>
      <App />
    </HashRouter>
  </StrictMode>,
);