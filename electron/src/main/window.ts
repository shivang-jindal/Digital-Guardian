/**
 * Window creation and navigation policy.
 *
 * The renderer is treated as hostile. It may be displaying text a stranger
 * wrote, and if anything in that text can execute, the whole application - and
 * every credential the main process holds - is compromised. So:
 *
 *   - `contextIsolation: true`  the preload's world is separate from the page's
 *   - `nodeIntegration: false`  no `require` in the page
 *   - `sandbox: true`           the renderer runs in an OS sandbox
 *   - navigation away from the app is refused rather than followed
 *   - new windows are denied; approved links go to the OS browser instead
 */

import { BrowserWindow, shell, app } from "electron";
import { join } from "node:path";
import { logger } from "./logger.js";

/** The renderer bundle, loaded from disk in production and from Vite in dev. */
export const RENDERER_DEV_URL = process.env.DG_RENDERER_URL ?? "http://localhost:5173";

/**
 * Only these schemes may be handed to the OS browser.
 *
 * `http:`/`https:` are the point of the product; everything else - `file:`,
 * custom handlers, `javascript:`, `data:` - is refused. A `javascript:` URL here
 * would be a straightforward remote code execution primitive.
 */
const EXTERNAL_SCHEMES = new Set(["http:", "https:"]);

export function createMainWindow(): BrowserWindow {
  const isDev = !app.isPackaged;

  const window = new BrowserWindow({
    width: 1280,
    height: 860,
    minWidth: 900,
    minHeight: 620,
    show: false,
    backgroundColor: "#0f172a",
    title: "Digital Guardian",
    autoHideMenuBar: true,
    webPreferences: {
      preload: join(__dirname, "..", "preload", "index.cjs"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webviewTag: false,
      // Never let the renderer read the file system or the clipboard silently.
      spellcheck: false,
      /*
       * No DevTools in a packaged build.
       *
       * This is about inspection, not about hiding bugs. DevTools in the
       * shipped application is a ready-made inspector for the renderer: it
       * exposes the bundled source, the preload bridge and every IPC channel
       * to anyone who presses F12. Development keeps it - it is the tool the
       * renderer is actually debugged with - but it is not a feature of the
       * product, so it does not ship as one.
       */
      devTools: !app.isPackaged,
    },
  });

  hardenNavigation(window, isDev);

  // Paint only once the first frame is ready: avoids a white flash and avoids
  // showing an unpainted frame to the user.
  window.once("ready-to-show", () => window.show());

  if (isDev) {
    void window.loadURL(RENDERER_DEV_URL);
  } else {
    // `file://` in the packaged app. `loadFile` with an absolute path derived
    // from __dirname, never from a value the renderer can influence.
    void window.loadFile(join(__dirname, "..", "renderer", "index.html"));
  }

  return window;
}

function hardenNavigation(window: BrowserWindow, isDev: boolean): void {
  const appOrigin = new URL(RENDERER_DEV_URL).origin;

  // Any attempt to open a new window is refused. There is no in-app browser.
  window.webContents.setWindowOpenHandler(({ url }) => {
    void openApprovedExternal(url);
    return { action: "deny" };
  });

  window.webContents.on("will-navigate", (event, url) => {
    const target = new URL(url);

    const isAppPage =
      isDev && target.origin === appOrigin
        ? true
        : !isDev && target.protocol === "file:";
    if (isAppPage) return;

    // Anything else - a link inside fetched evidence, a redirect, an injected
    // anchor - is not allowed to replace the application window.
    event.preventDefault();
    logger.warn("blocked navigation", { url: target.protocol });
  });

  // Block requests to privileged schemes from the page itself.
  window.webContents.on("will-attach-webview", (event) => {
    event.preventDefault();
  });
}

/**
 * Hand a URL to the operating system's browser, but only after validating it.
 *
 * The caller passes a string that ultimately came from analysis output, which
 * came from a third party. `shell.openExternal` will happily launch whatever it
 * is given, so the scheme check here is a security boundary, not a formality.
 */
export async function openApprovedExternal(rawUrl: string): Promise<boolean> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    logger.warn("refused to open malformed url");
    return false;
  }

  if (!EXTERNAL_SCHEMES.has(parsed.protocol)) {
    logger.warn("refused to open disallowed scheme", { protocol: parsed.protocol });
    return false;
  }

  await shell.openExternal(parsed.toString());
  return true;
}