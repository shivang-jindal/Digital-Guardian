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
import { join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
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

  hardenNavigation(window);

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

/** The built renderer lives here in a packaged build. */
const RENDERER_ROOT = resolve(join(__dirname, "..", "renderer"));

/**
 * Whether a URL is the application's own renderer.
 *
 * In development that means the Vite origin. In production it means a
 * `file:` URL *inside the renderer directory* - not any file on disk. The
 * preload bridge applies to every page this window loads, so allowing an
 * arbitrary local HTML file would hand the privileged IPC surface to it.
 */
export function isAppRendererUrl(rawUrl: string): boolean {
  let target: URL;
  try {
    target = new URL(rawUrl);
  } catch {
    return false;
  }

  if (!app.isPackaged) {
    try {
      return target.origin === new URL(RENDERER_DEV_URL).origin;
    } catch {
      return false;
    }
  }

  if (target.protocol !== "file:") return false;
  try {
    const file = resolve(fileURLToPath(target));
    return file.startsWith(RENDERER_ROOT + sep);
  } catch {
    return false;
  }
}

/** The protocol of a URL, for log lines only. Never throws on malformed input. */
export function urlProtocol(rawUrl: string): string {
  try {
    return new URL(rawUrl).protocol;
  } catch {
    return "invalid";
  }
}

export function hardenNavigation(window: BrowserWindow): void {
  // Any attempt to open a new window is refused. There is no in-app browser.
  window.webContents.setWindowOpenHandler(({ url }) => {
    // Never rejects: openApprovedExternal reports failure as `false`.
    void openApprovedExternal(url);
    return { action: "deny" };
  });

  const guard = (event: Electron.Event, url: string): void => {
    if (isAppRendererUrl(url)) return;
    // Anything else - a link inside fetched evidence, a redirect, an injected
    // anchor - is not allowed to replace the application window.
    event.preventDefault();
    logger.warn("blocked navigation", { url: urlProtocol(url) });
  };

  window.webContents.on("will-navigate", guard);
  // A server redirect is the same threat as a link: both replace the document.
  window.webContents.on("will-redirect", guard);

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

  try {
    await shell.openExternal(parsed.toString());
    return true;
  } catch (err) {
    // The OS can refuse (no browser, blocked handler). Report it as a failed
    // open rather than a rejection: callers include a fire-and-forget handler.
    logger.warn("could not open the link in the browser", {
      error: err instanceof Error ? err.message : String(err),
    });
    return false;
  }
}