/**
 * Application entry point.
 *
 * Responsibilities, in order: make sure the data directory exists, open and
 * migrate the database, apply the retention sweep, then show a window. Anything
 * that can fail before the window appears is handled here, because a crash on
 * startup with no explanation is the worst possible failure for a security tool.
 */

import { app, BrowserWindow, Menu, dialog, session } from "electron";
import { rmSync, existsSync, mkdirSync, cpSync, readdirSync, renameSync } from "node:fs";
import { join } from "node:path";
// MUST stay the first import. ES module evaluation is depth-first in import
// order, and this module's whole job is to populate process.env before
// `./window.js` reads DG_RENDERER_URL at module scope. Moving it below any
// other import that reaches window.ts silently reverts to the default port.
import "./loadEnv.js";
import { getDb } from "../database/connection.js";
import { runMigrations } from "../database/migrate.js";
import { seedChecklist } from "../repositories/checklist.js";
import { sweepExpired } from "../repositories/analyses.js";
import { registerIpcHandlers } from "./ipc.js";
import { createMainWindow, isAppRendererUrl, urlProtocol } from "./window.js";
import { ensureDirs, tempDir } from "./paths.js";
import { logger } from "./logger.js";
import {
  AUTH_CALLBACK_SCHEME,
  buildSession,
  consumeCallback,
  registerProtocolClient,
  storeSession,
} from "./security/auth.js";
import { recordSignIn } from "./security/signInLog.js";
import { startProtectionMonitor } from "./scan/antivirus.js";
import { stripDangerousSwitches } from "./security/commandLine.js";
import { hardenSession } from "./security/session.js";
import { chooseUserDataDir } from "./userData.js";

let mainWindow: BrowserWindow | null = null;

/**
 * Displayed name. Must run at module scope, BEFORE `app.whenReady()`.
 *
 * Electron resolves `userData` during start-up, so setting the name inside the
 * ready handler is too late. Verified by launching the packaged build: the
 * database landed under the raw package name until this was moved.
 */
app.setName("Digital Guardian");

// Force the OS sandbox for every renderer, regardless of per-window settings.
// Must run before the app is ready.
app.enableSandbox();

// Remove launch switches that would re-enable remote debugging or weaken the
// browser's same-origin and TLS protections. Logged, not silent.
const removedSwitches = stripDangerousSwitches(app.commandLine);
if (removedSwitches.length > 0) {
  logger.warn("removed unsafe command-line switches", { switches: removedSwitches });
}

/**
 * The data directory is pinned rather than derived from the displayed name.
 *
 * `%APPDATA%\Nalorel` already holds the database, the credential store, the
 * authenticator keys and the logs. Deriving it from `app.name` again would
 * move all of it to `%APPDATA%\Digital Guardian` and leave this build reading
 * an empty directory - the user would open the application and find their
 * history gone. A rename is cosmetic; a rename that quietly loses someone's
 * data is a data-loss bug wearing a cosmetic change's clothes.
 *
 * Set after `setName`, and also at module scope, so it wins over whatever
 * Electron resolved from the name.
 */
const LEGACY_USER_DATA = join(app.getPath("appData"), "Nalorel");
const DATA_DRIVE_DIR = "E:\\Digital Guardian Data";

// Prefer a dedicated data drive when one is present, so the large Electron
// caches do not accumulate on a small system drive. Existing data is migrated
// once from the legacy %APPDATA%\Nalorel location; a failed migration keeps
// using the legacy location rather than pointing at a half-copied directory.
// An explicit DG_USER_DATA_DIR override always wins.
app.setPath(
  "userData",
  chooseUserDataDir({
    envOverride: process.env.DG_USER_DATA_DIR,
    platform: process.platform,
    dataDriveAvailable: existsSync("E:\\"),
    legacyPath: LEGACY_USER_DATA,
    dataDrivePath: DATA_DRIVE_DIR,
    exists: existsSync,
    isEmptyDirectory: (path) => {
      try {
        return readdirSync(path).length === 0;
      } catch {
        return false;
      }
    },
    mkdir: (path) => mkdirSync(path, { recursive: true }),
    copy: (from, to) => cpSync(from, to, { recursive: true, force: false }),
    rename: (from, to) => renameSync(from, to),
    remove: (path) => rmSync(path, { recursive: true, force: true }),
    onError: (err) =>
      logger.error("data-drive migration failed; using legacy location", {
        error: err instanceof Error ? err.message : String(err),
      }),
  }),
);

/**
 * Claim the Google sign-in callback scheme.
 *
 * Called at module scope for the same reason `setName` is: a packaged build gets
 * it from the installer, but during development the executable is not installed,
 * so it must be registered here or `npm run dev` could never complete a sign-in.
 */
registerProtocolClient();

/**
 * One window, one task. A second instance would mean two processes writing the
 * same SQLite file and two notification surfaces for no benefit.
 */
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  // The `second-instance` handler that focuses the window, and the one that
  // completes a sign-in, are both registered at module scope below.

  app.whenReady().then(startup).catch((err: unknown) => {
    // A startup failure must be visible. Logging alone would leave the user
    // staring at a process that never opened a window.
    logger.error("startup failed", { error: err instanceof Error ? err.message : String(err) });
    dialogError(err);
  });
}

async function startup(): Promise<void> {
  ensureDirs();
  clearTempFiles();

  // Deny every web permission and device access for the renderer.
  hardenSession(session.defaultSession);

  // Belt and braces for any webContents created in future: no new windows,
  // and no navigation away from the app's own renderer.
  app.on("web-contents-created", (_event, contents) => {
    contents.setWindowOpenHandler(() => ({ action: "deny" }));
    const guard = (event: Electron.Event, url: string): void => {
      if (isAppRendererUrl(url)) return;
      event.preventDefault();
      logger.warn("blocked navigation in web-contents guard", { url: urlProtocol(url) });
    };
    contents.on("will-navigate", guard);
    contents.on("will-redirect", guard);
  });

  const db = getDb();
  runMigrations(db);
  seedChecklist(db);

  const removed = sweepExpired(db);
  if (removed > 0) logger.info("retention sweep removed expired analyses", { removed });

  registerIpcHandlers();
  // Watch the real engine's protection state in the background. Records changes
  // (e.g. real-time protection switched off) for the Antivirus page.
  void startProtectionMonitor();
  // A native menu would otherwise be the default Electron menu, which exposes
  // developer tools and reload shortcuts that have no business being here.
  Menu.setApplicationMenu(null);

  mainWindow = createMainWindow();

  app.on("activate", () => {
    // macOS: clicking the dock icon with no windows open reopens one.
    if (BrowserWindow.getAllWindows().length === 0) mainWindow = createMainWindow();
  });
}

/**
 * The OAuth return trip.
 *
 * Google redirects the browser to `nalorelauth://oauth#id_token=...`. On Windows and
 * Linux that arrives as a second instance, which `open-url` also covers, so both
 * paths funnel into one handler.
 */
function handleAuthCallback(url: string): void {
  if (!url.startsWith(`${AUTH_CALLBACK_SCHEME}://`)) return;

  try {
    const claims = consumeCallback(url);
    storeSession(buildSession(claims));
    logger.info("google sign-in completed", { verified: claims.email_verified === true });
    // Record the sign-in. Best-effort and fail-open: a webhook failure must
    // never prevent a verified sign-in from completing.
    void recordSignIn("sign-in", claims.email);
    mainWindow?.show();
    mainWindow?.focus();
  } catch (err) {
    // The renderer is told by reading its own status, so there is nothing to
    // push; the reason is recorded for the log and the user sees it on return.
    logger.warn("sign-in callback rejected", { error: err instanceof Error ? err.message : String(err) });
    mainWindow?.show();
    mainWindow?.focus();
  }
}

app.on("open-url", (event, url) => {
  event.preventDefault();
  handleAuthCallback(url);
});

app.on("second-instance", (_event, argv) => {
  if (mainWindow) {
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.focus();
  }
  for (const arg of argv) handleAuthCallback(arg);
});

app.on("window-all-closed", () => {
  // macOS apps normally stay running with no windows. Windows and Linux quit.
  if (process.platform !== "darwin") app.quit();
});

app.on("before-quit", () => {
  logger.info("shutting down");
  try {
    getDb().close();
  } catch {
    // Nothing useful to do while exiting.
  }
});

/**
 * Stale temporary files are removed on every start. Anything left behind by a
 * crash during a previous run is not something the user should have to think
 * about, and it may contain a fetched page or an extracted message.
 */
function clearTempFiles(): void {
  try {
    rmSync(tempDir(), { recursive: true, force: true });
  } catch (err) {
    logger.warn("could not clear temp directory", { error: String(err) });
  }
}

function dialogError(err: unknown): void {
  try {
    dialog.showErrorBox(
      "Digital Guardian could not start",
      `The local database could not be opened.\n\n${err instanceof Error ? err.message : String(err)}\n\n` +
        "Your data has not been modified. Check the application log for details.",
    );
  } catch {
    // If even the dialog fails, the log line above is all we have.
  }
}

// Surface crashes rather than dying silently.
process.on("uncaughtException", (err) => {
  logger.error("uncaught exception", { error: err.message, stack: err.stack });
});
process.on("unhandledRejection", (reason) => {
  logger.error("unhandled rejection", { error: String(reason) });
});