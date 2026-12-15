/**
 * Load the repository `.env` into the main process, before anything reads it.
 *
 * WHY THIS IS DONE IN CODE RATHER THAN WITH A CLI FLAG
 *
 * `electron --env-file-if-exists=../.env .` looks like the right mechanism and
 * is not. Electron's launcher forwards switches to the application, where they
 * are consumed as Chromium switches and never reach Node's initialisation.
 * The flag DOES work under `ELECTRON_RUN_AS_NODE`, which makes the failure
 * easy to mistake for success in a quick check - the test passes under the
 * mode you are not shipping.
 *
 * Verified 25 October 2026 with Electron 37: with
 * `DG_RENDERER_URL=http://localhost:5174` present in `.env` and a dev server
 * listening on 5174, the window still loaded the default
 * `http://localhost:5173`. A flag that is silently ignored is worse than no
 * flag at all, because every file then claims the value is configured while
 * nothing in fact reads it.
 *
 * This module is imported FIRST from `index.ts`, which matters: `window.ts`
 * evaluates `RENDERER_DEV_URL` at module scope, so environment loaded after
 * that import would arrive too late to have any effect.
 */

import { existsSync } from "node:fs";
import { join } from "node:path";
import { app } from "electron";

/**
 * Where a `.env` could legitimately be, most specific first.
 *
 * Three locations rather than one because `npm run` changes the working
 * directory to the workspace being run, so "the repository root" is a different
 * absolute path depending on how the application was started. Picking the
 * first that exists covers `npm run dev` from the root, `npm start -w electron`
 * from the workspace, and `electron .` run by hand.
 */
function candidatePaths(): string[] {
  const paths: string[] = [];

  // npm sets INIT_CWD to the directory npm was invoked from.
  if (process.env.INIT_CWD) paths.push(join(process.env.INIT_CWD, ".env"));

  // From `electron/`, the repository root is one level up.
  paths.push(join(process.cwd(), "..", ".env"));

  // Running `electron .` directly from the repository root.
  paths.push(join(process.cwd(), ".env"));

  return paths;
}

/**
 * A packaged build must not read a `.env` from whatever directory it happened
 * to be launched in: those values are meant for development, and an installed
 * application has no business consulting a stray file on disk.
 */
if (!app.isPackaged) {
  for (const candidate of candidatePaths()) {
    if (!existsSync(candidate)) continue;

    try {
      process.loadEnvFile(candidate);
      break;
    } catch (err) {
      // A malformed or unreadable file must not stop the application from
      // starting. Every value downstream has a usable default, so the honest
      // outcome is "start without it and say so".
      console.warn(
        `[config] could not load ${candidate}: ${err instanceof Error ? err.message : String(err)}`,
      );
      break;
    }
  }
}
