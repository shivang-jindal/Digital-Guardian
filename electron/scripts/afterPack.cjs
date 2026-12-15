/**
 * Post-pack hardening: flip Electron's fuses in the packaged binary.
 *
 * WHY THIS IS DONE IN A HOOK RATHER THAN IN CONFIG
 *
 * electron-builder has no fuse option (checked against its schema in
 * app-builder-lib), so `@electron/fuses` has to write the fuse wire into the
 * executable itself. `afterPack` is the earliest hook that runs after the
 * application has been assembled - asar created, asar integrity computed and
 * embedded into the exe, executable renamed to its final name - and before the
 * distributable is built. That ordering matters: the integrity list must
 * already be in the binary for `EnableEmbeddedAsarIntegrityValidation` to have
 * anything to verify.
 *
 * WHY IT RUNS ONLY AGAINST THE PACKAGED BINARY
 *
 * Fuses are baked into `electron.exe`, so flipping them in `node_modules`
 * would break `npm run dev` outright - `RunAsNode` off is precisely what stops
 * the binary being used as a generic Node runtime, and development relies on
 * that plus `ELECTRON_RUN_AS_NODE`. Applying them here means the development
 * binary is untouched and only the shipped one is hardened.
 *
 * HOW THE CONFIG IS KEYED
 *
 * `FuseV1Options` members are NUMERIC (RunAsNode is 0, ...), and
 * `buildFuseV1Wire` reads `config[FuseV1Options.RunAsNode]` - so the fuse
 * values sit at the TOP LEVEL of the config object, keyed by index. Computed
 * keys `[FuseV1Options.X]` produce exactly those indices while staying
 * readable. Nesting them under an `options` object silently configures
 * nothing: the build fails only because `strictlyRequireAllFuses` is on,
 * which is the reason it is on.
 *
 * This Electron's wire is 8 fuses long, so `WasmTrapHandlers` (index 8) must
 * NOT be listed - @electron/fuses rejects an index the wire is not long enough
 * for. `strictlyRequireAllFuses` then guarantees every fuse the wire does
 * contain was set deliberately, and fails the pack if a future Electron adds
 * one we have not decided about.
 *
 * WHAT EACH FUSE HERE IS FOR
 *
 *   RunAsNode                      off  Stops `electron.exe app.asar` being
 *                                        used as a plain Node interpreter to
 *                                        load and print the application source.
 *   EnableCookieEncryption         on   Cookies encrypted at rest. Free.
 *   EnableNodeOptionsEnvironment   off  Blocks `NODE_OPTIONS` injection into
 *                                        the main process - an unauthenticated
 *                                        way to get arbitrary code executed by
 *                                        the app just by launching it with an
 *                                        environment variable set.
 *   EnableNodeCliInspectArguments  off  Blocks `--inspect` / `--inspect-brk`
 *                                        against the main process. This is the
 *                                        single most direct route to attaching
 *                                        a debugger and reading every line of
 *                                        the main process as it runs.
 *   EnableEmbeddedAsarIntegrity    on   Electron verifies the asar against the
 *                                        hash electron-builder embedded in the
 *                                        exe, so a modified `app.asar` is
 *                                        detected instead of executed.
 *   OnlyLoadAppFromAsar            on   The app loads from `app.asar` only, so
 *                                        it cannot be redirected to an unpacked
 *                                        `resources/app` directory dropped next
 *                                        to it.
 *   LoadBrowserProcessSpecificV8   off  Unchanged: no browser-process V8
 *                                        snapshot is shipped.
 *   GrantFileProtocolExtraPriv     on   Unchanged: REQUIRED. The packaged
 *                                        renderer loads over `file://`, so
 *                                        turning this off would break the app.
 */

const path = require("node:path");
const { flipFuses, FuseVersion, FuseV1Options } = require("@electron/fuses");

module.exports = async function afterPack(context) {
  const productName = context.packager.appInfo.productFilename;

  // The executable's location differs per platform, and on Windows it has
  // already been renamed from Electron's default to the product name by the
  // time this hook runs.
  const executable =
    context.electronPlatformName === "darwin"
      ? path.join(context.appOutDir, `${productName}.app`, "Contents", "MacOS", productName)
      : context.electronPlatformName === "win32"
        ? path.join(context.appOutDir, `${productName}.exe`)
        : path.join(context.appOutDir, productName);

  const sentinelsWritten = await flipFuses(executable, {
    version: FuseVersion.V1,
    strictlyRequireAllFuses: true,
    [FuseV1Options.RunAsNode]: false,
    [FuseV1Options.EnableCookieEncryption]: true,
    [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false,
    [FuseV1Options.EnableNodeCliInspectArguments]: false,
    [FuseV1Options.EnableEmbeddedAsarIntegrityValidation]: true,
    [FuseV1Options.OnlyLoadAppFromAsar]: true,
    [FuseV1Options.LoadBrowserProcessSpecificV8Snapshot]: false,
    [FuseV1Options.GrantFileProtocolExtraPrivileges]: true,
  });

  console.log(
    `[fuses] hardened ${path.basename(executable)} (${context.electronPlatformName}); fuse wire written to ${sentinelsWritten} sentinel(s)`,
  );
};
