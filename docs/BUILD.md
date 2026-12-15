# Building and releasing Digital Guardian

## Requirements

| | Version |
|---|---|
| Node.js | 20.11 or newer (24 recommended) |
| npm | 10 or newer |
| Python / C++ compiler | **Not required.** See below. |
| Disk | ~500 MB for the toolchain, ~250 MB per packaged build |

### Why no compiler is needed

The database uses Node's built-in `node:sqlite` rather than `better-sqlite3`.
`better-sqlite3` is a native addon: building it needs Python and a C++ toolchain,
and shipping it needs a prebuilt binary matching each platform's Electron ABI.
Using the built-in driver removes that entirely - `npmRebuild` is `false` and
there is no native code to mismatch.

## Install

```bash
npm install
```

## Develop

```bash
npm run dev
```

Starts the Vite dev server and Electron together. The renderer is served from
`http://localhost:5173` and the window opens against it.

If you need a specific port, set `DG_RENDERER_URL`.

## Verify before packaging

```bash
npm run typecheck      # all three workspaces
npm test               # full suite
npm run build          # main + preload + renderer
npm run integrity      # write electron/integrity.json AFTER the build
npm run verify:release # 10 static release checks, extension included
```

`npm run build` must succeed before packaging. It writes:

```
electron/dist/main/index.cjs        main process
electron/dist/preload/index.cjs     preload bridge
electron/dist/renderer/             React bundle, loaded over file://
```

All three live under `electron/dist/` so that the preload path
(`__dirname/../preload/index.cjs`) resolves inside the packaged `asar`.

## Package

```bash
npm run package:win      # Windows: NSIS installer, x64
npm run package:mac      # macOS:   DMG, arm64 + x64   (must run on macOS)
npm run package:linux    # Linux:   AppImage, x64
npm run package          # unpacked build for the current platform
```

Artifacts land in `electron/release/`.

### Cross-compilation is not supported

- **DMG** requires macOS.
- **AppImage** requires Linux.
- **NSIS** installers can be produced on Windows or Linux, not macOS.

Build each platform on its own runner. Use CI matrix runners when automating;
see `docs/CI.md`.

### The `electron` package must be resolvable from `electron/node_modules`

npm workspaces hoist dependencies to the repository root, but electron-builder
resolves `electron` relative to the application directory. After a clean
`npm install`, create a junction:

```powershell
# Windows
New-Item -ItemType Junction -Path electron\node_modules\electron -Target "$PWD\node_modules\electron"
```

```bash
# macOS / Linux
ln -s ../../node_modules/electron electron/node_modules/electron
```

CI should do this automatically (see `docs/CI.md`).

## Signing and notarisation

**Neither is configured.** This is the most important gap before any public
release.

| Platform | Current state | Consequence |
|---|---|---|
| Windows | Unsigned | SmartScreen shows an "unknown publisher" warning. Users must click through. |
| macOS | Unsigned, un-notarised | Gatekeeper blocks first launch entirely. |

### Windows

Authenticode signing requires a code-signing certificate (an EV certificate
avoids the "unidentified developer" prompt entirely).

```bash
# Set these in the environment; never commit them.
export CSC_LINK=/path/to/certificate.pfx
export CSC_KEY_PASSWORD=...
```

electron-builder picks them up automatically and signs both the installer and
the unpacked executables.

### macOS

Requires an Apple Developer ID Application certificate plus notarisation
credentials:

```bash
export CSC_LINK=/path/to/DeveloperIDApplication.p12
export CSC_KEY_PASSWORD=...
export APPLE_ID=...
export APPLE_APP_SPECIFIC_PASSWORD=...
export APPLE_TEAM_ID=...
```

`hardenedRuntime` is already enabled in `electron-builder.yml`, which notarisation
requires.

## Verifying a build

A successful `electron-builder` run does **not** prove the application works.
Check these by hand before shipping:

1. Install from the artifact in a clean environment.
2. Launch. The window opens; no error dialog.
3. Run a URL analysis on Detect. A report appears with real findings.
4. Quit and relaunch. History and settings survive.
5. Check the data directory:
   - Windows: `%APPDATA%\Nalorel\nalorel.sqlite`
   - macOS: `~/Library/Application Support/Nalorel/`
   - Linux: `~/.config/Nalorel/`
6. Uninstall. **User data must survive** - `deleteAppDataOnUninstall` is `false`
   and that is deliberate. Removing analysis history should be an explicit
   choice, not a side effect of uninstalling.
7. Inspect the packaged bundle for secrets:

```bash
npx asar list release/win-unpacked/resources/app.asar | head -50
grep -r "sk-" release/win-unpacked/resources/app.asar   # expect nothing
```

The `.env` file is excluded by the `files` allowlist in `electron-builder.yml`,
and no key is ever written into the database or the renderer bundle. Step 7
confirms this rather than assuming it.

8. Confirm no **source** ships either. Source maps embed a verbatim copy of the
   original TypeScript, so a single `.map` in the package undoes every other
   protection here:

```bash
# expect no output at all - no maps in the build output or the package
find electron/dist release/win-unpacked/resources -name "*.map"

# expect ~327 lines, and 0 - minified output with no file-header comments
wc -l electron/dist/main/index.cjs
grep -c "Application entry point" electron/dist/main/index.cjs

# expect the hardened wire documented in IMPLEMENTATION_STATUS section 11d
node -e "const{getCurrentFuseWire}=require('@electron/fuses');getCurrentFuseWire('release/win-unpacked/Digital Guardian.exe').then(w=>console.log(w))"
```

`electron/tests/source-protection.test.ts` fails the test suite if any of these
regress, so this step is a confirmation rather than the only line of defence.

## Database migrations

Migrations run automatically on first launch and are recorded in
`schema_migrations`. Adding one:

1. Create `electron/src/database/migrations/00N_description.sql`.
2. Register it in the `MIGRATIONS` array in `electron/src/database/migrate.ts`.
3. Never edit a migration that has shipped. Add a new file instead.

To test a clean install, delete the database file from the data directory and
relaunch.

## Logs

`%APPDATA%\Nalorel\logs\app.log`, JSON lines, capped at 2 MB with a
single rotation. Credentials and message-content fields are redacted before
anything is written. Users can export it from Settings → Application.

## Continuous integration

`docs/CI.md` contains a GitHub Actions workflow that runs typecheck, tests and
builds, plus a per-platform packaging matrix.