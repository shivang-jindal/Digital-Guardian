# Continuous integration

The workflow lives at `.github/workflows/ci.yml` and has two parts:

1. **verify** - typecheck, tests and build. Runs on every push and pull request.
2. **package** - per-platform installers, gated on `verify` passing.

## Why each platform needs its own runner

| Artifact | Can be built from |
|---|---|
| Windows NSIS installer | Windows or Linux |
| macOS `.dmg` | **macOS only** |
| Linux AppImage | Linux |

Cross-compiling a DMG or an AppImage from the wrong operating system does not
work. The matrix is not a convenience, it is a requirement.

## The `electron` symlink step

npm workspaces hoist dependencies to the repository root, but electron-builder
resolves `electron` relative to the *application* directory. Without the link,
packaging fails with:

```
Cannot compute electron version from installed node modules
```

Each packaging job therefore links `node_modules/electron` into
`electron/node_modules/` first:

```bash
# macOS / Linux
ln -sfn ../../node_modules/electron electron/node_modules/electron
```

```powershell
# Windows
New-Item -ItemType Junction -Path electron/node_modules/electron -Target "$PWD/node_modules/electron"
```

If you package locally, either run that command or pin `electron` to an exact
version in `electron/package.json` (it is pinned to `37.10.3`, which is why
local packaging works without the link).

Note that `npm install` prunes unknown entries from a workspace's `node_modules`,
so the link may need recreating after an install.

## The secret-scan step

The `verify` job greps the build output for credential-shaped strings and fails
the build if it finds any. The renderer bundle ships to users, so a key
embedded in it would be public the moment the installer is distributed.

This complements, rather than replaces, checking the packaged `asar` by hand as
described in `docs/BUILD.md`.

The same job runs `electron/tests/source-protection.test.ts`, which fails the
build if a production source map is re-enabled, the `*.map` package exclusion is
removed, an Electron fuse reverts to its default, or DevTools is switched back
on for packaged builds. Those failures are otherwise silent: they compile
cleanly and every behavioural test still passes.

## Signing

Signing is **not** configured. Both packaging jobs set
`CSC_IDENTITY_AUTO_DISCOVERY=false` and produce unsigned artifacts.

| Platform | Consequence |
|---|---|
| Windows | SmartScreen shows an unknown-publisher warning |
| macOS | Gatekeeper blocks first launch |

To enable signing, add the certificates to the repository's Actions *secrets*
(never to the repository itself) and remove the auto-discovery override:

- Windows: `CSC_LINK`, `CSC_KEY_PASSWORD`
- macOS: `CSC_LINK`, `CSC_KEY_PASSWORD`, `APPLE_ID`,
  `APPLE_APP_SPECIFIC_PASSWORD`, `APPLE_TEAM_ID`

`hardenedRuntime` is already enabled in `electron-builder.yml`, which
notarisation requires.

## Running the same checks locally

```bash
npm run typecheck
npm test
npm run build
```