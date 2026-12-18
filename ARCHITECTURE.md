# Digital Guardian - Architecture

## What this is

A cross-platform desktop application. Local-first, with optional external
services. It analyses four kinds of input - links, claims, privacy policies and
potentially harmful messages - and reports what its checks actually found,
including what they could not determine.

## Process model

```
┌─────────────────────────────────────────────────────────────────────────┐
│ MAIN PROCESS  (Node, full privileges)                                   │
│                                                                         │
│  window.ts      BrowserWindow + navigation policy                       │
│  ipc.ts         the ONLY privileged entry points (every payload           │
│                 re-validated here, even though it arrived typed)        │
│  paths.ts       all writable paths, under app.getPath("userData")        │
│  logger.ts      structured, redacted, size-capped local logs            │
│  config.ts      single definition of "is this provider available"        │
│  security/      credentials (OS keychain via safeStorage)               │
│                                                                         │
│  ┌─ analysis/ ────────────────────────────────────────────────────────┐ │
│  │ engine.ts     validate → consent → dispatch → persist → report      │ │
│  │ modules/      detect Â· verify Â· protect Â· moderate                  │ │
│  └───────────────────────────────────────────────────────────────────┘ │
│  ┌─ providers/ ───────────────────────────────────────────────────────┐ │
│  │ ai Â· search Â· threatIntel Â· secureFetch (SSRF guard) Â· ipGuard      │ │
│  └───────────────────────────────────────────────────────────────────┘ │
│  ┌─ repositories/ ────────────────────────────────────────────────────┐ │
│  │ parameterised SQL only. No ORM, no query builder.                   │ │
│  └───────────────────────────────────────────────────────────────────┘ │
│  ┌─ database/ ────────────────────────────────────────────────────────┐ │
│  │ node:sqlite (built in) + ordered, transactional migrations         │ │
│  └───────────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────────┘
              │  contextBridge, a fixed list of named functions
              │  NO ipcRenderer, NO generic invoke(channel, ...)
┌─────────────▼───────────────────────────────────────────────────────────┐
│ PRELOAD  (sandboxed CommonJS)                                            │
└─────────────▼───────────────────────────────────────────────────────────┐
┌─────────────────────────────────────────────────────────────────────────┐
│ RENDERER  (React, sandboxed, no Node)                                   │
│  window.dg.<method>() only                                              │
└─────────────────────────────────────────────────────────────────────────┘
```

## Repository layout

```
shared/     @nalorel/shared - the contract. Pure TypeScript, zod only.
            Imported by both the main process and the renderer, so anything
            exported here is part of the trust boundary between them.

electron/   @nalorel/electron - main process, preload, database, analysis,
            repositories, packaging config, tests.

client/     @nalorel/client - the React renderer.
```

## There is no server process

Digital Guardian runs entirely on the user's machine. There is no licence server, no
payment backend and no API of our own.

This was not always true. A licence server existed to hold a payment credential
and sign paid entitlements, and it has been removed. The free tier has no trial,
no countdown and no lockout, so there is nothing left for a server to do. An
optional paid tier still exists as a local gate for premium tools, activated by a
coupon code or the development-only `DG_PAID_TIER` flag - see
`docs/LICENSING.md`. It collects no payment and never restricts the free tier.

The app makes outbound requests to exactly three kinds of place, all of them
optional and all of them user-facing:

- **Google**, only if the user chooses to sign in
- **External analysis providers**, only if the user supplies a key *and* ticks
  the box on that specific analysis
- **Google Safe Browsing**, for threat-intel lookups, only when configured

Every one of them can be declined, and the app states which checks were skipped
when a provider is absent. See `docs/LICENSING.md`.

## Why there is no local HTTP server

An earlier iteration of this project ran an Express server and the browser app
talked to it over HTTP on localhost. That was replaced.

The reason is specific, not aesthetic. A localhost listener is reachable by
every other process on the machine and by any web page the user visits, so it
reintroduces the entire browser attack surface - CSRF, DNS rebinding, port
scanning, cross-origin reads of a credential-authenticated API - into an
application whose entire purpose is to be a security tool. IPC over a sandboxed
context bridge has none of that: there is no socket to connect to.

What was kept from that architecture, rather than rewritten:

| Kept | Moved to |
|---|---|
| `shared/` contracts, risk classifier, URL analysis, text analysis | `shared/` (unchanged) |
| The four module adapters | `electron/src/analysis/modules/` |
| AI, search and threat-intel adapters | `electron/src/providers/` |
| The SSRF guard (`secureFetch` + `ipGuard`) | `electron/src/providers/` |
| Risk-classifier and SSRF test suites | `electron/tests/risk.test.ts`, `electron/tests/url.test.ts` |

What was removed, and why: accounts, sessions, CSRF tokens, HTTP routing,
rate limiting, organizations, roles and billing. A desktop install has one user
who is sitting in front of it, so all of those were solving a problem that does
not exist here - while each adding real attack surface.

## Data storage

SQLite, via Node's built-in `node:sqlite`.

This was chosen over `better-sqlite3` deliberately: `better-sqlite3` is a native
addon, and building it requires Python and a C++ toolchain on the build machine
and native ABI compatibility across three platforms. That directly violates the
requirement that neither the build machine nor the end user needs a compiler.
The built-in driver has no native code, so `npmRebuild` is `false` and there is
nothing to break at upgrade time.

The database lives at `app.getPath("userData")`, never in the install
directory. Installs are read-only on macOS, and an uninstall must not silently
destroy someone's analysis history.

### Migrations

Ordered, applied once, recorded in `schema_migrations`, each inside a
transaction so a broken migration leaves the database untouched rather than
half-upgraded. The SQL is imported with Vite's `?raw` so it is inlined into the
bundle: a migration read off disk at runtime would be missing from the packaged
`asar`, and `import.meta.url` does not survive the CommonJS bundle.

## The shared analysis engine

One engine, four modules. Each submission goes through the same sequence:

1. Idempotency check - a retried request reuses the original analysis.
2. Normalise and validate input.
3. Read the user's settings, including per-analysis consent.
4. Build provider dependencies (consent gates the AI adapter).
5. Insert a `processing` row.
6. Run the module adapter.
7. In one transaction: write findings, flip status, optionally create a report.
8. Return the assembled report.

Failures mark the row `failed` with a reason. `failed` and `completed but
inconclusive` are different states and the UI renders them differently.

## Provider adapters

Each adapter either exists (with a real credential) or does not. There is no
stub that pretends to work. An absent adapter produces a provider entry with
status `not_configured`, which the UI renders as "not configured" rather than
hiding it.

The one rule worth restating: **Verify never invents a citation.** If no search
provider is configured, sources come back empty and the report says external
evidence was unavailable. This is enforced by test, not by convention.

## Consent

Sending the user's text to a third party requires an explicit per-analysis
checkbox. The setting in Preferences only pre-ticks it. A configured API key is
necessary but not sufficient - it is permission to be configured, not permission
to transmit.

## Cross-platform notes

- Paths come from Electron, never string concatenation.
- `safeStorage` maps to DPAPI, Keychain and libsecret respectively. Where it is
  unavailable the application refuses to store a key and says so rather than
  falling back to plaintext.
- The NSIS uninstaller is configured not to delete user data.