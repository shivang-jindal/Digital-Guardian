# Digital Guardian

A cross-platform desktop application for digital safety, built with Electron.

**A safer way to navigate the digital world.**

Four tools in one place:

| Module | What it does |
|---|---|
| **Detect** | Checks links and messages for phishing and scam indicators |
| **Verify** | Investigates a claim against real published sources |
| **Protect** | Summarises a privacy policy and tracks a security checklist |
| **Moderate** | Reviews messages that may be harmful, for human decision |

The application is locked until you unlock it — with Google sign-in or with an
offline passphrase (see below). Unlocking uploads none of your data: every
analysis stays on your machine, and it exists to control access to the app,
not to sync it.

## What it will not do

Digital Guardian reports what its checks found. It cannot guarantee a site is
safe, prove a claim true or false, or detect all manipulated media. A result is
a reason to think, not a verdict.

It also does **not** invent sources. Without a configured search provider, Verify
returns no citations and says so. That behaviour is enforced by an automated
test, not merely intended.

## Install

Download the installer for your platform and run it. No Node.js, Python or
compiler is needed.

- Windows 10/11 (x64) - NSIS installer
- macOS (Apple Silicon and Intel) - `.dmg`
- Linux (x64) - AppImage

## Getting started

1. Launch Digital Guardian.
2. Open **Detect** and paste a link or message you are unsure about.
3. Read the findings — and read the *limitations* panel underneath them.

Everything runs locally by default. External services are opt-in, and anything
you submit is only sent to a provider if you tick the box on that specific
analysis.

## Unlock the app (offline or Google)

**Offline, no external resources:** open **Account → Use offline**, choose a
passphrase of at least 10 characters and a hint. A scrypt-derived verifier is
encrypted with your OS credential store, a local session is written, and the
whole app works with no account, network or external service. The passphrase
can be removed at any time, and five wrong attempts trigger a one-minute
lockout. This is an unlock of this install, not an online identity.

**Optional Google sign-in:** open **Account** and paste your Firebase project's *web* configuration
(`apiKey`, `authDomain`, `projectId`, `appId` — Firebase console → Project
settings → Your apps).

These values are not secrets. They identify the project and are designed to ship
in a client. **Never paste an Admin SDK private key** — a desktop installer is
extractable, so anything inside it should be assumed public.

Once unlocked by either route, every data-bearing feature requires the session.
Google sign-in records which Google account is linked to this install; it does
not upload analyses, reports or incident records, and it does not change any
analysis result. Offline unlock records no identity at all.

## Branding

The icon is generated from code rather than committed as a binary blob, so it is
reviewable and never missing from a fresh clone:

```bash
node scripts/make-icons.mjs                     # shield (default)
node scripts/make-icons.mjs --variant wordmark  # DG monogram
```

Outputs a multi-resolution `icon.ico` plus PNGs for macOS and Linux.

## Development

```bash
npm install
npm run dev        # Electron + Vite together
npm test           # 737 tests across 44 files
npm run typecheck
npm run build
```

See `docs/BUILD.md` for packaging and `docs/CI.md` for continuous integration.

## Local password manager

**Passwords** includes a local-first password manager alongside the strength
checker. Entries are protected by your device's secure storage, never uploaded,
never synchronised, and listed without exposing their secrets. Opening an entry
retrieves it on demand; deleting is explicit. The store fails closed when no
secure storage is available.

## Licence

Digital Guardian has a free tier and an optional paid tier. The free tier keeps
every original module available in full, with no trial, no countdown, no
subscription and no limit on use. The paid tier adds five premium tools —
leaked password check, photo metadata scrubbing, password & passphrase
generation, QR code safety checking, and an encrypted vault — gated behind
`tierAllowsPaidFeatures()`. The free tier never loses functionality when the
paid tier is off, and the application collects no payment anywhere.

See `docs/LICENSING.md`.

## Documentation

| Document | Contents |
|---|---|
| `docs/USER_GUIDE.md` | Every screen, what it can and cannot tell you, where your data goes |
| `ARCHITECTURE.md` | Process model, why there is no local HTTP server, data storage, the analysis engine |
| `SECURITY.md` | Threat model, enforced controls, residual risks |
| `IMPLEMENTATION_STATUS.md` | What is built, what is tested, what is missing |
| `docs/BUILD.md` | Build, package, sign, verify |
| `docs/CI.md` | Continuous integration |
| `docs/LICENSING.md` | Why Digital Guardian is free, and what was removed |
| `docs/SIGNIN_LOG_SETUP.md` | Set up a Google Sheet that records each sign-in |
| `docs/SECURITY_REQUIREMENTS.md` | Security features, what to provide, and honest limits |
| `docs/TERMS.md` | Full Terms & Conditions, session expiry and data handling |
| `docs/ADBLOCK_EXTENSION.md` | Companion Chrome extension |
| `docs/SECURITY_CAPABILITY_MATRIX.md` | Capability audit: works, permissions, limits, failure |
| `docs/TEST_REPORT.md` | Automated and manual test results |
| `docs/RELEASE_READINESS.md` | Release gate and unsupported platforms |
| `docs/PROTECTION_CAPABILITIES.md` | Honest comparison with paid AV/EDR |
| `docs/FINAL_RELEASE.md` | Shipped protections and the final release gate |

## Repository layout

```
shared/    the contract between processes. Pure TypeScript, zod only.
electron/  main process, preload, database, analysis engines, packaging, tests.
client/    the React renderer.
```

## Firebase

- **Project:** `nexhub-github` (all Nex sites share this project).
- **Hosting site:** https://digitalguardian-nexhigh.web.app
- **Web app:** `Digital Guardian Web` (`1:558198861790:web:14a32a2207482437c1b74f`).
- **Web config (public by design - the apiKey is not a secret):**
  ```js
  { apiKey: "AIzaSyARiystwHlevMcBQQRtmhn6ABlLz72Dzos", authDomain: "nexhub-github.firebaseapp.com",
    projectId: "nexhub-github", storageBucket: "nexhub-github.firebasestorage.app",
    messagingSenderId: "558198861790", appId: "1:558198861790:web:14a32a2207482437c1b74f" }
  ```

- **Deploy:** `firebase deploy --only hosting:digitalguardian-nexhigh --project nexhub-github` (add a hosting block with this site and the static directory to publish; there is no web build in this repo yet).
- **Authorized domains:** Firebase console -> Authentication -> Settings -> Authorized domains -> add `digitalguardian-nexhigh.web.app`.
- **Project quota:** new Firebase projects cannot be created (the org is at its 9-project limit), so sites live inside existing projects.
