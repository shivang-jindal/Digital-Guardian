# Implementation status

Last updated: 18 December 2026

Legend: **Implemented** = the workflow and its backend behaviour exist.
**Tested** = the relevant checks have actually been run and passed.
**Not started** = no working code exists.

---

## Current verification (18 December 2026)

| Command | Result |
|---|---|
| `npm run typecheck` | Pass across shared, Electron and client workspaces. |
| `npm test` | **741 passed, 0 failed**, across 44 files. Includes the scan-cancellation, false-positive suppression and password-store safety checks. |
| `npm run build` | Pass for Electron main, preload and renderer. Screen components load on demand. No production source maps are produced. |

The detailed per-suite breakdown below is from an earlier run and is kept as
historical context; the totals above are the current result.

Build warnings remain for an unused `hostname` import and antivirus code imported
both statically and dynamically. The renderer no longer exceeds Vite's 500 kB
chunk warning threshold. This verification does not cover a clean Windows install, standard-user versus administrator
behaviour, a real Google OAuth round trip, code signing, or macOS/Linux release
artifacts. Release readiness remains **not established**.

See [the security capability matrix](docs/SECURITY-CAPABILITY-MATRIX.md) for
what each security surface actually does, what privileges it needs, and its
failure limits.

## Historical verification (27 October 2026)

The detailed test breakdown below is from the older 546-test run. It is retained
as historical context; the current result is the 741-test run above.

Re-run on 27 October 2026:

| Command | Result |
|---|---|
| `npm run typecheck` | Pass. All three workspaces, no errors. |
| `npm test` | **546 passed, 0 failed**, across 24 files. |
| `npm run build` | Pass. Main, preload and renderer all bundle; 0 `.map` files in `dist/`. |
| Browser UI review | Dev server loaded; screenshots taken in light and dark; computed styles inspected for both themes; no console errors. |

Not re-run in the 22 October session — last verified 14 October 2026, and both
should be re-run before anything is shipped:

| Command | Result |
|---|---|
| `npm run dev` | Electron + Vite launched together; window opened, renderer loaded, migrations applied, database seeded. |
| `npm run package:win` | Windows x64 NSIS installer produced. See section 9. |

Test breakdown (counts as reported by vitest):

| Suite | Tests | Covers |
|---|---|---|
| `electron/tests/email.test.ts` | 51 | `.eml` parsing, header authentication (SPF/DKIM/DMARC), `Received` chain, scam-text signals, no-fabrication rules |
| `electron/tests/url.test.ts` | 57 | SSRF guard, IPv4/IPv6 classification, ports, URL parsing, homograph and brand-lookalike detection |
| `electron/tests/password.test.ts` | 30 | The local password auditor: common-password and leet detection, structure flags, verdicts, crack-time wording, never-throwing on hostile input |
| `electron/tests/vpn.test.ts` | 45 | Profile parsing for WireGuard, OpenVPN and Outline; malformed and hostile input |
| `electron/tests/protection.test.ts` | 37 | Filter-list parsing, page scan reporting, cosmetic-gap honesty, hosts-file operation |
| `electron/tests/vpn-server.test.ts` | 33 | WireGuard server config generation, client management, round-trip parse |
| `electron/tests/search.test.ts` | 30 | Both search dialects (request shape, response mapping, ceilings, HTTP failures), provider selection, Safe Browsing defaults, date normalisation |
| `electron/tests/database.test.ts` | 23 | Migrations, CHECK constraints, cascade deletes, retention sweep, moderation transitions |
| `electron/tests/scan.test.ts` | 22 | Antivirus delegation, refusal paths, the macOS "cannot query" answer |
| `electron/tests/security.test.ts` | 21 | Navigation scheme refusal, IPC payload validation, credential refusal, log redaction, SQL injection |
| `electron/tests/auth.test.ts` | 20 | OAuth URL shape, state mismatch, replay refusal, wrong-audience refusal, hashed subject |
| `electron/tests/vpn-providers.test.ts` | 19 | Provider catalogue shape and validation |
| `electron/tests/totp.test.ts` | 19 | RFC 6238 test vectors, Base32 decoding, `otpauth://` parsing, the encrypted store, and the promise that a saved secret is never returned |
| `electron/tests/exposure.test.ts` | 19 | Scope classification, service naming, listener judgement, and the PowerShell / `lsof` / `ss` / `netstat` parsers |
| `electron/tests/analysis.test.ts` | 18 | All four original modules, no-fabricated-sources, idempotency, consent gating, failure states |
| `electron/tests/risk.test.ts` | 18 | Risk classifier bands, non-signal handling, confidence, determinism |
| `electron/tests/vpn-windows.test.ts` | 21 | Windows VPN command handling and entry reconciliation |
| `electron/tests/hosts-filter.test.ts` | 11 | Hosts-file markers, backup, revert, idempotence |
| `electron/tests/media-inspect.test.ts` | 11 | Magic-byte type detection, EXIF/TIFF and PNG chunk parsing, disguised executables, extension mismatch, trailing data, always-present limitations |
| `electron/tests/auth-guard.test.ts` | 10 | Access gate: policy for every channel, handlers denying signed-out frames, fail-closed on decryption failure, sender check first |
| `electron/tests/source-protection.test.ts` | 11 | The build ships no source: production sourcemap/minify settings, `*.map` exclusion, fuse hook, DevTools off in packaged builds |
| `electron/tests/license.test.ts` | 8 | **Access can never be restricted.** `active` always true, repeated calls identical, licensing env vars have no effect |
| `electron/tests/e2e.test.ts` | 6 | Restart persistence, offline operation, unconfigured-provider honesty, cascade deletion |
| `electron/tests/auth-integration.test.ts` | 6 | Signing in changes nothing about what is computed or stored (engine level, below the gate) |
| **Total** | **546** | 24 files, 0 failures |

---

## 2. Architecture

- [x] **Implemented** Electron main process with a single window, lifecycle, single-instance lock
- [x] **Implemented** Preload bridge via `contextBridge`, named methods only
- [x] **Implemented** `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`
- [x] **Implemented** Navigation and `setWindowOpenHandler` policy
- [x] **Tested** External-link scheme refusal (`javascript:`, `file:`, `data:`, custom)
- [x] **Implemented** IPC sender-frame validation and per-handler zod re-validation
- [x] **Tested** Payload validation rejects unknown modules, oversized input, non-uuid ids, injected filters

---

## 3. Database

- [x] **Implemented** SQLite via Node's built-in `node:sqlite` - no native module, no compiler required
- [x] **Implemented** Ordered, transactional, idempotent migrations
- [x] **Implemented** Tables: `analyses`, `reports`, `settings`, `privacy_checklist`, `moderation_cases`, `moderation_notes`, `audit_events`, `provider_health`
- [x] **Implemented** Foreign keys with explicit `ON DELETE` behaviour; cascade on analysis deletion
- [x] **Implemented** CHECK constraints mirroring the TypeScript enums
- [x] **Implemented** Indexes on module/created, risk, status, expiry and idempotency
- [x] **Tested** 23 database tests including constraint rejection and cascade
- [x] **Implemented** Retention sweep on startup; temporary-file cleanup on startup
- [x] **Implemented** Backup and restore tooling: `data:backup-create` writes one inspectable JSON file of analyses, reports, cases, notes, preferences, checklist and the activity log through the OS save dialog; `data:backup-restore` merges it back through the OS open dialog. Content rows are never overwritten or deleted, preference rows are replaced by the backup's values, and a malformed or newer file changes nothing (one transaction, rolled back). Credentials, vault, authenticator secrets and the password manager are excluded, and the file says so. `AppStatus.lastBackupAt` now reports the real time instead of a hardcoded `null`. 12 tests in `backup.test.ts`.

---

## 4. Authentication and identity

**A session is REQUIRED, and it gates access.** Every data-bearing screen
resolves to the Account lock screen until a session exists, and the main process
refuses IPC without one. A session comes from Google sign-in or from the
offline passphrase unlock; the same gate accepts both.

- [x] **Implemented** Sign-in runs in the main process, through the system
      browser and a `nalorelauth://` deep link. The renderer never holds a token
- [x] **Implemented** Access gate in `register()` (the single choke point all
      ~80 channels pass through). Channels outside `PRE_AUTH_CHANNELS` return
      `auth_required`
- [x] **Implemented** Default deny. An unclassified channel is protected, so
      adding one later cannot expose it by omission
- [x] **Implemented** Bootstrap allowlist, deliberately narrow: the sign-in flow
      itself, the Firebase config it needs, enough to render the shell and
      explain why it is locked, and opening Google's consent page
- [x] **Implemented** Renderer route gate. Signed out, unknown paths redirect to
      Account instead of erroring, and no route renders before sign-in state is
      known (so a protected screen is never flashed and then withdrawn)
- [x] **Implemented** Session renewal. The stored session expires with Google's
      token (~1 hour) while the SDK keeps a refreshable user, so the app renews
      on boot and every minute while open rather than locking hourly
- [x] **Tested** `auth-guard.test.ts` (10 tests) drives the handlers actually
      registered: denied without a session, allowed with one, re-locked on
      sign-out, fails closed when the session cannot be decrypted, and untrusted
      frames rejected before the session check is ever reached
- [ ] **Not started** No cloud sync. Analyses, reports and incident records
      still never leave the machine — sign-in controls *access*, it does not
      *sync*. That separation is unchanged from the previous design.

Two open items on this section, both needing a decision rather than a fix:

1. **`DEFAULT_FIREBASE_CONFIG` does not match the Firebase console.** The
   `apiKey` and `appId` compiled into `electron/src/main/config/nalorel-firebase.ts`
   differ from the values shown in the console screenshot provided on 25
   October 2026; the other five fields match. Those two are exactly the
   web-app-level fields, which is consistent with a web app having been
   recreated. Unconfirmed, sign-in fails at runtime with `auth/invalid-api-key`
   and nothing detects it at startup.
2. **Offline operation is no longer absolute.** The app previously claimed to
   work fully offline; requiring sign-in means a session that has expired while
   offline leaves the user at the lock screen until they reconnect.

---

## 5. Module A - DETECT

- [x] **Implemented** URL input with local structural analysis
- [x] **Implemented** Lookalike-domain, brand-impersonation, embedded-credential, plain-HTTP, shortener and port checks
- [x] **Implemented** Scam-message analysis: credential requests, payment demands, urgency, impersonation, lures, secrecy, attachments, repeated contact
- [x] **Tested** Brand lookalike detected; `scam.credential_request`, `scam.payment`, `scam.urgency` all fire
- [x] **Tested** Verb-first phrasing ("Confirm your password") is caught - a genuine gap found and fixed during this work
- [x] **Implemented** Secure URL fetcher: SSRF guard, redirect re-validation, size and time caps
- [x] **Implemented** Fetching is off by default and requires explicit opt-in in Settings
- [x] **Implemented** Threat-intelligence adapter (Google Safe Browsing shape), inactive without a key
- [ ] **Not started** Screenshot/OCR submission. Text paste works; image analysis is not implemented and the UI does not offer it
- [ ] **Not started** Media authenticity analysis. Listed as unavailable by design, not stubbed

---

## 6. Module B - VERIFY

- [x] **Implemented** Claim text input with claim extraction and checkability classification
- [x] **Implemented** Search provider adapter with two dialects: `brave` (default) and `tavily`, selected by `DG_SEARCH_PROVIDER`, each with its own request shape and response mapping
- [x] **Implemented** AI-assisted comparison when configured and consented
- [x] **Implemented** Categories: supported, contradicted, mixed, insufficient evidence, opinion
- [x] **Tested** **Never fabricates a citation.** With no search provider, `sources` is `[]` and the report states evidence was unavailable
- [x] **Tested** Both dialects map their native response into the same `SearchResult`, drop entries with no URL, and throw on HTTP failure rather than reporting an empty result
- [x] **Tested** Reports `inconclusive` rather than `low` when no signal is assessable
- [x] **Implemented** Opt-in article URL ingestion. The guarded fetcher extracts readable article text locally, then Verify searches for evidence; a blocked or empty page returns `insufficient_evidence` without searching or fabricating a citation

---

## 7. Module C - PROTECT

- [x] **Implemented** Privacy-policy text analysis: collection, sharing, retention, advertising, rights, gaps
- [x] **Implemented** Refuses policies that are too short to be one, rather than summarising three sentences confidently
- [x] **Tested** Real findings produced; the "not legal advice" caveat is always present
- [x] **Implemented** Ten-item security checklist, persisted locally, works offline
- [x] **Implemented** Text-file loading with extension and size allowlist
- [x] **Implemented** Website inspection (headers, cookies, HTTPS) behind the protected fetcher
- [x] **Implemented** Local privacy controls: retention, clear history, data export, log export
- [ ] **Not started** Breach/exposure checking. Adapter boundary reserved; listed as unavailable
- [ ] **Not started** Automatic deletion of remote copies. No cloud sync exists, so nothing propagates

---

## 8. Module D - MODERATE

- [x] **Implemented** Text analysis across harassment, insult, threat, hate, sexual harassment, spam, manipulation, repeated contact
- [x] **Implemented** Output always carries `requiresHumanReview`
- [x] **Implemented** Local incident workflow: pending → claimed → escalated → resolved / dismissed → reopened
- [x] **Implemented** Illegal transitions are refused
- [x] **Tested** Case lifecycle, including a caught schema bug where `reopened` was missing from the CHECK constraint
- [x] **Implemented** A case is only created when the user asks; flagging alone records nothing about anyone
- [x] **Implemented** Audit events record actions without storing message content
- [x] **Implemented** Case detail with notes: the Moderate screen now exposes escalation, free-text notes and the full note history that the repository already supported but no interface reached. The `note` action records history without changing status - it previously fell through the reopen branch, so a note on a pending case threw and a note on a resolved case silently reopened it
- [ ] **Not started** Organization-shared queues. Requires a server; out of scope for a local application
- [ ] **Not started** Appeals workflow beyond simple reopen

---

## 8a. Additional tools - EMAIL, SCAN, PROTECTION, VPN

These grew out of the original four modules and are separate screens. They share
the same database, the same honesty rules and the same "no fabricated result"
contract as everything else.

### Email

- [x] **Implemented** `.eml` file parsing and scam analysis
- [x] **Implemented** Header authentication first, prose second: SPF, DKIM, DMARC and the `Received` chain are
      stamped by infrastructure the sender does not control, so they outweigh any amount of alarming wording
- [x] **Implemented** Text-level scam signals layered on top of header evidence
- [x] **Tested** 51 tests, including the no-fabrication rules
- [x] **Boundary stated in the UI** It reads a file you already have. It does not connect to a mailbox,
      does not download anything, and does not open attachments
- [x] **Implemented** Attachment inspection, bounded: attachment bytes are decoded (base64, quoted-printable, raw; 8 MB cap) and identified by magic bytes, with the real decoded size and SHA-256. A program wearing a document's name is flagged as a deception signal from bytes the sender cannot rename. Nothing is unpacked, opened or executed, archive contents stay opaque, and an oversized attachment is reported as "not inspected" rather than guessed at
- [ ] **Not started** Sandbox detonation of attachments. Deliberate: executing a hostile sample needs an isolated VM this application does not have, and pretending otherwise would be worse than saying so

### Scan

- [x] **Implemented** Antivirus **delegation, not reinvention**: it asks the antivirus already installed
      (Windows: Microsoft Defender) rather than shipping a homegrown signature engine
- [x] **Tested** 22 tests covering delegation and every refusal path
- [x] **Implemented** The macOS answer is an honest "cannot query" - XProtect has no supported
      command line, and the UI says so rather than guessing
- [ ] **Not started** A built-in scanning engine. Deliberate: a missed detection would ship with
      the user's trust attached

### Protection

- [x] **Implemented** Filter-list engine over a seeded list plus user-imported lists (EasyList subset)
- [x] **Implemented** Filter rules that use features this engine does not implement are dropped and
      counted, never silently applied as if understood
- [x] **Implemented** Page scanning reports requests that would be blocked
- [x] **Implemented** System hosts-file blocking, with backup and revert
- [x] **Implemented** Self-test of the filter path
- [x] **Tested** 37 protection tests plus 11 hosts-filter tests
- [x] **Stated limitation** It prevents connections; it does not hide the gap where an ad used
      to be, because reflowing a page needs a live DOM engine this does not have
- [x] **Boundary** The renderer never holds a filter set, never parses HTML and never touches the
      hosts file - it can only ask the main process for an operation the main process validates

### VPN

- [x] **Implemented** Profile storage for WireGuard, OpenVPN and Outline, validated on import
- [x] **Implemented** Private keys and access keys encrypted in the OS keystore; never written to
      SQLite and never to the log
- [x] **Implemented** Windows tunnel status via the built-in VPN commands, with an explicit
      "this copy of Windows does not expose them" answer on older editions
- [x] **Implemented** WireGuard server configuration generation and client management
- [x] **Tested** 118 tests across `vpn`, `vpn-server`, `vpn-windows` and `vpn-providers`
- [x] **Stated limitation** It cannot create a tunnel, so it never claims to have. It reports
      two separate, checkable facts instead of the word "connected"
- [ ] **Not started** Auto-connect on untrusted networks. Requires tunnel creation, which is
      outside the boundary above

---

## 8b. Local checks - ACTIVITY, PASSWORDS, MEDIA, AUTHENTICATOR, EXPOSURE

Five screens added on 27 October 2026. The common thread is that each answers a
question about something the user already has - their own history, a password, a
file, their stored sign-in keys, this machine - rather than analysing something
that arrived from outside. All five run locally, contact nothing, and sit behind
the sign-in gate like every other data-bearing screen.

### Activity

- [x] **Implemented** A read of `audit_events`, the audit table the application has
      written since it was first built and never surfaced. Nothing is collected to
      fill it: a log you have to switch on is off when you need it
- [x] **Implemented** Grouping derived from the event key in the renderer, so a new
      event type added later appears under "Other" rather than vanishing behind a
      `switch` nobody updated
- [x] **Boundary stated in the UI** It records outcomes, not content — never what was
      analysed, never a stored value — because that table lives in an unencrypted
      SQLite file users open when they ask for help
- [ ] **Not started** Export of the log. Deliberate for now: exporting widens what is
      already the loosest copy of the record

### Password check

- [x] **Implemented** A local strength auditor: segmentation against common passwords
      and ordinary words, keyboard walks, sequences, repeats, years, capitalisation
      pricing, leet decoding, and two crack-time estimates rather than one
- [x] **Implemented** **No IPC channel exists.** `auditPassword` is a pure function in
      `shared/`, called by the renderer, so the password is never serialised, never
      reaches the main process, never touches a log and never leaves the machine
- [x] **Tested** 30 tests, including ten hostile inputs that must not throw
- [x] **Stated trade-off** The scoring rules ship in the renderer bundle and can be read
      out of it. They are a published heuristic rather than a secret; the password is
      the secret, which is why it stays in the renderer. The page says this too
- [x] **Stated limitation** It estimates guessability from shape. It cannot see reuse,
      breach history, or someone watching the user type — which is how accounts are
      actually taken
- [x] **Implemented** A vault review channel (`password:audit`): saved entries are
      decrypted and scored inside the main process, and only titles, scores and reuse
      relationships come back. A password never crosses the IPC boundary. The
      Passwords page lists weak (score ≤ 2) and reused entries by title

### Media inspection

- [x] **Implemented** Magic-byte type detection across ~25 formats, hand-written TIFF/EXIF
      (including the GPS sub-IFD), PNG chunk parsing (`tEXt`/`zTXt`/`iTXt`/`eXIf`/`tIME`),
      extension-versus-bytes mismatch, double extensions, SVG script, data past the end
      of the format, and a second container riding along inside the file
- [x] **Implemented** File selection through `dialog.showOpenDialog` in the main process;
      the renderer cannot name a path, so this cannot be pointed at anything the user
      did not choose
- [x] **Implemented** 32 MB ceiling checked from `stat` before a single byte is read
- [x] **Tested** 11 tests over byte-built fixtures — a program wearing a `.jpg` name, a
      PNG with a second file behind its `IEND`, an image whose name and bytes disagree
- [x] **Stated limitation, first line of every report** Nothing here speaks to whether the
      picture is real. No pixels are examined, metadata is edited by ordinary tools, and
      C2PA content credentials are not verified. The old `no_media_forensics_provider`
      dead end is gone, and the honest boundary moved rather than disappeared
- [ ] **Not started** Pixel-level forensics (splice, deepfake, re-encode detection).
      Needs a model or a provider; outside the zero-cost boundary

### Authenticator (RFC 6238)

- [x] **Implemented** Six-digit TOTP generation with HMAC-SHA1 and dynamic truncation,
      `otpauth://` enrollment parsing, and a live countdown that ticks in the renderer
      rather than spending an IPC round trip per second
- [x] **Implemented** Secrets encrypted with the OS credential store in their own
      `authenticator.bin`, separate from `credentials.bin` — a second factor for the
      accounts that matter most should not share a blast radius with a search key
- [x] **Implemented** **No channel returns a stored secret.** There is no reveal, no copy
      and no export; `totp:list` maps to a type that has no secret field, so the
      guarantee is structural rather than a filter someone can forget
- [x] **Implemented** Refuses to store anything when the OS reports no encryption — no
      plaintext fallback, and the screen says why instead of pretending to work
- [x] **Tested** 22 tests, including the RFC 6238 Appendix B vectors and an assertion
      that the serialised list and code contain no trace of the secret
- [x] **Implemented** Renaming a saved account's label and issuer. The request carries
      no secret and the answer is the same secret-free entry shape as the list; digits
      and period are untouched, so codes keep matching the service
- [x] **Stated limitation** Removing an account here does not switch two-step sign-in off
      at the service, and these are codes rather than backups

### Network exposure

- [x] **Implemented** Enumeration through the platform's own tooling: PowerShell
      `Get-NetTCPConnection`/`Get-NetUDPEndpoint` on Windows (locale-proof, because
      `netstat`'s state column is translated), `lsof` on macOS, `ss` with a `netstat`
      fallback on Linux
- [x] **Implemented** Scope classification (`any` / interface / loopback), well-known and
      sensitive service naming, and a three-state judgement per row
- [x] **Implemented** `available: false` with a reason is a first-class result. When the
      tool cannot be run or cannot be parsed the screen says the check did not happen;
      an empty table is never presented as an answer
- [x] **Tested** 19 tests over captured output from all three platforms, including the
      `ss`-versus-`netstat` column disambiguation that fails silently when wrong
- [x] **Stated limitation** A listening socket is not an open door — a firewall or a
      password may sit in front of it — and no packet is ever sent anywhere

---

## 9. Packaging

- [x] **Implemented** electron-builder configuration for Windows NSIS, macOS DMG (arm64 + x64), Linux AppImage
- [x] **Implemented** User data excluded from uninstall (`deleteAppDataOnUninstall: false`)
- [x] **Implemented** `nalorelauth://` protocol registered with the installer so the OAuth return trip reaches the application
- [x] **Verified** Windows x64 NSIS installer builds, version resource correctly
      stamped (ProductName "Digital Guardian", FileVersion 0.1.0, CompanyName "Digital Guardian")
- [x] **Verified** Installed cleanly to a fresh directory, launched, applied
      migrations, seeded the checklist, and created its data at
      `%APPDATA%\Nalorel` (not the internal package name)
- [x] **Implemented** Application icon, generated as reviewable code by
      `scripts/make-icons.mjs`. Two variants ship-ready: `shield` and `wordmark`.
      Supplying a valid multi-resolution `.ico` also fixed a packaging crash in
      electron-builder's icon converter.
- [ ] **Not started** Code signing and macOS notarisation.
      **This is now a confirmed blocker, not a theoretical one.** Windows Smart
      App Control refuses to launch the unsigned build ("An Application Control
      policy has blocked this file", Code Integrity event 3118). The signed
      Electron runtime launches from the same machine, so the application itself
      is sound — but the packaged Windows build is unusable for end users until
      a certificate is obtained.
      A free path exists and has not been attempted: **SignPath Foundation**
      issues code-signing certificates for open-source projects, holding the
      private key themselves so CI/cloud builds can use it (no USB token). It
      requires an OSI-approved licence, a public repository, and a
      code-signing policy page on the project home page. The first two do not
      exist yet — the repository contains no commits — so this is gated on the
      decision to publish the source, not on money.
- [ ] **Not started** Automatic updates. Deliberately absent; update does nothing rather than executing downloaded code

**macOS and Linux artifacts have NOT been built.** Cross-compiling to those
platforms from Windows is not supported by electron-builder for DMG/AppImage.
Configurations are provided and are expected to work, but they are unverified.

---

## 10. Interface

- [x] **Implemented** Sidebar navigation across every screen, grouped into seven labelled
      sections (Overview, Analyse, Library, Tools, Checks, Premium, Application). The grouping is
      presentational only — the same `<nav>` of `<NavLink>`s, so the accessibility
      outline is unchanged
- [x] **Implemented** Dashboard with statistics derived from stored records only
- [x] **Implemented** History with module/risk filters, search and pagination
- [x] **Implemented** Reports with open, export to file, and delete
- [x] **Implemented** Settings: theme, retention, consent defaults, fetch toggle, providers, data export, clear history
- [x] **Implemented** Provider connection test performs a real authenticated request
- [x] **Implemented** Account screen: Google sign-in, Firebase config editor, and a lock-screen role when signed out
- [x] **Implemented** Light/dark/system themes, persisted
- [x] **Implemented** Loading, error, empty and success states throughout
- [x] **Implemented** Keyboard navigation, skip link, focus rings, ARIA roles, `prefers-reduced-motion`
- [x] **Fixed** The skip link used a bare `#main` href while the application uses HashRouter, so
      activating it navigated to a "main" route instead of skipping. It now moves focus to the
      main region directly.
- [x] **Fixed** Modal dialogs had no focus trap and did not restore focus. Tab now cycles inside
      the dialog, Escape closes it, and focus returns to the control that opened it.
- [x] **Fixed** Moderate's note, escalation and decision flows called `window.prompt`, which
      Electron does not implement - the actions were dead in the real application while looking
      fine in a browser preview. They now use a labelled in-app dialog with a required field.
- [x] **Fixed** Deleting an analysis, report or vault entry had no confirmation in several
      screens. Every irreversible delete now asks first and names exactly what is removed.
- [x] **Implemented** Risk badges pair colour with a glyph and a written label
- [x] **Implemented** Design-token layer: the palette is declared once per theme as custom
      properties and exposed through the Tailwind config as `bg-surface`, `text-ink-3`,
      `border-line` and so on. This replaced 648 inline hex literals in the surfaces
      that were reworked — a token is an alias of the same hex, not a new palette
- [x] **Fixed** Risk and severity badges had **no dark variants at all** and rendered as
      near-white pills on a near-black page. Confirmed by screenshot, then fixed: each
      level now carries a proper light/dark pair from the same hue
- [x] **Fixed** Tertiary text contrast (see section 12)
- [x] **Fixed** The browser-preview data source returned `as unknown as NalorelApi`,
      one cast that silences *every* shape mismatch in the file. Buried under it,
      a sample carried `riskLevel: "medium"` — a **finding severity** name, not a
      risk level — so that badge silently fell back to the inconclusive chip
      (dashed border, `?` glyph) while still reading "Needs caution". The glyph and
      the label contradicted each other in the one place the project says colour
      must never carry meaning alone. The cast is now removed and `createMockBridge`
      genuinely returns `NalorelApi`; fixing what that surfaced took five real
      corrections (the invalid risk level, its detail and report views, an illegal
      `platform: "browser"`, and a checklist row whose columns had widened to
      `string | boolean | undefined` behind an `as boolean` cast). `AppStatus.platform`
      now admits `"browser"` by contract, because the preview runs in one and
      claiming `win32` would be a guess.
- [x] **Tested** Contrast measured programmatically in both themes on every token and
      every surface it sits on
- [x] **Verified** Inactive navigation rows are transparent and only the active row is
      tinted, confirmed against computed styles (`:hover` matches nothing). A grey
      band appears on one row in captured screenshots; it is absent from the DOM, so
      it is a capture artifact and not a style defect.

### Contrast status

- [x] **Fixed — swept 22 October 2026** The 110 inline `#a8a29e` literals across 16 files
      are gone. They were migrated as a **pair migration**, not per literal: 56
      `text-[#57534e] dark:text-[#a8a29e]` pairs collapsed to `text-ink-3` (an exact
      match in both themes, zero visual change), 33 `text-[#78716c] dark:text-[#a8a29e]`
      pairs to `text-ink-4`, 19 unpaired `text-[#a8a29e]` to `text-ink-4` (2.52:1 →
      5.11:1 light), and 2 non-text `border-l-[#a8a29e]` severity rules to
      `border-l-ink-4`. Sweeping them one at a time would have left two conflicting
      `text-*` utilities on a single element.
- [x] **Fixed — two further defects found by re-measuring, not by eye.** The sweep's own
      verification turned up three more failures that the `#a8a29e` count could not see:
      - `Licence.tsx:93` carried `dark:text-[a8a29e]` — **missing the `#`**, so Tailwind
        never parsed it and the element stayed at light `#57534e` on a dark ground. It
        escaped the sweep precisely because the literal was malformed. Now `text-ink-3`.
      - `AnalysisResult.tsx:190` had a bare `text-[#57534e]` with no dark partner —
        latent, and only reachable on a report excerpt. Now `text-ink-3`.
      - The nav hint span hard-coded `text-ink-4`, which holds 4.60:1 on the chrome but
        only **4.26:1** on the active row's tinted ground, because the row changes
        background and the hint never followed it. It now steps up to `text-ink-3`
        (5.98:1 on the tint) when active, via the `NavLink` render prop.
      - Dark `--brand-fill` was `teal-600`, whose own comment claimed it "still carries
        white text" — it does not: **3.74:1**. The claim was never measured. Dark fill now
        matches light at `teal-700` (white at 5.47:1) and hover `teal-800` (7.58:1).
- [x] **Verified** Contrast measured programmatically across all 15 screens in **both**
      themes — **945 text nodes per theme, 0 failures** at WCAG 2.2 AA (4.5:1 normal,
      3:1 large). Disabled controls are excluded, as WCAG 1.4.3 exempts inactive
      components; the 5 that would otherwise flag are all `disabled` buttons.
- [ ] **Not re-measured** The five screens added on 27 October (section 8b) are not part
      of that count. They use the same tokens and primitives, but "the same tokens" is
      an argument, not a measurement — see section 13, item 3.

---

## 11. Security

- [x] **Implemented** Credential storage through the OS keystore; refuses rather than falling back to plaintext
- [x] **Implemented** Log redaction by field name, including message content fields
- [x] **Implemented** No secrets in the renderer bundle, the database, or exports
- [x] **Tested** 21 security tests
- [x] **Implemented** `SECURITY.md` with a threat model and residual risks

---

## 11a. Google sign-in (Firebase Auth)

Scope chosen deliberately: **authentication only, no cloud sync**. Analyses,
findings, reports and incident records remain local. Linking a Google identity
proves nothing about the user and should not be treated as granting access to
their private message content.

- [x] **Implemented** System-browser OAuth flow with PKCE; the renderer's
      `signInWithPopup` is deliberately NOT used, so the deny-all
      `window.open` policy stays intact
- [x] **Implemented** Deep-link return via the `nalorelauth://` scheme, registered in
      the installer and claimed at runtime for development
- [x] **Implemented** State token compared in constant time and consumed on
      first use, so a replayed callback is refused
- [x] **Implemented** Firebase configuration entered at runtime, encrypted with
      the OS credential store; nothing project-specific is committed
- [x] **Implemented** Session stores a salted hash of the Google `sub`, never the
      raw identifier and never a refresh token
- [x] **Tested** Wrong-`audience` tokens refused; expired tokens refused;
      malformed tokens refused
- [x] **Tested** Sign-in changes no analysis result and uploads nothing
- [ ] **Not verified against a live Firebase project.** The flow is implemented
      and its refusal paths are tested, but it has not been run end to end
      against a real Google project, because no project configuration was
      available. Expect to need one debugging pass on first real use.
- [ ] **Not started** Cloud sync, shared organization workspaces, or billing
      entitlements tied to the account. These are deliberately absent.

## 11b. Licensing

Digital Guardian has a **free tier that is complete** and an optional **paid tier** for
premium tools. There is no trial, no countdown and no limit on free-tier use, and no
payment is collected anywhere.

- [x] **Implemented** Access is never restricted. `licenseStatus().active` is
      always true and no code path can return false
- [x] **Tested** The invariant is pinned: ten consecutive calls return
      identical answers, and setting the old `NALOREL_LICENSE_SERVER_URL` or
      `NALOREL_LICENSE_PUBKEY` changes nothing
- [x] **Implemented** The paid tier is a local gate (`tierAllowsPaidFeatures()`)
      for the premium tools, activated by a coupon code redeemed on the Licence
      page or by the development-only `DG_PAID_TIER` flag. It is a UX gate, not
      server-side entitlement enforcement
- [x] **Implemented** The Licence page states both tiers plainly, lists what the paid
      tier adds, and offers no purchase flow and nothing that could charge anyone
- [x] **Removed** The licence server workspace, Stripe checkout, webhook
      verification, Ed25519 entitlement signing and verification, the trial and
      grace clocks, the per-install secret, the payment IPC channels and their
      50 tests

The paid design and the reasoning behind each piece are recorded in
`docs/LICENSING.md`, so it is not rebuilt badly if billing returns. Note that
Stripe was never called even in test mode, no payment was ever taken, and no
entitlement was ever issued or revoked.

---

## 11c. Optional provider credentials (zero cost)

Every external credential in this application is optional, and all of them can
be obtained for **$0 per month**. The app is designed to run with none: an
unkeyed adapter returns `null`, the module reports `not_configured`, and Verify
returns `sources: []` with `insufficient_evidence`. That path is enforced by
test, so no key is required for a working release.

| Capability | Zero-cost path | Card | Code change |
|---|---|---|---|
| Threat intelligence | Google Safe Browsing v4 — Google documents it as free of charge for non-commercial use | No | None |
| AI review | Local OpenAI-compatible endpoint (Ollama, LM Studio) via `DG_AI_BASE_URL` and any non-empty `DG_AI_API_KEY` | No | None |
| Web search, drop-in | Brave: $5 of free credit per month, roughly 1,000 searches | **Yes** | None |
| Web search, no card | Tavily: 1,000 free credits per month via `DG_SEARCH_PROVIDER=tavily` | No | Implemented here |
| Google sign-in | Firebase Spark — 50,000 monthly active users free | No | None |
| File inspection, port exposure checking | Implemented locally on 27 October 2026 — no adapter, no env var, no account | No | None |
| Pixel-level media forensics (splice / deepfake / re-encode) | Nothing free to buy. Still an enum slot: the UI reports it unavailable rather than guessing | — | — |
| Windows code signing | SignPath Foundation, subject to an open-source prerequisite | No | None — see section 9 |

Setup steps for the free options are documented inline in `.env.example`.

Five defects were fixed with this work. The first four silently defeated a
free setup while looking identical to "not configured"; the fifth failed the
other way round, looking identical to "configured" while nothing read it:

- `electron --env-file-if-exists=../.env` is **silently ignored in app mode**.
  The switch reaches Electron's launcher rather than Node's initialisation, and
  it does work under `ELECTRON_RUN_AS_NODE` — so a quick check passes in the
  mode that is not being shipped. Proven 25 October 2026: with
  `DG_RENDERER_URL=http://localhost:5174` in `.env` and a dev server on 5174,
  the window still loaded the default 5173. `.env` is now read in code by
  `electron/src/main/loadEnv.ts`, which must remain the first import in
  `index.ts`.

- `config.ts` required `DG_THREAT_INTEL_BASE_URL` alongside the key, so a lone
  key fell through to the credential store and was discarded — and the
  secure-store path defaulted to a URLhaus base URL that cannot answer the
  `/threatMatches:find` protocol, so a key saved from Settings never worked
  either. Both now default to Safe Browsing, and a key on its own is enough.
- A blank environment variable is now treated as unset. The template shows
  these lines commented out with no value, so uncommenting one without filling
  it in produced an empty base URL that discarded an otherwise valid key.
- `Settings.tsx` told users to set `NALOREL_AI_API_KEY`,
  `NALOREL_SEARCH_API_KEY` and `NALOREL_THREAT_INTEL_API_KEY`. Nothing reads
  those; the real prefix is `DG_`. The credential-store error message already
  had it right, so only the Settings copy was wrong.
- `.env.example` documented `DG_RENDERER_URL` while the code read
  `NALOREL_RENDERER_URL` in two places, one of which is the dev-origin
  allowlist. The code now reads `DG_RENDERER_URL`, matching the convention
  stated at the top of the template.

---

## 11d. Source protection and inspection resistance

**Goal:** a user should not be able to open the application and read its source.

**Honest scope first.** An Electron application ships JavaScript that a runtime
has to read in order to execute, so "no one can ever inspect this" is not
achievable and any claim to that effect would be false. What *is* achievable,
and what is implemented here, is: the source is never shipped, the shipped code
is not human-readable, and the binary cannot be turned into a tool for reading
itself. Determined reverse engineering of a running local application remains
possible — see section 12.

**What was wrong on 25 October 2026:**

- `minify: false` on main and preload: both bundles shipped as readable code
  with every documentation comment intact (main 428,841 bytes, 327+ lines of
  prose).
- `sourcemap: true` on all three bundles. Source maps embed `sourcesContent` by
  default, which is a verbatim copy of the original TypeScript — the main map
  was 958 KB and held **661,877 characters of original source**, file headers
  included. Four map files totalling ~3.3 MB sat in every `dist/`.
- No DevTools restriction: F12 in a packaged build opened an inspector over the
  renderer, the preload bridge and every IPC channel.
- Electron fuses at defaults: `RunAsNode`, `NODE_OPTIONS` and `--inspect` all
  enabled, so the shipped binary could be used as a generic Node interpreter to
  load `app.asar`, or launched with a debugger attached to the main process.

**What changed:**

- [x] **Implemented** Production builds are minified and emit **no source map**
      (`vite.main.config.ts`, `vite.preload.config.ts`, `client/vite.config.ts`,
      all mode-aware). Main is 428,841 → 264,699 bytes and preload 119,773 →
      61,732 bytes; every top-level identifier is mangled and no comment
      survives. Production `dist/` now contains **0 `.map` files**.
- [x] **Implemented** `npm run dev` builds with `--mode development`, so
      development keeps source maps and unminified output. Verified both
      directions: dev produces 2 maps, production 0.
- [x] **Implemented** DevTools disabled in packaged builds
      (`devTools: !app.isPackaged`), retained in development.
- [x] **Implemented** Electron fuses flipped in the packaged binary by
      `electron/scripts/afterPack.cjs` via `afterPack` in `electron-builder.yml`
      — runs only against the shipped binary, so `npm run dev` is unaffected.
- [x] **Tested** `source-protection.test.ts` (11 tests) fails the build if
      production sourcemaps return, the `*.map` exclusion is removed, a fuse
      reverts to default, `strictlyRequireAllFuses` is dropped, or DevTools is
      re-enabled. This failure mode is silent otherwise — it compiles and every
      other test passes.

**Verified against the packaged artifact** (`npm run package`, not inferred
from config):

| Check | Result |
|---|---|
| Fuse wire in `release/win-unpacked/Digital Guardian.exe` | 6 fuses changed from default; 2 intentionally left at default |
| `--inspect=9230` on the packaged binary | **No debugger port opened** |
| `ELECTRON_RUN_AS_NODE=1 … -e "…"` | **Not executed**; binary launched as an app, stdout empty |
| F12 and Ctrl+Shift+I in the packaged build | **No DevTools target opened**; renderer still renders |
| Contents of `app.asar` | 7 files: bundles, `index.html`, `package.json`. **No `.map`, no source** |
| Packaged app launch | Starts normally, loads `app.asar/dist/renderer`, reaches the lock screen |

**Rename note (17 November 2026).** The product was renamed from *Nalorel* to
*Digital Guardian* after the verification above. Display strings, `productName`,
`copyright` and the executable name changed; `appId`, the `nalorelauth://`
scheme, the Firebase project ids and `%APPDATA%\Nalorel` were deliberately left
alone, and `app.setPath("userData", …)` now pins the data directory explicitly
so the rename cannot strand an existing profile. The checks in this table were
run against the old artifact name, so they should be re-confirmed on the next
`npm run package` — the fuses and the DevTools behaviour are unaffected by a
name change, but "verified against the packaged artifact" should mean the
artifact that ships.

---

## 12. Residual risks

1. **Sign-in has not completed a real Google round trip.** The compiled-in
   `apiKey` was probed against Identity Toolkit on 25 October 2026 and
   Firebase accepted it, so the key is real; but a probe does not prove it
   belongs to project `nalorel`, and no full OAuth flow has been driven end to
   end. Two `DEFAULT_FIREBASE_CONFIG` fields (`apiKey`, `appId`) also differ
   from the console screenshot — see section 4. The OAuth web client ID must be
   allowlisted in the Firebase console.
2. **Text contrast below WCAG 2.2 AA — last measured 22 October 2026.** The 110
   `#a8a29e` literals (2.52:1) and the three further defects found while
   re-measuring are fixed. The 15 screens that existed then measure 0 failures
   in both themes. The five screens added on 27 October (section 8b) reuse the
   same token layer and the same primitives and have **not** been through the
   measurement, so the AA claim covers 15 screens, not 20. Retained here as a
   record: this was a real, measurable failure against the project's own
   accessibility target, found by measurement rather than by inspection, and
   the measurement is the only reason it was known at all. It is not
   re-tested automatically — see section 13.
3. **Build-toolchain advisories.** 33 `npm audit` findings, all in
   electron-builder / vitest / vite / their dependencies. None ship in the app.
   `electron` has an open macOS advisory.
4. **`node:sqlite` is flagged experimental** by Node and Electron. It is stable in
   Node 24 and used in production Electron apps, but the warning is emitted.
5. **macOS and Linux builds are unverified.** No build machine for either.
6. **`npm run dev` and `npm run package:win` have not been run as single
   commands since 14 October 2026.** `npm run package` (the unpacked directory
   build) WAS re-run on 25 October — that is the artifact section 11d verified.
   For `npm run dev`, its parts were exercised directly on 25 October (Vite
   served the renderer, Electron launched in app mode, the window loaded the
   configured port and the sign-in gate was driven over the DevTools protocol)
   but the combined command itself was not invoked once, and the NSIS installer
   has not been rebuilt since 14 October. The typecheck, test suite and build
   were re-run on 27 October (546 tests across 24 files) and pass. `npm run dev`
   also cannot bind its configured port: 5173 is held by an unrelated project on
   this machine (`ShipCheck`, PID 18292) — an environment conflict, not a
   Digital Guardian defect.
7. **No image *content* analysis.** This risk narrowed on 27 October 2026: the
   new File inspection screen (section 8b) reads what a file *is* and what it
   *carries* — magic bytes versus extension, EXIF and GPS, PNG chunks, data
   past the end of the format — entirely locally and with 11 tests. What it
   deliberately does not do is look at the pixels: no splice detection, no
   deepfake or re-encode detection, no C2PA content-credential verification, no
   similarity search against known images. Detect and Verify therefore still
   have no answer for "is this picture itself genuine", and the screen says so
   in the first line of every report rather than letting a clean metadata table
   imply otherwise. Closing it needs a model or a provider — outside the
   zero-cost boundary (section 11c).
8. **Source protection is deterrent-grade, not absolute.** Section 11d removed
   every copy of the original source from the shipped artifact and hardened the
   binary, but the honest limits are: `app.asar` is a readable container that
   `npx asar extract` opens, the minified bundles inside can be de-obfuscated
   with standard tooling, and a person with local admin access can attach a
   debugger to a running process regardless of fuses. This is the normal,
   expected posture for an Electron application — it stops casual inspection
   and raises the cost of deliberate analysis; it does not make reverse
   engineering impossible. Anything stronger would require native code (Rust/C++)
   rather than JavaScript, which is a different build system and a different
   project. Bytecode compilation (`bytenode`) was considered and deliberately
   not adopted: it ties the artifact to Electron's exact V8 version, so an
   Electron upgrade without a matching recompile produces an application that
   fails to start — a real availability risk traded against a modest gain in
   deterrence.

---

## 13. Highest-priority remaining work

1. **Obtain a Windows code-signing certificate.** Without it Smart App Control
   blocks the build outright, so there is no usable Windows release. Try
   SignPath Foundation first (free, but requires an OSI-approved licence and a
   public repository — see section 9); a paid certificate is only needed if the
   source will not be published.
2. ~~**Migrate the remaining 110 `#a8a29e` literals to the token layer.**~~
   **Done, 22 October 2026.** Swept as a pair migration as described in
   section 10; a further three defects (a malformed `dark:text-[a8a29e]` with
   no `#`, a bare `text-[#57534e]` on a report excerpt, and an unmeasured
   `--brand-fill` claim) were found by re-measuring and fixed with it.
3. **Make the contrast check repeatable.** It is currently a one-off script run
   against the dev server, which is why the 110 literals survived for as long as
   they did: nothing was re-testing them. The same measurement — every text node,
   effective background composited up the ancestor chain, WCAG relative luminance,
   large-text exemption, disabled controls excluded — belongs in CI as a visual
   regression gate on both themes, so this cannot quietly regress. When it is
   re-run manually, the five screens added on 27 October (Activity, Passwords,
   Media, Authenticator, Exposure) must be included: they reuse the token layer
   but have never been measured, so section 12's AA claim currently covers the
   15 screens measured on 22 October, not all 20.
4. Run one real Google sign-in round trip. Everything is in place except the
   Firebase console allowlist for the OAuth web client ID.
5. Re-run `npm run dev` and `npm run package:win`, both of which predate the
   interface rework.
6. Produce and validate a signed macOS build and a Linux AppImage.
7. Screenshot submission for Detect (file-signature validation, and OCR only if
   a suitable implementation is available).
8. Resolve or formally accept the dependency advisories.
9. An independent security review before any public release. Passing this suite
   is not evidence the application is free of vulnerabilities.
