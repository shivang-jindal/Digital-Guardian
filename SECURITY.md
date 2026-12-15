# Digital Guardian - Security

A threat model for a desktop application that reads untrusted web content, asks
a language model about it, and is trusted by people who are worried about being
tricked.

## Trust boundaries

| Boundary | What crosses it | Control |
|---|---|---|
| Internet -> main process | Fetched pages, provider responses | `secureFetch` SSRF guard; response treated as data; size and time caps; `shell.openExternal` scheme allowlist |
| Main -> preload -> renderer | Everything the UI may do | `contextIsolation: true`, `sandbox: true`, `nodeIntegration: false` |
| Renderer -> main process | Every privileged operation | Fixed `contextBridge` surface; sender-frame check; zod re-validation of every payload |
| Renderer -> disk | File selection | OS open dialog only; extension and size allowlist; the renderer cannot name an arbitrary path |
| Google -> main process | OAuth ID token | PKCE; state token compared in constant time and consumed once; renderer-supplied tokens additionally verified against Google's JWKS in the main process |
| Renderer -> local files | File path | Only paths granted by an OS file dialog are accepted by read/shred/quarantine handlers; single-use, short-lived |
| Main process -> OS keystore | Provider API keys (incl. VirusTotal), session, licence, vault | `safeStorage`; separate encrypted files; never in SQLite, never in the bundle |
| Process -> database | User content | Parameterised SQL only; CHECK constraints mirror the TypeScript enums |
| File reputation -> VirusTotal | SHA-256 hash only | The file body is never uploaded; key stored encrypted; report-only |
| Security audits -> disk | Startup entries, browser preferences, extension manifests | Read-only; bounded files; argument arrays; no auto-remediation |

## What is enforced in code

### The renderer is treated as hostile

It may be displaying text a stranger wrote. If anything in that text executes,
every credential the main process holds is compromised.

- `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`
- `webviewTag: false`; `will-attach-webview` is refused outright
- The application menu is removed, so no devtools or reload shortcuts are
  reachable by a keyboard shortcut
- Navigation away from the app is refused. Links in retrieved evidence open in
  the OS browser, never in a privileged window
- `setWindowOpenHandler` denies every new window

### IPC is a narrow, validated surface

The preload exposes named methods only. There is no `ipcRenderer` on the window
and no generic `invoke(channel, ...)` escape hatch, so the renderer cannot name
a channel that was not deliberately published.

TypeScript types do not survive a process boundary, so **every payload is
re-parsed with zod in the main process**. A channel added without a matching
schema fails closed. `ipc.ts` also rejects messages whose sender frame is not
one of the application's own windows.

### External URLs

`z.string().url()` is not a scheme check - `new URL("javascript:alert(1)")`
parses successfully. The IPC schema therefore enforces `http:`/`https:`
explicitly, and `openApprovedExternal` checks again before calling
`shell.openExternal`. Both layers are tested; either alone would be a weaker
control than the pair.

### SSRF

The protected fetcher is the one place a user-supplied address causes this
machine to make a request. It:

- permits only `http` and `https`
- refuses loopback, private, link-local, CGNAT, multicast and reserved ranges,
  in both IPv4 and IPv6, including IPv4-mapped (`::ffff:127.0.0.1`) and NAT64
  wrapped forms
- rejects leading-zero octets, a known filter bypass
- validates DNS results before connecting and re-validates after every redirect
- follows redirects manually, with a hard cap
- enforces connection timeouts and response-size limits
- blocks cloud metadata endpoints and internal service ports
- forwards no cookies or authorization headers
- refuses DNS results that point anywhere private, which is the rebinding case
- is **off by default** and additionally requires the user to turn it on in
  Settings

`ipGuard` and `url` analysis are covered by 46 tests in `tests/url.test.ts`.

### Credentials

Keys are encrypted with the OS credential store through `safeStorage` and kept
in a separate file from the database. The `settings` table has no credential
column and `updateSettings` discards unknown keys, so a renderer cannot invent
one. Where `safeStorage` is unavailable the application refuses to store a key
and directs the user to environment variables - it does not fall back to
plaintext.

No key is ever written to a log: the logger redacts by field name, including
`input`, `content`, `body` and `text`, so a call site that logs a payload by
mistake still cannot leak a private message.

### Database

Every statement is parameterised. There is no ORM and no query builder, so
injection is structurally impossible and the ownership-relevant WHERE clauses
stay auditable. Module, status and risk values are constrained by CHECK
constraints that mirror the TypeScript enums, so a buggy or hostile writer
cannot store an out-of-vocabulary value.

### Licensing and the paid tier

Digital Guardian has a free tier and an optional paid tier. The free tier keeps
every original feature fully functional with no countdown, no lockout and no
time limit. The paid tier adds premium tools (leaked password check, photo
scrubbing, password generation, QR checking, encrypted vault) and automation.

**No payment is wired up.** The paid tier is currently activated by a coupon
*simulation*: a code is redeemed, stored encrypted in the OS keystore, and
unlocks the paid features. This is a UX/demo gate, not real entitlement
enforcement - anyone who obtains a valid code can activate it, and the
`DG_PAID_TIER=true` dev flag also enables it. Do not treat it as a security
boundary. If real billing is added, entitlement must be verified server-side
with signed tokens, as the earlier design did (see `docs/LICENSING.md`).

The invariant that still holds, asserted by test: **the free tier cannot be
locked out.** `licenseStatus().active` is always true, there is no code path
that returns false, and no clock, disk read or network call can change it. The
paid gate only *adds* features; it never removes or restricts a free one. Paid
feature handlers re-check `tierAllowsPaidFeatures()` in the main process, so the
renderer cannot reach them by calling IPC directly.

See `docs/LICENSING.md`.

### Google sign-in

Optional and additive: signing in uploads nothing and never gates a *free*
feature. It is, however, required to open the application - every data-bearing
IPC channel checks for a session first (`auth-guard.test.ts`). The analysis
itself is unaffected by who is signed in (`auth-integration.test.ts`): the same
input produces the same result signed in or out. What sign-in adds is access to
the local data screens, not new analysis capability.

The flow deliberately avoids `signInWithPopup`. That would require relaxing the
deny-all `window.open` policy, which is a real protection; trading it for a
convenience is exactly what this product should not do. Instead the system
browser is used and the result returns through a `nalorelauth://` deep link that only
this application claims.

What is and is not stored:

- Stored: display name, email, photo URL, Google's `email_verified`, an expiry,
  and a **salted hash** of the Google `sub`.
- Not stored: the raw Google account identifier, any refresh token, any ID
  token.

**Firebase web configuration is not a secret.** A Firebase `apiKey` identifies
the project; it does not grant access, and shipping it in a client is the
documented, intended usage. What must never ship in a desktop binary is an Admin
SDK service-account private key -€” installers are extractable, so anything inside
one should be assumed public. The UI warns about this where configuration is
entered.

A third, **offline unlock** path exists so the app can be downloaded and used
with no external resources: `local-auth:setup`/`unlock` derive a verifier with
scrypt and store it in the OS credential store, then write the same local
session a Google sign-in would write. It is a local unlock, not an online
identity: no account, no network and no identity verification. It fails closed
when OS encryption is unavailable, requires a 10-character passphrase, and
locks for one minute after five wrong attempts. It is a bootstrap channel, so
it is reachable while signed out; every data channel still requires a session.

Google sign-in has two paths, with different trust boundaries:

- **Deep link** (`auth:begin` then the OS callback): protected by a random,
  single-use `state` compared in constant time and a short flow TTL. This is the
  primary sign-in path.
- **Renderer-supplied token** (`auth:complete`, used to refresh an expiring
  session): a hostile renderer could otherwise mint a session with a forged
  token. The main process therefore verifies the ID token's **RS256 signature**
  against Google's published JWKS, plus issuer, audience and expiry, in
  `security/tokenVerify.ts`. Verification fails closed: if the keys cannot be
  fetched, no session is stored. Forged-token and wrong-key cases are tested in
  `tests/tokenVerify.test.ts`.

## Product-level honesty

These are security properties as much as correctness ones:

- **No fabricated evidence.** Verify returns no sources when no search provider
  is configured. Tested.
- **No fabricated certainty.** A completed analysis with no usable signal is
  `inconclusive`, never `low`. Tested.
- **Failed -‰  inconclusive.** Separate states, rendered separately.
- **Colour is never the only signal.** Every risk badge pairs colour with a
  distinct glyph and a written label.
- **No percentage risk scores.** The underlying heuristics are not calibrated
  probabilities, and displaying a number would misrepresent them.
- **Moderation never convicts.** The output is indicators plus a request for
  human review. No automated suspension, expulsion or termination exists in the
  product.
- **Limitations are always rendered**, even when empty.
- **Consent is per analysis**, not a remembered preference.

## Residual risks and known gaps

Stated plainly rather than buried.

1. **The build toolchain carries known advisories.** `npm audit` reports 33
   findings, all in `electron-builder`, `vitest`, `vite` and their transitive
   dependencies. None of these ship inside the packaged application - they are
   build and test tooling. They still deserve attention before release, and
   `electron` itself has an open macOS advisory affecting
   `app.moveToApplicationsFolder`.

2. **No code signing or notarisation, and Windows Smart App Control blocks the
   build outright.** This was observed, not assumed: launching the unsigned
   `Digital Guardian.exe` fails with

   > This command cannot be run due to the error: An Application Control policy
   > has blocked this file.

   with Code Integrity event 3118, "Smart App Control Block". The signed Electron
   runtime launches fine from the same machine, so this is the signing gap and
   not an application defect — but it means **the Windows build is currently
   unusable for end users until it is signed.** Obtaining a code-signing
   certificate is the single highest-priority item for a Windows release. On
   macOS an un-notarised build is blocked by Gatekeeper in the same way.
   See `docs/BUILD.md`.

3. **No automatic updates.** Update deliberately does nothing rather than
   fetching and executing code from the network.

4. **The renderer bundle is inspectable.** That is unavoidable for a desktop
   application and is exactly why no secret is ever placed in it.

5. **Analysis content is sensitive by nature.** Even short retention stores
   copies of whatever the user pasted. Retention defaults to 90 days for this
   reason and is user-adjustable down to 7, or to immediate manual control.

6. **Uninstallers and backups.** User data outlives the application by design.
   A user who reinstalls finds their history; a user who copies the profile
   directory copies their analysis content with it.

7. **Pixel-level media forensics is not implemented.** File inspection (magic
   bytes versus extension, EXIF and GPS, PNG chunks, data past the end of the
   format) and network exposure checking both are, locally and with tests — see
   section 8b. What is still absent is any judgement about the image itself:
   splice, deepfake and re-encode detection, and C2PA content-credential
   verification. That is listed as unavailable rather than stubbed.

8. **Google sign-in is unverified against a live project.** Every refusal path is
   covered by tests, but no real Firebase configuration was available to
   complete an actual sign-in round trip. Treat the first real use as requiring
   a debugging pass.

9. **`nalorelauth://` is a custom scheme, and scheme hijacking is a known class of
   issue.** An attacker application registering the same scheme could attempt to
   intercept the callback. Mitigations in place: the `state` token is single-use,
   compared in constant time, and the ID token's `aud` is checked, so an
   intercepted link still cannot mint a session. Mitigation *not* in place:
   protocol ownership verification on Windows/macOS, and a reverse-DNS scheme
   such as `com.nalorel.app.auth`, which would need an installer change.

10. **No independent review has been performed.** Passing the checks in this
    repository is not evidence that the application is free of vulnerabilities.
    A code review in November 2026 identified and fixed an auth bypass in the
    renderer-supplied sign-in path (now signature-verified), unrestricted local
    file access and destructive-path issues (now dialog-grant bound), a
    sender-frame prefix check (now exact-origin and top-level only), a stable
    subject-hash salt, broader IPv6 SSRF coverage, and unbiased password
    generation. This is an internal review, not an independent audit.

11. **The paid tier is a simulation, not enforced licensing.** Coupon codes are
    checked locally and stored encrypted; there is no server and no payment. A
    determined user can enable paid features. This is intentional for a
    local-first product - the paid features are optional tools, and the free
    tier is never restricted. Do not rely on it as an access-control boundary.

12. **Sign-in logging is optional and sends data off-device when enabled.** If a
    user configures a Google Sheets Apps Script URL in Settings, each sign-in
    appends a row containing the event, timestamp, email, a non-reversible install
    id and the app version. No tokens, passwords, analyses or vault data are sent.
    The URL is stored encrypted, never returned to the renderer, and logging is
    best-effort (a failure never blocks sign-in). It is off by default. See
    `docs/SIGNIN_LOG_SETUP.md`. The Sheet's owner can read who signed in, and
    anyone with the web app URL can append rows - treat the URL as a secret.

13. **System Protection is OS integration, not a self-defending security product.**
    The Firewall page reads and (with explicit confirmation) changes Windows
    Firewall profiles through Microsoft's own cmdlets; every change is reversible
    by the user in Windows Security. Tamper Protection status is read-only and
    controlled by Microsoft - we cannot enable or disable it. The integrity page
    reports Secure Boot / BitLocker / UAC state and checks installed files against
    a build manifest. This app **deliberately cannot hide itself, block the user's
    OS settings, or destroy code to resist inspection** - that is malware
    behaviour, and a security product that did it would be the threat. It respects
    user control and reports facts instead.

14. **Two distinct detection layers exist, and they are not confused with each other.**
    - **Security Center / Antivirus page = orchestration.** The spyware/persistence
      audit, browser audit and security-product listing are read-only and report-only.
      The Antivirus page drives the **real engine already installed on the machine**
      (Microsoft Defender or ClamAV): full scans, its threat history, signature
      updates and real-time-protection monitoring are all performed by that engine,
      never by this app.
    - **Our Shield = Digital Guardian's own first-party engine.** This is a real,
      self-contained scanner with our SHA-256 signature database (seeded with the
      EICAR test sample and extensible) and our own heuristic rules (double
      extension, high entropy, PE API strings, obfuscated scripts, persistence
      markers). It has its own quarantine with restore/delete, and its own firewall
      rule policy applied through the OS firewall command line (as every user-space
      firewall does) and fully reversible. No Defender or ClamAV is consulted here.
      It also provides an active **shield** (watches folders you choose and
      auto-quarantines exact signature matches; heuristic findings only alert) and
      an active **blocklist** (domains via a reversible marked block in the hosts
      file, IPs via DG-BL outbound Windows Firewall rules, plus a read-only live
      connection check). All of it is reversible and requires a Google session.

    Honest limits apply to both: heuristics return *suspicious* findings for review,
    not proof; a scan that matches nothing means *our rules matched nothing*, not
    that the machine is guaranteed clean; and neither layer is a signed kernel
    driver, so there is no real-time or boot-time protection from this app. The app
    cannot hide itself, block OS settings, or destroy code to resist inspection.
    The optional VirusTotal feature sends only a SHA-256 hash, never the file, and
    "not detected" is not a guarantee of safety. See `docs/SECURITY_REQUIREMENTS.md`.

## Protection capability comparison

A researched, honest table of what commercial AV/EDR products do versus what
this app implements — including what is deliberately not claimed — is in
`docs/PROTECTION_CAPABILITIES.md`.

## Terms and conditions

The full Terms & Conditions, including sign-in and local session-expiry rules,
local data handling, engine limits, the free/paid tier, and the explicit refusal
to ship self-defending or anti-inspection code, are in `docs/TERMS.md`.

## Reporting a vulnerability

Report privately to the maintainers before any public disclosure. Do not test
against third-party systems, and do not attempt to access anyone else's data
through this application.
