# Digital Guardian - User Guide

This guide covers every screen in the application, what each one can and cannot
tell you, and where the data goes. It describes the product as it is, including
the parts that are deliberately limited.

- [1. First run](#1-first-run)
- [2. Reading a result](#2-reading-a-result)
- [3. The four analysis modules](#3-the-four-analysis-modules)
- [4. Library](#4-library)
- [5. Tools](#5-tools)
- [6. Checks](#6-checks)
- [7. Premium tools](#7-premium-tools)
- [8. Application](#8-application)
- [9. Your data and privacy](#9-your-data-and-privacy)
- [10. Keyboard and accessibility](#10-keyboard-and-accessibility)
- [11. Troubleshooting](#11-troubleshooting)
- [12. What Digital Guardian cannot do](#12-what-digital-guardian-cannot-do)

---

## 1. First run

Digital Guardian opens on the **Account** screen and stays locked until you
unlock it. There are two ways in, and both are accepted by the same gate:

**Offline passphrase (no account, no network).** Choose a passphrase of at
least 10 characters and an optional hint. The app stores a verifier encrypted
with your operating system's credential store and writes a local session. Five
wrong attempts trigger a one-minute lockout. This is an unlock of this install,
not an online identity, and you can remove it at any time.

**Google sign-in (optional).** If account sign-in is configured, press
**Sign in with Google**. The consent page opens in your system browser and
returns through the `nalorelauth://` link. The renderer never holds the token.
Signing in records which account is linked to this install; it uploads none of
your analyses, reports or incident records.

If the OS has no secure storage, the app says so and refuses to store a
passphrase verifier rather than keeping it in plaintext.

Once unlocked, the sidebar is the map of everything else.

---

## 2. Reading a result

Every analysis returns the same shape, whichever module produced it:

1. **The verdict.** A risk badge with a written label and a glyph - colour is
   never the only signal. The levels are *Informational*, *Low concern*,
   *Needs caution*, *High concern* and *Inconclusive*. *Inconclusive* is not the
   same as "nothing found".
2. **The findings.** Each one names the specific indicator that produced it,
   its severity, the evidence, and what you can do about it. Items marked
   "context, not a risk signal" are shown for completeness, not alarm.
3. **Sources**, when a search provider was used. A citation is only ever shown
   if the engine actually retrieved it.
4. **What this analysis could not determine.** This section is always
   rendered, even when it is empty. It is the most important part of the page.
5. **What to do next**, and **checks performed** - which providers ran, and
   which were unavailable.

A result is a reason to think, not a verdict.

---

## 3. The four analysis modules

### Detect - links and messages

Paste a URL or a message you received. Local checks run every time: lookalike
domains, brand impersonation, embedded credentials, plain HTTP, shorteners,
odd ports, urgency, payment demands, credential requests and other scam
patterns. Page retrieval and AI review are opt-in, and each run asks before
any text leaves the machine.

### Verify - claims

Paste a claim, or an article URL. Digital Guardian extracts the checkable
claim, searches for published sources when a search provider is configured,
and reports whether the evidence supports, contradicts or is mixed on it -
or that there was not enough evidence. Without a search provider it says so
plainly and returns no citations rather than inventing them.

### Protect - privacy policies and the checklist

Paste a privacy policy (or load a text file) to see what it says about
collection, sharing, retention, advertising and your rights - with a standing
reminder that this is not legal advice. The second tab is a ten-item account
and device checklist, stored only on this machine.

### Moderate - potentially harmful messages

Paste a message for review across harassment, threats, hate, sexual
harassment, spam and manipulation. The result always asks for human review:
the app points at wording, it does not decide that a person is guilty.

Nothing is recorded about anyone unless you choose **Save as incident**. A
saved case moves through pending, claimed, escalated, resolved, dismissed and
reopened, with notes and a full note history. Illegal transitions are refused.

---

## 4. Library

**History** lists every analysis stored on this machine, with filters for
module, risk level and free-text search, and 25 results per page. Selecting the
preview opens the full result; deleting is permanent and asks first.

**Reports** holds the analyses you chose to keep as named reports. Each can be
opened, exported to a file, or deleted.

**Activity** is the audit trail: analyses created, reports exported, keys set,
history cleared, cases changed. It records outcomes, never content - not the
text you analysed and not a stored value - because the database it lives in is
not encrypted.

---

## 5. Tools

**Email** reads an `.eml` file you already have, or the raw source pasted in.
Header authentication (SPF, DKIM, DMARC, the Received chain) is weighed before
the body's wording, because the headers are stamped by infrastructure the
sender does not control. Attachments are identified by their real bytes, with
size and SHA-256; they are never opened or executed. It does not connect to a
mailbox.

**VPN** validates WireGuard, OpenVPN and Outline configuration files, stores
profiles with their keys in the OS credential store, reports whether traffic
is actually tunnelled, and can drive the VPN connection Windows already
provides. It includes no VPN provider and creates no tunnel of its own.

**Scan** checks files with the antivirus already installed on the computer,
schedules recurring scans, manages quarantine, and includes a file shredder.
Digital Guardian ships no malware engine of its own here, and says so.

**Antivirus** is the product-shaped view of that same OS engine: protection
status, a full system scan with live progress, threat history, signature
updates, protection-change monitoring and automatic scans.

**Security Centre** is one dashboard of the machine's real posture: firewall
profiles, OS antivirus and tamper protection, startup and browser audits,
the app's own shield and firewall counts, threat history and an optional
hash-only second opinion. Every source is queried live; a source that fails is
shown as unavailable, never as "secure".

**Hardening** audits OS settings worth improving and applies a fix only after
you confirm it. **Quiet mode** suppresses non-critical alerts while keeping
protection active - it reduces noise, it does not switch anything off.

**System Protection** reports Windows Firewall profiles, Defender Tamper
Protection, Secure Boot, BitLocker, UAC and application file integrity.
Changes to firewall profiles ask first and can be reverted in Windows.

**Our Shield** is Digital Guardian's own scan engine and firewall policy: a
local SHA-256 signature database with heuristics, quarantine, a hosts-file and
`DG-BL` firewall blocklist, reversible `DG-*` rules, false-positive
suppression, and folder watching. It is not a signed kernel driver and does not
provide real-time protection for the whole system; the page states this.

**Protection** scans a page you name, lists every third-party request it makes
and removes the advertising and tracking ones, then optionally installs the
same blocklist system-wide through the hosts file. The system filter backs up
your existing entries first, changes only its own marked region, and can be
removed in one step. A self-test checks whether it is actually working -
DNS-over-HTTPS silently defeats a hosts file, so "no ad seen yet" is not
evidence.

---

## 6. Checks

These five answer questions about things you already have, rather than
analysing something that arrived from outside.

**Passwords** - a local strength auditor that scores a password as you type
(common-password segmentation, keyboard walks, sequences, repeats, years, leet
decoding) with two crack-time estimates. It runs in the window: there is no IPC
channel for it, so the password never reaches the rest of the application. The
same page holds a local password manager whose entries are encrypted with the
OS credential store. A vault review scores the saved entries and lists weak or
reused passwords by title; the values are decrypted and scored in the main
process and never returned to the window.

**Media** - file inspection. It reads what a file *is* from its bytes: magic-byte
type versus extension, EXIF and GPS metadata, PNG text chunks, data past the
end of the format, and disguised executables. It does not look at pixels and
cannot tell you whether an image is authentic.

**Authenticator** - six-digit TOTP codes generated offline. Secrets are
encrypted in the OS credential store and can never be displayed, copied or
exported - only the current code can be requested. Removing an account here
does not switch two-step sign-in off at the service.

**Exposure** - what this computer is listening for and how far each answer
reaches. It asks the OS, sends no packet, and when the platform tool cannot be
read it says the check did not happen instead of showing an empty table.

---

## 7. Premium tools

These five tools are part of the optional paid tier. Each page explains why it
is unavailable when it is; the free tier keeps every original feature.

- **Leaked check** - compares a password against Have I Been Pwned using
  k-anonymity: only the first five characters of its SHA-1 hash leave the
  machine.
- **Photo scrub** - strips GPS, camera, software and timestamp metadata from a
  photo and offers a clean copy; the original is never modified.
- **Generator** - random passwords and memorable passphrases with an entropy
  estimate, generated locally and never stored.
- **QR check** - decodes a QR image locally and inspects the destination for
  phishing and malware indicators before you visit it.
- **Vault** - notes and files encrypted with the OS credential store, with no
  plaintext fallback.

Activate a code on the **Licence** page. No payment is collected anywhere in
this application.

---

## 8. Application

**Account** - unlock, sign out, offline passphrase management, sign-in
readiness and (when needed) the account sign-in configuration.

**Licence** - what the free and paid tiers include, and where a code is
redeemed.

**Settings** - appearance and theme; retention and privacy toggles; the
optional sign-in log; external service keys (AI, search, threat intelligence),
stored with the OS credential store; data export, log export, backup, restore
and clearing history.

**About** - version, platform, where your data lives, and an honest account of
the application's limits.

---

## 9. Your data and privacy

- Analyses, findings, reports, cases, notes, the checklist and the activity log
  live in a local SQLite database under the application's user-data directory.
  The path is shown in the sidebar and on the About page.
- API keys, the sign-in session, the offline passphrase verifier, password
  manager entries, authenticator secrets and the vault are encrypted by the
  operating system's credential store, in separate files outside the database.
- Retention is configurable (7, 30, 90, 365 days, or keep until deleted). The
  default is finite on purpose: analysed content can include private messages.
- Exports and backups contain the text you analysed. Treat them as private.
  Credentials and secrets are deliberately excluded from both.
- There is no analytics or telemetry. Nothing is uploaded to count your usage.
- External services are opt-in per analysis. A configured key is permission to
  be configured, not permission to transmit.

---

## 10. Keyboard and accessibility

- **Tab** and **Shift+Tab** move through every control; **Enter** activates the
  focused control and submits forms; **Space** toggles checkboxes.
- The first tab stop is **Skip to main content**.
- **Escape** closes dialogs, and focus returns to whatever opened them. Tab is
  trapped inside an open dialog rather than wandering onto the page behind it.
- Focus is always visible, and motion is removed entirely when the system asks
  for reduced motion.
- Risk and severity are carried by a written label and a glyph as well as
  colour.

---

## 11. Troubleshooting

| What you see | What it means | What to do |
|---|---|---|
| The app is locked | No session exists yet | Unlock on Account: offline passphrase or Google sign-in |
| "Sign-in cannot complete on this install" | The `nalorelauth://` callback is not registered | Reinstall the application |
| "No search provider is configured" | Verify cannot retrieve outside sources | Add a search key under Settings, or accept local-only evidence |
| A provider shows "Not configured" | The optional service has no key | Add one under Settings; local checks still run |
| A tool says OS secure storage is unavailable | The OS reports no encryption for credentials | Use a system with a supported credential store; nothing falls back to plaintext |
| "Antivirus engine unavailable" | No supported engine could be queried | Install/enable your OS antivirus; the app will not fake a scan |
| The exposure check says it could not be performed | The platform tool is missing or unreadable | Nothing is concluded; the page shows the equivalent command |
| A premium page shows a gate | The paid tier is not active | Redeem a code on Licence |
| The sign-in callback works but sign-in fails | The account provider rejected the request | Check the OAuth client allowlist and that sign-in is enabled in the provider console |

---

## 12. What Digital Guardian cannot do

- Guarantee a site is safe, or prove a claim true or false.
- Detect all manipulated or synthetic media; pixel-level forensics is not
  implemented and is reported as unavailable.
- Replace your operating system's antivirus. It works *with* it and never
  claims a scan it did not run.
- Create a VPN tunnel, or include a VPN service.
- Hide itself, block OS settings, or resist inspection by destroying code.
  That behaviour is malware, and the app explicitly refuses it.
- Recover a lost passphrase, an authenticator secret or a deleted vault entry.
  There is no back door, and the stored secrets are designed never to be
  readable again.
