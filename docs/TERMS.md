# Digital Guardian — Terms & Conditions

**Effective date: 23 November 2026**
**Version: 1.0**

These Terms & Conditions ("Terms") govern your use of the Digital Guardian
desktop application, its companion "Digital Guardian AdBlock" Chrome extension,
and any related documentation (together, the "Software"). By installing,
opening, or using the Software you agree to these Terms. If you do not agree,
do not use the Software.

---

## 1. Who we are and what this software is

1.1 Digital Guardian is a local-first desktop safety application. It provides
detection, verification, protection, moderation, security auditing, a
first-party antivirus and firewall engine, and an optional paid tier of tools.

1.2 The Software is **not** an antivirus vendor product, a firewall driver, a
security operating system, or a firmware. On Windows, some pages orchestrate or
report on Microsoft Defender and Windows Firewall; those features are clearly
labelled as such. The "Our Shield" feature is a genuine first-party, user-space
detection engine with its own signature database and rules — it is not a signed
kernel driver and does not provide boot-time or real-time system-wide protection.

1.3 No ad blocker, including our extension, stops every ad. Claims on any
marketing material to the contrary are not part of these Terms.

---

## 2. Accounts and sign-in

2.1 **A local session is required before any data-bearing feature is available.**
It can be obtained in either of two ways.

**(a) Offline unlock (no external resources).** You create a passphrase of at
least ten characters. A scrypt-derived verifier is encrypted with your OS
credential store and a local session is written. No account, network, Google
service, webhook or external download is required, and no identity is recorded
or transmitted. This is an unlock of this install, not an online identity and
not a substitute for verifying who someone is. It fails closed when OS
encryption is unavailable, locks for one minute after five wrong passphrases,
and can be removed at any time, which also clears its session.

**(b) Optional Google sign-in.** You authenticate through the official Google
Identity flow. We receive and store only: a stable one-way identifier derived
from your Google `sub`, your email address, whether that email is verified,
your display name, and the token's expiry time. We never receive or store your
Google password.

Both routes produce the same local session and are subject to the same gate:
no data-bearing feature is reachable without one. They are *not* interchangeable
in trust - offline unlock proves possession of a local passphrase, while Google
sign-in proves control of a Google account. The interface labels them
accordingly.

2.2 The sign-in flow has a ten-minute timeout. Sign-in tokens are
cryptographically verified against Google's published signing keys; expired
tokens are rejected. Deep-link sign-in uses state/PKCE controls.

2.3 **Local session cache and expiry.** Your session is cached *locally only*,
encrypted with your operating system's credential store (DPAPI on Windows,
Keychain on macOS, libsecret on Linux), written with owner-only file
permissions. It is not stored in a cloud database and is not shared with us.

- When the token's `exp` time passes, the session is treated as no session at
  all: the cached file is deleted and the app returns to the signed-out lock
  screen.
- The application re-checks sign-in state periodically. A locked app makes no
  network calls for its data features.
- If the OS reports that encryption is unavailable, the app **fails closed**:
  it refuses to write or use a session, rather than storing it insecurely.
- You can sign out at any time; this clears the local session immediately.
- Clearing the app's data folder or reinstalling also removes the session.

2.4 **No workarounds.** Every privileged operation goes through a central IPC
gate in the main process. Channels are default-deny: a channel is reachable
while signed out only if it is explicitly part of the small bootstrap set
needed to sign in, render the lock screen, and open Google's consent page in
the system browser. An automated test enumerates every registered channel and
fails if any non-bootstrap channel can be reached while signed out. Paying for,
redeeming a coupon, or enabling any paid tier does **not** bypass sign-in.

2.5 You are responsible for the security of your Google account, your device,
and the OS account you run the Software under.

---

## 3. Local data, retention and encryption

3.1 The Software is local-first. Analyses, reports, settings, incident cases,
password-manager entries, vault entries, threat history, quarantine, schedules
and statistics are stored
in a local SQLite database and local files. The default data location on this
installation is `E:\Digital Guardian Data`; it can be moved through the app.

3.2 Sensitive values — session tokens, provider credentials, coupon
entitlement, TOTP secrets, saved passwords and similar — are encrypted at rest using the
operating system's credential store, not a password you type into the app. If
the OS cannot provide encryption, those values are not written.

3.3 **Retention.** You control retention through Settings. Clearing history or
exporting-and-erasing your data removes local records. Quarantine is never
deleted automatically by a scan; quarantined files remain on disk until you
explicitly restore or delete them. Deleting a quarantined file is permanent.

3.4 **No server-side profile.** We do not maintain an account database of your
analyses or reports. An optional Google Sheet sign-in log exists: if you
explicitly configure its webhook, sign-in events (time and hashed account
identifier) are sent to a Google Apps Script endpoint you control. It is
disabled by default and you can clear its configuration at any time.

3.5 Optional network features are exactly that, optional: the HIBP leaked
password check sends only the first five characters of a SHA-1 hash of a
password you choose to check; VirusTotal file reputation sends only a SHA-256
hash, never the file; web fetching uses a guarded fetcher that blocks private
and local networks. "Not detected" by any external service is not a guarantee
of safety.

---

## 4. The engines and their limits

4.1 **Our Shield (first-party engine).** Detection is by exact SHA-256 match
against our signature database and by heuristic rules. A signature match is
reported as malicious; a heuristic match is reported only as *suspicious* for
your review. A scan finding nothing means *our rules matched nothing*, not that
your machine is clean. The seed database contains the EICAR test sample so you
can verify detection; it is not a commercial-grade threat feed. You may add or
import signatures yourself.

4.2 **Real-time shield.** The file watcher protects the folders you explicitly
add, while the app is running. It auto-quarantines exact signature matches when
that option is on; heuristic findings only alert. It is a user-space watcher,
not a kernel driver.

4.3 **Firewall and blocklist.** Our firewall rules and blocklist are policies
we generate and store; enforcement is performed by the operating system's own
firewall and hosts file through standard commands. Applying them normally
requires administrator rights. Every rule is named `DG-*` or `DG-BL-*`, every
hosts-file edit sits between explicit `BEGIN`/`END` markers, and **Revert**
removes exactly our changes. A "Check live connections" view is read-only.

4.4 **Orchestration pages.** The Security Center, Antivirus page, System
Protection and Hardening pages report the state of Microsoft Defender, Windows
Firewall, Tamper Protection, Secure Boot, BitLocker and UAC where the OS exposes
it, and can request changes only after your explicit confirmation. We do not
replace your OS security product and do not claim to be one.

4.5 **The Software never hides itself, blocks your OS settings, disables your
security product, or destroys code to prevent inspection.** Behaviour of that
kind is what malware does. It reports facts and respects your control. If any
component fails, it fails closed or reports the failure — it does not silently
degrade into an insecure "assume it worked" state.

---

## 5. Free tier, paid tier and coupons

5.1 The free tier is fully functional, with no countdown, no lockout and no
time limit. All existing features remain available on the free tier.

5.2 An optional paid tier adds five premium tools: leaked password check, photo
metadata scrubber, password/passphrase generator, QR safety checker, and an
encrypted vault. Paying never affects sign-in requirements.

5.3 **Payment is not wired up.** There is no billing provider and no payment is
collected. A coupon simulation stands in: the code `shivang` activates full
paid access, stored encrypted on your device and surviving restarts. In
development, an environment flag can do the same. This is a simulation, not a
purchase, and confers no legal entitlement to support, updates or service.

5.4 The extension has an equivalent optional "Pro supporter" simulation with
the same code. Free use of the extension is unrestricted.

---

## 6. The Chrome extension

6.1 The extension blocks network requests using Chrome's declarativeNetRequest
API, injects a CSS stylesheet to hide ad-shaped elements, strips common
cross-site tracking parameters from navigation URLs, and offers custom filters
and a per-site allowlist.

6.2 It makes **no network requests of its own** and collects no data. All
settings stay in `chrome.storage.local`. It requests broad host access solely
because blocking requires observing requests; it does not read or transmit page
content, form inputs or browsing history. Its privacy policy is published with
the store listing.

6.3 The extension is distributed separately from the desktop app and does not
depend on it. Store publication is subject to Google's review and policies,
which are outside our control.

---

## 7. Acceptable use

You agree not to:
- use the Software to harass, stalk, defraud or harm anyone;
- use the extracted signatures, rules or code to build a competing product that
  misrepresents itself as Digital Guardian;
- attempt to access another user's data or device through the Software;
- use the blocking features to sabotage networks or services you do not own or
  are not authorised to administer;
- bypass the sign-in gate, falsify licence state, or remove notices of these
  Terms.

You may inspect the open source supplied with the Software, report
vulnerabilities privately, and modify a copy for your own use, subject to
section 9.

---

## 8. Software you rely on; third parties

8.1 The Software depends on your operating system, Chromium/Electron, Google's
identity services, and optionally the external services in clause 3.5. We do
not control them and are not liable for their availability or accuracy.

8.2 Security products reported by the orchestration pages are owned by their
respective vendors. A product appearing in a list is not an endorsement.

---

## 9. Ownership, source availability, and code protection

9.1 The Software, its design, signature and rule data, and documentation are
owned by the project. The source for this installation is included with the
distribution and is reviewable. **We do not encrypt the application's source
or ship code that attacks anyone who inspects, modifies, debugs or reverse-
engineers an installed copy.** Software that defends itself against its owner
is indistinguishable from malware, and we will not distribute it.

9.2 What we do provide are legitimate integrity measures:
- production renderer bundles are minified and ship **without source maps**, so
  the original TypeScript sources are not bundled;
- the main process bundles are compiled to JavaScript rather than shipped as
  TypeScript;
- a build-time manifest records SHA-256 hashes of shipped files, and the System
  Protection page reports any mismatch so tampering is **detectable**;
- you can add a code-signing certificate at packaging time; the build is
  signing-ready, but no signing key is included with this distribution.
These measures detect modification and protect data. They do not and will not
disable the app, delete files, or obstruct your operating system in response to
inspection.

---

## 10. Disclaimers and limitation of liability

10.1 THE SOFTWARE IS PROVIDED "AS IS" AND "AS AVAILABLE", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NON-INFRINGEMENT.

10.2 NO SECURITY TOOL CAN GUARANTEE PROTECTION. THE SOFTWARE MAY FAIL TO DETECT
MALWARE, ADS, TRACKERS OR ATTACKS, MAY PRODUCE FALSE POSITIVES, AND MAY CAUSE A
WEBSITE OR APPLICATION TO MISBEHAVE. IT IS NOT A SUBSTITUTE FOR BACKUPS, UPDATES,
GOOD PASSWORDS, OR A MAINTAINED SECURITY PRODUCT.

10.3 TO THE MAXIMUM EXTENT PERMITTED BY LAW, THE AUTHORS ARE NOT LIABLE FOR ANY
INDIRECT, INCIDENTAL, CONSEQUENTIAL, SPECIAL OR PUNITIVE DAMAGES, OR FOR LOSS OF
DATA, PROFITS, OR BUSINESS, ARISING FROM USE OF OR INABILITY TO USE THE
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY.

10.4 Nothing in these Terms excludes liability that cannot lawfully be excluded,
including liability for fraud or wilful misconduct.

---

## 11. Changes and termination

11.1 We may update these Terms as features change. The current version is always
the one in the distribution you downloaded, with its effective date at the top.

11.2 You may stop using the Software at any time. Uninstalling it and deleting
the data directory removes your local data; the OS credential store entries
should be removed through your OS where applicable.

11.3 We may discontinue the Software or any optional feature. Because the free
tier has no lockout and no server dependency, discontinuation does not remotely
disable an installed copy — that would be abusive and is explicitly not done.

---

## 12. Contact and vulnerabilities

Report security vulnerabilities privately to the maintainers before public
disclosure. Do not test against third-party systems or access anyone else's
data. Support contact details are published with the store and repository
listings.
