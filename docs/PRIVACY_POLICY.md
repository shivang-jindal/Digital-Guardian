# Privacy Policy — Digital Guardian desktop app

**Effective date: 30 November 2026**

## Summary
Digital Guardian is local-first. Your analyses, reports, vault, scans and
settings stay on your device. We do not operate an account database of your
content and we do not sell or share your data.

## Google sign-in
Sign-in uses Google Identity. Google authenticates you and the app verifies the
ID token's signature and expiry locally. The app stores only a one-way hashed
identifier derived from your Google `sub`, your email address, whether it is
verified, your display name, and the session expiry time. It never sees or
stores your Google password. The session is encrypted with your OS credential
store, written with owner-only permissions, and deleted when the token expires
or you sign out.

## Data stored on your device
Analyses, reports, moderation cases, settings, TOTP secrets, leaked-password
check history, vault entries, scan history, quarantine, firewall rules and
blocklists are stored in a local SQLite database and local files under your
chosen data directory (by default `E:\Digital Guardian Data`). Sensitive values
are encrypted with the OS credential store where the OS supports it.

You can export, clear and delete this data from inside the app. Uninstalling the
app and deleting the data folder removes it.

## Network activity
By default, after sign-in the app makes no network calls for its data features.
Optional features that do contact a service are:

- **Leaked password check** — sends only the first five characters of a SHA-1
  hash of a password you choose to check (Have I Been Pwned).
- **VirusTotal file reputation** — sends only a SHA-256 hash, never the file.
- **Web page inspection** — fetches a URL you enter through a guarded fetcher
  that blocks private/local networks.
- **Sign-in log (optional)** — if you explicitly configure the webhook, sign-in
  events (time and hashed account identifier) go to a Google Apps Script
  endpoint you control. Disabled by default, removable in Settings.
- **Google sign-in itself** — between the app, Google, and your browser.

There is no telemetry, advertising SDK, or analytics in the application.

## Children
The app is not directed at children and collects no data from children.

## Contact and changes
The current policy is published with each release. Report privacy issues
privately through the support channel listed on the download page.
