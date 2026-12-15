# Security requirements & setup

This document tells you exactly what is needed to get the most out of Digital
Guardian's security features, and — importantly — what this application **cannot**
do. Read the first section before providing anything.

## Read this first: what this app is and is not

Digital Guardian is a **local-first safety and audit tool**. It does **not**
contain its own antivirus engine, and it never will. A real antivirus needs a
kernel driver, a maintained signature database and years of false-positive
tuning. A homegrown scanner that returns "clean" would be worse than none,
because a missed detection would carry this app's trust with it.

So the model is:

- **Real-time and on-demand malware removal** comes from your operating system's
  antivirus (Windows Defender / ClamAV), which this app can query and drive.
- **This app adds** the layer around it: one place to see protection status,
  run a scan, quarantine a file, audit spyware-style persistence and browser
  settings, and get a hash-only second opinion from VirusTotal.

Nothing in the Security Center removes, kills or changes anything automatically.
Every finding is for a human to review.

## What works with zero setup (nothing for you to provide)

These run out of the box, read-only, on every platform:

| Feature | What it does |
|---|---|
| OS antivirus status | Queries Microsoft Defender (Windows) or ClamAV (Linux) directly |
| On-demand scan | Runs the installed engine against files you pick, reports its real detections |
| Quarantine | Moves a flagged file into the app's data folder, renamed so it cannot run |
| Ad / tracker blocking | Managed hosts-file blocklist, system-wide, with a self-test |
| Spyware / persistence audit | Lists startup entries and browser extensions, flags suspicious names and broad permissions |
| Browser security audit | Reads browser preferences and reports Safe Browsing / HTTPS-first state |
| Network exposure | Shows what this machine is listening on |

To use the on-demand scan you need an engine installed — see the OS notes below.

## What you can provide (minimal effort, in priority order)

### 1. Keep your OS antivirus enabled — free, nothing to provide

- **Windows:** Microsoft Defender is built in. Leave it on. The Security Center
  reads its real state (including whether real-time protection is on and how old
  the signatures are). If it shows "turned off", re-enable it in Windows Security.
- **macOS:** XProtect / Gatekeeper are always on. Apple provides no supported way
  for another app to query or drive them, so the app reports "cannot query" rather
  than guessing. Keep macOS updated. (Optional: install ClamAV for on-demand scans.)
- **Linux:** Install ClamAV if you want on-demand scans:
  `sudo apt install clamav` (Debian/Ubuntu) or `sudo dnf install clamav` (Fedora).
  Then run `sudo freshclam` once to update signatures. The app calls `clamscan`.

### 2. A free VirusTotal API key — enables hash-only file reputation

This is the one thing you need to *provide* for the cloud second opinion:

1. Create a free account at <https://www.virustotal.com/gui/join-us>.
2. Open your profile → **API key** and copy the key.
3. In Digital Guardian: **Settings → External services → VirusTotal file reputation → paste key**.
4. **Security Center → File reputation → choose a file.**

What is sent: only the SHA-256 hash of the file (a fixed 64-character fingerprint).
The file contents are never uploaded. The free API key allows a limited number of
lookups per day, which is plenty for occasional checks. If you do not provide a
key, the feature reports "not configured" and never pretends a file is clean.

### 3. Administrator rights — only for the system ad/tracker filter

The hosts-file blocklist edits `C:\Windows\System32\drivers\etc\hosts` (Windows) or
`/etc/hosts` (macOS/Linux). On Windows, run the app once as administrator to
install or remove it. It is optional; without it, the browser audit still works.
Note: a browser with DNS-over-HTTPS enabled can bypass hosts-file blocking — the
app's self-test checks whether the block is actually taking effect.

### 4. Optional: a corporate-approved extension list (advanced)

If you manage machines, you can tell which browser extensions are approved by
comparing the Security Center's extension list against your organisation's
policy. There is no configuration file to provide for this — the audit simply
reports every extension with its permissions so you can review it.

## Summary — the smallest useful setup

1. Keep Windows Defender / macOS XProtect on (or install ClamAV on Linux). — **nothing to provide**
2. Optionally paste a free VirusTotal API key into Settings. — **one key, 2 minutes**
3. Optionally run as administrator once to enable ad/tracker blocking. — **nothing to provide**

That is everything. There is no service account, no subscription, no signed
certificate and no installer driver to supply.

## What the checks cannot do (stated plainly)

- The spyware audit matches a small list of names and broad browser permissions.
  It cannot detect unknown or fileless malware, and name matches produce false
  positives. A finding is a prompt to review, not proof of infection.
- The browser audit reads on-disk preferences for the default profile only. Browser
  versions store settings in different places; "unknown" means the value could not
  be located, not that it is safe.
- The security-product list reports what the OS *says* is installed. A product
  being present is not evidence that it is effective or up to date.
- VirusTotal "not detected" means no engine flagged that exact hash at that time.
  It is not a guarantee the file is safe.
- None of these features remove threats. For removal and real-time protection, use
  your operating system's antivirus or a reputable paid product.
