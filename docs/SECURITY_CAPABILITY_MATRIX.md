# Security capability matrix

Evidence-based audit of 4 December 2026, rechecked 9 December 2026.
"Native facility" means an OS-provided API/command, not our own implementation.

| Capability | What actually works | OS permissions | Native facility | Operational limitations | Failure behaviour |
|---|---|---|---|---|---|
| **OurAV signatures** | SHA-256 exact match, O(1) indexed lookup, per-entry add and file import with version + digest verification; main-process picker (`signatures.ts:94-190`, `ipc.ts`) | No extra rights (file chosen via OS dialog) | No — own database | Seed is EICAR + operator entries; not a commercially signed feed | Invalid update rejected with explicit error and no write; corrupt file → empty DB |
| **Heuristics + format analysis** | Double extension, entropy, PE APIs, scripts; byte patterns, PE section/entry/overlay, OLE2 VBA, PDF JS, ZIP contents (`heuristics.ts:43`, `patterns.ts:82-263`) | None | No — own rules | Review signals only; false positives possible | Rule exceptions caught per analyzer; no verdict claimed |
| **Risk scoring** | Bands malicious / high-risk-review / review / low with visible contributors (`risk.ts:27`) | None | No | Score is an explanation aid, not proof | No detections → `no-signals` |
| **File scanning** | Streaming hash, 2 MB sample, cache, 8-way parallel batches, cancel, 200k/50 MB/depth limits (`engine.ts:57-252`) | Read access to target | No | 50 MB file cap; skips 6 directories; sample may miss late payloads | Unreadable file skipped; failed scan → `error` with message; cancel → `cancelled` |
| **Quarantine** | Move to `.dgq`, manifest with original path/hash, restore, delete, traversal guard (`quarantine.ts:67-155`) | Write to data dir + target | No | Local disk only; delete is permanent | Failure returned as `{ok:false,message}`; original left in place |
| **Defender / ClamAV orchestration** | Auto-detect, full scan, threat history, signature update, real-time monitor (`scan/antivirus.ts:47-349`) | Windows: PowerShell cmdlets; ClamAV installed separately | Yes — Defender cmdlets / ClamAV CLI | Not our engine; macOS XProtect cannot be queried | Reports `unavailable` with reason; never claims clean |
| **Firewall management** | Profile status + explicit on/off; our `DG-*` rules validated and reversible (`systemProtection.ts`, `ourav/firewall.ts:85-220`) | Administrator for `netsh` changes | Yes — Windows Firewall / netsh | Windows only; no kernel driver; user-space | Permission failure returned verbatim; no silent change |
| **Active blocklist** | Domains to marked hosts block, IPs to `DG-BL-*` outbound rules, live connection check, revert (`blocklist.ts:142-275`) | Administrator for hosts/netsh | Yes — hosts file + Windows Firewall | Windows only; DNS caching; existing connections not cut | Per-entry errors listed; partial success reported honestly |
| **Real-time file shield** | Watches chosen folders, auto-quarantines only exact signature matches, alerts on heuristics (`shield.ts:115-170`) | Filesystem watch permission | Yes — Node fs.watch | App must be running; not boot-time | Watcher errors recorded as events; no silent degradation |
| **Protection service** | Process/network/persistence/integrity monitors on timer, 300-event timeline, backoff recovery, explicit-confirm termination only (`service.ts:88-200`, `monitors.ts:71-323`) | Windows WMI/PowerShell; terminate needs user confirmation | Yes — WMI, PowerShell, Authenticode, netsh | User-space only; no kernel/rootkit visibility; Windows-only | Failed cycle counted, event logged, backoff; never terminates automatically |
| **Auth + privileged IPC** | Google JWKS verification **or** offline scrypt passphrase, expiry, OS-encrypted session, default-deny IPC with trusted-sender check and all-channel test (`auth.ts`, `localAuth.ts`, `ipc.ts`, `tests/auth-guard.test.ts`) | OS credential store | Yes — OS keystore; Google Identity only for the optional path | Google path needs Firebase console; offline path needs no external resource and proves only local possession | `forbidden` / `auth_required`; unreadable session or no OS encryption = signed out |
| **Local password manager** | Encrypted local entries; list omits secrets; explicit open/update/delete/clear; fails closed without secure storage (`security/passwordManager.ts`, `tests/passwordManager.test.ts`) | OS credential store | Yes — OS keystore | No sync, no sharing, no breach check in the manager itself | Refuses reads/writes with a clear message; never writes plaintext |
| **Browser extension** | 869 DNR rules, 42 tracking params removed, 43 CSS selectors, custom filters, allowlist, zero network calls (`AdBlock/manifest.json`, `background.js`) | Chrome DNR + storage host permissions | Yes — Chrome declarativeNetRequest | No blocker catches every ad; store review pending | Rules disabled on failure; no data sent anywhere |

## Acceptance-criteria mapping

- **No silent system modification:** every OS write is behind a user action or explicit start; audit records changes.
- **No guaranteed-protection claim:** wording is "our rules found nothing", never "clean/safe".
- **No unrecoverable quarantine:** manifest retains original path; restore/delete are explicit.
- **No unauthorised privilege escalation:** process termination requires `confirmed:true` from the renderer after user dialog; main process never self-authorises.
- **States backed by evidence:** the Unified Security Centre reads live IPC results and shows `unavailable` instead of guessing.
