# Test report

## Latest run - 18 December 2026

**Environment: Windows (win32), Node 20+, Electron 37**

```
npm run typecheck      PASS  (shared, electron, client)
npm test               PASS  729 tests across 42 files
npm run build          PASS
npm run integrity      PASS  40 files hashed into electron/integrity.json
npm run verify:release FAIL  9/10 - "firebase config shape"
```

`npm run verify:auth` explains the one failing gate: the compiled-in
configuration has no OAuth web client ID, so Google sign-in cannot work on a
fresh install until one is supplied under **Account → Account sign-in
configuration**. That is a missing deployment value, not a code defect -
everything else in the release gate passes, including the live API-key probe
(Firebase accepts the key). The app remains fully usable through the offline
passphrase unlock.

The section below is the 9 December run, kept as history.

---

## 9 December 2026 (historical)

**Run date: 9 December 2026 · Environment: Windows (win32), Node 20+, Electron 37**

## Automated suite
```
npm run typecheck   PASS  (shared, electron, client)
npm test            PASS  663 tests across 35 files
npm run build       PASS
npm run integrity   PASS  40 files hashed into electron/dist/integrity.json
npm run verify:release PASS 10/10 checks
```

## Coverage by area
- **Authentication / IPC:** 11 auth-guard tests including an all-channel signed-out enumeration proving no handler bypasses the gate, trusted-sender rejection, expiry and failed-decryption fail-closed.
- **OurAV engine:** signatures, EICAR end-to-end detection, cache hit/miss, SHA-256 streaming sample, quarantine move/restore/delete, traversal rejection.
- **Analysis:** byte patterns, PE/OLE2/PDF/script analyzers, risk scoring bands, suppression by rule and hash, report contents and restore instructions.
- **Protection service:** start/stop, mocked process/network/persistence snapshots, event timeline; phase-3 tests confirm signature matches are never suppressed and termination refuses unconfirmed calls.
- **OS integrations:** mocked firewall, tamper, integrity, hardening, antivirus, Defender/ClamAV orchestration.
- **Sign-in log / token verification:** signature validation, webhook failure handling.
- **Release:** no source maps, compiled entry, manifest hash match, policy docs present, no private keys, Firebase config shape, extension verification, store ZIP.

## Offline unlock verification
- 3 tests: setup → unlocked session, wrong-passphrase attempt counting and 60-second lockout, clear removes credential and session, and fail-closed when OS encryption is unavailable.
- Auth-guard's open-channel list now includes the four offline bootstrap channels; the all-channel signed-out gate test still passes.

## Latest improvements verified
- Security Centre refreshes silently every 60 seconds; no stale-state display on a long-lived window.
- Reports can be exported as JSON with full evidence fields.
- Signature import opens a main-process file picker, validates every entry and a database digest, rejects malformed files, and records an audit entry; the renderer cannot choose an arbitrary path.
- Set `confirmed:true` is required for process termination after the user dialog.

## Known issues
1. `tests/scan.test.ts` uses real Defender PowerShell calls; under parallel load it can exceed the default timeout. Clean full runs pass (129s in this run). A previous run timed out at the harness limit and passed on rerun — flaky, not a product failure.
2. Vite reports a chunk-size advisory (>500 kB) for one renderer bundle. Non-fatal.
3. Live Firebase API-key probe is skipped in offline runs; `verify:release` explicitly reports this as not checked.
4. Extension store review, OAuth consent verification and code signing are external and cannot be tested locally.

## Manual checks completed
- Light and dark palette verified in-browser: computed background/ink/brand values match the intended palette.
- Rectangular styling verified: computed `border-radius` is `0px` on buttons and cards.
- Integrity manifest path corrected for asar packaging (`app.getAppPath()`).

## Manual checks still required before public release
- Clean Windows installation, standard-user vs administrator behaviour.
- Real Google sign-in on an unprovisioned machine (Firebase console settings).
- Real Windows Firewall/hosts apply and revert with administrator rights.
- Chrome Web Store review of the companion extension.
