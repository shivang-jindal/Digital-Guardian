# Final release state

## What "final" means here
A final release is a **signed, tamper-evident build with complete documentation**.
It is not an un-inspectable binary. A program someone installs on their own
computer can always be inspected; a product that attacks the person inspecting
it is malware. We do not ship that. The protections below are the real ones used
by shipped software.

## Shipped protections (all present)
1. **Electron fuses** (`electron/scripts/afterPack.cjs`) applied to the packaged
   executable only:
   - `RunAsNode` off — the app binary cannot be reused as a generic Node
     interpreter to load and print the source.
   - `EnableNodeOptionsEnvironmentVariable` off and `EnableNodeCliInspectArguments`
     off — no `NODE_OPTIONS` injection or debugger attach to the main process.
   - `EnableEmbeddedAsarIntegrityValidation` on and `OnlyLoadAppFromAsar` on —
     a modified `app.asar` is detected, and the app cannot be redirected to an
     unpacked source directory.
2. **No source maps** in production renderer builds; minified bundles only.
3. **Integrity manifest** (`electron/integrity.json`, generated after the final
   build) with SHA-256 hashes of shipped files; the System Protection page
   reports any mismatch. It lives at the packaged app root.
4. **No client-side secrets.** Firebase web config is public by design; there
   is no private key in the installer, and `verify:release` checks for key files.
5. **Encrypted user data** via the OS credential store; sessions, passphrase
   verifier, credentials, TOTP secrets and licence state are never plaintext.
6. **Local-first operation** — offline unlock works with no account, network or
   external resource. Google sign-in is optional.
7. **Proprietary notice** in `LICENSE`; Terms and Privacy Policy in `docs/`.

## What still requires the owner
- A code-signing certificate (EV recommended on Windows) and macOS notarisation.
  The build is signing-ready; no key is bundled and none should be.
- Firebase console configuration if the optional Google sign-in is to work.
- Chrome Web Store review for the companion extension.
- Clean-machine validation and final installer distribution.

## What is explicitly not claimed
- No antivirus/EDR parity, no kernel driver, no boot-time or real-time system-wide
  protection from this app.
- No guarantee that malware, ads or attacks cannot bypass it.
- No ability to prevent inspection or modification of an installed copy.

## Final gate
Run, in order, on the release machine:
```
npm run typecheck
npm test
npm run build
npm run integrity
npm run verify:release
npm run package:win      # with signing certificate configured
```
Then install the produced artifact on a clean Windows machine and follow
`docs/TEST_REPORT.md`.

See `docs/RELEASE_READINESS.md` for the current conditional verdict.
