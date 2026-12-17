# Release-readiness assessment

**Status: CONDITIONAL — software is green locally; external provisioning is outstanding.**

## Ready
- All 663 automated tests pass; typecheck and builds are green.
- 10/10 static release checks pass (`npm run verify:release`).
- Free tier fully functional; paid tier simulated, no payment collected.
- Google sign-in gate is enforced on every privileged channel and covered by a mechanism-level test.
- Unified Security Centre reports only live IPC data; missing sources display as unavailable.
- Every OS write is explicit, reversible, and audited. Quarantine retains restore metadata.
- Reports state what was detected, the rule, why, confidence, recommended action, whether executed, and how to restore.
- No automatic process termination from heuristic scores; main process requires explicit confirmation.
- First-party engine, active shield, blocklist, firewall rules, monitors and extension all verified.

## Not ready / cannot be verified here
1. **Firebase console:** Google provider enabled, Authorized Domains (`localhost`, `nexhub-github.firebaseapp.com`), OAuth consent published and verified, and the OAuth web client ID pasted once in Account → Account sign-in configuration. Without these, **Google sign-in** fails — but the offline unlock path works with no external resources, so the app is usable after download regardless.
2. **Code signing:** no certificate is bundled. Unsigned builds trigger SmartScreen/Gatekeeper warnings.
3. **Clean-machine validation:** no clean Windows install was available; standard-user and administrator paths were tested only via mocks and local commands.
4. **Store review:** Chrome Web Store submission and privacy-policy URL hosting are pending.
5. **Live network checks:** Firebase API key validity and Defender live scans require network and real system state.

## Acceptance criteria verdict
| Criterion | Verdict | Evidence |
|---|---|---|
| No silent system modification | PASS | All writes are user-triggered; audit records them |
| No false guarantee of protection | PASS | Wording and docs state limits; reports include limitations |
| No unrecoverable quarantine | PASS | Manifest stores original path; restore/delete tested |
| No unauthorised privilege escalation | PASS | `confirmed:true` required after user dialog; all-channel auth gate |
| All states backed by evidence | PASS | Security Centre uses live IPC with per-source isolation |

## Unsupported platforms
- Windows: full OS integration (firewall, blocklist, monitors, Defender).
- macOS: XProtect cannot be queried; AV reports unavailable. Electron builds need notarisation.
- Linux: ClamAV only if installed; no unified security-product registry; no firewall/monitor integration.
- Browser preview: OS operations disabled; pure signature/heuristic logic only.

## Release gate
Do not publish until items 1–4 above are completed. After that, run the clean-install checklist in `docs/TEST_REPORT.md` and regenerate `integrity.json` **after** the final build.
