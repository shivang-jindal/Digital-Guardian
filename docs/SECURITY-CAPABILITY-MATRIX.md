# Security capability and limitation matrix

Updated 5 December 2026. This describes the current application code and its
local verification. Passing tests do not establish that a machine is protected
or that a release is ready.

| Surface | What the app actually does | Permission / native dependency | Limits and failure behaviour |
|---|---|---|---|
| Digital Guardian file scan | First-party scanner hashes files and checks its local SHA-256 entries and heuristic rules. Exact local signature matches are labelled malicious; heuristic findings are review signals. | Reads files available to the current Windows account. | Local seed/operator entries only; no authenticated vendor threat feed. Files over 50 MiB are skipped, directory scans cap at 200,000 files and depth 30, and cancellation takes effect at a safe file boundary. No match is not proof of safety. |
| Signature maintenance | Operators can add/remove local entries; the UI can validate entry shape and recompute the set digest. | Local application data. | Digest validation detects consistency problems; it does not authenticate a publisher or prove the entries are trustworthy. |
| False-positive exceptions | Reversible, reasoned suppressions can target a heuristic rule or a SHA-256 hash. The exception list can be inspected and entries removed. | Local application data. | Exact signature detections bypass suppressions. A broad rule exception can hide matching heuristic findings, so keep reasons specific and review exceptions. |
| Quarantine | Moves a selected file into the app's quarantine storage and maintains metadata to support restore or explicit deletion. | Read/write access to source and app-data locations. Protected files can fail without sufficient OS rights. | Quarantine is reversible while its data and metadata remain intact; it is not encrypted. Explicit deletion is permanent, and Digital Guardian cannot promise recovery after storage damage or OS-level access failures. |
| Microsoft Defender / ClamAV scan integration | The separate system antimalware workflow selects Windows Defender on Windows and may use ClamAV where available. | Windows Defender PowerShell/cmdlets or an installed ClamAV executable. | This is distinct from the first-party Our Shield scanner. Defender threat history is available only when Defender supplies it; ClamAV history is not represented as structured history. Engine absence or errors must be reported as unavailable/failure, not as clean. |
| Real-time Our Shield watcher | While the app is open, watches user-selected folders. It can automatically quarantine only exact local signature matches; heuristics remain alerts. | User-space filesystem watcher; normal file read and quarantine write access. | This is not a Windows service, kernel driver, boot-time scanner, or filesystem filter. It stops with the app and does not resume after reboot unless started again. |
| Process, network and persistence monitoring | Collects snapshots and reports observations; process termination is a separate explicit user action. | Platform process/network APIs; some Windows details use PowerShell/registry queries. | Report-oriented monitoring, not EDR. It does not kill processes automatically based on heuristic scores and cannot guarantee complete visibility or detect every rootkit. Unsupported or failed queries must remain unavailable/partial. |
| Windows system protection status | Queries firewall, Defender/tamper, Secure Boot, BitLocker and UAC state using native Windows interfaces. | Windows PowerShell/cmdlets; some fields can require elevation or be unavailable. | Read-only status queries do not mean the app can enforce or repair those protections. Unsupported systems and query failures should be shown as unavailable or failed. |
| Digital Guardian firewall rules | Stores app-owned rules and applies/reverts them through Windows Firewall (`netsh advfirewall`). | Windows; administrator rights may be required to apply system rules. No automatic privilege escalation. | Does not replace or manage the full Windows Firewall policy. Failed native commands must be reported. The app can revert only its own tracked rules. |
| Hosts-file blocklist | Applies/removes app-owned domain entries between marked lines in the OS hosts file. | Write access to the OS hosts file, usually administrator rights on Windows. | Changes are limited to the app's marked entries and can be reverted. A failed write is not reported as successfully applied. IP entries do not become hosts-file domain mappings. |
| Optional file reputation | When configured, sends a locally computed file hash to VirusTotal; file contents are not uploaded by this lookup. | Network and configured API credential. | Optional third-party lookup, not a local engine feed. Unknown hashes and network errors are not clean verdicts. |
| Browser protection | The companion extension applies its own browser-level blocking/audit features. | Browser extension permissions and supported browser APIs. | Separate package with browser-specific scope. It does not inspect or block all traffic on the device. |

## Readiness still outstanding

The 5 December checks passed typecheck, the automated suite (656 tests in 34
files), and production build. They do not establish clean-install behaviour on
Windows, standard-user/admin behaviour, a live OAuth round trip, signed Windows
artifacts, or working macOS/Linux packages. Obtain those checks before making
release claims. An independent security review is also still outstanding.
