# Protection capabilities — researched comparison and honest gaps

Researched 23 November 2026 against the public description of commercial AV/EDR
capabilities (Wikipedia's *Antivirus software* overview of signature detection,
heuristics, rootkit detection, real-time protection, machine learning,
sandboxing, behavioural detection/EDR and cloud reputation; plus the industry
shift toward signature-less detection described for Cylance, CrowdStrike,
SentinelOne and Carbon Black).

## What paid products do, and what we now have

| Capability | Commercial products | Digital Guardian |
|---|---|---|
| Signature database | Millions of samples, 300k+ new/day, research teams | Local EICAR test seed + operator-managed signatures; no authenticated vendor feed |
| Heuristics | PE layout, suspicious sections, regex/partial patterns | ✅ PE structure (packer sections, entry point, overlay), byte patterns with wildcards, macro/PDF/script analysis |
| File-type coverage | Executables, docs, macros, scripts, archives | ✅ PE, ELF, OLE2 macros, PDF JS/Launch, scripts, ZIP contents |
| Behavioural detection / EDR | Full process-execution context in real time | Snapshot/reporting monitors only; no EDR or automatic heuristic-based termination |
| Network monitoring | Live connection + process attribution | Limited snapshots where OS queries succeed; not continuous packet inspection |
| Persistence / rootkit checks | Dedicated anti-rootkit modules | Limited autorun and watched-file observations; no rootkit detector or complete visibility guarantee |
| Real-time file protection | Kernel filesystem filter driver | User-space watched folders; exact local signature matches can be quarantined while app is running |
| Cloud reputation | Multi-engine hash submission, live feeds | Hash-only VirusTotal reputation (optional) — no own cloud feed |
| Sandbox detonation | Execute samples in a VM and log behaviour | ❌ Not implemented (heavy, and unsafe to approximate) |
| Machine learning models | Trained on huge malware corpora | ❌ Not implemented - we will not claim a model we did not train |
| Kernel driver / boot-time | Signed drivers, early-boot protection | ❌ Impossible from Electron without vendor signing and years of work |

## What we built in this pass

1. **Byte-pattern rules** (`patterns.ts`) — wildcard-capable hex patterns matched
   in memory, our own rule set.
2. **Format analyzers** — PE structural checks (the classic heuristic class),
   VBA macro markers and behaviour keywords, PDF JavaScript/Launch actions,
   script URL/base64/encoder chains, ZIP executable content.
3. **Risk scoring** (`risk.ts`) combines findings into a banded review signal.
   Heuristics never claim a file is malicious; exact local signature matches
   supply that label.
4. The protection service collects process, network, persistence, and watched
   file observations while running. It is user-space monitoring, not an OS
   service or kernel component. Process termination is a separate explicit
   user action. The service stops with the app.

For file size/count/depth limits, permissions, cancellation, quarantine
recovery and platform-specific failure cases, see the
[`security capability matrix`](SECURITY_CAPABILITY_MATRIX.md).

We integrate with established OS facilities where appropriate (Windows Firewall,
Defender, Authenticode, WMI, the OS credential store), and we do not claim to
replace a full antivirus product or to have EDR parity. The protection service
never terminates a process because of a heuristic score alone: termination is a
separate, explicitly confirmed user action with a `confirmed` flag enforced in
the main process.

## Why this is not "on par with paid AV"
Paid products have kernel drivers, malware research teams producing signature
feeds, cloud telemetry, sandboxes and ML models. We have none of those. What we
have is a real, multi-layer, first-party engine and monitor set whose limits are
stated plainly. A weak scanner that says "clean" with a vendor's confidence is
more dangerous than one that says "our rules found nothing." That is why every
surface in the app uses the latter wording.

See `SECURITY.md` and `docs/TERMS.md` for the standing limits and disclaimers.
