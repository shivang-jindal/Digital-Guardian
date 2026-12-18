/**
 * Our Shield — Digital Guardian's OWN antivirus and firewall engine.
 *
 * No Microsoft Defender, no ClamAV, no third-party engine. Detection comes from
 * our SHA-256 signature database and our heuristic rules; quarantine and
 * firewall policy are ours too. Rules are applied through the OS firewall API
 * (as every user-space firewall does) and are fully reversible.
 *
 * Honest limits are shown on screen: heuristics are "review" signals, a scan
 * that matches nothing is not a guarantee of safety, and this is not a signed
 * kernel driver with real-time protection.
 */

import { useCallback, useEffect, useState } from "react";
import { Button, Card, ErrorBanner, Metric, NoticeBanner, PageHeader, ScopeNotice, Spinner } from "../components/ui";
import { api } from "../lib/api";
import type { OurSuppression, OurSecurityReport } from "@nalorel/shared";
import type {
  OurScanState,
  OurSignatureDatabase,
  OurQuarantineEntry,
  OurFirewallRule,
  OurFirewallSyncResult,
  OurShieldStatus,
  OurBlockEntry,
  OurBlockApplyResult,
  OurConnectionMatch,
  OurProtectionStatus,
  OurEngineStats,
} from "../lib/api";

type Tab = "monitor" | "shield" | "scan" | "report" | "blocklist" | "signatures" | "suppressions" | "quarantine" | "firewall";

const severityTone: Record<string, string> = {
  malicious: "dg-badge-danger",
  suspicious: "dg-badge-warn",
  info: "dg-badge-neutral",
  high: "dg-badge-danger",
  medium: "dg-badge-warn",
  low: "dg-badge-neutral",
};

export function OurShield() {
  const [tab, setTab] = useState<Tab>("scan");
  const [scan, setScan] = useState<OurScanState | null>(null);
  const [signatures, setSignatures] = useState<OurSignatureDatabase | null>(null);
  const [suppressions, setSuppressions] = useState<OurSuppression[]>([]);
  const [report, setReport] = useState<OurSecurityReport | null>(null);
  const [suppressionValue, setSuppressionValue] = useState("");
  const [suppressionReason, setSuppressionReason] = useState("");
  const [signatureCheck, setSignatureCheck] = useState<{ ok: boolean; errors: string[]; count: number; digest: string } | null>(null);
  const [quarantine, setQuarantine] = useState<OurQuarantineEntry[]>([]);
  const [rules, setRules] = useState<OurFirewallRule[]>([]);
  const [syncResult, setSyncResult] = useState<OurFirewallSyncResult | null>(null);
  const [shield, setShield] = useState<OurShieldStatus | null>(null);
  const [shieldFolders, setShieldFolders] = useState<string[]>([]);
  const [autoQuarantine, setAutoQuarantine] = useState(true);
  const [blocklist, setBlocklist] = useState<OurBlockEntry[]>([]);
  const [blockResult, setBlockResult] = useState<OurBlockApplyResult | null>(null);
  const [connections, setConnections] = useState<{ checked: number; matches: OurConnectionMatch[]; note: string } | null>(null);
  const [blockValue, setBlockValue] = useState("");
  const [blockType, setBlockType] = useState<"domain" | "ip">("domain");
  const [blockReason, setBlockReason] = useState("");
  const [protection, setProtection] = useState<OurProtectionStatus | null>(null);
  const [engineStats, setEngineStats] = useState<OurEngineStats | null>(null);
  const [interval, setIntervalSeconds] = useState(60);
  const [folder, setFolder] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Signature add form
  const [sigHash, setSigHash] = useState("");
  const [sigName, setSigName] = useState("");
  const [sigDesc, setSigDesc] = useState("");

  // Firewall rule form
  const [ruleName, setRuleName] = useState("");
  const [ruleDirection, setRuleDirection] = useState<"in" | "out">("in");
  const [ruleAction, setRuleAction] = useState<"allow" | "block">("block");
  const [ruleProtocol, setRuleProtocol] = useState<"tcp" | "udp" | "any">("any");
  const [rulePort, setRulePort] = useState("");

  const load = useCallback(async () => {
    setError(null);
    try {
      const [s, sig, q, r, sh, bl, ps, fp, rep] = await Promise.all([
        api.ourAvStatus(), api.ourAvSignatures(), api.ourAvQuarantineList(),
        api.ourAvFirewallRules(), api.ourAvShieldStatus(), api.ourAvBlocklist(),
        api.protectServiceStatus(), api.ourAvSuppressList(), api.ourAvReport(),
      ]);
      setScan(s);
      setSignatures(sig);
      setQuarantine(q);
      setRules(r);
      setShield(sh);
      setBlocklist(bl);
      setProtection(ps);
      setSuppressions(fp);
      setReport(rep);
      setEngineStats(s.engineStats ?? null);
      if (sh.watchedPaths.length > 0) setShieldFolders(sh.watchedPaths);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load Our Shield state.");
    }
  }, []);

  useEffect(() => { void load(); }, [load]);

  // Poll only while a scan is running.
  useEffect(() => {
    if (scan?.state !== "running") return;
    const timer = setInterval(() => { void api.ourAvScanStatus().then(setScan).catch(() => undefined); }, 1000);
    return () => clearInterval(timer);
  }, [scan?.state]);

  async function pickFolder() {
    setError(null);
    try {
      const result = await api.ourAvPickFolder();
      if (!result.canceled && result.path) setFolder(result.path);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not open the folder picker.");
    }
  }

  async function startScan() {
    if (!folder) { setNotice("Choose a folder to scan first."); return; }
    if (!window.confirm(`Scan "${folder}" with Digital Guardian's own engine?`)) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const result = await api.ourAvScanStart({ target: folder });
      setNotice(result.message);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not start the scan.");
    } finally {
      setBusy(false);
    }
  }

  async function cancelScan() {
    setError(null);
    try {
      const result = await api.ourAvScanCancel();
      setNotice(result.message);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not cancel the scan.");
    }
  }

  async function verifySignatures() {
    setBusy(true);
    setError(null);
    try {
      const result = await api.ourAvVerifySignatures();
      setSignatureCheck(result);
      setNotice(result.ok ? "The local signature entries pass structural validation." : "The local signature entries contain invalid data.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not verify the local signature entries.");
    } finally {
      setBusy(false);
    }
  }

  async function addSuppression() {
    setBusy(true);
    setError(null);
    try {
      const result = await api.ourAvSuppressAdd({ value: suppressionValue, reason: suppressionReason });
      setNotice(result.message);
      if (!result.ok) throw new Error(result.message);
      setSuppressionValue("");
      setSuppressionReason("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not add that suppression.");
    } finally {
      setBusy(false);
    }
  }

  async function doQuarantine(path: string, reason: string) {
    if (!window.confirm(`Move this file to Digital Guardian's quarantine?\n\n${path}`)) return;
    setBusy(true);
    setError(null);
    try {
      const result = await api.ourAvQuarantineAdd({ path, reason });
      setNotice(result.message);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not quarantine that file.");
    } finally {
      setBusy(false);
    }
  }

  async function addSignature() {
    setBusy(true);
    setError(null);
    try {
      const result = await api.ourAvAddSignature({
        sha256: sigHash.trim(), name: sigName.trim(), severity: "malicious",
        description: sigDesc.trim() || "Operator-supplied signature.", source: "Operator",
      });
      setNotice(result.message);
      if (result.ok === false) throw new Error(result.message);
      setSigHash(""); setSigName(""); setSigDesc("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not add that signature.");
    } finally {
      setBusy(false);
    }
  }

  async function addRule() {
    setBusy(true);
    setError(null);
    try {
      const port = rulePort.trim() === "" ? null : Number(rulePort.trim());
      const result = await api.ourAvFirewallAdd({
        name: ruleName.trim(), direction: ruleDirection, action: ruleAction,
        protocol: ruleProtocol, port: ruleProtocol === "any" ? null : port,
        remoteAddress: null, program: null, enabled: true,
      });
      setNotice(result.message);
      if (result.ok === false) throw new Error(result.message);
      setRuleName(""); setRulePort("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not add that rule.");
    } finally {
      setBusy(false);
    }
  }

  async function callSimple(action: () => Promise<{ ok: boolean; message: string }>) {
    setBusy(true);
    setError(null);
    try {
      const result = await action();
      setNotice(result.message);
      if (!result.ok) throw new Error(result.message);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Action failed.");
    } finally {
      setBusy(false);
    }
  }

  async function syncFirewall() {
    setBusy(true);
    setError(null);
    try {
      const result = await api.ourAvFirewallSync();
      setSyncResult(result);
      setNotice(result.note);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not apply firewall rules.");
    } finally {
      setBusy(false);
    }
  }

  async function addShieldFolder() {
    setError(null);
    try {
      const result = await api.ourAvPickFolder();
      if (!result.canceled && result.path && !shieldFolders.includes(result.path)) {
        setShieldFolders((prev) => [...prev, result.path!]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not open the folder picker.");
    }
  }

  async function startShield() {
    if (shieldFolders.length === 0) { setNotice("Add at least one folder to protect first."); return; }
    setBusy(true);
    setError(null);
    try {
      const result = await api.ourAvShieldStart({ paths: shieldFolders, autoQuarantine });
      setNotice(result.message);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not start the shield.");
    } finally {
      setBusy(false);
    }
  }

  async function addBlock() {
    setBusy(true);
    setError(null);
    try {
      const result = await api.ourAvBlockAdd({
        value: blockValue.trim(), type: blockType, reason: blockReason.trim() || "Added by operator", enabled: true,
      });
      setNotice(result.message);
      if (!result.ok) throw new Error(result.message);
      setBlockValue(""); setBlockReason("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not add that entry.");
    } finally {
      setBusy(false);
    }
  }

  async function applyBlock() {
    setBusy(true);
    setError(null);
    try {
      const result = await api.ourAvBlockApply();
      setBlockResult(result);
      setNotice(result.message);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not apply the blocklist.");
    } finally {
      setBusy(false);
    }
  }

  async function checkConns() {
    setBusy(true);
    setError(null);
    try {
      const result = await api.ourAvConnections();
      setConnections(result);
      setNotice(result.note);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not check connections.");
    } finally {
      setBusy(false);
    }
  }

  const tabs: { id: Tab; label: string }[] = [
    { id: "monitor", label: "Protection Service" },
    { id: "shield", label: "Shield" },
    { id: "scan", label: "Scan" },
    { id: "report", label: "Report" },
    { id: "blocklist", label: "Blocklist" },
    { id: "signatures", label: "Signatures" },
    { id: "suppressions", label: "False positives" },
    { id: "quarantine", label: "Quarantine" },
    { id: "firewall", label: "Firewall" },
  ];

  return (
    <>
      <PageHeader
        title="Our Shield"
        description="Digital Guardian's own protection engine: our rules, our quarantine, our controls."
      />
      <div className="max-w-3xl space-y-5">
        {error && <ErrorBanner message={error} onRetry={load} />}
        {notice && <NoticeBanner>{notice}</NoticeBanner>}

        <ScopeNotice>
          <strong>What this is:</strong> our own protection rules. A known item we recognise is reported as a detection;
          other signals are shown for you to review, never as proof. A scan that finds nothing means
          <strong> our rules found nothing</strong>, not that your device is guaranteed clean. Protection runs while the
          app is open, and every rule or block can be reverted.
        </ScopeNotice>

        <Card>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="dg-card-title">Engine status</h2>
              <p className="mt-1 text-[13px] text-ink-3">
                Digital Guardian engine · signature database v{signatures?.version ?? "—"} ·{" "}
                {signatures?.signatures.length ?? 0} signatures · updated{" "}
                {signatures ? new Date(signatures.updatedAt).toLocaleString() : "—"}
              </p>
            </div>
            <Button variant="secondary" onClick={() => void load()} loading={busy}>Refresh</Button>
          </div>
          <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-4">
            <Metric label="Signatures" value={signatures?.signatures.length ?? 0} hint={`database v${signatures?.version ?? "—"}`} />
            <Metric label="Cached files" value={engineStats?.cachedFiles ?? 0} hint="metadata-keyed results" />
            <Metric label="Cache hits" value={engineStats?.hits ?? 0} hint={`${engineStats?.misses ?? 0} full hashes`} />
            <Metric label="Scan workers" value={engineStats?.concurrency ?? 0} hint="parallel file batches" />
          </div>
          <p className="dg-hint mt-3">
            Last scan: {scan?.finishedAt ? new Date(scan.finishedAt).toLocaleString() : "none"} ·{" "}
            {scan?.scanned ?? 0} files · {scan?.detections.length ?? 0} findings ·{" "}
            verdict: {scan?.risk?.verdict ?? "no data"}
          </p>
        </Card>

        <div className="flex flex-wrap gap-1 border-b border-line">
          {tabs.map((t) => (
            <button
              key={t.id}
              type="button"
              aria-pressed={tab === t.id}
              onClick={() => setTab(t.id)}
              className={`border-b-2 px-3 py-2 text-[13px] font-medium transition-colors ${
                tab === t.id ? "border-brand text-ink" : "border-transparent text-ink-4 hover:text-ink"
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>

        {tab === "monitor" && (
          <>
            <Card>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="dg-card-title">Protection Service</h2>
                <span className={`dg-badge ${protection?.running ? "dg-badge-success" : "dg-badge-neutral"}`}>
                  {protection ? (protection.running ? "running" : "stopped") : "unavailable"}
                </span>
              </div>
              <p className="mt-1 text-[13px] text-ink-3">
                One background service watches processes, network connections, autorun entries and watched files,
                then records a timeline of flags. Report-only: nothing is blocked automatically.
              </p>
              <div className="mt-4 flex flex-wrap items-center gap-2">
                <label className="text-[12.5px] text-ink-3">Check every
                  <input
                    type="number" min={15} max={3600} value={interval}
                    onChange={(e) => setIntervalSeconds(Number(e.target.value))}
                    className="dg-input mx-2 w-20 inline-block"
                  />seconds
                </label>
                <Button loading={busy} onClick={() => void (async () => {
                  setBusy(true); setError(null);
                  try {
                    const result = await api.protectServiceStart({ intervalSeconds: interval, watchedFiles: shieldFolders });
                    setNotice(result.message);
                    await load();
                  } catch (err) { setError(err instanceof Error ? err.message : "Could not start the service."); }
                  finally { setBusy(false); }
                })()}>
                  Start service
                </Button>
                <Button variant="secondary" loading={busy} onClick={() => void callSimple(() => api.protectServiceStop())}>Stop</Button>
                <Button variant="secondary" loading={busy} onClick={() => void callSimple(() => api.protectServiceCycle())}>Check now</Button>
                <Button variant="secondary" loading={busy} onClick={() => void callSimple(() => api.protectServiceEventsClear())}>Clear timeline</Button>
              </div>
              <p className="mt-3 text-[12px] text-ink-4">
                {protection?.lastRunAt ? `Last check ${new Date(protection.lastRunAt).toLocaleString()} · ${protection.processesChecked} processes · ${protection.connectionsChecked} connections` : "No check has run yet."}
              </p>
              <ScopeNotice>{protection ? protection.note : "The protection service state could not be read."}</ScopeNotice>
            </Card>

            <Card>
              <h2 className="dg-card-title">Event timeline</h2>
              {!protection || protection.events.length === 0 ? (
                <p className="mt-2 text-[13px] text-ink-4">No events yet.</p>
              ) : (
                <ul className="mt-3 divide-y divide-line">
                  {protection.events.slice(0, 60).map((e) => {
                    const data = e.data as { pid?: number; rule?: string } | undefined;
                    return (
                      <li key={e.id} className="py-3">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-[11px] font-bold uppercase tracking-wide text-brand">{e.kind.replace(/-/g, " ")}</span>
                          <span className="text-[11px] text-ink-4">{new Date(e.at).toLocaleString()}</span>
                        </div>
                        <p className="mt-1 break-words text-[12.5px] text-ink-3">{e.detail}</p>
                        {typeof data?.pid === "number" && (
                          <Button
                            variant="secondary"
                            loading={busy}
                            onClick={() => {
                              if (window.confirm(`Terminate process ${data.pid}? This may close an application the user has open.`)) {
                                void callSimple(() => api.protectProcessTerminate({ pid: data.pid!, confirmed: true }));
                              }
                            }}
                          >
                            Terminate process {data.pid}
                          </Button>
                        )}
                      </li>
                    );
                  })}
                </ul>
              )}
            </Card>
          </>
        )}

        {tab === "shield" && (
          <Card>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="dg-card-title">Real-time file shield</h2>
              <span className={`dg-badge ${shield ? (shield.running ? "dg-badge-success" : "dg-badge-neutral") : "dg-badge-neutral"}`}>
                {shield ? (shield.running ? "active" : "stopped") : "unavailable"}
              </span>
            </div>
            <p className="mt-1 text-[13px] text-ink-3">
              Watches your folders. A new file with an exact signature match is quarantined automatically; heuristic
              findings only raise an alert.
            </p>
            <div className="mt-4 flex flex-wrap gap-2">
              <Button variant="secondary" onClick={() => void addShieldFolder()} loading={busy}>Add folder to protect…</Button>
              <label className="flex items-center gap-2 text-[12.5px] text-ink-3">
                <input
                  type="checkbox"
                  checked={autoQuarantine}
                  onChange={(e) => setAutoQuarantine(e.target.checked)}
                  className="h-4 w-4 accent-brand"
                />
                Auto-quarantine on signature match
              </label>
            </div>
            {shieldFolders.length > 0 && (
              <ul className="mt-3 space-y-1">
                {shieldFolders.map((p) => (
                  <li key={p} className="flex items-center justify-between gap-2 break-all text-[12px] text-ink-3">
                    <span>{p}</span>
                    <button className="text-[11px] text-danger hover:underline" onClick={() => setShieldFolders((prev) => prev.filter((x) => x !== p))}>Remove</button>
                  </li>
                ))}
              </ul>
            )}
            <div className="mt-4 flex flex-wrap gap-2">
              <Button onClick={() => void startShield()} loading={busy}>Start shield</Button>
              <Button variant="secondary" loading={busy} onClick={() => void callSimple(() => api.ourAvShieldStop())}>Stop shield</Button>
            </div>
            {shield && shield.events.length > 0 && (
              <div className="mt-4 border-t border-line pt-3">
                <h3 className="text-[13px] font-semibold">Shield activity</h3>
                <ul className="mt-2 divide-y divide-line">
                  {shield.events.slice(0, 30).map((e) => (
                    <li key={e.id} className="py-2">
                      <p className="text-[12px] font-medium text-ink">{e.kind} · {new Date(e.at).toLocaleString()}</p>
                      <p className="mt-0.5 break-all text-[11.5px] text-ink-4">{e.path ?? "—"}</p>
                      <p className="mt-0.5 text-[11.5px] text-ink-3">{e.detail}</p>
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {shield && <p className="dg-hint mt-3">{shield.note}</p>}
          </Card>
        )}

        {tab === "report" && (
          <Card>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="dg-card-title">Security report</h2>
              <div className="flex items-center gap-2">
                <span className="text-[11px] text-ink-4">{report ? new Date(report.generatedAt).toLocaleString() : "—"}</span>
                <Button
                  variant="secondary"
                  disabled={!report}
                  onClick={() => {
                    if (!report) return;
                    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement("a");
                    a.href = url;
                    a.download = `digital-guardian-report-${new Date(report.generatedAt).toISOString().slice(0, 10)}.json`;
                    a.click();
                    URL.revokeObjectURL(url);
                  }}
                >
                  Export JSON
                </Button>
              </div>
            </div>
            <p className="mt-2 text-[13px] text-ink-3">{report?.summary ?? "No report available."}</p>
            {report && report.items.length > 0 && (
              <ul className="mt-4 divide-y divide-line">
                {report.items.map((item) => (
                  <li key={item.id} className="py-3.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-[13.5px] font-medium text-ink">{item.detected}</span>
                      <span className={`dg-badge ${severityTone[item.confidence] ?? "dg-badge-neutral"}`}>
                        {item.confidence} confidence
                      </span>
                    </div>
                    <dl className="mt-2 grid gap-1 text-[12px] text-ink-3 sm:grid-cols-[110px_1fr]">
                      <dt className="font-semibold text-ink-4">Rule</dt><dd className="break-all font-mono">{item.rule}</dd>
                      <dt className="font-semibold text-ink-4">Why</dt><dd>{item.why}</dd>
                      <dt className="font-semibold text-ink-4">Next action</dt><dd>{item.recommendedAction}</dd>
                      <dt className="font-semibold text-ink-4">Executed</dt><dd>{item.executed}</dd>
                      <dt className="font-semibold text-ink-4">Restore</dt><dd>{item.restoreInstruction}</dd>
                    </dl>
                  </li>
                ))}
              </ul>
            )}
            <ScopeNotice>{report?.limitations.join(" ") ?? "No report limitations available."}</ScopeNotice>
          </Card>
        )}

        {tab === "blocklist" && (
          <>
            <Card>
              <h2 className="dg-card-title">Our active blocklist</h2>
              <p className="mt-1 text-[13px] text-ink-3">
                Domains are blocked via the hosts file, IPs via outbound DG-BL Windows Firewall rules. Both are reversible.
              </p>
              <div className="mt-4 grid gap-2">
                <div className="flex flex-wrap gap-2">
                  <select className="dg-input" aria-label="Blocklist entry type" value={blockType} onChange={(e) => setBlockType(e.target.value as "domain" | "ip")}>
                    <option value="domain">Domain</option><option value="ip">IP address</option>
                  </select>
                  <input className="dg-input min-w-0 flex-1" aria-label={blockType === "domain" ? "Domain to block" : "IP address to block"} placeholder={blockType === "domain" ? "evil.example.com" : "1.2.3.4"} value={blockValue} onChange={(e) => setBlockValue(e.target.value)} />
                </div>
                <input className="dg-input" aria-label="Reason (optional)" placeholder="Reason (optional)" value={blockReason} onChange={(e) => setBlockReason(e.target.value)} />
                <div><Button onClick={() => void addBlock()} loading={busy}>Add entry</Button></div>
              </div>
              {blocklist.length > 0 && (
                <ul className="mt-4 divide-y divide-line">
                  {blocklist.map((b) => (
                    <li key={b.id} className="flex flex-wrap items-center justify-between gap-2 py-3">
                      <div>
                        <p className="text-[13px] font-medium text-ink">{b.value}</p>
                        <p className="mt-0.5 text-[11.5px] text-ink-4">{b.type} · {b.reason} · {b.enabled ? "enabled" : "disabled"}</p>
                      </div>
                      <div className="flex gap-2">
                        <Button variant="secondary" loading={busy} onClick={() => void callSimple(() => api.ourAvBlockToggle({ id: b.id, enabled: !b.enabled }))}>
                          {b.enabled ? "Disable" : "Enable"}
                        </Button>
                        <Button variant="secondary" loading={busy} onClick={() => void callSimple(() => api.ourAvBlockRemove({ id: b.id }))}>Remove</Button>
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </Card>
            <Card>
              <h2 className="dg-card-title">Apply / revert / inspect</h2>
              <div className="mt-4 flex flex-wrap gap-2">
                <Button onClick={() => void applyBlock()} loading={busy}>Apply blocking</Button>
                <Button variant="secondary" loading={busy} onClick={() => { if (window.confirm("Remove all Digital Guardian hosts entries and DG-BL firewall rules?")) void callSimple(() => api.ourAvBlockRevert()); }}>Revert</Button>
                <Button variant="secondary" loading={busy} onClick={() => void checkConns()}>Check live connections</Button>
              </div>
              {blockResult && (
                <div className="mt-4 border-t border-line pt-3">
                  <p className="text-[12.5px] text-ink-3">{blockResult.message}</p>
                  <p className="mt-1 text-[11.5px] text-ink-4">{blockResult.domainsApplied} domains, {blockResult.ipsApplied} IPs</p>
                  <p className="mt-1 text-[11.5px] text-ink-4">{blockResult.note}</p>
                </div>
              )}
              {connections && (
                <div className="mt-4 border-t border-line pt-3">
                  <p className="text-[12.5px] text-ink-3">Checked {connections.checked} established connection(s); {connections.matches.length} matched our IP blocklist.</p>
                  {connections.matches.map((m) => (
                    <p key={`${m.address}-${m.port}`} className="mt-1 text-[12px] text-danger">{m.address}{m.port ? `:${m.port}` : ""} — {m.ruleValue}</p>
                  ))}
                  <p className="mt-2 text-[11.5px] text-ink-4">{connections.note}</p>
                </div>
              )}
            </Card>
          </>
        )}

        {tab === "scan" && (
          <Card>
            <h2 className="dg-card-title">Scan with our engine</h2>
            <p className="mt-1 text-[13px] text-ink-3">Choose a folder. We hash files and match them against our signatures and heuristics.</p>
            <div className="mt-4 flex flex-wrap items-center gap-2">
              <Button variant="secondary" onClick={() => void pickFolder()}>Choose folder…</Button>
              <span className="min-w-0 flex-1 truncate text-[13px] text-ink-3">{folder ?? "No folder chosen"}</span>
              {scan?.state === "running" ? (
                <Button variant="secondary" onClick={() => void cancelScan()} loading={busy}>Cancel scan</Button>
              ) : (
                <Button onClick={() => void startScan()} loading={busy}>Start scan</Button>
              )}
            </div>
            {scan && scan.state !== "idle" && (
              <div className="mt-4 border-t border-line pt-4">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-[13px] font-semibold">{scan.state}</span>
                  {scan.state === "running" && <Spinner label="Scanning" />}
                </div>
                <p className="mt-2 text-[12.5px] text-ink-3">{scan.message}</p>
                <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
                  <Metric label="Files scanned" value={scan.scanned} />
                  <Metric label="Findings" value={scan.detections.length} />
                  <Metric label="Risk score" value={scan.risk?.score ?? "—"} hint={scan.risk?.verdict ?? "no data"} />
                  <Metric label="Signature version" value={scan.signatureVersion} />
                </div>
                {scan.risk && (
                  <p className="dg-hint mt-2">{scan.risk.summary} Contributors: {scan.risk.contributors.map((c) => c.rule).join(", ") || "none"}.</p>
                )}
                {scan.detections.length > 0 && (
                  <ul className="mt-3 divide-y divide-line">
                    {scan.detections.map((d, i) => (
                      <li key={`${d.rule}-${d.path}-${i}`} className="py-3">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className={`dg-badge ${severityTone[d.severity] ?? "dg-badge-neutral"}`}>
                            {d.severity}
                          </span>
                          <span className="text-[13px] font-medium text-ink">{d.name}</span>
                          <span className="text-[11px] text-ink-4">{d.source} · {d.rule}</span>
                        </div>
                        <p className="mt-1 break-all text-[12px] text-ink-3">{d.path}</p>
                        <p className="mt-1 text-[12px] text-ink-4">{d.detail}</p>
                        {d.severity !== "info" && (
                          <div className="mt-2">
                            <Button variant="secondary" loading={busy} onClick={() => void doQuarantine(d.path, `${d.source}:${d.rule}`)}>
                              Move to our quarantine
                            </Button>
                          </div>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </Card>
        )}

        {tab === "signatures" && (
          <Card>
            <h2 className="dg-card-title">Our signature database</h2>
            <p className="mt-1 text-[13px] text-ink-3">
              Known items we recognise. A harmless test item is included so you can confirm detection works.
            </p>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <Button variant="secondary" onClick={() => void verifySignatures()} loading={busy}>Check local entries</Button>
              <Button variant="secondary" loading={busy} onClick={() => void (async () => {
                setBusy(true); setError(null);
                try {
                  const result = await api.ourAvImportSignatures();
                  setNotice(result.message);
                  if (result.ok) await load();
                } catch (err) { setError(err instanceof Error ? err.message : "Import failed."); }
                finally { setBusy(false); }
              })()}>Import &amp; verify file…</Button>
              {signatureCheck && <span className="dg-hint">{signatureCheck.ok ? `${signatureCheck.count} entries valid · digest ${signatureCheck.digest.slice(0, 12)}…` : signatureCheck.errors.join("; ")}</span>}
            </div>
            <p className="dg-hint mt-2">This checks local entry structure and computes a digest; it does not authenticate a publisher. Signature updates are not currently delivered through a signed feed.</p>
            <div className="mt-4 grid gap-2">
              <input className="dg-input" aria-label="Known-item identifier, 64 hexadecimal characters" placeholder="Known-item identifier (64 characters)" value={sigHash} onChange={(e) => setSigHash(e.target.value)} />
              <input className="dg-input" aria-label="Threat name" placeholder="Threat name" value={sigName} onChange={(e) => setSigName(e.target.value)} />
              <input className="dg-input" aria-label="Signature description (optional)" placeholder="Description (optional)" value={sigDesc} onChange={(e) => setSigDesc(e.target.value)} />
              <div><Button onClick={() => void addSignature()} loading={busy}>Add signature</Button></div>
            </div>
            <ul className="mt-4 divide-y divide-line">
              {(signatures?.signatures ?? []).map((s) => (
                <li key={s.sha256} className="py-3">
                  <p className="text-[13px] font-medium text-ink">{s.name}</p>
                  <p className="mt-0.5 break-all font-mono text-[11px] text-ink-4">{s.sha256}</p>
                  <p className="mt-1 text-[12px] text-ink-3">{s.description}</p>
                  <p className="mt-1 text-[11px] text-ink-4">{s.source} · {s.severity}</p>
                </li>
              ))}
            </ul>
          </Card>
        )}

        {tab === "suppressions" && (
          <Card>
            <h2 className="dg-card-title">False-positive handling</h2>
            <p className="mt-1 text-[13px] text-ink-3">Suppress a heuristic rule after review. Exact signature detections are never suppressed. You can remove any suppression here.</p>
            <div className="mt-4 grid gap-2">
              <input className="dg-input" aria-label="Rule name or item identifier to suppress" placeholder="Rule name or item identifier" value={suppressionValue} onChange={(e) => setSuppressionValue(e.target.value)} />
              <input className="dg-input" aria-label="Reason for this exception" placeholder="Reason for this exception" value={suppressionReason} onChange={(e) => setSuppressionReason(e.target.value)} />
              <div><Button onClick={() => void addSuppression()} loading={busy}>Add exception</Button></div>
            </div>
            {suppressions.length === 0 ? (
              <p className="mt-4 text-[13px] text-ink-4">No false-positive exceptions are active.</p>
            ) : (
              <ul className="mt-4 divide-y divide-line">
                {suppressions.map((item) => (
                  <li key={item.id} className="flex flex-wrap items-center justify-between gap-2 py-3">
                    <div><p className="text-[13px] font-medium text-ink">{item.value}</p><p className="text-[11px] text-ink-4">{item.reason} · {new Date(item.createdAt).toLocaleString()}</p></div>
                    <Button variant="secondary" loading={busy} onClick={() => void callSimple(() => api.ourAvSuppressRemove({ id: item.id }))}>Remove</Button>
                  </li>
                ))}
              </ul>
            )}
          </Card>
        )}

        {tab === "quarantine" && (
          <Card>
            <h2 className="dg-card-title">Our quarantine</h2>
            {quarantine.length === 0 ? (
              <p className="mt-2 text-[13px] text-ink-4">Nothing is quarantined.</p>
            ) : (
              <ul className="mt-3 divide-y divide-line">
                {quarantine.map((q) => (
                  <li key={q.id} className="py-3">
                    <p className="text-[13px] font-medium text-ink">{q.originalName}</p>
                    <p className="mt-0.5 break-all text-[11px] text-ink-4">{q.originalPath}</p>
                    <p className="mt-1 text-[12px] text-ink-3">{q.reason} · {new Date(q.quarantinedAt).toLocaleString()}</p>
                    <div className="mt-2 flex gap-2">
                      <Button variant="secondary" loading={busy} onClick={() => void callSimple(() => api.ourAvQuarantineRestore({ id: q.id }))}>Restore</Button>
                      <Button variant="secondary" loading={busy} onClick={() => { if (window.confirm("Delete this quarantined file permanently?")) void callSimple(() => api.ourAvQuarantineDelete({ id: q.id })); }}>Delete</Button>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </Card>
        )}

        {tab === "firewall" && (
          <>
            <Card>
              <h2 className="dg-card-title">Our firewall rules</h2>
              <p className="mt-1 text-[13px] text-ink-3">
                We own the policy; the OS enforces it. Rules are named DG-* in Windows Firewall and can be reverted there.
              </p>
              <div className="mt-4 grid gap-2">
                <input className="dg-input" aria-label="Firewall rule name" placeholder="Rule name" value={ruleName} onChange={(e) => setRuleName(e.target.value)} />
                <div className="flex flex-wrap gap-2">
                  <select className="dg-input" aria-label="Rule direction" value={ruleDirection} onChange={(e) => setRuleDirection(e.target.value as "in" | "out")}>
                    <option value="in">Inbound</option><option value="out">Outbound</option>
                  </select>
                  <select className="dg-input" aria-label="Rule action" value={ruleAction} onChange={(e) => setRuleAction(e.target.value as "allow" | "block")}>
                    <option value="block">Block</option><option value="allow">Allow</option>
                  </select>
                  <select className="dg-input" aria-label="Rule protocol" value={ruleProtocol} onChange={(e) => setRuleProtocol(e.target.value as "tcp" | "udp" | "any")}>
                    <option value="any">Any protocol</option><option value="tcp">TCP</option><option value="udp">UDP</option>
                  </select>
                  <input className="dg-input w-28" aria-label="Port (optional)" placeholder="Port" value={rulePort} onChange={(e) => setRulePort(e.target.value)} />
                </div>
                <div><Button onClick={() => void addRule()} loading={busy}>Add rule</Button></div>
              </div>
              {rules.length > 0 && (
                <ul className="mt-4 divide-y divide-line">
                  {rules.map((r) => (
                    <li key={r.id} className="flex flex-wrap items-center justify-between gap-2 py-3">
                      <div>
                        <p className="text-[13px] font-medium text-ink">{r.name}</p>
                        <p className="mt-0.5 text-[11px] text-ink-4">
                          {r.direction} · {r.action} · {r.protocol}{r.port ? ` · port ${r.port}` : ""} · {r.enabled ? "enabled" : "disabled"}
                        </p>
                      </div>
                      <div className="flex gap-2">
                        <Button variant="secondary" loading={busy} onClick={() => void callSimple(() => api.ourAvFirewallToggle({ id: r.id, enabled: !r.enabled }))}>
                          {r.enabled ? "Disable" : "Enable"}
                        </Button>
                        <Button variant="secondary" loading={busy} onClick={() => void callSimple(() => api.ourAvFirewallRemove({ id: r.id }))}>Remove</Button>
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </Card>
            <Card>
              <h2 className="dg-card-title">Apply / revert</h2>
              <p className="mt-1 text-[13px] text-ink-3">Applying needs administrator rights. Every rule is reversible.</p>
              <div className="mt-4 flex flex-wrap gap-2">
                <Button onClick={() => void syncFirewall()} loading={busy}>Apply rules to OS firewall</Button>
                <Button variant="secondary" loading={busy} onClick={() => { if (window.confirm("Remove all Digital Guardian rules from the OS firewall?")) void callSimple(() => api.ourAvFirewallRevert()); }}>
                  Revert all
                </Button>
              </div>
              {syncResult && (
                <div className="mt-4 border-t border-line pt-3">
                  <p className="text-[12.5px] text-ink-3">{syncResult.note}</p>
                  {syncResult.results.map((r) => (
                    <p key={r.id} className="mt-1 text-[12px] text-ink-4">{r.name}: {r.message}</p>
                  ))}
                </div>
              )}
            </Card>
          </>
        )}
      </div>
    </>
  );
}
