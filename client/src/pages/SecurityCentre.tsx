/**
 * Unified Security Centre.
 *
 * A single view assembled exclusively from live IPC results. If a source is
 * unavailable, the section says so and gives the reason - it never substitutes
 * a plausible-looking state. No value here is inferred from a default or a
 * previous successful check.
 */

import { useCallback, useEffect, useState } from "react";
import { Card, ErrorBanner, Metric, NoticeBanner, PageHeader, ScopeNotice, Spinner } from "../components/ui";
import { api } from "../lib/api";
import type {
  FirewallStatus,
  SystemIntegrityStatus,
  TamperProtectionStatus,
  AntivirusOverview,
  ThreatHistory,
  SpywareAuditReport,
  BrowserSecurityReport,
  SecurityProductsReport,
  OurShieldStatus,
  OurProtectionStatus,
  OurFirewallRule,
  OurBlockEntry,
  OurQuarantineEntry,
  OurScanState,
} from "../lib/api";

interface CentreData {
  integrity: SystemIntegrityStatus | null;
  firewall: FirewallStatus | null;
  tamper: TamperProtectionStatus | null;
  av: AntivirusOverview | null;
  threats: ThreatHistory | null;
  products: SecurityProductsReport | null;
  startup: SpywareAuditReport | null;
  browsers: BrowserSecurityReport | null;
  shield: OurShieldStatus | null;
  scan: OurScanState | null;
  quarantine: OurQuarantineEntry[];
  rules: OurFirewallRule[];
  blocks: OurBlockEntry[];
  protection: OurProtectionStatus | null;
}

const EMPTY: CentreData = {
  integrity: null, firewall: null, tamper: null, av: null, threats: null,
  products: null, startup: null, browsers: null, shield: null, scan: null,
  quarantine: [], rules: [], blocks: [], protection: null,
};

/** Colour a real state only; null/unknown stays neutral. */
function tone(ok: boolean | null): string {
  if (ok === null) return "bg-gray-200 text-gray-700 dark:bg-gray-800 dark:text-gray-300";
  return ok ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300" : "bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300";
}

function State({ value }: { value: boolean | null }) {
  return (
    <span className={`px-1.5 py-[2px] text-[10px] font-bold uppercase tracking-wide ${tone(value)}`}>
      {value === null ? "unknown" : value ? "on" : "off"}
    </span>
  );
}

export function SecurityCentre() {
  const [data, setData] = useState<CentreData>(EMPTY);
  const [loading, setLoading] = useState(true);
  const [errors, setErrors] = useState<string[]>([]);
  const [checkedAt, setCheckedAt] = useState<string | null>(null);

  const load = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    setErrors([]);
    // Each source is isolated: one failed IPC call must not hide the others.
    const jobs = [
      ["system integrity", () => api.systemIntegrityStatus()],
      ["firewall status", () => api.firewallStatus()],
      ["tamper protection", () => api.tamperProtectionStatus()],
      ["antivirus overview", () => api.avOverview()],
      ["threat history", () => api.avThreatHistory()],
      ["security products", () => api.securityProducts()],
      ["startup audit", () => api.spywareAudit()],
      ["browser audit", () => api.browserAudit()],
      ["file shield", () => api.ourAvShieldStatus()],
      ["engine status", () => api.ourAvStatus()],
      ["quarantine", () => api.ourAvQuarantineList()],
      ["our firewall rules", () => api.ourAvFirewallRules()],
      ["blocklist", () => api.ourAvBlocklist()],
      ["protection service", () => api.protectServiceStatus()],
    ] as const;

    const results = await Promise.allSettled(jobs.map(([, fn]) => fn()));
    const next = { ...EMPTY };
    const failed: string[] = [];
    results.forEach((result, i) => {
      const name = jobs[i]?.[0] ?? `source ${i}`;
      if (result.status === "fulfilled") {
        const value = result.value;
        switch (name) {
          case "system integrity": next.integrity = value as SystemIntegrityStatus; break;
          case "firewall status": next.firewall = value as FirewallStatus; break;
          case "tamper protection": next.tamper = value as TamperProtectionStatus; break;
          case "antivirus overview": next.av = value as AntivirusOverview; break;
          case "threat history": next.threats = value as ThreatHistory; break;
          case "security products": next.products = value as SecurityProductsReport; break;
          case "startup audit": next.startup = value as SpywareAuditReport; break;
          case "browser audit": next.browsers = value as BrowserSecurityReport; break;
          case "file shield": next.shield = value as OurShieldStatus; break;
          case "engine status": next.scan = value as OurScanState; break;
          case "quarantine": next.quarantine = value as OurQuarantineEntry[]; break;
          case "our firewall rules": next.rules = value as OurFirewallRule[]; break;
          case "blocklist": next.blocks = value as OurBlockEntry[]; break;
          case "protection service": next.protection = value as OurProtectionStatus; break;
        }
      } else {
        failed.push(`${name}: ${result.reason instanceof Error ? result.reason.message : String(result.reason)}`);
      }
    });
    setData(next);
    setErrors(failed);
    setCheckedAt(new Date().toISOString());
    setLoading(false);
  }, []);

  useEffect(() => { void load(); }, [load]);

  // Keep the dashboard current. Silent refreshes do not flash a spinner or
  // blank the panels, so a long-lived window never shows stale security state.
  useEffect(() => {
    if (loading) return;
    const timer = setInterval(() => void load(true), 60_000);
    return () => clearInterval(timer);
  }, [load, loading]);

  const flags = (data.protection?.events ?? []).filter((e) =>
    ["process-flag", "network-flag", "persistence-change", "integrity-change", "monitor-error"].includes(e.kind),
  );
  const highFindings = (data.startup?.findings ?? []).filter((f) => f.severity === "high" || f.severity === "medium");
  const enabledRules = data.rules.filter((r) => r.enabled).length;
  const enabledBlocks = data.blocks.filter((b) => b.enabled).length;
  const startupOn = data.integrity?.checks.find((c) => c.id === "secure-boot");
  const encryption = data.integrity?.checks.find((c) => c.id === "bitlocker");
  const uac = data.integrity?.checks.find((c) => c.id === "uac");
  const integrity = data.integrity?.checks.find((c) => c.id === "package-integrity");

  return (
    <>
      <PageHeader
        title="Security Centre"
        description="One view of the machine's real security state. Every value comes from a live query; unavailable sources say so instead of guessing."
        action={<button onClick={() => void load()} className="border border-rule bg-surface px-4 py-2 text-sm text-ink hover:bg-sunk">Refresh</button>}
      />

      <div className="max-w-4xl space-y-5">
        {loading && <Spinner label="Reading security state" />}
        {errors.length > 0 && <ErrorBanner message={`Some sources could not be read: ${errors.join(" · ")}`} onRetry={load} />}
        {checkedAt && <p className="text-[11.5px] text-ink-4">Last read: {new Date(checkedAt).toLocaleString()} · refreshes automatically every 60 seconds</p>}

        <ScopeNotice>
          This dashboard <strong>reports</strong> system state and our own engine state. It is not a guarantee of safety
          and it is not an antivirus replacement. A missing query is displayed as unavailable, never as "secure".
        </ScopeNotice>

        {/* 1. Posture */}
        <Card>
          <h2 className="text-[15px] font-semibold">System security posture</h2>
          <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-4">
            <Metric label="Secure Boot" value={startupOn ? startupOn.status : "unavailable"} hint="firmware check" />
            <Metric label="Drive encryption" value={encryption ? encryption.status : "unavailable"} hint="BitLocker" />
            <Metric label="UAC" value={uac ? uac.status : "unavailable"} hint="privilege prompt" />
            <Metric label="App files" value={integrity ? integrity.status : "unavailable"} hint="build manifest" />
          </div>
          {!data.integrity && <p className="dg-hint mt-2">Platform check unavailable: no result was returned.</p>}
          {data.products && (
            <p className="dg-hint mt-2">
              Security products reported by the OS: {data.products.available ? data.products.products.length : "unavailable"}.
              {" "}{data.products.note}
            </p>
          )}
        </Card>

        {/* 2. Firewall */}
        <Card>
          <h2 className="text-[15px] font-semibold">Firewall</h2>
          {data.firewall ? (
            <>
              <div className="mt-3 flex flex-wrap gap-2">
                {data.firewall.profiles.length === 0 ? (
                  <span className="text-[13px] text-ink-4">No profiles reported.</span>
                ) : data.firewall.profiles.map((p) => (
                  <span key={p.name} className="flex items-center gap-2 border border-line px-2.5 py-1.5 text-[12px] text-ink-3">
                    {p.name} <State value={p.enabled} />
                  </span>
                ))}
              </div>
              <p className="dg-hint mt-2">{data.firewall.note} {data.firewall.manageHint}</p>
            </>
          ) : <p className="mt-2 text-[13px] text-ink-4">Firewall status unavailable.</p>}
          <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-3">
            <Metric label="Our rules (enabled)" value={enabledRules} hint={`${data.rules.length} saved`} />
            <Metric label="Blocklist (enabled)" value={enabledBlocks} hint={`${data.blocks.length} saved`} />
            <Metric label="OS profiles" value={data.firewall?.profiles.length ?? "—"} hint="Windows Firewall" />
          </div>
        </Card>

        {/* 3. OS protection */}
        <Card>
          <h2 className="text-[15px] font-semibold">Operating-system protection</h2>
          {data.av ? (
            <>
              <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
                <Metric label="Engine detected" value={data.av.available ? data.av.engineName : "unavailable"} hint={data.av.reason ?? "OS query"} />
                <Metric label="Real-time" value={data.av.realTimeProtection === null ? "unknown" : data.av.realTimeProtection ? "on" : "off"} hint="reported by OS engine" />
                <Metric label="Signature age" value={data.av.signatureAgeDays ?? "—"} hint="days since update" />
                <Metric label="Tamper protection" value={data.tamper?.enabled === null || !data.tamper ? "unknown" : data.tamper.enabled ? "on" : "off"} hint="Microsoft-controlled" />
              </div>
              <p className="dg-hint mt-2">{data.av.note}</p>
              {data.tamper && <p className="dg-hint">{data.tamper.note} {data.tamper.manageHint}</p>}
            </>
          ) : <p className="mt-2 text-[13px] text-ink-4">No OS antivirus state could be read.</p>}
        </Card>

        {/* 4. Startup audit */}
        <Card>
          <h2 className="text-[15px] font-semibold">Startup application audit</h2>
          {data.startup ? (
            <>
              <p className="mt-1 text-[13px] text-ink-3">
                {data.startup.startupEntries.length} startup entr{data.startup.startupEntries.length === 1 ? "y" : "ies"} ·{" "}
                {data.startup.findings.length} finding(s) · checked {new Date(data.startup.checkedAt).toLocaleString()}
                {data.startup.partial ? " · partial audit" : ""}
              </p>
              {highFindings.length === 0 ? (
                <p className="mt-2 text-[13px] text-ink-4">No medium or high findings in the last audit.</p>
              ) : (
                <ul className="mt-3 divide-y divide-line">
                  {highFindings.map((f) => (
                    <li key={f.id} className="py-2.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-[13px] font-medium text-ink">{f.title}</span>
                        <span className="px-1.5 py-[2px] text-[10px] font-bold uppercase tracking-wide bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300">{f.severity}</span>
                      </div>
                      <p className="mt-1 text-[12px] text-ink-3">{f.detail}</p>
                      {f.recommendedAction && <p className="mt-1 text-[11.5px] text-ink-4">Recommended: {f.recommendedAction}</p>}
                    </li>
                  ))}
                </ul>
              )}
              <p className="dg-hint mt-3">{data.startup.limitations.join(" ")}</p>
            </>
          ) : <p className="mt-2 text-[13px] text-ink-4">Startup audit unavailable.</p>}
        </Card>

        {/* 5. File protection */}
        <Card>
          <h2 className="text-[15px] font-semibold">File protection</h2>
          <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
            <Metric label="Our engine" value={data.scan ? data.scan.signatureCount : "—"} hint="signatures loaded" />
            <Metric label="File shield" value={data.shield?.running ? "active" : data.shield ? "stopped" : "unavailable"} hint={`${data.shield?.watchedPaths.length ?? 0} folders`} />
            <Metric label="Quarantine" value={data.quarantine.length} hint="files held locally" />
            <Metric label="Protection service" value={data.protection?.running ? "running" : data.protection ? "stopped" : "unavailable"} hint={`${data.protection?.events.length ?? 0} events`} />
          </div>
          {data.shield && <p className="dg-hint mt-2">{data.shield.note}</p>}
          {data.protection && <p className="dg-hint">{data.protection.note}</p>}
        </Card>

        {/* 6. Suspicious activity */}
        <Card>
          <h2 className="text-[15px] font-semibold">Suspicious activity notifications</h2>
          {flags.length === 0 && (data.av?.protectionEvents.length ?? 0) === 0 ? (
            <p className="mt-2 text-[13px] text-ink-4">No events recorded by any monitor.</p>
          ) : (
            <ul className="mt-3 divide-y divide-line">
              {flags.slice(0, 20).map((e) => (
                <li key={e.id} className="py-2.5">
                  <p className="text-[11px] font-bold uppercase tracking-wide text-brand">{e.kind.replace(/-/g, " ")} · {new Date(e.at).toLocaleString()}</p>
                  <p className="mt-1 text-[12.5px] text-ink-3">{e.detail}</p>
                </li>
              ))}
              {(data.av?.protectionEvents ?? []).map((e, i) => (
                <li key={`pe-${i}`} className="py-2.5">
                  <p className="text-[11px] font-bold uppercase tracking-wide text-brand">OS protection change · {new Date(e.at).toLocaleString()}</p>
                  <p className="mt-1 text-[12.5px] text-ink-3">{e.message}</p>
                </li>
              ))}
            </ul>
          )}
        </Card>

        {/* 7. Browser protection */}
        <Card>
          <h2 className="text-[15px] font-semibold">Browser protection</h2>
          {data.browsers ? (
            <>
              <p className="mt-1 text-[13px] text-ink-3">Audited {new Date(data.browsers.checkedAt).toLocaleString()}. The companion AdBlock extension is managed separately in Chrome.</p>
              <ul className="mt-3 divide-y divide-line">
                {data.browsers.browsers.map((b) => (
                  <li key={b.name} className="py-2.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-[13px] font-medium text-ink">{b.name}</span>
                      <State value={b.found ? true : null} />
                    </div>
                    {b.found && b.settings.map((s) => (
                      <p key={s.name} className="mt-1 text-[12px] text-ink-3">{s.name}: <State value={s.value} /> {s.detail}</p>
                    ))}
                  </li>
                ))}
              </ul>
              <p className="dg-hint mt-3">{data.browsers.limitations.join(" ")}</p>
            </>
          ) : <p className="mt-2 text-[13px] text-ink-4">Browser audit unavailable.</p>}
        </Card>

        {/* 8. History */}
        <Card>
          <h2 className="text-[15px] font-semibold">Security history</h2>
          {data.threats?.available ? (
            data.threats.records.length === 0 ? (
              <p className="mt-2 text-[13px] text-ink-4">The OS engine reports no detections in its history.</p>
            ) : (
              <ul className="mt-3 divide-y divide-line">
                {data.threats.records.slice(0, 20).map((r) => (
                  <li key={r.id} className="py-2.5">
                    <p className="text-[13px] font-medium text-ink">{r.name} <span className="text-[11px] text-ink-4">· {r.source}</span></p>
                    <p className="mt-1 text-[12px] text-ink-3">{r.path ?? "path not reported"} · {new Date(r.detectedAt).toLocaleString()}</p>
                    {r.remediation && <p className="mt-1 text-[11.5px] text-ink-4">Remediation: {r.remediation}</p>}
                  </li>
                ))}
              </ul>
            )
          ) : (
            <NoticeBanner>{data.threats?.note ?? "Threat history could not be read."}</NoticeBanner>
          )}
          <p className="dg-hint mt-3">Our own scan verdict: {data.scan?.risk?.verdict ?? "no data"}. Findings from our engine are listed in Our Shield.</p>
        </Card>
      </div>
    </>
  );
}
