/**
 * Antivirus suite.
 *
 * A product-shaped view of the REAL engine on this machine (Microsoft Defender
 * or ClamAV): protection status, full system scan with live status, threat
 * history, signature updates, scheduled scans and real-time protection
 * monitoring. This app is not the engine - the banner says so on every screen.
 */

import { useCallback, useEffect, useState } from "react";
import { Button, Card, EmptyState, ErrorBanner, NoticeBanner, PageHeader, ScopeNotice, Spinner } from "../components/ui";
import { api } from "../lib/api";
import type {
  AntivirusOverview,
  FullScanStatus,
  ThreatHistory,
  ProtectionEvent,
  ScheduleSettings,
} from "../lib/api";

export function Antivirus() {
  const [overview, setOverview] = useState<AntivirusOverview | null>(null);
  const [scan, setScan] = useState<FullScanStatus | null>(null);
  const [history, setHistory] = useState<ThreatHistory | null>(null);
  const [events, setEvents] = useState<ProtectionEvent[]>([]);
  const [schedule, setSchedule] = useState<ScheduleSettings | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [o, s, h, e, sch] = await Promise.all([
        api.avOverview(),
        api.avFullScanStatus(),
        api.avThreatHistory(),
        api.avProtectionEvents(),
        api.scanScheduleGet(),
      ]);
      setOverview(o);
      setScan(s);
      setHistory(h);
      setEvents(e);
      setSchedule(sch);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load antivirus status.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  // Poll full-scan status while one is running.
  useEffect(() => {
    if (scan?.state !== "running") return;
    const timer = setInterval(async () => {
      try { setScan(await api.avFullScanStatus()); } catch { /* keep polling */ }
    }, 4000);
    return () => clearInterval(timer);
  }, [scan?.state]);

  async function startScan() {
    setBusy(true);
    setNotice(null);
    setError(null);
    try {
      const r = await api.avFullScanStart();
      setNotice(r.message);
      if (r.started) setScan(await api.avFullScanStatus());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not start the full scan.");
    } finally {
      setBusy(false);
    }
  }

  async function updateSignatures() {
    setBusy(true);
    setNotice(null);
    setError(null);
    try {
      const r = await api.avUpdateSignatures();
      setNotice(r.message);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not update signatures.");
    } finally {
      setBusy(false);
    }
  }

  async function updateSchedule(patch: Partial<ScheduleSettings>) {
    setBusy(true);
    setError(null);
    try {
      const next = await api.scanScheduleSet(patch);
      setSchedule(next);
      setNotice(patch.enabled ? "Automatic scans enabled." : "Automatic scans disabled.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not update the schedule.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <PageHeader
        title="Antivirus"
        description="System scans, threat history and real-time protection monitoring — driven by the real engine on this machine."
      />

      <div className="max-w-3xl space-y-5">
        {error && <ErrorBanner message={error} onRetry={load} />}
        {notice && <NoticeBanner>{notice}</NoticeBanner>}

        <ScopeNotice>
          <strong>This app is not your device's security engine.</strong> It works with the protection already installed
          on your machine; detection and removal are performed there. This screen gives you one place to see and
          control it.
        </ScopeNotice>

        {loading && <Spinner label="Checking your antivirus" />}

        {!loading && overview && (
          <>
            {/* Protection status */}
            <Card>
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <h2 className="text-[15px] font-semibold">Protection status</h2>
                  <p className="mt-1.5 text-[13.5px] text-ink-3">
                    Engine: <span className="font-medium text-ink">{overview.engineName}</span>
                  </p>
                  {overview.reason && <p className="mt-1 text-[12.5px] text-amber-700 dark:text-amber-400">{overview.reason}</p>}
                </div>
                <span className={`px-2 py-[3px] text-[10px] font-bold uppercase tracking-wider ${
                  overview.available
                    ? overview.realTimeProtection === false
                      ? "bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-300"
                      : "bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300"
                    : "bg-gray-200 text-gray-700 dark:bg-gray-800 dark:text-gray-300"
                }`}>
                  {overview.available
                    ? overview.realTimeProtection === false ? "At risk" : "Protected"
                    : "No engine"}
                </span>
              </div>
              <dl className="mt-4 grid grid-cols-2 gap-3 text-[12.5px] sm:grid-cols-3">
                <div>
                  <dt className="text-ink-4">Real-time protection</dt>
                  <dd className="mt-0.5 font-medium text-ink">
                    {overview.realTimeProtection === null ? "Unknown" : overview.realTimeProtection ? "On" : "Off"}
                  </dd>
                </div>
                <div>
                  <dt className="text-ink-4">Signatures age</dt>
                  <dd className="mt-0.5 font-medium text-ink">
                    {overview.signatureAgeDays === null ? "Unknown" : `${overview.signatureAgeDays} day${overview.signatureAgeDays === 1 ? "" : "s"}`}
                  </dd>
                </div>
                <div>
                  <dt className="text-ink-4">AV products found</dt>
                  <dd className="mt-0.5 font-medium text-ink">{overview.productCount}</dd>
                </div>
              </dl>
              <div className="mt-4">
                <Button variant="secondary" onClick={updateSignatures} loading={busy} disabled={!overview.available}>
                  Update signatures
                </Button>
              </div>
            </Card>

            {/* Full system scan */}
            <Card>
              <h2 className="text-[15px] font-semibold">Full system scan</h2>
              <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
                Runs your engine's own full-system scan across the whole machine. It can take 30+ minutes on a large
                disk and continues in the background.
              </p>
              {scan && (
                <div className="mt-4 border border-line bg-sunk px-4 py-3">
                  <p className="text-[13px] font-medium text-ink">
                    Status: <span className="uppercase">{scan.state}</span>
                    {scan.threatsFound > 0 ? ` · ${scan.threatsFound} threat(s)` : ""}
                  </p>
                  <p className="mt-1 text-[12.5px] text-ink-3">{scan.message}</p>
                  {scan.startedAt && <p className="mt-1 text-[11.5px] text-ink-4">Started {new Date(scan.startedAt).toLocaleString()}</p>}
                </div>
              )}
              <div className="mt-4">
                <Button onClick={startScan} loading={busy || scan?.state === "running"} disabled={!overview.available || scan?.state === "running"}>
                  Start full system scan
                </Button>
              </div>
            </Card>

            {/* Threat history */}
            <Card>
              <h2 className="text-[15px] font-semibold">Threat history</h2>
              {history && <p className="mt-1.5 text-[12.5px] text-ink-3">{history.note}</p>}
              {history && history.records.length > 0 ? (
                <ul className="mt-4 divide-y divide-line">
                  {history.records.map((r) => (
                    <li key={r.id} className="py-3">
                      <p className="text-[13.5px] font-medium text-ink">{r.name}</p>
                      <p className="mt-0.5 text-[12px] text-ink-4">
                        {r.source} · {new Date(r.detectedAt).toLocaleString()}
                        {r.path ? ` · ${r.path}` : ""}
                      </p>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-4 text-[13px] text-ink-4">No detections recorded or history unavailable.</p>
              )}
            </Card>

            {/* Protection monitor */}
            <Card>
              <h2 className="text-[15px] font-semibold">Real-time protection monitor</h2>
              <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
                Watches your engine's protection state every 5 minutes and records any change.
              </p>
              {events.length > 0 ? (
                <ul className="mt-4 divide-y divide-line">
                  {events.slice(0, 10).map((e, i) => (
                    <li key={i} className="py-2.5 text-[12.5px]">
                      <span className="text-ink-4">{new Date(e.at).toLocaleString()} — </span>
                      <span className={e.realTimeProtection === false ? "text-red-700 dark:text-red-400" : "text-ink-3"}>{e.message}</span>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-4 text-[13px] text-ink-4">No protection-state changes observed yet.</p>
              )}
            </Card>

            {/* Scheduled scans */}
            <Card>
              <h2 className="text-[15px] font-semibold">Automatic scans</h2>
              <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
                Run a full system scan on a recurring schedule. The main process keeps the timer, so it runs even
                with the window closed.
              </p>
              {schedule && (
                <div className="mt-4 space-y-3">
                  <div className="flex flex-wrap items-center gap-3">
                    <label className="flex items-center gap-2 text-[13.5px] text-ink-2">
                      <input
                        type="checkbox"
                        checked={schedule.enabled}
                        onChange={(e) => void updateSchedule({ enabled: e.target.checked })}
                        className="h-4 w-4 accent-brand"
                      />
                      Enable scheduled full scans
                    </label>
                    <label className="flex items-center gap-2 text-[13.5px] text-ink-2">
                      Every
                      <select
                        className="dg-input py-1"
                        value={schedule.intervalHours}
                        onChange={(e) => void updateSchedule({ intervalHours: Number(e.target.value) })}
                      >
                        <option value={6}>6 hours</option>
                        <option value={12}>12 hours</option>
                        <option value={24}>24 hours</option>
                        <option value={72}>3 days</option>
                        <option value={168}>1 week</option>
                      </select>
                    </label>
                  </div>
                  {schedule.lastRunAt && (
                    <p className="text-[12px] text-ink-4">
                      Last run {new Date(schedule.lastRunAt).toLocaleString()} · {schedule.lastResult}
                    </p>
                  )}
                </div>
              )}
            </Card>

            <ScopeNotice>
              A scheduled or full scan is performed by your OS antivirus, not by this app. No engine means no scan —
              the app will say so rather than showing a reassuring result it did not earn. Compliance and malware
              removal remain the responsibility of your real security product.
            </ScopeNotice>
          </>
        )}
      </div>
    </>
  );
}
