/**
 * Scan: antivirus, scheduling, quarantine and shredding.
 *
 * The most important thing on this page is what it says Digital Guardian *cannot* do.
 *
 * Digital Guardian ships no malware engine. Every detection it reports comes from
 * Microsoft Defender or ClamAV - software that is already on the machine and
 * maintained by someone else. That is a deliberate limit, stated plainly here
 * rather than hidden: a homegrown scanner that reports "clean" would be far
 * more dangerous than no scanner, because the user would believe it.
 *
 * For the same reason there is no "real-time protection" switch. Watching every
 * file write needs a kernel driver and a signed security product. A toggle that
 * looked enabled and protected nothing would be the worst thing this
 * application could ship.
 */

import { useCallback, useEffect, useState } from "react";
import { Button, Card, ErrorBanner, NoticeBanner, PageHeader, ScopeNotice, Spinner } from "../components/ui";
import { api } from "../lib/api";
import { scanIntervalChoices, scanIntervalLabel } from "../lib/scanIntervals";
import type { EngineStatus, QuarantineItem, ScanResult, ScheduleSettings } from "@nalorel/shared";

export function Scan() {
  const [engine, setEngine] = useState<EngineStatus | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [quarantine, setQuarantine] = useState<QuarantineItem[]>([]);
  const [schedule, setSchedule] = useState<ScheduleSettings | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  /** Restoring needs the original path, which the stored name encodes. */
  const [restoreTarget, setRestoreTarget] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [status, items, sched] = await Promise.all([
        api.scanEngineStatus(),
        api.scanQuarantineList(),
        api.scanScheduleGet(),
      ]);
      setEngine(status);
      setQuarantine(items);
      setSchedule(sched);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not read the scan status.");
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function chooseFiles() {
    setBusy(true);
    try {
      const picked = await api.selectFile({ accept: ["*"], maxBytes: 0 });
      if (picked.canceled || !picked.path) return;

      setNotice(null);
      const scan = await api.scanPaths([picked.path]);
      setResult(scan);
      if (scan.verdict === "detected") {
        // Offer to act rather than acting. Moving a user's file without asking
        // would be a surprising and potentially destructive surprise.
        const move = window.confirm(
          "A threat was detected. Move this file to quarantine now?\n\nIf you decline, it stays where it is and you can quarantine it from the list below.",
        );
        if (move) {
          const result = await api.scanQuarantineAdd(picked.path);
          setNotice(result.message);
          await load();
        } else {
          setNotice("Threat detected. The file was left in place - quarantine it from the list below when you are ready.");
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "The scan could not run.");
    } finally {
      setBusy(false);
    }
  }

  async function toggleSchedule() {
    if (!schedule) return;
    setBusy(true);
    setError(null);
    try {
      const target = schedule.targetPath ?? (await api.selectFile({ accept: ["dir"], maxBytes: 0 })).path;
      if (!target) {
        setNotice("Pick the folder you want scanned on a schedule.");
        return;
      }
      const next = await api.scanScheduleSet({
        enabled: !schedule.enabled,
        targetPath: target,
        intervalHours: schedule.intervalHours,
      });
      setSchedule(next);
      setNotice(next.enabled ? `Scheduled every ${next.intervalHours} hours.` : "Scheduled scans turned off.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not change the schedule.");
    } finally {
      setBusy(false);
    }
  }

  async function changeInterval(hours: number) {
    setError(null);
    try {
      setSchedule(await api.scanScheduleSet({ intervalHours: hours }));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not change the scan interval.");
    }
  }

  async function restoreQuarantined(name: string) {
    try {
      const picked = await api.selectFile({ accept: ["*"], maxBytes: 0 });
      if (picked.canceled || !picked.path) return;
      setRestoreTarget(picked.path);
      const move = await api.scanQuarantineRestore(name, picked.path);
      setNotice(move.message);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not restore that file.");
    }
  }

  async function deleteQuarantined(name: string) {
    if (!window.confirm("Delete this permanently? It cannot be recovered.")) return;
    try {
      const gone = await api.scanQuarantineDelete(name);
      setNotice(gone.message);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not delete that file.");
    }
  }

  async function shredFile() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const picked = await api.selectFile({ accept: ["*"], maxBytes: 0 });
      if (picked.canceled || !picked.path) return;

      const answer = await api.scanShred(picked.path);
      setNotice(answer.message);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not shred that file.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <PageHeader
        title="Scan"
        description="Checks files using the antivirus already installed on this computer."
      />

      <div className="max-w-2xl space-y-5">
        {error && <ErrorBanner message={error} onRetry={load} />}
        {notice && <NoticeBanner>{notice}</NoticeBanner>}

        {/* --- Engine status ---------------------------------------------- */}
        <Card>
          <h2 className="dg-card-title">What is protecting this computer</h2>

          {!engine ? (
            <Spinner label="Checking your antivirus" />
          ) : (
            <>
              <div className="mt-4 flex flex-wrap items-start justify-between gap-3 border border-line px-4 py-3.5">
                <div>
                  <div className="text-[13.5px] font-medium">{engine.name}</div>
                  <div className="mt-0.5 text-[12.5px] text-ink-4">
                    {engine.available
                      ? engine.realTimeProtection === true
                        ? "Active, with real-time protection on"
                        : "Available"
                      : "Not available"}
                    {engine.signatureAgeDays !== null && engine.signatureAgeDays >= 0 && (
                      <> · signatures {engine.signatureAgeDays === 0 ? "updated today" : `updated ${engine.signatureAgeDays} day${engine.signatureAgeDays === 1 ? "" : "s"} ago`}</>
                    )}
                  </div>
                </div>
                <span
                  className={`dg-badge ${
                    engine.available ? "dg-badge-success" : "dg-badge-danger"
                  }`}
                >
                  {engine.available ? "Active" : "Unavailable"}
                </span>
              </div>

              {!engine.available && engine.reason && (
                <p className="dg-callout-warn mt-3">{engine.reason}</p>
              )}
            </>
          )}

          <ScopeNotice>
            Digital Guardian does not include a malware engine, and will not ship one that gives false reassurance. Every result
            below comes from {engine?.name ?? "your operating system"} — software that is already installed, already
            running, and updated by someone whose job that is.
          </ScopeNotice>
        </Card>

        {/* --- Real-time: the refusal ------------------------------------ */}
        {engine && (
          <Card>
            <h2 className="dg-card-title">Real-time protection</h2>
            <div className="mt-4 flex flex-wrap items-start justify-between gap-3 border border-line px-4 py-3.5">
              <div className="min-w-0">
                <div className="text-[13.5px] font-medium">Not provided by Digital Guardian</div>
                <p className="mt-1.5 text-[12.5px] leading-relaxed text-ink-4">
                  {engine.realTimeScanningReason}
                </p>
              </div>
              <span className="dg-badge dg-badge-neutral shrink-0">
                Unavailable
              </span>
            </div>

            {engine.realTimeProtection === true && (
              <p className="mt-3 text-[12.5px] leading-relaxed text-brand-tint-ink">
                Good news: {engine.name} already has real-time protection running, and it covers everything on this
                machine. That is the coverage people expect this switch to give.
              </p>
            )}
          </Card>
        )}

        {/* --- Scan a file ------------------------------------------------ */}
        <Card>
          <h2 className="dg-card-title">Scan a file</h2>
          <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
            Pick any file. If something is detected, you will be offered the chance to move it to quarantine.
          </p>
          <Button className="mt-4" loading={busy} disabled={!engine?.available} onClick={chooseFiles}>
            Choose a file to scan
          </Button>
          {!engine?.available && (
            <p className="dg-hint">
              Scanning is unavailable because there is no antivirus engine on this machine to ask.
            </p>
          )}

          {result && (
            <div className="mt-4 border border-line px-4 py-3.5">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className={`dg-badge ${
                    result.verdict === "clean"
                      ? "dg-badge-success"
                      : result.verdict === "detected"
                        ? "dg-badge-danger"
                        : result.verdict === "unavailable"
                          ? "dg-badge-warn"
                          : "dg-badge-neutral"
                  }`}
                >
                  {result.verdict === "clean"
                    ? "Nothing found"
                    : result.verdict === "detected"
                      ? "Threats detected"
                      : result.verdict === "unavailable"
                        ? "Could not scan"
                        : "Scan did not complete"}
                </span>
                <span className="text-[11.5px] tabular-nums text-ink-4">
                  {result.engine} · {result.durationMs.toLocaleString()} ms
                </span>
              </div>
              <p className="mt-2 text-[12.5px] leading-relaxed text-ink-3">
                {result.message}
              </p>

              {result.threats.length > 0 && (
                <ul className="mt-3 space-y-1.5 border-t border-line pt-3">
                  {result.threats.map((threat) => (
                    <li key={threat.path + threat.name} className="text-[12.5px]">
                      <span className="font-medium">{threat.name}</span>
                      <span className="ml-2 break-all font-mono text-[11.5px] text-ink-4">
                        {threat.path}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </Card>

        {/* --- Scheduled scans -------------------------------------------- */}
        <Card>
          <h2 className="dg-card-title">Scheduled scans</h2>
          <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
            Runs automatically in the background. It keeps working with this window closed.
          </p>

          {schedule && (
            <>
              <div className="mt-4 flex flex-wrap items-start justify-between gap-3 border border-line px-4 py-3.5">
                <div className="min-w-0">
                  <div className="text-[13.5px] font-medium">
                    {schedule.enabled ? "Scheduled" : "Not scheduled"}
                  </div>
                  <div className="mt-0.5 break-all text-[12.5px] text-ink-4">
                    {schedule.targetPath ?? "No folder chosen yet"}
                  </div>
                  {schedule.enabled && schedule.nextRunAt && (
                    <div className="mt-0.5 text-[12.5px] text-ink-4">
                      Every {schedule.intervalHours} hour{schedule.intervalHours === 1 ? "" : "s"} · next{" "}
                      {new Date(schedule.nextRunAt).toLocaleString()}
                    </div>
                  )}
                  {schedule.lastResult && (
                    <div className="mt-0.5 text-[12.5px] text-ink-4">
                      Last run: {schedule.lastResult}
                    </div>
                  )}
                </div>
                <Button variant="secondary" loading={busy} onClick={toggleSchedule}>
                  {schedule.enabled ? "Turn off" : "Choose folder & schedule"}
                </Button>
              </div>

              <div className="mt-3 flex flex-wrap items-end gap-2">
                <div className="w-40">
                  <label htmlFor="scan-interval" className="dg-label">
                    Every (hours)
                  </label>
                  <select
                    id="scan-interval"
                    className="dg-input"
                    value={schedule.intervalHours}
                    onChange={(e) => void changeInterval(Number(e.target.value))}
                  >
                    {scanIntervalChoices(schedule.intervalHours).map((hours) => (
                      <option key={hours} value={hours}>
                        {scanIntervalLabel(hours)}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
            </>
          )}
        </Card>

        {/* --- Quarantine ------------------------------------------------- */}
        <Card>
          <h2 className="dg-card-title">Quarantine</h2>
          <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
            Files moved here are renamed so nothing will run them. They stay on disk until you delete them.
          </p>

          {quarantine.length === 0 ? (
            <p className="dg-hint mt-3">Nothing is quarantined.</p>
          ) : (
            <ul className="mt-4 divide-y divide-line">
              {quarantine.map((item) => (
                <li
                  key={item.name}
                  className="flex flex-wrap items-center justify-between gap-3 py-3 transition-colors hover:bg-sunk/60"
                >
                  <div className="min-w-0">
                    <div className="break-all font-mono text-[12px]">{item.name}</div>
                    <div className="text-[11.5px] tabular-nums text-ink-4">
                      {(item.size / 1024).toFixed(1)} KB · {new Date(item.quarantinedAt).toLocaleString()}
                    </div>
                  </div>
                  <div className="flex shrink-0 gap-1.5">
                    <Button
                      variant="ghost"
                      onClick={() => void restoreQuarantined(item.name)}
                    >
                      Restore
                    </Button>
                    <Button
                      variant="danger"
                      onClick={() => void deleteQuarantined(item.name)}
                    >
                      Delete
                    </Button>
                  </div>
                </li>
              ))}
            </ul>
          )}
          {restoreTarget && <span className="sr-only">Restoring to {restoreTarget}</span>}
        </Card>

        {/* --- Shredder ---------------------------------------------------- */}
        <Card>
          <h2 className="dg-card-title">File shredder</h2>
          <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
            Overwrites a file several times, then deletes it.
          </p>
          <Button className="mt-4" variant="secondary" loading={busy} onClick={shredFile}>
            Choose a file to shred
          </Button>

          <ScopeNotice>
            Be aware of what this can and cannot promise. On a hard drive or USB stick, overwriting does make the data
            unrecoverable. On an SSD or NVMe drive the controller remaps blocks behind the operating system, so an
            overwrite may never reach the original data. When Digital Guardian detects that, it says so rather than claiming the
            file is gone for good. For something you need destroyed beyond doubt, full-disk encryption is the only
            reliable answer.
          </ScopeNotice>
        </Card>
      </div>
    </>
  );
}