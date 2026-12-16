/**
 * Security Hardening + Quiet Mode ("shut up").
 *
 * Hardening: an opt-in audit of OS security settings the user can improve
 * (real-time protection, firewall, updates), each fix applied only after an
 * explicit confirm. Nothing is changed automatically.
 *
 * Quiet mode: suppresses non-critical alerts while keeping protection active.
 * Stored encrypted in the OS credential store.
 */

import { useCallback, useEffect, useState } from "react";
import { Button, Card, ErrorBanner, NoticeBanner, PageHeader, ScopeNotice, Spinner } from "../components/ui";
import { SeverityBadge } from "../components/RiskBadge";
import { api } from "../lib/api";
import type { HardeningAudit, HardeningFinding, QuietModeState } from "../lib/api";

export function Hardening() {
  const [audit, setAudit] = useState<HardeningAudit | null>(null);
  const [quiet, setQuiet] = useState<QuietModeState | null>(null);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [quietBusy, setQuietBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [a, q] = await Promise.all([api.hardeningAudit(), api.quietModeGet()]);
      setAudit(a);
      setQuiet(q);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load hardening status.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function apply(item: HardeningFinding) {
    if (!window.confirm(`Apply this fix?\n\n${item.action}`)) return;
    setBusyId(item.id);
    setNotice(null);
    setError(null);
    try {
      const result = await api.applyHardening({ id: item.id });
      setNotice(result.message);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not apply that fix.");
    } finally {
      setBusyId(null);
    }
  }

  async function toggleQuiet() {
    if (!quiet) return;
    setQuietBusy(true);
    setError(null);
    try {
      const result = await api.quietModeSet({ enabled: !quiet.enabled });
      setNotice(result.message);
      setQuiet(await api.quietModeGet());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not change quiet mode.");
    } finally {
      setQuietBusy(false);
    }
  }

  return (
    <>
      <PageHeader
        title="Security Hardening"
        description="Find OS security settings worth improving, and apply fixes one at a time — with your confirmation."
      />

      <div className="max-w-3xl space-y-5">
        {error && <ErrorBanner message={error} onRetry={load} />}
        {notice && <NoticeBanner>{notice}</NoticeBanner>}
        {loading && <Spinner label="Checking security settings" />}

        {!loading && (
          <>
            {/* Quiet mode */}
            <Card>
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <h2 className="dg-card-title">Quiet mode ("shut up")</h2>
                  <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
                    Silence non-critical alerts and banners. Critical security findings still surface, and protection
                    stays fully active — this only reduces noise.
                  </p>
                </div>
                <Button
                  onClick={toggleQuiet}
                  loading={quietBusy}
                  disabled={!quiet}
                  variant={quiet?.enabled ? "secondary" : "primary"}
                >
                  {quiet?.enabled ? "Turn off quiet mode" : "Shut up (enable quiet mode)"}
                </Button>
              </div>
              {quiet?.enabled && (
                <p className="mt-3 text-[12.5px] text-brand">
                  Quiet mode is on — non-critical alerts are suppressed.
                </p>
              )}
            </Card>

            {/* Hardening findings */}
            <Card>
              <h2 className="dg-card-title">Hardening checks</h2>
              {audit && (
                <p className="mt-1.5 text-[13.5px] text-ink-3">
                  {audit.openCount === 0
                    ? "No improvement suggestions on this machine."
                    : `${audit.openCount} setting${audit.openCount === 1 ? "" : "s"} worth reviewing.`}
                </p>
              )}
              {audit && audit.findings.length > 0 && (
                <ul className="mt-4 space-y-4">
                  {audit.findings.map((f) => (
                    <li key={f.id} className="border-l-2 border-line pl-3.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-[13.5px] font-medium text-ink">{f.title}</span>
                        <SeverityBadge severity={f.severity} />
                        <span className="text-[11px] uppercase tracking-wide text-ink-4">{f.category}</span>
                      </div>
                      <p className="mt-1.5 text-[12.5px] leading-relaxed text-ink-3">{f.detail}</p>
                      <p className="mt-1.5 text-[12.5px] text-ink">{f.action}</p>
                      {f.applied ? (
                        <p className="mt-1.5 text-[12px] text-brand">Already applied.</p>
                      ) : (
                        <div className="mt-2">
                          <Button variant="secondary" onClick={() => apply(f)} loading={busyId === f.id}>
                            Apply fix
                          </Button>
                        </div>
                      )}
                    </li>
                  ))}
                </ul>
              )}
              {audit && audit.findings.length === 0 && (
                <p className="mt-4 text-[13px] text-ink-4">
                  No checks were available on this platform. The app reports that honestly rather than guessing.
                </p>
              )}
            </Card>

            {audit && (
              <ScopeNotice>
                {audit.limitations.map((l, i) => (
                  <span key={i}>
                    {l}
                    {i < audit.limitations.length - 1 ? <br /> : null}
                  </span>
                ))}
              </ScopeNotice>
            )}
          </>
        )}
      </div>
    </>
  );
}
