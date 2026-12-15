/**
 * System Protection.
 *
 * Honest integration with the OS's own protection: Windows Firewall profiles,
 * Defender Tamper Protection, Secure Boot / BitLocker / UAC status, and
 * package file integrity. Every change is explicit and opt-in; everything can
 * be reverted by the user in OS settings. This app never hides itself, blocks
 * OS settings, or destroys code to resist inspection - that is malware.
 */

import { useCallback, useEffect, useState } from "react";
import { Button, Card, ErrorBanner, NoticeBanner, PageHeader, ScopeNotice, Spinner } from "../components/ui";
import { api } from "../lib/api";
import type {
  FirewallStatus,
  TamperProtectionStatus,
  SystemIntegrityStatus,
} from "../lib/api";

export function SystemProtection() {
  const [firewall, setFirewall] = useState<FirewallStatus | null>(null);
  const [tamper, setTamper] = useState<TamperProtectionStatus | null>(null);
  const [integrity, setIntegrity] = useState<SystemIntegrityStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [f, t, i] = await Promise.all([
        api.firewallStatus(),
        api.tamperProtectionStatus(),
        api.systemIntegrityStatus(),
      ]);
      setFirewall(f);
      setTamper(t);
      setIntegrity(i);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load system protection status.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function toggleProfile(name: "Domain" | "Public" | "Private", enabled: boolean) {
    if (!window.confirm(
      `${enabled ? "Enable" : "Disable"} the ${name} firewall profile?\n\n` +
        "You can revert this at any time in Windows Security → Firewall & network protection.",
    )) return;
    setBusy(name);
    setError(null);
    setNotice(null);
    try {
      const result = await api.firewallSetProfile({ name, enabled });
      setNotice(result.message);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not change the firewall profile.");
    } finally {
      setBusy(null);
    }
  }

  return (
    <>
      <PageHeader
        title="System Protection"
        description="Your OS firewall, anti-tamper and platform security — reported honestly and changed only with your confirmation."
      />

      <div className="max-w-3xl space-y-5">
        {error && <ErrorBanner message={error} onRetry={load} />}
        {notice && <NoticeBanner>{notice}</NoticeBanner>}
        {loading && <Spinner label="Checking system protection" />}

        <ScopeNotice>
          This app works <strong>with</strong> your operating system's protection — it is not a replacement for a
          security suite and never pretends to be. It cannot hide itself, block your OS settings, or destroy code to
          resist inspection; that would be malware. Every change here is explicit, opt-in, and reversible by you in OS
          settings.
        </ScopeNotice>

        {!loading && (
          <>
            {/* Firewall */}
            <Card>
              <h2 className="text-[15px] font-semibold">Windows Firewall</h2>
              {firewall && <p className="mt-1.5 text-[13.5px] text-ink-3">{firewall.note}</p>}
              {firewall && firewall.profiles.length > 0 ? (
                <ul className="mt-4 divide-y divide-line">
                  {firewall.profiles.map((p) => (
                    <li key={p.name} className="flex flex-wrap items-center justify-between gap-3 py-3">
                      <div>
                        <p className="text-[13.5px] font-medium text-ink">{p.name} profile</p>
                        <p className="mt-0.5 text-[12px] text-ink-4">
                          {p.enabled === null ? "State unknown" : p.enabled ? "Enabled" : "Disabled"}
                        </p>
                      </div>
                      {p.enabled !== null && (
                        <Button
                          variant="secondary"
                          onClick={() => toggleProfile(p.name as "Domain" | "Public" | "Private", !p.enabled!)}
                          loading={busy === p.name}
                        >
                          {p.enabled ? "Disable" : "Enable"}
                        </Button>
                      )}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-4 text-[13px] text-ink-4">No firewall profiles could be reported here.</p>
              )}
              {firewall && <p className="dg-hint mt-3">Manage it yourself: {firewall.manageHint}</p>}
            </Card>

            {/* Tamper protection */}
            <Card>
              <h2 className="text-[15px] font-semibold">Defender Tamper Protection</h2>
              {tamper && (
                <>
                  <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">{tamper.note}</p>
                  <p className="mt-2 text-[12.5px] text-ink">
                    {tamper.enabled === null
                      ? "State: could not be determined"
                      : tamper.enabled
                        ? "State: On"
                        : "State: Off"}
                  </p>
                  <p className="dg-hint mt-3">Controlled by Microsoft: {tamper.manageHint}</p>
                </>
              )}
            </Card>

            {/* Integrity / platform checks */}
            <Card>
              <h2 className="text-[15px] font-semibold">Platform &amp; integrity checks</h2>
              {integrity && integrity.checks.length === 0 && (
                <p className="mt-2 text-[13px] text-ink-4">
                  No platform checks are available on this build or platform.
                </p>
              )}
              {integrity && integrity.checks.length > 0 && (
                <ul className="mt-4 divide-y divide-line">
                  {integrity.checks.map((c) => (
                    <li key={c.id} className="py-3">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-[13.5px] font-medium text-ink">{c.title}</span>
                        <span
                          className={`px-2 py-[2px] text-[10px] font-bold uppercase tracking-wide ${
                            c.status === "ok"
                              ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300"
                              : c.status === "warning"
                                ? "bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300"
                                : "bg-gray-200 text-gray-700 dark:bg-gray-800 dark:text-gray-300"
                          }`}
                        >
                          {c.status}
                        </span>
                      </div>
                      <p className="mt-1.5 text-[12.5px] leading-relaxed text-ink-3">{c.detail}</p>
                      <p className="mt-1 text-[12px] text-ink-4">Review: {c.manageHint}</p>
                    </li>
                  ))}
                </ul>
              )}
            </Card>

            <ScopeNotice>{integrity?.note}</ScopeNotice>
          </>
        )}
      </div>
    </>
  );
}
