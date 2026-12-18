/**
 * Settings: appearance, privacy, providers and data.
 *
 * Two rules run through this page.
 *
 *   1. Nothing claims to be connected unless a real request succeeded. The
 *      "Test connection" button performs an actual authenticated call.
 *   2. Destructive actions ask first, and say exactly what they delete.
 */

import { useCallback, useEffect, useState } from "react";
import { api } from "../lib/api";
import type { AppStatus, ProviderStatusInfo, Settings } from "../lib/api";
import { Button, Card, ErrorBanner, NoticeBanner, PageHeader, ScopeNotice, Spinner } from "../components/ui";

const TESTABLE = new Set(["ai", "search", "threatIntel"]);

export function Settings({
  theme,
  onThemeChange,
  status,
}: {
  theme: "light" | "dark" | "system";
  onThemeChange: (t: "light" | "dark" | "system") => void;
  status: AppStatus | null;
}) {
  const [settings, setSettings] = useState<Settings | null>(null);
  const [providers, setProviders] = useState<ProviderStatusInfo[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const [draft, setDraft] = useState<Record<string, string>>({});
  const [testing, setTesting] = useState<Record<string, string>>({});

  // The date of the last backup, seeded from the status the shell already has
  // and updated when a new one is written. Kept local so the Data card can
  // report it without re-fetching the whole application status.
  const [lastBackupAt, setLastBackupAt] = useState<string | null>(status?.lastBackupAt ?? null);
  const [backupBusy, setBackupBusy] = useState(false);
  const [restoreBusy, setRestoreBusy] = useState(false);

  const [signInLog, setSignInLog] = useState<Awaited<ReturnType<typeof api.getSignInLogConfig>> | null>(null);
  const [signInLogUrl, setSignInLogUrl] = useState("");
  const [testingLog, setTestingLog] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [s, p, log] = await Promise.all([
        api.getSettings(),
        api.getProviderStatus(),
        api.getSignInLogConfig(),
      ]);
      setSettings(s);
      setProviders(p);
      setSignInLog(log);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load your settings.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  // A confirmation is useful while it is still the latest thing that
  // happened. Left on screen indefinitely it becomes furniture that no longer
  // means anything, so it clears itself.
  useEffect(() => {
    if (!notice) return;
    const timer = window.setTimeout(() => setNotice(null), 6000);
    return () => window.clearTimeout(timer);
  }, [notice]);

  async function save(patch: Partial<Settings>) {
    try {
      const next = await api.updateSettings(patch);
      setSettings(next);
      if (patch.theme) onThemeChange(patch.theme);
      setNotice("Saved.");
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save that setting.");
    }
  }

  async function saveCredential(provider: string) {
    const key = draft[provider];
    if (!key) return;
    try {
      await api.setProviderCredential({ provider, apiKey: key });
      setDraft((d) => ({ ...d, [provider]: "" }));
      await load();
      setNotice("Key stored using your operating system's credential store.");
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not store that key.");
    }
  }

  async function clearCredential(provider: string) {
    try {
      await api.clearProviderCredential(provider);
      await load();
      setNotice("Key removed.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not remove that key.");
    }
  }

  async function test(provider: string) {
    setTesting((t) => ({ ...t, [provider]: "Checking…" }));
    try {
      const result = await api.testProvider({
        provider: provider as "ai" | "search" | "threatIntel",
      });
      setTesting((t) => ({ ...t, [provider]: result.message }));
      await load();
    } catch (err) {
      setTesting((t) => ({
        ...t,
        [provider]: err instanceof Error ? err.message : "Test failed.",
      }));
    }
  }

  async function saveSignInLog() {
    if (!signInLogUrl.trim()) return;
    try {
      const next = await api.setSignInLogConfig({ url: signInLogUrl.trim() });
      setSignInLog(next);
      setSignInLogUrl("");
      setNotice("Sign-in log URL stored. Future sign-ins will be recorded there.");
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save the sign-in log URL.");
    }
  }

  async function clearSignInLog() {
    try {
      const next = await api.clearSignInLogConfig();
      setSignInLog(next);
      setNotice("Sign-in log turned off. No further events will be sent.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not clear the sign-in log URL.");
    }
  }

  async function testSignInLog() {
    setTestingLog(true);
    setNotice(null);
    setError(null);
    try {
      const result = await api.testSignInLog();
      if (result.ok) setNotice(result.message);
      else setError(result.message);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not test the sign-in log.");
    } finally {
      setTestingLog(false);
    }
  }

  async function clearHistory() {
    if (!window.confirm("Delete every stored analysis, report and incident? This cannot be undone.")) return;
    try {
      const { deleted } = await api.clearHistory();
      setNotice(`Deleted ${deleted} analyses.`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not clear your history.");
    }
  }

  async function createBackup() {
    setBackupBusy(true);
    try {
      const outcome = await api.createBackup();
      if (outcome.canceled) {
        setNotice("Backup cancelled.");
        return;
      }
      const rows = outcome.result.tables.reduce((sum, t) => sum + t.rows, 0);
      setLastBackupAt(outcome.result.createdAt);
      setNotice(
        `Backup written to ${outcome.result.filename}: ${rows} rows across ${outcome.result.tables.length} tables.`,
      );
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not write the backup.");
    } finally {
      setBackupBusy(false);
    }
  }

  async function restoreBackup() {
    if (
      !window.confirm(
        "Restore a backup? Analyses, reports, cases and notes in it are added - existing ones are kept, never overwritten or deleted. Preferences and checklist entries in it replace the ones on this machine.",
      )
    ) {
      return;
    }
    setRestoreBusy(true);
    try {
      const outcome = await api.restoreBackup();
      if (outcome.canceled) {
        setNotice("Restore cancelled.");
        return;
      }
      const when = new Date(outcome.result.backupCreatedAt).toLocaleString();
      setNotice(
        `Restored the backup from ${when}: ${outcome.result.totalInserted} added, ${outcome.result.totalUpdated} replaced, ${outcome.result.totalSkipped} already present.`,
      );
      setError(null);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not restore that backup.");
    } finally {
      setRestoreBusy(false);
    }
  }

  if (loading && !settings) {
    return (
      <>
        <PageHeader title="Settings" description="Preferences are stored locally and apply immediately." />
        <Spinner label="Loading settings" />
      </>
    );
  }

  return (
    <>
      <PageHeader title="Settings" description="Preferences are stored locally and apply immediately." />

      <div className="max-w-2xl space-y-5">
        {error && <ErrorBanner message={error} onRetry={load} />}
        {notice && <NoticeBanner>{notice}</NoticeBanner>}

        {/* Appearance */}
        <Card>
          <h2 className="dg-card-title">Appearance</h2>
          <div className="mt-4">
            <label htmlFor="theme" className="dg-label">
              Theme
            </label>
            <select
              id="theme"
              className="dg-input max-w-xs"
              value={theme}
              onChange={(e) => {
                const value = e.target.value as "light" | "dark" | "system";
                onThemeChange(value);
                void save({ theme: value });
              }}
            >
              <option value="system">Match my system</option>
              <option value="light">Light</option>
              <option value="dark">Dark</option>
            </select>
          </div>
        </Card>

        {/* Privacy */}
        <Card>
          <h2 className="dg-card-title">Privacy</h2>
          <div className="mt-5 space-y-5">
            <div>
              <label htmlFor="retention" className="dg-label">
                Delete analyses after
              </label>
              <select
                id="retention"
                className="dg-input max-w-xs"
                value={settings?.retentionDays ?? 90}
                onChange={(e) => void save({ retentionDays: Number(e.target.value) })}
              >
                <option value={7}>7 days</option>
                <option value={30}>30 days</option>
                <option value={90}>90 days</option>
                <option value={365}>1 year</option>
                <option value={0}>Keep until I delete them</option>
              </select>
              <p className="dg-hint">
                Shorter is safer. Content you analysed can include private messages, so the default is deliberately not
                &quot;forever&quot;.
              </p>
            </div>

            <Toggle
              id="fetch"
              label="Retrieve pages when checking a link"
              hint="Turns on the protected fetcher so Digital Guardian can read a page you pasted a link to. Off by default: this makes your computer request an address, and the fetcher blocks private and internal networks."
              checked={settings?.performPageFetch ?? false}
              onChange={(v) => void save({ performPageFetch: v })}
            />

            <Toggle
              id="ai-default"
              label="Pre-tick sending a copy to my AI provider"
              hint="Off by default. Even when on, you still see the checkbox on each analysis."
              checked={settings?.allowExternalAiByDefault ?? false}
              onChange={(v) => void save({ allowExternalAiByDefault: v })}
            />

            <ScopeNotice>
              There is no analytics or telemetry in this application, and nothing is uploaded to count your usage. The
              option below records the state explicitly; it currently changes nothing, because there is nothing to send.
            </ScopeNotice>
          </div>
        </Card>

        {/* Sign-in log */}
        <Card>
          <h2 className="dg-card-title">Sign-in log</h2>
          <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
            Optionally record each sign-in to a Google Sheet. You create the Sheet and its Apps Script web app, then
            paste the HTTPS URL below. Only the event, time, email, a non-reversible install id and the app version
            are sent — never passwords, tokens, analyses or vault contents.
          </p>

          {signInLog?.configured ? (
            <div className="mt-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-3 border border-line bg-sunk px-4 py-3">
                <div>
                  <p className="text-[13.5px] font-medium text-ink">
                    {signInLog.enabled ? "Recording sign-ins" : "Configured but paused"}
                  </p>
                  <p className="mt-1 font-mono text-[12px] text-ink-4">
                    {signInLog.host}····{signInLog.suffix}
                  </p>
                </div>
                <Button variant="secondary" onClick={clearSignInLog}>
                  Turn off
                </Button>
              </div>
              <Button variant="secondary" onClick={testSignInLog} loading={testingLog}>
                Send test event
              </Button>
            </div>
          ) : (
            <div className="mt-4 space-y-3">
              <div className="flex flex-col gap-2 sm:flex-row">
                <input
                  type="url"
                  value={signInLogUrl}
                  onChange={(e) => setSignInLogUrl(e.target.value)}
                  placeholder="https://script.google.com/macros/s/…/exec"
                  className="dg-input min-w-0 flex-1"
                  aria-label="Sign-in log URL"
                />
                <Button onClick={saveSignInLog} disabled={!signInLogUrl.trim()}>
                  Save URL
                </Button>
              </div>
              <p className="dg-hint">
                Off by default. Nothing is sent until you configure a URL. The URL is stored encrypted in your
                operating system credential store and is never shown again in full.
              </p>
            </div>
          )}
        </Card>

        {/* Providers */}
        <Card>
          <h2 className="dg-card-title">External services</h2>
          <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
            Every service here is optional. Without them, local checks still run and the report tells you which checks
            were skipped.
          </p>

          <ul className="mt-5 divide-y divide-line">
            {providers.map((p) => (
              <li key={p.provider} className="py-5 first:pt-0 last:pb-0">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-[14px] font-medium">{p.label}</span>
                      <span
                        className={`dg-badge ${
                          p.configured ? "dg-badge-success" : "dg-badge-neutral"
                        }`}
                      >
                        {p.configured ? "Configured" : "Not configured"}
                      </span>
                    </div>
                    <p className="mt-1.5 text-[13px] leading-relaxed text-ink-3">
                      {p.capability}
                    </p>
                  </div>

                  {TESTABLE.has(p.provider) && (
                    <Button
                      variant="secondary"
                      onClick={() => void test(p.provider)}
                      disabled={testing[p.provider] === "Checking…"}
                    >
                      {testing[p.provider] === "Checking…" ? "Testing…" : "Test connection"}
                    </Button>
                  )}
                </div>

                {testing[p.provider] && (
                  <p className="mt-2.5 text-[12.5px] text-ink-4">
                    Result: {testing[p.provider]}
                  </p>
                )}

                <div className="mt-3.5 flex flex-wrap items-end gap-2">
                  <div className="min-w-64 flex-1">
                    <label htmlFor={`key-${p.provider}`} className="sr-only">
                      API key for {p.label}
                    </label>
                    <input
                      id={`key-${p.provider}`}
                      type="password"
                      className="dg-input"
                      placeholder={p.configured ? "Replace the stored key" : "Paste an API key"}
                      value={draft[p.provider] ?? ""}
                      onChange={(e) => setDraft((d) => ({ ...d, [p.provider]: e.target.value }))}
                      autoComplete="off"
                    />
                  </div>
                  <Button onClick={() => saveCredential(p.provider)} disabled={!draft[p.provider]}>
                    Store key
                  </Button>
                  {p.credentialPresent && (
                    <Button variant="ghost" onClick={() => clearCredential(p.provider)}>
                      Remove
                    </Button>
                  )}
                </div>
              </li>
            ))}
          </ul>

          <div className="mt-5">
            <ScopeNotice>
              Keys are encrypted with your operating system&apos;s credential store and kept outside the analysis
              database. You can also set them with the <code className="font-mono">DG_AI_API_KEY</code>,{" "}
              <code className="font-mono">DG_SEARCH_API_KEY</code> and{" "}
              <code className="font-mono">DG_THREAT_INTEL_API_KEY</code> environment variables, which take
              priority.
            </ScopeNotice>
          </div>
        </Card>

        {/* Data */}
        <Card>
          <h2 className="dg-card-title">Your data</h2>
          <div className="mt-4 flex flex-wrap gap-2">
            <Button
              variant="secondary"
              onClick={async () => {
                try {
                  const result = await api.exportAllData();
                  setNotice(
                    result.path ? `Exported ${result.count} analyses to ${result.path}.` : "Export cancelled.",
                  );
                } catch (err) {
                  setError(err instanceof Error ? err.message : "Could not export your data.");
                }
              }}
            >
              Export my data
            </Button>

            <Button
              variant="secondary"
              onClick={async () => {
                try {
                  const result = await api.exportLogs();
                  setNotice(result.ok ? `Log saved as ${result.path}.` : "Export cancelled.");
                } catch (err) {
                  setError(err instanceof Error ? err.message : "Could not export the log.");
                }
              }}
            >
              Export application log
            </Button>

            <Button variant="danger" onClick={clearHistory}>
              Clear all history
            </Button>
          </div>
          <p className="dg-hint">
            Exports contain the text you submitted, so treat them as private. Logs have credentials and message content
            redacted before they are written.
          </p>

          <div className="mt-6 border-t border-line pt-5">
            <h3 className="text-[13.5px] font-semibold">Backup and restore</h3>
            <p className="mt-1.5 text-[13px] leading-relaxed text-ink-3">
              A backup is one JSON file holding your analyses, reports, incident cases and notes, preferences, checklist
              and activity log. Restoring adds content that is missing and keeps what is already here; preferences and
              checklist entries are replaced by the backup&apos;s.
            </p>
            <div className="mt-3 flex flex-wrap gap-2">
              <Button variant="secondary" onClick={createBackup} loading={backupBusy}>
                Create a backup
              </Button>
              <Button variant="secondary" onClick={restoreBackup} loading={restoreBusy}>
                Restore a backup
              </Button>
            </div>
            <p className="dg-hint">
              Last backup: {lastBackupAt ? new Date(lastBackupAt).toLocaleString() : "never on this install"}.
            </p>
            <ScopeNotice>
              Not included, because your operating system encrypts them for this machine only: API keys, the sign-in
              session, your unlock passphrase, password-manager entries, authenticator secrets, the vault and licence
              state. Quarantined files and VPN profiles live outside the database. A backup contains the text you
              analysed - keep it somewhere you would keep that text.
            </ScopeNotice>
          </div>
        </Card>

        {/* Application */}
        <Card>
          <h2 className="dg-card-title">Application</h2>
          <p className="mt-2 text-[13.5px] leading-relaxed text-ink-3">
            Version {status?.version ?? "—"} on {status ? `${status.platform} (${status.arch})` : "—"}. Automatic updates
            are not enabled in this release; reinstall to update.
          </p>
        </Card>
      </div>
    </>
  );
}

function Toggle({
  id,
  label,
  hint,
  checked,
  onChange,
}: {
  id: string;
  label: string;
  hint: string;
  checked: boolean;
  onChange: (value: boolean) => void;
}) {
  return (
    <div className="flex items-start gap-3">
      <input
        id={id}
        type="checkbox"
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
        className="mt-1 h-4 w-4 shrink-0"
      />
      <div className="min-w-0">
        <label htmlFor={id} className="block cursor-pointer text-[13.5px] font-medium">
          {label}
        </label>
        <p className="mt-1 text-[12px] leading-relaxed text-ink-4">{hint}</p>
      </div>
    </div>
  );
}