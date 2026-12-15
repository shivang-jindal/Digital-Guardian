/**
 * Security Center.
 *
 * Brings together the honest, read-only security controls:
 *   - which antivirus products the OS reports as installed;
 *   - a spyware/persistence indicator audit (read-only, review-only);
 *   - a browser security settings audit;
 *   - optional hash-only file reputation via VirusTotal.
 *
 * Nothing here removes, kills or changes anything. It reports findings for a
 * human to review. It is not an antivirus and never claims a machine is "clean".
 */

import { useCallback, useEffect, useState } from "react";
import { Button, Card, EmptyState, ErrorBanner, PageHeader, ScopeNotice, Spinner } from "../components/ui";
import { SeverityBadge } from "../components/RiskBadge";
import { api } from "../lib/api";
import type {
  SpywareAuditReport,
  BrowserSecurityReport,
  SecurityProductsReport,
  FileReputationResult,
} from "../lib/api";

export function SecurityCenter() {
  const [products, setProducts] = useState<SecurityProductsReport | null>(null);
  const [spyware, setSpyware] = useState<SpywareAuditReport | null>(null);
  const [browser, setBrowser] = useState<BrowserSecurityReport | null>(null);
  const [reputation, setReputation] = useState<FileReputationResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [p, s, b] = await Promise.all([
        api.securityProducts(),
        api.spywareAudit(),
        api.browserAudit(),
      ]);
      setProducts(p);
      setSpyware(s);
      setBrowser(b);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not run the security audits.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function checkFile() {
    setBusy(true);
    setError(null);
    setReputation(null);
    try {
      const picked = await api.selectFile({ accept: ["*"], maxBytes: 50 * 1024 * 1024 });
      if (picked.canceled || !picked.path) return;
      setReputation(await api.fileReputation(picked.path));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not check that file.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <PageHeader
        title="Security Center"
        description="Read-only checks of what protects this machine. Nothing is changed or removed automatically."
      />

      <div className="max-w-3xl space-y-5">
        {error && <ErrorBanner message={error} onRetry={load} />}
        {loading && <Spinner label="Running read-only security audits" />}

        {!loading && (
          <>
            {/* Antivirus products */}
            <Card>
              <h2 className="text-[15px] font-semibold">Antivirus protection</h2>
              <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">{products?.note}</p>
              {products && products.products.length > 0 ? (
                <ul className="mt-4 divide-y divide-line">
                  {products.products.map((p) => (
                    <li key={p.name} className="flex flex-wrap items-center justify-between gap-3 py-3">
                      <div>
                        <p className="text-[13.5px] font-medium text-ink">{p.name}</p>
                        <p className="mt-0.5 text-[12px] text-ink-4">{p.source}</p>
                      </div>
                      <span className="text-[12.5px] text-ink-3">
                        {p.enabled === null ? "State unknown" : p.enabled ? "Enabled" : "Disabled"}
                        {p.upToDate === false ? " · definitions out of date" : ""}
                      </span>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-4 text-[13px] text-ink-4">
                  No security product could be listed. Run a scan from the Scan page to use the OS engine directly.
                </p>
              )}
            </Card>

            {/* Spyware / persistence */}
            <Card>
              <h2 className="text-[15px] font-semibold">Spyware &amp; startup indicators</h2>
              {spyware && (
                <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
                  Checked {spyware.startupEntries.length} startup entries and {spyware.extensions.length} browser
                  extensions. {spyware.findings.length} item{spyware.findings.length === 1 ? "" : "s"} to review.
                  {spyware.partial ? " Some locations could not be read." : ""}
                </p>
              )}
              {spyware && spyware.findings.length > 0 && (
                <ul className="mt-4 space-y-4">
                  {spyware.findings.map((f) => (
                    <li key={f.id} className="border-l-2 border-line pl-3.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-[13.5px] font-medium text-ink">{f.title}</span>
                        <SeverityBadge severity={f.severity} />
                      </div>
                      <p className="mt-1.5 text-[12.5px] leading-relaxed text-ink-3">{f.detail}</p>
                      {f.evidence && (
                        <p className="mt-1 font-mono text-[12px] text-ink-4">Evidence: {f.evidence}</p>
                      )}
                      {f.recommendedAction && (
                        <p className="mt-1.5 text-[12.5px] leading-relaxed text-ink">{f.recommendedAction}</p>
                      )}
                    </li>
                  ))}
                </ul>
              )}
              {spyware && spyware.findings.length === 0 && (
                <p className="mt-4 text-[13px] text-ink-4">No indicators matched the built-in list. This is not proof of absence.</p>
              )}
            </Card>

            {/* Browser security */}
            <Card>
              <h2 className="text-[15px] font-semibold">Browser security settings</h2>
              {browser && browser.browsers.length === 0 && (
                <p className="mt-2 text-[13px] text-ink-4">No supported browser profiles were found on this machine.</p>
              )}
              {browser && browser.browsers.filter((b) => b.found).map((b) => (
                <div key={b.name} className="mt-4 border-t border-line pt-4 first:border-0">
                  <p className="text-[13.5px] font-medium text-ink">{b.name}</p>
                  <ul className="mt-2 space-y-2">
                    {b.settings.map((s) => (
                      <li key={s.name} className="flex flex-wrap gap-x-3 text-[12.5px]">
                        <span className="w-36 shrink-0 text-ink-3">{s.name}</span>
                        <span className={s.value === false ? "text-amber-700 dark:text-amber-400" : "text-ink-3"}>
                          {s.value === null ? "Unknown" : s.value ? "On" : "Off"} — {s.detail}
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              ))}
            </Card>

            {/* File reputation */}
            <Card>
              <h2 className="text-[15px] font-semibold">Second opinion (optional)</h2>
              <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
                Send only a short fingerprint of a file for a second opinion. The file itself is never uploaded.
                Requires a free key in Settings → External services.
              </p>
              <div className="mt-4">
                <Button onClick={checkFile} loading={busy}>Choose a file to check</Button>
              </div>
              {reputation && (
                <div className="mt-4 border-l-2 border-line pl-3.5">
                  <p className="text-[13px] text-ink">{reputation.message}</p>
                  {reputation.hash && (
                    <p className="mt-1 font-mono text-[11.5px] text-ink-4">Fingerprint {reputation.hash}</p>
                  )}
                  {reputation.detectedBy.length > 0 && (
                    <p className="mt-1 text-[12.5px] text-ink-3">Flagged by: {reputation.detectedBy.join(", ")}</p>
                  )}
                </div>
              )}
            </Card>

            <ScopeNotice>
              This center is a set of indicators, not an antivirus. It cannot guarantee a machine is free of spyware
              or malware, it removes nothing, and it never claims a file is safe. For real-time protection and
              removal, use your operating system's antivirus. See the security documentation for what each check
              can and cannot establish.
            </ScopeNotice>
          </>
        )}
      </div>
    </>
  );
}
