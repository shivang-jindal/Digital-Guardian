/**
 * Leaked password check (paid feature).
 *
 * Uses Have I Been Pwned's k-Anonymity API: only the first 5 hex chars of the
 * password's SHA-1 hash leave this machine. The password is held in main-process
 * memory only for the duration of the check and is never logged or stored.
 */

import { useCallback, useEffect, useState } from "react";
import { Button, Card, EmptyState, ErrorBanner, PageHeader, PaidFeatureGate, ScopeNotice, Spinner } from "../components/ui";
import { api } from "../lib/api";
import type { LeakedPasswordCheckResult } from "../lib/api";

export function LeakedPassword() {
  const [status, setStatus] = useState<{ active: boolean; tier: string } | null>(null);
  const [password, setPassword] = useState("");
  const [revealed, setRevealed] = useState(false);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<LeakedPasswordCheckResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadStatus = useCallback(async () => {
    try {
      const s = await api.getLicenseStatus();
      setStatus({ active: s.active, tier: s.tier });
    } catch {
      setStatus({ active: false, tier: "none" });
    }
  }, []);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  const run = async () => {
    if (!password.trim()) return;
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const r = await api.checkLeakedPassword({ password });
      setResult(r);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not check the password.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <>
      <PageHeader
        title="Leaked password check"
        description="Check whether a password has appeared in a known breach. Paid feature."
      />

      <div className="max-w-2xl space-y-5">
        {status && status.tier !== "supporter" && (
          <PaidFeatureGate feature="Leaked password check" />
        )}
        {error && <ErrorBanner message={error} onRetry={run} />}

        <Card>
          <label htmlFor="leaked-password" className="text-[13.5px] font-medium text-ink">
            Password to check
          </label>
          <div className="mt-2 flex gap-2">
            <input
              id="leaked-password"
              type={revealed ? "text" : "password"}
              className="dg-input min-w-0 flex-1 font-mono"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="off"
              autoCapitalize="off"
              autoCorrect="off"
              spellCheck={false}
              aria-describedby="leaked-privacy"
            />
            <Button variant="secondary" onClick={() => setRevealed((r) => !r)}>
              {revealed ? "Hide" : "Show"}
            </Button>
            <Button onClick={run} loading={loading} disabled={!password.trim()}>
              Check
            </Button>
          </div>
          <p id="leaked-privacy" className="dg-hint mt-2">
            Only the first 5 characters of the password&apos;s SHA-1 hash are sent to Have I Been Pwned. The
            password itself is never uploaded, logged or stored.
          </p>
        </Card>

        {loading && <Spinner label="Checking breach database" />}

        {!loading && !result && !error && (
          <EmptyState
            title="Nothing checked yet"
            body="Type a password above and click Check. It is compared against the Have I Been Pwned corpus using k-anonymity - only a hash prefix leaves this machine."
          />
        )}

        {result && (
          <Card>
            <div
              className={`border-l-4 px-4 py-3.5 ${
                result.found
                  ? "border-red-600 bg-red-50 dark:bg-red-950/50"
                  : "border-emerald-600 bg-emerald-50 dark:bg-emerald-950/50"
              }`}
            >
              <h2 className="text-[15px] font-semibold text-ink">
                {result.found ? "This password has appeared in a breach" : "Not found in any known breach"}
              </h2>
              <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
                {result.found
                  ? `Found in ${result.count.toLocaleString()} breach${result.count === 1 ? "" : "es"}. Replace it everywhere you use it.`
                  : "The password hash was not found in the Have I Been Pwned corpus. That does not mean it has never been breached - only that it is not in the known corpus."}
              </p>
            </div>
            <dl className="mt-4 divide-y divide-line">
              <div className="flex flex-wrap gap-x-4 gap-y-1 py-3">
                <dt className="w-48 shrink-0 text-[12.5px] text-ink-4">Hash prefix sent</dt>
                <dd className="min-w-0 flex-1 font-mono text-[13.5px] text-ink">{result.prefix}…</dd>
              </div>
              <div className="flex flex-wrap gap-x-4 gap-y-1 py-3">
                <dt className="w-48 shrink-0 text-[12.5px] text-ink-4">Breaches found</dt>
                <dd className="min-w-0 flex-1 text-[13.5px] font-medium text-ink">{result.count}</dd>
              </div>
              <div className="flex flex-wrap gap-x-4 gap-y-1 py-3">
                <dt className="w-48 shrink-0 text-[12.5px] text-ink-4">Checked at</dt>
                <dd className="min-w-0 flex-1 text-[13.5px] text-ink">
                  {new Date(result.checkedAt).toLocaleTimeString()}
                </dd>
              </div>
            </dl>
          </Card>
        )}

        {result && (
          <ScopeNotice>
            <strong>What this cannot tell you.</strong> {result.limitations[0]}
          </ScopeNotice>
        )}
      </div>
    </>
  );
}
