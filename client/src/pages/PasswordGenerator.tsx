/**
 * Password & passphrase generator (paid feature).
 *
 * Generates strong random passwords and memorable passphrases with entropy
 * estimates. The generated value is returned to the renderer and never stored.
 */

import { useCallback, useEffect, useState } from "react";
import { Button, Card, EmptyState, ErrorBanner, PageHeader, PaidFeatureGate, ScopeNotice, Spinner } from "../components/ui";
import { api } from "../lib/api";
import type { GeneratedPassword } from "../lib/api";

export function PasswordGenerator() {
  const [status, setStatus] = useState<{ active: boolean; tier: string } | null>(null);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<GeneratedPassword | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const [passphrase, setPassphrase] = useState(false);
  const [length, setLength] = useState(20);
  const [wordCount, setWordCount] = useState(4);
  const [includeUpper, setIncludeUpper] = useState(true);
  const [includeLower, setIncludeLower] = useState(true);
  const [includeDigits, setIncludeDigits] = useState(true);
  const [includeSymbols, setIncludeSymbols] = useState(true);
  const [separator, setSeparator] = useState("-");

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
    setLoading(true);
    setError(null);
    setResult(null);
    setCopied(false);
    try {
      const r = await api.generatePassword({
        passphrase,
        length,
        wordCount,
        separator,
        includeUpper,
        includeLower,
        includeDigits,
        includeSymbols,
      });
      setResult(r);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not generate a password.");
    } finally {
      setLoading(false);
    }
  };

  const copy = async () => {
    if (!result) return;
    try {
      await navigator.clipboard.writeText(result.value);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard may be blocked; the user can select the text manually.
    }
  };

  return (
    <>
      <PageHeader
        title="Password generator"
        description="Generate strong random passwords and memorable passphrases. Paid feature."
      />

      <div className="max-w-2xl space-y-5">
        {status && status.tier !== "supporter" && (
          <PaidFeatureGate feature="Password generator" />
        )}
        {error && <ErrorBanner message={error} onRetry={run} />}

        <Card>
          <div className="space-y-4">
            <div className="flex flex-wrap gap-3">
              <label className="flex items-center gap-2 text-[13.5px] text-ink-2">
                <input
                  type="radio"
                  name="generator-mode"
                  checked={!passphrase}
                  onChange={() => setPassphrase(false)}
                  className="h-4 w-4 accent-brand"
                />
                Random password
              </label>
              <label className="flex items-center gap-2 text-[13.5px] text-ink-2">
                <input
                  type="radio"
                  name="generator-mode"
                  checked={passphrase}
                  onChange={() => setPassphrase(true)}
                  className="h-4 w-4 accent-brand"
                />
                Passphrase
              </label>
            </div>

            {passphrase ? (
              <div className="grid grid-cols-2 gap-4">
                <label className="block text-[13px] text-ink-3">
                  Words
                  <input
                    type="number"
                    min={1}
                    max={20}
                    value={wordCount}
                    onChange={(e) => setWordCount(Math.max(1, Math.min(20, Number(e.target.value))))}
                    className="dg-input mt-1 w-full"
                  />
                </label>
                <label className="block text-[13px] text-ink-3">
                  Separator
                  <input
                    type="text"
                    value={separator}
                    onChange={(e) => setSeparator(e.target.value)}
                    maxLength={10}
                    className="dg-input mt-1 w-full"
                  />
                </label>
              </div>
            ) : (
              <>
                <label className="block text-[13px] text-ink-3">
                  Length: <span className="font-mono text-ink">{length}</span>
                  <input
                    type="range"
                    min={8}
                    max={128}
                    value={length}
                    onChange={(e) => setLength(Number(e.target.value))}
                    className="mt-1 w-full accent-brand"
                  />
                </label>
                <div className="grid grid-cols-2 gap-3">
                  {[
                    { label: "A-Z", value: includeUpper, set: setIncludeUpper },
                    { label: "a-z", value: includeLower, set: setIncludeLower },
                    { label: "0-9", value: includeDigits, set: setIncludeDigits },
                    { label: "!@#", value: includeSymbols, set: setIncludeSymbols },
                  ].map((opt) => (
                    <label key={opt.label} className="flex items-center gap-2 text-[13.5px] text-ink-2">
                      <input
                        type="checkbox"
                        checked={opt.value}
                        onChange={(e) => opt.set(e.target.checked)}
                        className="h-4 w-4 accent-brand"
                      />
                      {opt.label}
                    </label>
                  ))}
                </div>
              </>
            )}

            <Button onClick={run} loading={loading}>
              Generate
            </Button>
          </div>
        </Card>

        {loading && <Spinner label="Generating" />}

        {!loading && !result && !error && (
          <EmptyState
            title="Nothing generated yet"
            body="Choose a mode above and click Generate. The value is created on this machine and never stored."
          />
        )}

        {result && (
          <Card>
            <div className="border-l-2 border-brand bg-brand-tint px-4 py-3.5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <code className="break-all font-mono text-[15px] font-semibold text-ink">{result.value}</code>
                <Button variant="secondary" onClick={copy}>
                  {copied ? "Copied" : "Copy"}
                </Button>
              </div>
            </div>
            <dl className="mt-4 divide-y divide-line">
              <div className="flex flex-wrap gap-x-4 gap-y-1 py-3">
                <dt className="w-48 shrink-0 text-[12.5px] text-ink-4">Type</dt>
                <dd className="min-w-0 flex-1 text-[13.5px] font-medium capitalize text-ink">{result.type}</dd>
              </div>
              <div className="flex flex-wrap gap-x-4 gap-y-1 py-3">
                <dt className="w-48 shrink-0 text-[12.5px] text-ink-4">Entropy</dt>
                <dd className="min-w-0 flex-1 text-[13.5px] font-medium text-ink">
                  {Math.round(result.entropyBits)} bits
                </dd>
              </div>
              <div className="flex flex-wrap gap-x-4 gap-y-1 py-3">
                <dt className="w-48 shrink-0 text-[12.5px] text-ink-4">
                  {result.type === "passphrase" ? "Words" : "Length"}
                </dt>
                <dd className="min-w-0 flex-1 text-[13.5px] font-medium text-ink">{result.length}</dd>
              </div>
            </dl>
          </Card>
        )}

        <ScopeNotice>
          <strong>How it works.</strong> Randomness comes from Node&apos;s <code>crypto.randomBytes</code>.
          Entropy is estimated the same way the password auditor scores it, so a generated value can be audited
          immediately. Nothing is stored or sent anywhere.
        </ScopeNotice>
      </div>
    </>
  );
}
