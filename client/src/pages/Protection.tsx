/**
 * Protection: ad and tracker blocking.
 *
 * Two levels, and the difference between them is stated on this page rather
 * than left for the user to discover:
 *
 *   - **Page scan** analyses a page Digital Guardian reads, reports every tracker it
 *     finds, and removes the blocked ones. It needs no permissions.
 *
 *   - **System filter** writes a hosts-file block that stops those requests in
 *     every application on the machine. It needs administrator rights, and it
 *     is undone with one button.
 *
 * The page never claims the system filter is working when it is not. If it could
 * not be installed, it says why.
 */

import { useCallback, useEffect, useState } from "react";
import { Button, Card, ErrorBanner, NoticeBanner, PageHeader, ScopeNotice, Spinner } from "../components/ui";
import { api } from "../lib/api";
import type { CleanedPage, FilterSelfTest, ProtectionCategory, SystemFilterStatus } from "@nalorel/shared";

const CATEGORY_LABEL: Record<ProtectionCategory, string> = {
  advertising: "Advertising",
  analytics: "Analytics",
  social: "Social tracking",
  fingerprinting: "Fingerprinting",
  cryptomining: "Crypto mining",
  "cookie-consent": "Cookie banners",
};

export function Protection() {
  const [url, setUrl] = useState("");
  const [page, setPage] = useState<CleanedPage | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [system, setSystem] = useState<SystemFilterStatus | null>(null);
  const [systemError, setSystemError] = useState<string | null>(null);
  const [selfTest, setSelfTest] = useState<FilterSelfTest | null>(null);
  const [testing, setTesting] = useState(false);

  const loadSystem = useCallback(async () => {
    try {
      setSystem(await api.protectSystemStatus());
      setSystemError(null);
    } catch (err) {
      // Not worth stopping the page for - the page scan works regardless -
      // but the status panel must not spin forever as if it were still loading.
      setSystem(null);
      setSystemError(
        err instanceof Error
          ? err.message
          : "The system filter status could not be read.",
      );
    }
  }, []);

  useEffect(() => {
    void loadSystem();
  }, [loadSystem]);

  /**
   * Check whether the filter is actually working, rather than assuming.
   *
   * This exists because DNS-over-HTTPS defeats a hosts file silently. Nothing
   * errors, ads simply appear, and the user's only evidence that the filter
   * "works" is not having seen an ad yet.
   */
  async function runSelfTest() {
    setTesting(true);
    try {
      setSelfTest(await api.protectSelfTest());
    } catch (err) {
      setError(err instanceof Error ? err.message : "The self-test could not run.");
    } finally {
      setTesting(false);
    }
  }

  async function scan() {
    if (!url.trim()) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      setPage(await api.protectScanPage(url.trim()));
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "The page could not be read. Many sites block automated requests.",
      );
      setPage(null);
    } finally {
      setBusy(false);
    }
  }

  async function applySystem() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const result = await api.protectSystemInstall();
      await loadSystem();
      if (result.ok) setNotice(result.message);
      else setError(result.message);
    } finally {
      setBusy(false);
    }
  }

  async function removeSystem() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const result = await api.protectSystemRemove();
      await loadSystem();
      if (result.ok) setNotice(result.message);
      else setError(result.message);
    } finally {
      setBusy(false);
    }
  }

  const blocked = page?.report.requests.filter((r) => r.blocked) ?? [];
  const allowed = page?.report.requests.filter((r) => r.thirdParty && !r.blocked) ?? [];

  return (
    <>
      <PageHeader
        title="Protection"
        description="See what a page is loading from other companies, and remove the advertising and tracking."
      />

      <div className="max-w-3xl space-y-5">
        {error && <ErrorBanner message={error} />}
        {notice && <NoticeBanner>{notice}</NoticeBanner>}

        <Card>
          <h2 className="dg-card-title">Scan a page</h2>
          <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
            Digital Guardian fetches the page through its guarded fetcher, lists every third-party request it makes, and removes
            the ones that are advertising or tracking.
          </p>

          <div className="mt-4 flex flex-wrap items-end gap-2">
            <div className="min-w-64 flex-1">
              <label htmlFor="protect-url" className="dg-label">
                Page address
              </label>
              <input
                id="protect-url"
                className="dg-input"
                placeholder="https://example.com/article"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") void scan();
                }}
                spellCheck={false}
              />
            </div>
            <Button loading={busy} disabled={!url.trim()} onClick={scan}>
              Scan page
            </Button>
          </div>

          <p className="dg-hint">
            This reads the page only. It does not sign in, click anything, or send the page's data anywhere else.
          </p>
        </Card>

        {busy && !page && <Spinner label="Reading the page" />}

        {page && (
          <>
            <Card>
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="min-w-0">
                  <h2 className="dg-card-title truncate">{page.report.pageHost || url}</h2>
                  <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
                    {page.report.blockedCount === 0 ? (
                      page.report.trackersPresent ? (
                        <>Nothing was removed, but this page still contacts {page.report.trackerCount} known tracker{page.report.trackerCount === 1 ? "" : "s"}.</>
                      ) : (
                        <>No advertising or tracking was found in what this page loads.</>
                      )
                    ) : (
                      <>
                        Removed <strong>{page.report.blockedCount}</strong> request{page.report.blockedCount === 1 ? "" : "s"} from{" "}
                        <strong>{page.report.thirdParties.length}</strong> third-party site
                        {page.report.thirdParties.length === 1 ? "" : "s"}.
                      </>
                    )}
                  </p>
                </div>
                <span
                  className={`dg-badge ${
                    page.report.blockedCount > 0 ? "dg-badge-success" : "dg-badge-neutral"
                  }`}
                >
                  {page.report.blockedCount} removed
                </span>
              </div>

              {page.report.limitations.length > 0 && (
                <ul className="mt-4 space-y-1.5 border-l-2 border-warn bg-warn-tint py-2.5 pl-3.5 pr-3 text-[12.5px] leading-relaxed text-warn-tint-ink">
                  {page.report.limitations.map((limitation) => (
                    <li key={limitation}>{limitation}</li>
                  ))}
                </ul>
              )}
            </Card>

            {blocked.length > 0 && (
              <Card>
                <h2 className="dg-card-title">Removed</h2>
                <ul className="mt-4 divide-y divide-line">
                  {blocked.map((request) => (
                    <li key={request.url} className="flex flex-wrap items-baseline justify-between gap-2 py-3">
                      <span className="min-w-0 break-all font-mono text-[12px]">{request.host}</span>
                      <span className="flex shrink-0 items-center gap-2">
                        {request.category && (
                          <span className="dg-badge dg-badge-neutral">
                            {CATEGORY_LABEL[request.category]}
                          </span>
                        )}
                        <span className="text-[12px] text-ink-4">{request.reason}</span>
                      </span>
                    </li>
                  ))}
                </ul>
              </Card>
            )}

            {allowed.length > 0 && (
              <Card>
                <h2 className="dg-card-title">Left in place</h2>
                <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
                  Third-party requests that were not blocked. These are either first-party services or content the page
                  needs to display properly.
                </p>
                <ul className="mt-4 divide-y divide-line">
                  {allowed.map((request) => (
                    <li key={request.url} className="flex flex-wrap items-baseline justify-between gap-2 py-3">
                      <span className="min-w-0 break-all font-mono text-[12px]">{request.host}</span>
                      <span className="shrink-0 text-[12px] text-ink-4">{request.reason}</span>
                    </li>
                  ))}
                </ul>
              </Card>
            )}

            {page.text && (
              <Card>
                <h2 className="dg-card-title">Page text after removal</h2>
                <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
                  Derived from the cleaned document, so text belonging to something removed cannot appear here.
                </p>
                <pre className="mt-4 max-h-96 overflow-auto whitespace-pre-wrap border border-line bg-sunk p-4 font-mono text-[12px] leading-relaxed text-ink-2">
                  {page.text.slice(0, 4000)}
                </pre>
                {page.text.length > 4000 && (
                  <p className="dg-hint">Showing the first 4,000 characters of {page.text.length.toLocaleString()}.</p>
                )}
              </Card>
            )}
          </>
        )}

        <Card>
          <h2 className="dg-card-title">Block it everywhere</h2>
          <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
            The scan above only affects pages Digital Guardian reads. The system filter blocks the same requests in Chrome,
            Firefox and everything else on this machine, by adding them to the hosts file.
          </p>

          {!system ? (
            systemError ? (
              <div className="mt-3">
                <ErrorBanner message={systemError} onRetry={() => void loadSystem()} />
              </div>
            ) : (
              <Spinner label="Checking the system filter" />
            )
          ) : (
            <>
              <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border border-line px-4 py-3.5">
                <div>
                  <div className="text-[13.5px] font-medium">
                    {system.installed ? "Installed" : "Not installed"}
                  </div>
                  <div className="mt-0.5 text-[12.5px] text-ink-4">
                    {system.hostnameCount.toLocaleString()} hosts would be blocked
                    {system.unrepresentableRules > 0 && (
                      <> · {system.unrepresentableRules.toLocaleString()} rules cannot be expressed in DNS</>
                    )}
                  </div>
                </div>
                {system.installed ? (
                  <Button variant="secondary" loading={busy} onClick={removeSystem}>
                    Remove system filter
                  </Button>
                ) : (
                  <Button loading={busy} disabled={!system.canInstall} onClick={applySystem}>
                    Install system filter
                  </Button>
                )}
              </div>

              {!system.canInstall && system.blockedReason && (
                <p className="dg-callout-warn mt-3">
                  {system.blockedReason}
                </p>
              )}

              <p className="dg-hint mt-3">
                Hosts file: <span className="break-all font-mono">{system.hostsPath}</span>
              </p>

              {/* The honest check: does it actually work right now? */}
              <div className="mt-4 border border-line px-4 py-3.5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-[13.5px] font-medium">Is it actually working?</div>
                    <p className="mt-1 text-[12.5px] leading-relaxed text-ink-4">
                      Resolves hosts that are on the blocklist. If they come back, something is letting them through.
                    </p>
                  </div>
                  <Button variant="secondary" loading={testing} onClick={runSelfTest}>
                    Test now
                  </Button>
                </div>

                {selfTest && (
                  <div
                    className={`mt-3.5 border-l-2 pl-3.5 ${
                      selfTest.verdict === "blocking"
                        ? "border-brand bg-brand-tint"
                        : selfTest.verdict === "not-blocking"
                          ? "border-danger bg-danger-tint"
                          : "border-warn bg-warn-tint"
                    }`}
                  >
                    <div className="px-3.5 py-2.5">
                      <div
                        className={`text-[12.5px] font-semibold ${
                          selfTest.verdict === "blocking"
                            ? "text-brand-tint-ink"
                            : selfTest.verdict === "not-blocking"
                              ? "text-danger-tint-ink"
                              : "text-warn-tint-ink"
                        }`}
                      >
                        {selfTest.verdict === "blocking"
                          ? "Working"
                          : selfTest.verdict === "not-blocking"
                            ? "Not working"
                            : selfTest.verdict === "no-filter-installed"
                              ? "No filter installed"
                              : "Inconclusive"}
                      </div>
                      <p className="mt-1.5 text-[12.5px] leading-relaxed text-ink-2">
                        {selfTest.explanation}
                      </p>
                      {selfTest.remedy && (
                        <p className="mt-2 text-[12.5px] leading-relaxed text-ink-4">
                          <span className="font-medium">What to do: </span>
                          {selfTest.remedy}
                        </p>
                      )}
                      {selfTest.leaked.length > 0 && (
                        <p className="mt-2 font-mono text-[11.5px] break-all text-ink-4">
                          Got through: {selfTest.leaked.join(", ")}
                        </p>
                      )}
                    </div>
                  </div>
                )}
              </div>
            </>
          )}

          <ScopeNotice>
            The system filter edits a file the operating system depends on, so it works carefully: your existing entries
            are backed up first, only the region between Digital Guardian's own markers is ever changed, and removing it leaves
            everything else exactly as it was.
            <br />
            <br />
            Two honest limits. A browser with <strong>DNS-over-HTTPS</strong> enabled will bypass the hosts file
            entirely - Chrome often does this by default. And DNS only knows hostnames, so path-based rules like
            &quot;block anything under /banner/&quot; apply inside Digital Guardian but cannot be blocked system-wide. That is why
            the two counts differ.
          </ScopeNotice>
        </Card>
      </div>
    </>
  );
}