/**
 * Network exposure: what this machine is offering to the network.
 *
 * The question is specific - if someone else on the network probed this
 * computer, what would they find waiting? - and the answer is whatever the
 * operating system's own enumeration printed, interpreted locally.
 *
 * The branch that matters most here is `available: false`. When the platform
 * tool could not be run or could not be parsed, this screen says the check did
 * not happen. It never renders an empty table as if an empty table were the
 * answer, because "nothing is listening" and "I could not look" are different
 * results and only one of them is reassuring.
 */

import { useState } from "react";
import { Button, Card, EmptyState, ErrorBanner, PageHeader, ScopeNotice, Spinner } from "../components/ui";
import { api } from "../lib/api";
import type { ExposureReport, Listener } from "@nalorel/shared";

const ATTENTION_STYLE: Record<Listener["attention"], { label: string; chip: string }> = {
  attention: {
    label: "Review now",
    chip: "border-red-300 bg-red-50 text-red-800 dark:border-red-800 dark:bg-red-950 dark:text-red-300",
  },
  review: {
    label: "Worth a look",
    chip: "border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-300",
  },
  none: { label: "Local only", chip: "border-rule text-ink-4" },
};

const SCOPE_LABEL: Record<Listener["scope"], string> = {
  any: "Every interface",
  interface: "One network",
  loopback: "This computer only",
};

function Stat({ value, label, tone }: { value: number; label: string; tone?: string }) {
  return (
    <div className="border-l-2 border-line pl-3">
      <p className={`text-2xl font-semibold tabular-nums ${tone ?? "text-ink"}`}>{value}</p>
      <p className="mt-0.5 text-[12px] leading-snug text-ink-4">{label}</p>
    </div>
  );
}

export function Exposure() {
  const [report, setReport] = useState<ExposureReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      setReport(await api.checkNetworkExposure());
    } catch (err) {
      setError(err instanceof Error ? err.message : "The check could not be run.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <PageHeader
        title="Network exposure"
        description="What this computer is listening for, and how far each of those answers reach."
        action={
          <Button onClick={() => void run()} loading={busy}>
            {report ? "Run the check again" : "Run the check"}
          </Button>
        }
      />

      <div className="space-y-5">
        {error && <ErrorBanner message={error} onRetry={() => run()} />}

        <ScopeNotice>
          <strong>Nothing is scanned.</strong> This asks the operating system which programs have
          opened a listening port and reports the answer. No packet is sent, no other machine is
          touched, and no service is contacted - including this application&apos;s own.
        </ScopeNotice>

        {busy && <Spinner label="Asking the system what is listening" />}

        {!report && !busy && !error && (
          <EmptyState
            title="Not checked yet"
            body="Run the check to see every port this machine is listening on, which of them answer to other computers, and which programs hold them open."
          />
        )}

        {report && !report.available && (
          <Card>
            <div className="border-l-4 border-amber-500 px-4 py-3.5">
              <h2 className="text-[15px] font-semibold text-ink">The check could not be performed</h2>
              <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
                {report.reason ??
                  "The system tool that lists open ports did not return anything readable."}
              </p>
              <p className="mt-2 text-[13.5px] leading-relaxed text-ink">
                Nothing is concluded from this. It does not mean no ports are open - it means this
                application could not find out.
              </p>
            </div>
            <div className="mt-4 flex flex-wrap gap-3 text-[13px] text-ink-3">
              <span className="border border-rule px-2.5 py-1">
                Platform: <span className="font-medium text-ink">{report.platform}</span>
              </span>
              <span className="border border-rule px-2.5 py-1">
                Checked:{" "}
                <span className="font-medium text-ink">
                  {new Date(report.checkedAt).toLocaleString()}
                </span>
              </span>
            </div>
            <p className="dg-hint mt-3">
              You can see the same information yourself with{" "}
              <code className="font-mono">netstat -ano</code> on Windows,{" "}
              <code className="font-mono">lsof -nP -iTCP -sTCP:LISTEN</code> on macOS, or{" "}
              <code className="font-mono">ss -lntup</code> on Linux.
            </p>
          </Card>
        )}

        {report?.available && (
          <>
            <Card>
              <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
                <Stat value={report.counts.total} label="services listening" />
                <Stat
                  value={report.counts.external}
                  label="reachable from other machines"
                  tone={report.counts.external > 0 ? "text-amber-700 dark:text-amber-400" : undefined}
                />
                <Stat value={report.counts.loopback} label="this computer only" />
                <Stat value={report.counts.unknownProcess} label="owner not identified" />
              </div>
              <p className="mt-4 border-t border-line pt-4 text-[13.5px] leading-relaxed text-ink">
                {report.summary}
              </p>
              <p className="dg-hint mt-2">
                {report.platform} · checked{" "}
                {new Date(report.checkedAt).toLocaleString()}
              </p>
            </Card>

            <Card>
              <h2 className="text-[15px] font-semibold">Listening ({report.listeners.length})</h2>
              {report.listeners.length === 0 ? (
                <p className="mt-2 text-[13px] text-ink-3">
                  The tool returned no listeners at all, which is unusual.
                </p>
              ) : (
                <div className="mt-3 overflow-x-auto">
                  <table className="w-full min-w-[640px] border-collapse text-left">
                    <thead>
                      <tr className="border-b border-line text-[11.5px] uppercase tracking-wide text-ink-4">
                        <th scope="col" className="py-2 pr-3 font-medium">Port</th>
                        <th scope="col" className="py-2 pr-3 font-medium">Service</th>
                        <th scope="col" className="py-2 pr-3 font-medium">Bound to</th>
                        <th scope="col" className="py-2 pr-3 font-medium">Program</th>
                        <th scope="col" className="py-2 font-medium">Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {report.listeners.map((listener) => (
                        <tr
                          key={`${listener.protocol}-${listener.address}-${listener.port}-${listener.processId ?? "x"}`}
                          className="border-b border-line align-top last:border-0"
                        >
                          <td className="py-2.5 pr-3 font-mono text-[13px] tabular-nums text-ink">
                            <span className="mr-1.5 text-[10.5px] uppercase text-ink-4">
                              {listener.protocol}
                            </span>
                            {listener.port}
                          </td>
                          <td className="py-2.5 pr-3 text-[13px] text-ink">
                            {listener.service ?? (
                              <span className="text-ink-4">unknown</span>
                            )}
                          </td>
                          <td className="py-2.5 pr-3 text-[13px]">
                            <span className="block font-mono text-ink">{listener.address}</span>
                            <span className="text-[11.5px] text-ink-4">
                              {SCOPE_LABEL[listener.scope]}
                            </span>
                          </td>
                          <td className="py-2.5 pr-3 text-[13px] text-ink">
                            {listener.processName ?? (
                              <span className="text-ink-4">
                                not identified{listener.processId ? ` (pid ${listener.processId})` : ""}
                              </span>
                            )}
                          </td>
                          <td className="py-2.5">
                            <span
                              className={`inline-block border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${ATTENTION_STYLE[listener.attention].chip}`}
                            >
                              {ATTENTION_STYLE[listener.attention].label}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Card>

            <Card>
              <h2 className="text-[15px] font-semibold">What this result means</h2>
              <ul className="mt-3 space-y-2">
                {report.limitations.map((line) => (
                  <li key={line} className="flex gap-2.5 text-[12.5px] leading-relaxed text-ink-3">
                    <span aria-hidden className="mt-[7px] h-1 w-1 shrink-0 bg-ink-4" />
                    {line}
                  </li>
                ))}
              </ul>
            </Card>
          </>
        )}
      </div>
    </>
  );
}
