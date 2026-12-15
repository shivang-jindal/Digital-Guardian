/**
 * Email: check whether a message is real.
 *
 * The emphasis is on what is *verifiable* rather than what looks alarming.
 * Anyone can write urgent prose; nobody can forge a DMARC failure. So the
 * header results come first, and the body language is supporting evidence.
 *
 * Two things this page will not do:
 *
 *   - connect to a mailbox. You hand it a file, and nothing is fetched
 *   - tell you a message is safe. A well-written scam passes every check here
 */

import { useState } from "react";
import { Button, Card, ErrorBanner, NoticeBanner, PageHeader, ScopeNotice, Spinner } from "../components/ui";
import { api } from "../lib/api";
import type { AuthVerdict, EmailAnalysis } from "@nalorel/shared";

const VERDICT_STYLE: Record<AuthVerdict, string> = {
  pass: "bg-[#ecfdf5] text-[#065f46]",
  fail: "bg-[#fef2f2] text-[#991b1b]",
  softfail: "bg-[#fffbeb] text-[#92400e]",
  neutral: "bg-[#f5f5f4] text-[#57534e]",
  none: "bg-[#f5f5f4] text-[#57534e]",
  tlderror: "bg-[#fffbeb] text-[#92400e]",
  unknown: "bg-[#f5f5f4] text-[#57534e]",
};

const ASSESSMENT: Record<EmailAnalysis["assessment"], { label: string; tone: string }> = {
  high_risk: { label: "Treat as an attack", tone: "bg-[#fef2f2] text-[#991b1b] border-[#fecaca]" },
  suspicious: { label: "Be careful", tone: "bg-[#fffbeb] text-[#92400e] border-[#fde68a]" },
  no_obvious_triggers: { label: "Nothing obvious", tone: "bg-[#f5f5f4] text-[#57534e] border-[#e7e5e0]" },
  inconclusive: { label: "Not enough to tell", tone: "bg-[#f5f5f4] text-[#57534e] border-[#e7e5e0]" },
};

const SEVERITY_BORDER: Record<string, string> = {
  high: "border-l-[#ef4444]",
  medium: "border-l-[#f59e0b]",
 low: "border-l-ink-4",
 info: "border-l-ink-4",
};

export function Email() {
  const [result, setResult] = useState<EmailAnalysis | null>(null);
  const [source, setSource] = useState("");
  const [mode, setMode] = useState<"file" | "paste">("file");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  async function chooseFile() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const analysis = await api.emailAnalyse();
      if (analysis) {
        setResult(analysis);
      } else {
        setNotice("No file was chosen.");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "That email could not be read.");
    } finally {
      setBusy(false);
    }
  }

  async function analysePasted() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      setResult(await api.emailAnalyseText(source));
    } catch (err) {
      setError(err instanceof Error ? err.message : "That email could not be read.");
    } finally {
      setBusy(false);
    }
  }

  const assessment = result ? ASSESSMENT[result.assessment] : null;
  const signals = result?.signals.filter((s) => s.isSignal) ?? [];
  const context = result?.signals.filter((s) => !s.isSignal) ?? [];

  return (
    <>
      <PageHeader
        title="Email"
        description="Check whether a message is really from who it says. Works on the headers, which the sender cannot forge."
      />

      <div className="max-w-2xl space-y-5">
        {error && <ErrorBanner message={error} />}
        {notice && <NoticeBanner>{notice}</NoticeBanner>}

        <Card>
          <div className="flex gap-1.5">
            <Button
              variant={mode === "file" ? "primary" : "secondary"}
              onClick={() => setMode("file")}
            >
              Choose a file
            </Button>
            <Button
              variant={mode === "paste" ? "primary" : "secondary"}
              onClick={() => setMode("paste")}
            >
              Paste the source
            </Button>
          </div>

          {mode === "file" ? (
            <>
 <p className="mt-4 text-[13.5px] leading-relaxed text-ink-3">
                Open an <code className="font-mono">.eml</code> file. In most mail programs this is{" "}
                <em>File → Save As</em>, or right-click the message and choose <em>Save</em>.
              </p>
              <Button className="mt-4" loading={busy} onClick={chooseFile}>
                Choose an email file
              </Button>
            </>
          ) : (
            <>
 <p className="mt-4 text-[13.5px] leading-relaxed text-ink-3">
                Paste the raw source, including the header lines at the top. In most mail programs that is{" "}
                <em>View → Message Source</em>.
              </p>
              <div className="mt-3">
                <label htmlFor="email-source" className="sr-only">
                  Raw email source
                </label>
                <textarea
                  id="email-source"
                  className="dg-input h-48 w-full resize-y font-mono text-[12px]"
                  placeholder={"From: someone@example.com\nSubject: ...\n\nmessage body"}
                  value={source}
                  onChange={(e) => setSource(e.target.value)}
                  spellCheck={false}
                />
              </div>
              <Button className="mt-3" loading={busy} disabled={source.trim().length < 10} onClick={analysePasted}>
                Check this email
              </Button>
            </>
          )}
        </Card>

        {busy && !result && <Spinner label="Reading the headers" />}

        {result && assessment && (
          <>
            <Card>
              <div className={`border-l-4 px-4 py-3.5 ${assessment.tone.replace("bg-", "border-")}`}>
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <span className={`px-2 py-[3px] text-[10px] font-bold uppercase tracking-wider ${assessment.tone}`}>
                    {assessment.label}
                  </span>
                </div>
                <p className="mt-2.5 text-[13.5px] leading-relaxed text-[#44403c] dark:text-[#d6d3d1]">
                  {result.summary}
                </p>
              </div>
            </Card>

            {/* --- Headers ------------------------------------------------ */}
            <Card>
              <h2 className="text-[15px] font-semibold">Who it really came from</h2>
              <dl className="mt-4 divide-y divide-[#eeece7] dark:divide-[#2a2926]">
                {[
                  ["Claims to be from", result.headers.from],
                  ["Actual sender address", result.headers.fromAddress],
                  ["Replies would go to", result.headers.replyTo ?? "(same as sender)"],
                  ["Subject", result.headers.subject],
                  ["Sent", result.headers.date],
                  ["Originating IP", result.originatingIp ?? "(not in the headers)"],
                ].map(([label, value]) => (
                  <div key={label} className="flex flex-wrap gap-x-4 gap-y-1 py-2.5">
 <dt className="w-44 shrink-0 text-[12.5px] text-ink-4">{label}</dt>
                    <dd className="min-w-0 flex-1 break-all font-mono text-[12px]">{value || "(none)"}</dd>
                  </div>
                ))}
              </dl>

              {result.originatingIp && (
                <p className="dg-hint mt-2">
                  This is the server the message entered from. Useful for reporting abuse. Digital Guardian does not geolocate or
                  store it beyond this analysis.
                </p>
              )}
            </Card>

            {/* --- Authentication ----------------------------------------- */}
            <Card>
              <h2 className="text-[15px] font-semibold">Sender verification</h2>
 <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
                These results come from the receiving mail server, not from anything the sender wrote. A failure here is
                evidence; a pass means the sender is who they claim, not that the message is safe.
              </p>

              {result.authentication.length === 0 ? (
 <p className="mt-4 text-[13.5px] text-ink-4">
                  This message carries no SPF, DKIM or DMARC results.
                </p>
              ) : (
                <ul className="mt-4 space-y-3">
                  {result.authentication.map((auth) => (
                    <li key={auth.mechanism} className="border-l-2 border-[#e7e5e0] pl-3.5 dark:border-[#2a2926]">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-[13.5px] font-medium uppercase">{auth.mechanism}</span>
                        <span
                          className={`px-1.5 py-[1px] text-[10px] font-bold uppercase tracking-wider ${VERDICT_STYLE[auth.verdict]}`}
                        >
                          {auth.verdict}
                        </span>
                      </div>
 <p className="mt-1.5 text-[12.5px] leading-relaxed text-ink-3">
                        {auth.meaning}
                      </p>
                    </li>
                  ))}
                </ul>
              )}
            </Card>

            {/* --- Signals ------------------------------------------------- */}
            {signals.length > 0 && (
              <Card>
                <h2 className="text-[15px] font-semibold">
                  What is wrong ({signals.length})
                </h2>
                <ul className="mt-4 space-y-4">
                  {signals.map((signal) => (
                    <li
                      key={signal.id}
                      className={`border-l-2 pl-3.5 ${SEVERITY_BORDER[signal.severity] ?? SEVERITY_BORDER.low}`}
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-[13.5px] font-medium">{signal.title}</span>
 <span className="bg-[#f5f5f4] px-1.5 py-[1px] text-[10px] font-bold uppercase tracking-wider text-ink-3 dark:bg-[#2a2926]">
                          {signal.severity}
                        </span>
                      </div>
 <p className="mt-1.5 text-[12.5px] leading-relaxed text-ink-3">
                        {signal.explanation}
                      </p>
                      {signal.evidence && (
 <p className="mt-1.5 break-all font-mono text-[11.5px] text-ink-4">{signal.evidence}</p>
                      )}
                      {signal.recommendedAction && (
                        <p className="mt-1.5 text-[12.5px] leading-relaxed text-[#44403c] dark:text-[#d6d3d1]">
                          <span className="font-medium">What to do: </span>
                          {signal.recommendedAction}
                        </p>
                      )}
                    </li>
                  ))}
                </ul>
              </Card>
            )}

            {/* --- Attachments --------------------------------------------- */}
            {result.attachments.length > 0 && (
              <Card>
                <h2 className="text-[15px] font-semibold">
                  Attachments ({result.attachments.length})
                </h2>
                <ul className="mt-4 divide-y divide-[#eeece7] dark:divide-[#2a2926]">
                  {result.attachments.map((attachment) => (
                    <li key={attachment.filename} className="py-3">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="break-all font-mono text-[12px]">{attachment.filename}</span>
                        {attachment.executable && (
                          <span className="bg-[#fef2f2] px-1.5 py-[1px] text-[10px] font-bold uppercase tracking-wider text-[#991b1b]">
                            Can run code
                          </span>
                        )}
                        {attachment.doubleExtension && (
                          <span className="bg-[#fef2f2] px-1.5 py-[1px] text-[10px] font-bold uppercase tracking-wider text-[#991b1b]">
                            Disguised
                          </span>
                        )}
                      </div>
 <p className="mt-1 text-[12px] text-ink-4">
                        {attachment.contentType}
                        {attachment.executableReason ? ` — ${attachment.executableReason}` : ""}
                      </p>
                    </li>
                  ))}
                </ul>
                <p className="dg-hint">
                  Digital Guardian never opens an attachment. It only reads what the message says the attachment is.
                </p>
              </Card>
            )}

            {/* --- Actions -------------------------------------------------- */}
            {result.recommendedActions.length > 0 && (
              <Card>
                <h2 className="text-[15px] font-semibold">What to do</h2>
                <ul className="mt-4 space-y-2">
                  {result.recommendedActions.map((action) => (
                    <li key={action} className="flex gap-2.5 text-[13.5px] leading-relaxed text-[#44403c] dark:text-[#d6d3d1]">
                      <span aria-hidden className="mt-[7px] h-1 w-1 shrink-0 bg-brand-fill" />
                      {action}
                    </li>
                  ))}
                </ul>
              </Card>
            )}

            {context.length > 0 && (
              <Card>
                <h2 className="text-[15px] font-semibold">Also worth knowing</h2>
                <ul className="mt-4 space-y-3">
                  {context.map((signal) => (
                    <li key={signal.id} className="border-l-2 border-[#e7e5e0] pl-3.5 dark:border-[#2a2926]">
                      <div className="text-[13px] font-medium">{signal.title}</div>
 <p className="mt-1 text-[12.5px] leading-relaxed text-ink-4">
                        {signal.explanation}
                      </p>
                    </li>
                  ))}
                </ul>
              </Card>
            )}

            <ScopeNotice>
              <strong>A clean result is not a safe message.</strong> These checks catch the common patterns, and a
              message that passes all of them may still be an attempt to steal something. They also cannot catch a scam
              written by someone who knows what these checks look for.
              <br />
              <br />
              The only reliable answer to &quot;is this real?&quot; comes from the organisation itself, contacted through
              a number or address you already had — never one from the message.
            </ScopeNotice>

            {result.limitations.length > 0 && (
              <Card>
                <h2 className="text-[15px] font-semibold">Limits of this check</h2>
 <ul className="mt-3 space-y-1.5 text-[12.5px] leading-relaxed text-ink-4">
                  {result.limitations.map((limitation) => (
                    <li key={limitation}>— {limitation}</li>
                  ))}
                </ul>
              </Card>
            )}
          </>
        )}
      </div>
    </>
  );
}