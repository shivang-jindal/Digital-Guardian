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
import { SeverityBadge } from "../components/RiskBadge";
import { api } from "../lib/api";
import type { AuthVerdict, EmailAnalysis } from "@nalorel/shared";

const VERDICT_STYLE: Record<AuthVerdict, string> = {
  pass: "dg-badge-success",
  fail: "dg-badge-danger",
  softfail: "dg-badge-warn",
  neutral: "dg-badge-neutral",
  none: "dg-badge-neutral",
  tlderror: "dg-badge-warn",
  unknown: "dg-badge-neutral",
};

const ASSESSMENT: Record<EmailAnalysis["assessment"], { label: string; badge: string; rule: string }> = {
  high_risk: { label: "Treat as an attack", badge: "dg-badge-danger", rule: "border-danger bg-danger-tint" },
  suspicious: { label: "Be careful", badge: "dg-badge-warn", rule: "border-warn bg-warn-tint" },
  no_obvious_triggers: { label: "Nothing obvious", badge: "dg-badge-neutral", rule: "border-line bg-sunk" },
  inconclusive: { label: "Not enough to tell", badge: "dg-badge-neutral", rule: "border-line bg-sunk" },
};

const SEVERITY_BORDER: Record<string, string> = {
  high: "border-l-danger",
  medium: "border-l-warn",
  low: "border-l-ink-4",
  info: "border-l-ink-4",
};

function formatBytes(size: number): string {
  if (size < 1024) return `${size} bytes`;
  if (size < 1_048_576) return `${(size / 1024).toFixed(1)} KB`;
  return `${(size / 1_048_576).toFixed(1)} MB`;
}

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
              <div className={`border-l-2 px-4 py-3.5 ${assessment.rule}`}>
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <span className={`dg-badge ${assessment.badge}`}>
                    {assessment.label}
                  </span>
                </div>
                <p className="mt-2.5 text-[13.5px] leading-relaxed text-ink-2">
                  {result.summary}
                </p>
              </div>
            </Card>

            {/* --- Headers ------------------------------------------------ */}
            <Card>
              <h2 className="dg-card-title">Who it really came from</h2>
              <dl className="mt-4 divide-y divide-line">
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
              <h2 className="dg-card-title">Sender verification</h2>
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
                    <li key={auth.mechanism} className="border-l-2 border-line pl-3.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-[13.5px] font-medium uppercase">{auth.mechanism}</span>
                        <span
                          className={`dg-badge ${VERDICT_STYLE[auth.verdict]}`}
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
                <h2 className="dg-card-title">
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
                        <SeverityBadge severity={signal.severity} />
                      </div>
                      <p className="mt-1.5 text-[12.5px] leading-relaxed text-ink-3">
                        {signal.explanation}
                      </p>
                      {signal.evidence && (
                        <p className="mt-1.5 break-all font-mono text-[11.5px] text-ink-4">{signal.evidence}</p>
                      )}
                      {signal.recommendedAction && (
                        <p className="mt-1.5 text-[12.5px] leading-relaxed text-ink-2">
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
                <h2 className="dg-card-title">
                  Attachments ({result.attachments.length})
                </h2>
                <ul className="mt-4 divide-y divide-line">
                  {result.attachments.map((attachment) => (
                    <li key={attachment.filename} className="py-3">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="break-all font-mono text-[12px]">{attachment.filename}</span>
                        {attachment.executable && (
                          <span className="dg-badge dg-badge-danger">
                            Can run code
                          </span>
                        )}
                        {attachment.doubleExtension && (
                          <span className="dg-badge dg-badge-danger">
                            Disguised
                          </span>
                        )}
                        {attachment.typeMismatch && (
                          <span className="dg-badge dg-badge-danger">
                            Not what it claims
                          </span>
                        )}
                      </div>
                      <p className="mt-1 text-[12px] text-ink-4">
                        {attachment.contentType}
                        {attachment.detectedKind ? ` · the bytes are ${attachment.detectedKind}` : ""}
                        {attachment.executableReason ? ` — ${attachment.executableReason}` : ""}
                      </p>
                      <p className="mt-1 font-mono text-[11px] text-ink-4">
                        {attachment.sizeBytes !== null ? formatBytes(attachment.sizeBytes) : "size not read"}
                        {attachment.sha256 ? (
                          <>
                            {" · SHA-256 "}
                            <span title={attachment.sha256}>{attachment.sha256.slice(0, 16)}…</span>
                          </>
                        ) : (
                          " · hash not computed"
                        )}
                      </p>
                    </li>
                  ))}
                </ul>
                <p className="dg-hint">
                  Digital Guardian reads an attachment&apos;s bytes to identify what it really is, but never opens,
                  unpacks or runs one. The name and the declared type are written by the sender; the detected type and
                  hash are not.
                </p>
              </Card>
            )}

            {/* --- Actions -------------------------------------------------- */}
            {result.recommendedActions.length > 0 && (
              <Card>
                <h2 className="dg-card-title">What to do</h2>
                <ul className="mt-4 space-y-2">
                  {result.recommendedActions.map((action) => (
                    <li key={action} className="flex gap-2.5 text-[13.5px] leading-relaxed text-ink-2">
                      <span aria-hidden className="mt-[7px] h-1 w-1 shrink-0 bg-brand-fill" />
                      {action}
                    </li>
                  ))}
                </ul>
              </Card>
            )}

            {context.length > 0 && (
              <Card>
                <h2 className="dg-card-title">Also worth knowing</h2>
                <ul className="mt-4 space-y-3">
                  {context.map((signal) => (
                    <li key={signal.id} className="border-l-2 border-line pl-3.5">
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
                <h2 className="dg-card-title">Limits of this check</h2>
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