/**
 * Moderate: review potentially harmful messages.
 *
 * The framing here is the product's most important editorial decision. Nothing
 * on this page says a person is guilty, and the result is described as
 * indicators that need a human to interpret. The page is for someone deciding
 * how to respond to a message - not for a system deciding a punishment.
 */

import { useCallback, useEffect, useState } from "react";
import { Button, Card, ErrorBanner, PageHeader, ScopeNotice, Spinner } from "../components/ui";
import { AnalysisResult } from "../components/AnalysisResult";
import { ConsentToggle } from "./Detect";
import { useAnalysis } from "../lib/useAnalysis";
import { api } from "../lib/api";
import type { ModerationCaseView } from "../lib/api";

export function Moderate() {
  const [input, setInput] = useState("");
  const [allowAi, setAllowAi] = useState(false);
  const { run, result, error, busy, reset } = useAnalysis();

  const [cases, setCases] = useState<ModerationCaseView[]>([]);
  const [casesError, setCasesError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  /** The case whose notes are expanded, fetched on demand. */
  const [detail, setDetail] = useState<
    (ModerationCaseView & { notes: { body: string; createdAt: string }[] }) | null
  >(null);

  const loadCases = useCallback(async () => {
    try {
      setCases(await api.listModerationCases());
      setCasesError(null);
    } catch (err) {
      setCasesError(err instanceof Error ? err.message : "Could not load your cases.");
    }
  }, []);

  useEffect(() => {
    void loadCases();
  }, [loadCases]);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    // A case is only created when the user asks for one, never automatically.
    // An automated flag is not evidence, and must not become a record of someone
    // having been "reported" without their knowledge.
    await run({ module: "moderate", inputType: "moderation_text", input, allowExternalAi: allowAi });
  }

  async function addToCase() {
    if (!result) return;
    try {
      await api.createModerationCase({ analysisId: result.id });
      await loadCases();
      reset();
      setNotice("Saved as an incident.");
      setCasesError(null);
    } catch (err) {
      setCasesError(err instanceof Error ? err.message : "Could not save that case.");
    }
  }

  async function openCase(id: string) {
    if (detail?.id === id) {
      setDetail(null);
      return;
    }
    try {
      setDetail(await api.getModerationCase(id));
      setCasesError(null);
    } catch (err) {
      setCasesError(err instanceof Error ? err.message : "Could not open that case.");
    }
  }

  async function updateCase(
    id: string,
    action: "claim" | "escalate" | "note" | "resolve" | "dismiss" | "reopen",
  ) {
    setNotice(null);
    try {
      let note: string | undefined;
      let resolutionSummary: string | undefined;

      if (action === "note") {
        const written = window.prompt("Write the note you want to record.");
        if (!written?.trim()) return;
        note = written.trim();
      } else if (action === "escalate") {
        const reason = window.prompt("Why is this being escalated? (optional)");
        if (reason?.trim()) note = reason.trim();
      } else if (action === "resolve" || action === "dismiss") {
        const summary = window.prompt("Write a short summary of what you decided and why.");
        if (!summary) return;
        resolutionSummary = summary;
      }

      await api.updateModerationCase({
        id,
        action,
        ...(note ? { note } : {}),
        ...(resolutionSummary ? { resolutionSummary } : {}),
      });
      await loadCases();
      // Keep the expanded panel truthful after the action.
      if (detail?.id === id) setDetail(await api.getModerationCase(id));
      setCasesError(null);
    } catch (err) {
      setCasesError(err instanceof Error ? err.message : "Could not update that case.");
    }
  }

  return (
    <>
      <PageHeader
        title="Moderate"
        description="Review a message for harassment, threats or coercion. The analysis points at wording that may be harmful; you decide what it means."
      />

      <div className="grid gap-8 xl:grid-cols-[minmax(0,360px)_1fr]">
        <div className="space-y-5">
          <Card>
            <form onSubmit={submit} className="space-y-5">
              <div>
                <label htmlFor="moderate-input" className="dg-label">
                  Message to review
                </label>
                <textarea
                  id="moderate-input"
                  className="dg-input min-h-40 font-mono text-[13px]"
                  placeholder="Paste the message exactly as it was received."
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                  required
                />
              </div>

              <ConsentToggle
                checked={allowAi}
                onChange={setAllowAi}
                label="Send a copy to my configured AI provider"
                hint="Optional. Local rules run either way."
              />

              <Button type="submit" loading={busy} className="w-full">
                {busy ? "Reviewing" : "Review this message"}
              </Button>
            </form>
          </Card>

          {notice && (
            <p
              role="status"
              className="border-l-2 border-brand bg-brand-tint px-4 py-2.5 text-[13.5px] text-brand-tint-ink"
            >
              {notice}
            </p>
          )}

          <ScopeNotice>
            Quoting abuse to report it, criticising it or discussing it is not the same as sending it. Context changes
            everything, which is why this screen never reaches a verdict on its own.
          </ScopeNotice>

          <Card>
            <div className="mb-4 flex items-center justify-between gap-3">
              <h2 className="dg-card-title">Your cases</h2>
              <Button variant="ghost" onClick={loadCases}>
                Refresh
              </Button>
            </div>

            {casesError && <ErrorBanner message={casesError} onRetry={loadCases} />}

            {cases.length === 0 && !casesError && (
              <p className="text-[13.5px] leading-relaxed text-ink-3">
                No saved incidents. Run a review above and choose &quot;Save as incident&quot; to keep a record.
              </p>
            )}

            <ul className="divide-y divide-line">
              {cases.map((c) => (
                <li key={c.id} className="py-3.5">
                  <p className="truncate text-[13.5px] text-ink-2">{c.preview}</p>
                  <p className="mt-1.5 flex flex-wrap items-center gap-2 text-[10px] font-bold uppercase tracking-wider text-ink-4">
                    <span
                      className={`dg-badge ${
                        c.status === "pending"
                          ? "dg-badge-warn"
                          : c.status === "claimed"
                            ? "dg-badge-neutral"
                            : c.status === "resolved"
                              ? "dg-badge-success"
                              : "dg-badge-neutral"
                      }`}
                    >
                      {c.status}
                    </span>
                    {c.category && <span>{c.category}</span>}
                  </p>
                  {c.resolutionSummary && (
                    <p className="mt-1.5 text-[12.5px] leading-relaxed text-ink-4">
                      {c.resolutionSummary}
                    </p>
                  )}
                  <div className="mt-2.5 flex flex-wrap gap-1.5">
                    {c.status === "pending" && (
                      <Button variant="secondary" onClick={() => updateCase(c.id, "claim")}>
                        Start review
                      </Button>
                    )}
                    {(c.status === "pending" || c.status === "claimed" || c.status === "reopened") && (
                      <Button variant="ghost" onClick={() => updateCase(c.id, "escalate")}>
                        Escalate
                      </Button>
                    )}
                    {(c.status === "claimed" || c.status === "escalated") && (
                      <>
                        <Button variant="secondary" onClick={() => updateCase(c.id, "resolve")}>
                          Record decision
                        </Button>
                        <Button variant="ghost" onClick={() => updateCase(c.id, "dismiss")}>
                          Dismiss
                        </Button>
                      </>
                    )}
                    {(c.status === "resolved" || c.status === "dismissed") && (
                      <Button variant="ghost" onClick={() => updateCase(c.id, "reopen")}>
                        Reopen
                      </Button>
                    )}
                    <Button variant="ghost" onClick={() => updateCase(c.id, "note")}>
                      Add note
                    </Button>
                    <Button
                      variant="ghost"
                      aria-expanded={detail?.id === c.id}
                      onClick={() => openCase(c.id)}
                    >
                      {detail?.id === c.id ? "Hide details" : "Details"}
                    </Button>
                  </div>

                  {detail?.id === c.id && (
                    <div className="mt-3 border-l-2 border-line pl-3.5">
                      <p className="text-[11px] text-ink-4">
                        Opened {new Date(detail.createdAt).toLocaleString()} · last change{" "}
                        {detail.updatedAt ? new Date(detail.updatedAt).toLocaleString() : "never"}
                      </p>
                      {detail.notes.length === 0 ? (
                        <p className="mt-2 text-[12.5px] text-ink-4">No notes on this case yet.</p>
                      ) : (
                        <ol className="mt-2 space-y-2.5">
                          {detail.notes.map((note, index) => (
                            <li key={`${note.createdAt}-${index}`} className="text-[12.5px] leading-relaxed text-ink-2">
                              <span className="block font-mono text-[10.5px] text-ink-4">
                                {new Date(note.createdAt).toLocaleString()}
                              </span>
                              {note.body}
                            </li>
                          ))}
                        </ol>
                      )}
                    </div>
                  )}
                </li>
              ))}
            </ul>
          </Card>
        </div>

        <div>
          {error && <ErrorBanner message={error} />}
          {busy && <Spinner label="Reading the message" />}
          {!busy && !result && !error && (
            <div className="dg-card border-dashed">
 <p className="text-[13.5px] leading-relaxed text-ink-3">
                Results distinguish what was literally observed from what was inferred, and list the context a reviewer
                would need before acting.
              </p>
            </div>
          )}
          {result && (
            <div className="space-y-4">
              <AnalysisResult analysis={result} />
              {!result.reportId && (
                <Button variant="secondary" onClick={addToCase}>
                  Save as incident
                </Button>
              )}
            </div>
          )}
        </div>
      </div>
    </>
  );
}