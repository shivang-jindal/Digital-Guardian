/**
 * Moderate: review potentially harmful messages.
 *
 * The framing here is the product's most important editorial decision. Nothing
 * on this page says a person is guilty, and the result is described as
 * indicators that need a human to interpret. The page is for someone deciding
 * how to respond to a message - not for a system deciding a punishment.
 */

import { useCallback, useEffect, useState } from "react";
import { Button, Card, ErrorBanner, NoticeBanner, PageHeader, PromptDialog, ScopeNotice, Spinner } from "../components/ui";
import { AnalysisResult } from "../components/AnalysisResult";
import { ConsentToggle } from "./Detect";
import { useAnalysis } from "../lib/useAnalysis";
import { useAiConsent } from "../lib/useAiConsent";
import { api } from "../lib/api";
import type { ModerationCaseView } from "../lib/api";

export function Moderate() {
  const [input, setInput] = useState("");
  const [allowAi, setAllowAi] = useAiConsent();
  const { run, result, error, busy, reset } = useAnalysis();

  const [cases, setCases] = useState<ModerationCaseView[]>([]);
  /** Distinguishes "no cases" from "not read yet", so the empty message is never a guess. */
  const [casesLoaded, setCasesLoaded] = useState(false);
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
    } finally {
      setCasesLoaded(true);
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

  /**
   * The actions that need a written reason first.
   *
   * These used `window.prompt`, which Electron does not implement - it throws
   * instead of showing anything - so notes, escalations and decisions were
   * unreachable in the real application even though they worked in a browser
   * preview. They now open a real dialog with a label and a required field.
   */
  type CaseAction = "claim" | "escalate" | "note" | "resolve" | "dismiss" | "reopen";
  const [pending, setPending] = useState<{ id: string; action: CaseAction } | null>(null);
  const [pendingBusy, setPendingBusy] = useState(false);

  async function applyCaseUpdate(
    id: string,
    action: CaseAction,
    extra?: { note?: string; resolutionSummary?: string },
  ): Promise<boolean> {
    setNotice(null);
    try {
      await api.updateModerationCase({ id, action, ...extra });
      await loadCases();
      // Keep the expanded panel truthful after the action.
      if (detail?.id === id) setDetail(await api.getModerationCase(id));
      setCasesError(null);
      return true;
    } catch (err) {
      setCasesError(err instanceof Error ? err.message : "Could not update that case.");
      return false;
    }
  }

  function requestCaseUpdate(id: string, action: CaseAction) {
    if (action === "claim" || action === "reopen") {
      void applyCaseUpdate(id, action);
      return;
    }
    // Start the dialog with a clean error slot; a failure from an earlier
    // action must not look like it belongs to this one.
    setCasesError(null);
    setPending({ id, action });
  }

  async function submitPending(value: string) {
    if (!pending) return;
    setPendingBusy(true);
    try {
      let ok = false;
      if (pending.action === "note") {
        ok = await applyCaseUpdate(pending.id, "note", { note: value });
      } else if (pending.action === "escalate") {
        ok = await applyCaseUpdate(pending.id, "escalate", value ? { note: value } : undefined);
      } else {
        ok = await applyCaseUpdate(pending.id, pending.action, { resolutionSummary: value });
      }
      if (ok) setPending(null);
    } finally {
      setPendingBusy(false);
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

          {notice && <NoticeBanner>{notice}</NoticeBanner>}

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

            {!casesLoaded && !casesError && (
              <p className="text-[13.5px] text-ink-4">Loading your incidents…</p>
            )}
            {casesLoaded && cases.length === 0 && !casesError && (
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
                      <Button variant="secondary" onClick={() => requestCaseUpdate(c.id, "claim")}>
                        Start review
                      </Button>
                    )}
                    {(c.status === "pending" || c.status === "claimed" || c.status === "reopened") && (
                      <Button variant="ghost" onClick={() => requestCaseUpdate(c.id, "escalate")}>
                        Escalate
                      </Button>
                    )}
                    {(c.status === "claimed" || c.status === "escalated") && (
                      <>
                        <Button variant="secondary" onClick={() => requestCaseUpdate(c.id, "resolve")}>
                          Record decision
                        </Button>
                        <Button variant="ghost" onClick={() => requestCaseUpdate(c.id, "dismiss")}>
                          Dismiss
                        </Button>
                      </>
                    )}
                    {(c.status === "resolved" || c.status === "dismissed") && (
                      <Button variant="ghost" onClick={() => requestCaseUpdate(c.id, "reopen")}>
                        Reopen
                      </Button>
                    )}
                    <Button variant="ghost" onClick={() => requestCaseUpdate(c.id, "note")}>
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

      {pending && (
        <PromptDialog
          title={
            pending.action === "note"
              ? "Add a note"
              : pending.action === "escalate"
                ? "Escalate this case"
                : pending.action === "resolve"
                  ? "Record a decision"
                  : "Dismiss this case"
          }
          label={
            pending.action === "note"
              ? "Note"
              : pending.action === "escalate"
                ? "Reason (optional)"
                : pending.action === "resolve"
                  ? "What you decided, and why"
                  : "Why this case is being dismissed"
          }
          hint={
            pending.action === "note"
              ? "Notes are kept on this machine with the case and shown in its details."
              : pending.action === "escalate"
                ? "Recorded with the case so the next person knows why it was escalated."
                : "Recorded on the case. It is not sent anywhere."
          }
          confirmLabel={
            pending.action === "note"
              ? "Save note"
              : pending.action === "escalate"
                ? "Escalate"
                : pending.action === "resolve"
                  ? "Record decision"
                  : "Dismiss case"
          }
          required={pending.action !== "escalate"}
          busy={pendingBusy}
          // The page-level error sits behind the modal, so it is repeated
          // inside it - otherwise a refused update would look like nothing
          // happened at all.
          error={casesError}
          onSubmit={(value) => void submitPending(value)}
          onCancel={() => setPending(null)}
        />
      )}
    </>
  );
}