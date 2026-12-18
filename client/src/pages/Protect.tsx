/**
 * Protect: privacy-policy review and the personal security checklist.
 *
 * Two distinct jobs on one page. The checklist is a durable, local, offline
 * thing the user works through over time. The policy analysis is a one-off
 * assessment that may need the network. Keeping them together is deliberate:
 * this is the page someone lands on when they want to be safer, and that is
 * usually one or the other rather than both at once.
 */

import { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Button, Card, ErrorBanner, PageHeader, ScopeNotice, Spinner } from "../components/ui";
import { AnalysisResult } from "../components/AnalysisResult";
import { ConsentToggle } from "./Detect";
import { useAnalysis } from "../lib/useAnalysis";
import { useAiConsent } from "../lib/useAiConsent";
import { api } from "../lib/api";
import type { ChecklistItemView } from "../lib/api";

type Tab = "policy" | "checklist";

export function Protect() {
  const [searchParams] = useSearchParams();
  const [tab, setTab] = useState<Tab>(() => (searchParams.get("tab") === "checklist" ? "checklist" : "policy"));
  const [policy, setPolicy] = useState("");
  const [allowAi, setAllowAi] = useAiConsent();
  const [fileNote, setFileNote] = useState<string | null>(null);
  const { run, result, error, busy } = useAnalysis();

  // Quick actions from the dashboard land on a specific tab; sync it when the
  // query string changes while the page is already mounted.
  const tabParam = searchParams.get("tab");
  useEffect(() => {
    if (tabParam === "policy" || tabParam === "checklist") setTab(tabParam);
  }, [tabParam]);

  const [items, setItems] = useState<ChecklistItemView[]>([]);
  const [checklistLoaded, setChecklistLoaded] = useState(false);
  const [checklistError, setChecklistError] = useState<string | null>(null);

  const loadChecklist = useCallback(async () => {
    try {
      setItems(await api.getChecklist());
      setChecklistError(null);
    } catch (err) {
      setChecklistError(err instanceof Error ? err.message : "Could not load the checklist.");
    } finally {
      setChecklistLoaded(true);
    }
  }, []);

  // Read once on mount rather than only when the tab opens: the tab label
  // shows the progress count, and a count that is only correct after you
  // click it is worse than none.
  useEffect(() => {
    void loadChecklist();
  }, [loadChecklist]);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    await run({ module: "protect", inputType: "privacy_policy_text", input: policy, allowExternalAi: allowAi });
  }

  async function pickFile() {
    setFileNote(null);
    try {
      const chosen = await api.selectFile({ accept: [".txt", ".md", ".html"], maxBytes: 5_000_000 });
      if (chosen.canceled || !chosen.path) return;
      const { text, truncated } = await api.readSelectedTextFile(chosen.path);
      setPolicy(text);
      setFileNote(
        `Loaded ${chosen.name ?? "the file"}${truncated ? " (truncated to 200,000 characters)" : ""}. It stays on your machine.`,
      );
    } catch (err) {
      setFileNote(err instanceof Error ? err.message : "Could not read that file.");
    }
  }

  async function toggleItem(item: ChecklistItemView) {
    // Optimistic: the checklist must feel instant. Every failure path reloads
    // the true state rather than trusting the optimistic guess.
    setItems((current) =>
      current.map((i) => (i.key === item.key ? { ...i, completed: !i.completed } : i)),
    );
    try {
      setItems(await api.updateChecklist({ key: item.key, completed: !item.completed }));
      setChecklistError(null);
    } catch (err) {
      setChecklistError(err instanceof Error ? err.message : "Could not save that change.");
      void loadChecklist();
    }
  }

  const done = items.filter((i) => i.completed).length;

  return (
    <>
      <PageHeader
        title="Protect"
        description="Understand what a service does with your data, and work through a short checklist that makes everyday accounts harder to take over."
      />

      <div className="dg-segmented mb-7">
        {(["policy", "checklist"] as const).map((t) => (
          <button
            key={t}
            type="button"
            onClick={() => setTab(t)}
            aria-pressed={tab === t}
            className="dg-segment px-4"
          >
            {t === "policy"
              ? "Privacy policy review"
              : items.length > 0
                ? `Security checklist (${done}/${items.length})`
                : "Security checklist"}
          </button>
        ))}
      </div>

      {tab === "policy" ? (
        <div className="grid gap-8 xl:grid-cols-[minmax(0,360px)_1fr]">
          <div className="space-y-5">
            <Card>
              <form onSubmit={submit} className="space-y-5">
                <div>
                  <label htmlFor="policy-input" className="dg-label">
                    Privacy policy text
                  </label>
                  <textarea
                    id="policy-input"
                    className="dg-input min-h-56"
                    placeholder="Paste the privacy policy here."
                    value={policy}
                    onChange={(e) => setPolicy(e.target.value)}
                    required
                  />
                  <p className="dg-hint">
                    Reading a policy you were given is not the same as agreeing to it, and nothing here changes what you
                    agreed to.
                  </p>
                </div>

                <Button type="button" variant="secondary" onClick={pickFile} className="w-full">
                  Load from a text file
                </Button>
                {fileNote && <p className="dg-hint">{fileNote}</p>}

                <ConsentToggle
                  checked={allowAi}
                  onChange={setAllowAi}
                  label="Send a copy to my configured AI provider"
                  hint="Optional. Without it, only the built-in pattern checks run."
                />

                <Button type="submit" loading={busy} className="w-full">
                  {busy ? "Reading" : "Review this policy"}
                </Button>
              </form>
            </Card>

            <ScopeNotice>
              This is an informational summary, not legal advice and not a compliance judgement. It highlights what a
              policy says and what it appears not to address.
            </ScopeNotice>
          </div>

          <div>
            {error && <ErrorBanner message={error} />}
            {busy && <Spinner label="Reading the policy" />}
            {!busy && !result && !error && (
              <div className="dg-card border-dashed">
                <p className="text-[13.5px] leading-relaxed text-ink-3">
                  The summary covers what is collected, why, who it is shared with, how long it is kept, and which
                  controls you are offered.
                </p>
              </div>
            )}
            {result && <AnalysisResult analysis={result} />}
          </div>
        </div>
      ) : (
        <Card>
          <h2 className="dg-card-title">Account and device checklist</h2>
          <p className="mt-1.5 max-w-2xl text-[13.5px] leading-relaxed text-ink-3">
            Stored only on this machine. Never enter a password, a PIN or a recovery code into a checklist — it is the
            wrong place for them, and a list is not a safe store.
          </p>

          {items.length > 0 && (
            <div className="mt-4 flex items-center gap-3">
              <div
                className="h-1 flex-1 bg-line"
                role="progressbar"
                aria-label="Checklist progress"
                aria-valuemin={0}
                aria-valuemax={items.length}
                aria-valuenow={done}
              >
                <div
                  className="h-full bg-brand-fill transition-[width]"
                  style={{ width: `${items.length ? Math.round((done / items.length) * 100) : 0}%` }}
                />
              </div>
              <span className="shrink-0 text-[11.5px] tabular-nums text-ink-4">
                {done} of {items.length} done
              </span>
            </div>
          )}

          {checklistError && (
            <div className="mt-4">
              <ErrorBanner message={checklistError} onRetry={loadChecklist} />
            </div>
          )}

          {!checklistLoaded && !checklistError ? (
            <Spinner label="Loading your checklist" />
          ) : items.length === 0 ? (
            <p className="mt-4 text-[13px] text-ink-4">
              The checklist is empty on this install. Reinstalling restores its default items.
            </p>
          ) : (
            <ul className="mt-5 divide-y divide-line">
              {items.map((item) => (
                <li key={item.key} className="py-4 first:pt-0 last:pb-0">
                  <label className="flex cursor-pointer items-start gap-3">
                    <input
                      type="checkbox"
                      checked={item.completed}
                      onChange={() => toggleItem(item)}
                      className="mt-1 h-4 w-4 shrink-0"
                    />
                    <span className="min-w-0">
                      <span
                        className={`block text-[14px] font-medium ${
                          item.completed ? "text-ink-4 line-through" : ""
                        }`}
                      >
                        {item.title}
                      </span>
                      <span className="mt-1 block text-[13px] leading-relaxed text-ink-3">
                        {item.detail}
                      </span>
                    </span>
                  </label>
                </li>
              ))}
            </ul>
          )}
        </Card>
      )}
    </>
  );
}