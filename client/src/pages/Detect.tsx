/**
 * Detect: suspicious links and scam messages.
 *
 * Both input types share one panel because they share one outcome - a set of
 * specific observed indicators. The consent checkbox is shown on every run, not
 * remembered from last time, because "I agreed to send a suspicious message to a
 * third party" is not a decision anyone should be making once in March.
 */

import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Button, Card, ErrorBanner, PageHeader, ScopeNotice, Spinner } from "../components/ui";
import { AnalysisResult } from "../components/AnalysisResult";
import { useAnalysis } from "../lib/useAnalysis";
import { useAiConsent } from "../lib/useAiConsent";

type Mode = "url" | "message";

export function Detect() {
  const [searchParams] = useSearchParams();
  const [mode, setMode] = useState<Mode>(() => (searchParams.get("mode") === "message" ? "message" : "url"));
  const [input, setInput] = useState("");
  const [allowAi, setAllowAi] = useAiConsent();
  const { run, result, error, busy, reset } = useAnalysis();

  // The dashboard's quick actions link straight to a mode. Following one while
  // this page is already open changes only the query string, so the mode is
  // synced from it rather than read once on mount.
  const modeParam = searchParams.get("mode");
  useEffect(() => {
    if (modeParam === "url" || modeParam === "message") {
      setMode(modeParam);
      reset();
    }
  }, [modeParam, reset]);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    await run({
      module: "detect",
      inputType: mode === "url" ? "url" : "message_text",
      input,
      allowExternalAi: allowAi,
    });
  }

  return (
    <>
      <PageHeader
        title="Detect"
        description="Assess a link or a message that looks wrong. Local checks always run; external services only run if you allow them."
      />

      <div className="grid gap-8 xl:grid-cols-[minmax(0,360px)_1fr]">
        <div className="space-y-5">
          <Card>
            <form onSubmit={submit} className="space-y-5">
              <div role="radiogroup" aria-label="What do you want to check?">
                <div className="dg-segmented">
                  {(["url", "message"] as const).map((m) => (
                    <button
                      key={m}
                      type="button"
                      role="radio"
                      aria-checked={mode === m}
                      onClick={() => {
                        setMode(m);
                        reset();
                      }}
                      className="dg-segment"
                    >
                      {m === "url" ? "A link" : "A message"}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <label htmlFor="detect-input" className="dg-label">
                  {mode === "url" ? "Link to check" : "Message you received"}
                </label>
                {mode === "url" ? (
                  <input
                    id="detect-input"
                    type="url"
                    inputMode="url"
                    className="dg-input font-mono text-[13px]"
                    placeholder="https://example.com/login"
                    value={input}
                    onChange={(e) => setInput(e.target.value)}
                    required
                  />
                ) : (
                  <textarea
                    id="detect-input"
                    className="dg-input min-h-40 font-mono text-[13px]"
                    placeholder="Paste the message exactly as you received it."
                    value={input}
                    onChange={(e) => setInput(e.target.value)}
                    required
                  />
                )}
                <p className="dg-hint">
                  {mode === "url"
                    ? "Do not visit the link to find out more. The analysis is static."
                    : "Keep the wording intact — the indicators depend on how the message is phrased."}
                </p>
              </div>

              <ConsentToggle
                checked={allowAi}
                onChange={setAllowAi}
                label="Send a copy to my configured AI provider"
                hint="Optional, and off by default. Local checks run either way."
              />

              <Button type="submit" loading={busy} className="w-full">
                {busy ? "Analysing" : "Run checks"}
              </Button>
            </form>
          </Card>

          <ScopeNotice>
            A link that looks normal can still be harmful, and a link that looks strange is not automatically
            malicious. These are indicators to weigh, not a verdict.
          </ScopeNotice>
        </div>

        <div>
          {error && <ErrorBanner message={error} />}
          {busy && <Spinner label="Running local and configured checks" />}
          {!busy && !result && !error && (
            <div className="dg-card border-dashed">
              <p className="text-[13.5px] leading-relaxed text-ink-3">
                Results appear here. Every finding lists the specific indicator that produced it, and anything the
                checks could not determine is listed explicitly.
              </p>
            </div>
          )}
          {result && <AnalysisResult analysis={result} />}
        </div>
      </div>
    </>
  );
}

export function ConsentToggle({
  checked,
  onChange,
  label,
  hint,
}: {
  checked: boolean;
  onChange: (value: boolean) => void;
  label: string;
  hint: string;
}) {
  return (
    <label className="flex cursor-pointer items-start gap-2.5 border border-line bg-surface p-3 text-[13px] transition-colors hover:bg-sunk/60 focus-within:border-brand">
      <input
        type="checkbox"
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
        className="mt-0.5 h-4 w-4 shrink-0"
      />
      <span className="min-w-0">
        <span className="font-medium">{label}</span>
        <span className="mt-0.5 block text-[11.5px] leading-relaxed text-ink-4">
          {hint}
        </span>
      </span>
    </label>
  );
}