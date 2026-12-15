/**
 * Verify: investigate a factual claim.
 *
 * The page states up front that without a configured search provider there is
 * no external evidence, because the single most damaging thing this screen could
 * do is imply that a claim was checked against sources when it was not.
 */

import { useEffect, useState } from "react";
import { Button, Card, ErrorBanner, PageHeader, ScopeNotice, Spinner } from "../components/ui";
import { AnalysisResult } from "../components/AnalysisResult";
import { ConsentToggle } from "./Detect";
import { useAnalysis } from "../lib/useAnalysis";
import { api } from "../lib/api";

export function Verify() {
  const [input, setInput] = useState("");
  const [mode, setMode] = useState<"claim" | "article">("claim");
  const [allowAi, setAllowAi] = useState(false);
  const [allowPageFetch, setAllowPageFetch] = useState(false);
  const [searchAvailable, setSearchAvailable] = useState<boolean | null>(null);
  const { run, result, error, busy, reset } = useAnalysis();

  // Know before submitting whether evidence retrieval is even possible.
  useEffect(() => {
    void api
      .getProviderStatus()
      .then((providers) => setSearchAvailable(providers.find((p) => p.provider === "search")?.configured ?? false))
      .catch(() => setSearchAvailable(null));
  }, []);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    await run({
      module: "verify",
      inputType: mode === "article" ? "claim_url" : "claim_text",
      input,
      allowExternalAi: allowAi,
      ...(mode === "article" ? { allowPageFetch } : {}),
    });
  }

  return (
    <>
      <PageHeader
        title="Verify"
        description="Paste a claim or choose an article URL. Digital Guardian looks for real published sources and shows you how they relate to what was claimed."
      />

      {searchAvailable === false && (
        <div className="mb-6">
          <ScopeNotice>
            <span className="font-semibold text-[#44403c] dark:text-[#d6d3cd]">
              No search provider is configured.
            </span>{" "}
            Without one, Digital Guardian cannot retrieve outside sources, so claims will be reported as having no external
            evidence. It will never show a citation it did not actually retrieve. You can add a provider under
            Settings.
          </ScopeNotice>
        </div>
      )}

      <div className="grid gap-8 lg:grid-cols-[minmax(0,360px)_1fr]">
        <div className="space-y-5">
          <Card>
            <form onSubmit={submit} className="space-y-5">
              <div className="flex gap-2 border-b border-line pb-4" role="group" aria-label="Verification input type">
                {([
                  ["claim", "A claim"],
                  ["article", "An article URL"],
                ] as const).map(([value, label]) => (
                  <button
                    key={value}
                    type="button"
                    className={`border px-3 py-2 text-[12.5px] ${
                      mode === value ? "border-ink bg-ink text-white" : "border-line text-ink-3"
                    }`}
                    aria-pressed={mode === value}
                    onClick={() => {
                      setMode(value);
                      setInput("");
                      setAllowPageFetch(false);
                      reset();
                    }}
                  >
                    {label}
                  </button>
                ))}
              </div>
              <div>
                <label htmlFor="verify-input" className="dg-label">
                  {mode === "article" ? "Article URL" : "The claim"}
                </label>
                {mode === "article" ? (
                  <input
                    id="verify-input"
                    className="dg-input"
                    type="url"
                    inputMode="url"
                    placeholder="https://example.com/article"
                    value={input}
                    onChange={(e) => setInput(e.target.value)}
                    required
                  />
                ) : (
                  <textarea
                    id="verify-input"
                    className="dg-input min-h-40"
                    placeholder="For example: The Eiffel Tower was completed in 1889 in Paris, France."
                    value={input}
                    onChange={(e) => setInput(e.target.value)}
                    required
                    minLength={12}
                  />
                )}
                <p className="dg-hint">
                  {mode === "article"
                    ? "The page is fetched through the guarded network boundary. Its full text stays on this machine; only a short extracted claim may be sent to the configured search provider."
                    : "One claim per submission works best. A paragraph containing several claims is split automatically, but a focused question gets a more useful answer."}
                </p>
              </div>

              {mode === "article" && (
                <ConsentToggle
                  checked={allowPageFetch}
                  onChange={setAllowPageFetch}
                  label="Fetch this article for local analysis"
                  hint="Required for URL verification. The fetch is off unless you enable it; the extracted claim may be sent to the configured search provider, not the full page."
                />
              )}

              <ConsentToggle
                checked={allowAi}
                onChange={setAllowAi}
                label="Use my AI provider to interpret the sources"
                hint="Optional. Retrieval still happens either way. Sources are shown separately from interpretation."
              />

              <Button type="submit" loading={busy} className="w-full">
                {busy ? "Checking" : "Check this claim"}
              </Button>
            </form>
          </Card>

          <ScopeNotice>
            An assessment describes the evidence that was available, not reality. If sources disagree, or are thin or
            old, the honest answer is &quot;mixed&quot; or &quot;insufficient evidence&quot; — not a verdict.
          </ScopeNotice>
        </div>

        <div>
          {error && <ErrorBanner message={error} />}
          {busy && <Spinner label="Looking for published sources" />}
          {!busy && !result && !error && (
            <div className="dg-card border-dashed">
 <p className="text-[13.5px] leading-relaxed text-ink-3">
                You will see the claim you checked, what the sources actually say, any disagreement between them, and a
                list of what could not be determined.
              </p>
            </div>
          )}
          {result && <AnalysisResult analysis={result} />}
        </div>
      </div>
    </>
  );
}
