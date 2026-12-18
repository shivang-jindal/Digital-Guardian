/**
 * The analysis result view, shared by all four modules.
 *
 * One component renders all of them, because the product's promise is that the
 * four modules behave the same way. The structure is fixed and deliberate:
 *
 *   1. What was checked and what it concluded
 *   2. The evidence that drove it, itemised
 *   3. What could NOT be determined          <- never optional
 *   4. What to do next
 *
 * Section 3 is rendered even when empty. Hiding "we could not check this" is
 * exactly how a tool starts implying certainty it does not have.
 */

import { useState } from "react";
import type { AnalysisDetailView } from "@nalorel/shared";
import { api } from "../lib/api";
import { Button, ScopeNotice } from "./ui";
import { RiskBadge, SeverityBadge, riskStyle } from "./RiskBadge";

export function AnalysisResult({
  analysis,
  onDeleted,
}: {
  analysis: AnalysisDetailView;
  onDeleted?: () => void;
}) {
  const [copied, setCopied] = useState(false);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const style = riskStyle(analysis.riskLevel);

  async function copySummary() {
    const text = [
      `${analysis.riskLabel ?? analysis.riskLevel}`,
      analysis.summary,
      ...analysis.findings.map((f) => `- [${f.severity}] ${f.title}: ${f.explanation}`),
      analysis.limitations.length ? `Limitations: ${analysis.limitations.join(" ")}` : "",
    ]
      .filter(Boolean)
      .join("\n\n");
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setError("Could not copy to the clipboard.");
    }
  }

  return (
    <div className="space-y-5">
      {error && (
        <p role="alert" className="text-[13.5px] text-danger">
          {error}
        </p>
      )}

      {/* 1. Verdict */}
      <section className="dg-card">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <RiskBadge level={analysis.riskLevel} label={analysis.riskLabel} />
          {analysis.verdict && (
            <span className="text-[11px] uppercase tracking-wider text-ink-4">
              {analysis.verdict.replace(/_/g, " ")}
            </span>
          )}
        </div>

        <p className="mt-4 text-[15px] leading-relaxed">{analysis.summary}</p>

        <p className="mt-3 border-l-2 border-rule pl-3.5 text-[13.5px] leading-relaxed text-ink-3">
          {style.description}
        </p>

        {analysis.confidence && (
          <p className="mt-3 text-[13.5px] leading-relaxed text-ink-3">
            <span className="font-medium text-ink-2">
              Evidence quality: {analysis.confidence.level}.
            </span>{" "}
            {analysis.confidence.caveat}
          </p>
        )}

        <div className="mt-5 flex flex-wrap gap-2">
          <Button variant="secondary" onClick={copySummary}>
            {copied ? "Copied" : "Copy summary"}
          </Button>
          {!analysis.reportId && !saved && (
            <Button
              variant="secondary"
              loading={saving}
              onClick={async () => {
                setSaving(true);
                setError(null);
                try {
                  await api.saveReport({ analysisId: analysis.id, title: `${analysis.module} report` });
                  setSaved(true);
                } catch (err) {
                  setError(err instanceof Error ? err.message : "Could not save the report.");
                } finally {
                  setSaving(false);
                }
              }}
            >
              Save as report
            </Button>
          )}
          {onDeleted && (
            <Button
              variant="ghost"
              onClick={async () => {
                if (!window.confirm("Delete this analysis permanently? This cannot be undone.")) return;
                try {
                  await api.deleteAnalysis(analysis.id);
                  onDeleted();
                } catch (err) {
                  setError(err instanceof Error ? err.message : "Could not delete the analysis.");
                }
              }}
            >
              Delete
            </Button>
          )}
        </div>
      </section>

      {/* 2. Findings */}
      <section className="dg-card">
        <h2 className="dg-subhead">
          Findings ({analysis.findings.length})
        </h2>
        {analysis.findings.length === 0 ? (
          <p className="mt-3 text-[13.5px] leading-relaxed text-ink-3">
            No individual indicators were raised. This is not the same as a clean bill of health — read the limitations
            below.
          </p>
        ) : (
          <ul className="mt-3 divide-y divide-line">
            {analysis.findings.map((f, i) => (
              <li key={f.id ?? i} className="py-3.5 first:pt-0 last:pb-0">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={f.severity} />
                  <span className="text-[14px] font-medium">{f.title}</span>
                  {!f.isSignal && <span className="text-[11px] text-ink-4">(context, not a risk signal)</span>}
                </div>
                <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-2">
                  {f.explanation}
                </p>
                {f.evidence && (
                  <p className="dg-well mt-2 font-mono text-[11.5px] text-ink-3">
                    {f.evidence}
                  </p>
                )}
                {f.recommendedAction && (
                  <p className="mt-1.5 text-[13px] text-ink-3">
                    <span className="font-medium text-ink-2">Suggested:</span>{" "}
                    {f.recommendedAction}
                  </p>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>

      {/* Sources are only ever rendered from records the engine actually stored. */}
      {analysis.sources.length > 0 && (
        <section className="dg-card">
          <h2 className="dg-subhead">Sources</h2>
          <ul className="mt-3 space-y-3">
            {analysis.sources.map((s) => (
              <li key={s.id} className="border border-line p-3.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`dg-badge ${
                      s.stance === "supports"
                        ? "dg-badge-success"
                        : s.stance === "contradicts"
                          ? "dg-badge-danger"
                          : "dg-badge-neutral"
                    }`}
                  >
                    {s.stance}
                  </span>
                  <span className="text-[14px] font-medium">{s.title ?? s.url}</span>
                </div>
                <p className="mt-1 break-all font-mono text-[11.5px] text-ink-4">{s.url}</p>
                {s.excerpt && <p className="mt-2 text-[13.5px] leading-relaxed text-ink-3">{s.excerpt}</p>}
                {s.publishedAt && <p className="mt-1.5 text-[11.5px] text-ink-4">Published {s.publishedAt}</p>}
                <button
                  type="button"
                  className="mt-2.5 text-[13px] font-medium text-brand underline underline-offset-2 hover:text-brand-tint-ink"
                  onClick={() => void api.openExternal(s.url)}
                >
                  Open in browser
                </button>
              </li>
            ))}
          </ul>
        </section>
      )}

      {/* 3. Limitations - always rendered. */}
      <section className="dg-card border-warn">
        <h2 className="dg-subhead text-warn-tint-ink">
          What this analysis could not determine
        </h2>
        {analysis.limitations.length === 0 ? (
          <p className="mt-2 text-[13.5px] text-ink-3">
            No limitations were recorded for this check.
          </p>
        ) : (
          <ul className="mt-2 list-disc space-y-1.5 pl-5 text-[13.5px] leading-relaxed text-ink-2">
            {analysis.limitations.map((l, i) => (
              <li key={i}>{l}</li>
            ))}
          </ul>
        )}
      </section>

      {/* 4. Actions */}
      {analysis.recommendedActions.length > 0 && (
        <section className="dg-card">
          <h2 className="dg-subhead">What to do next</h2>
          <ol className="mt-3 list-decimal space-y-2 pl-5 text-[13.5px] leading-relaxed text-ink-2">
            {analysis.recommendedActions.map((a, i) => (
              <li key={i}>{a}</li>
            ))}
          </ol>
        </section>
      )}

      {/* Provider provenance - lets the user see what actually ran. */}
      {analysis.providers.length > 0 && (
        <section className="dg-card">
          <h2 className="dg-subhead">Checks performed</h2>
          <ul className="mt-3 space-y-2">
            {analysis.providers.map((p, i) => (
              <li key={i} className="flex flex-wrap items-baseline gap-2 text-[13.5px]">
                <span className="font-medium">{p.provider}</span>
                <span
                  className={`dg-badge ${
                    p.status === "ok"
                      ? "dg-badge-success"
                      : p.status === "unavailable" || p.status === "error"
                        ? "dg-badge-danger"
                        : "dg-badge-neutral"
                  }`}
                >
                  {p.status.replace(/_/g, " ")}
                </span>
                <span className="text-ink-3">{p.detail}</span>
              </li>
            ))}
          </ul>
        </section>
      )}

      <ScopeNotice>
        Digital Guardian reports what its checks found. It cannot guarantee that a site is safe, that a claim is true, or that
        media is authentic. A result here is a reason to think, not a verdict.
      </ScopeNotice>
    </div>
  );
}