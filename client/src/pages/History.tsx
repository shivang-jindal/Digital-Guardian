/**
 * History: every analysis stored on this machine, with real filters.
 */

import { useCallback, useEffect, useState } from "react";
import { MODULES, RISK_LEVELS } from "@nalorel/shared";
import { api } from "../lib/api";
import type { AnalysisDetailView, AnalysisSummaryView } from "../lib/api";
import { Button, Card, EmptyState, ErrorBanner, Modal, PageHeader, Spinner } from "../components/ui";
import { RiskBadge, riskStyle } from "../components/RiskBadge";
import { AnalysisResult } from "../components/AnalysisResult";
import { formatRelative } from "./Dashboard";

export function History() {
  const [items, setItems] = useState<AnalysisSummaryView[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [module, setModule] = useState("");
  const [risk, setRisk] = useState("");
  const [query, setQuery] = useState("");
  // The value the list is actually filtered by. Typing is debounced so a
  // five-letter search is one database read rather than five, and so the
  // answers cannot arrive out of order.
  const [appliedQuery, setAppliedQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [open, setOpen] = useState<AnalysisDetailView | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => setAppliedQuery(query), 250);
    return () => window.clearTimeout(timer);
  }, [query]);

  const PAGE_SIZE = 25;

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.getAnalysisHistory({
        page,
        pageSize: PAGE_SIZE,
        ...(module ? { module: module as (typeof MODULES)[number] } : {}),
        ...(risk ? { risk: risk as (typeof RISK_LEVELS)[number] } : {}),
        ...(appliedQuery ? { q: appliedQuery } : {}),
      });
      // A delete on the last page can leave the page number past the end,
      // which would render "Nothing matches" while older items exist. Clamp
      // and let the effect fetch the real last page.
      const lastPage = Math.max(1, Math.ceil(res.total / PAGE_SIZE));
      if (page > lastPage) {
        setPage(lastPage);
        return;
      }
      setItems(res.items);
      setTotal(res.total);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load your history.");
    } finally {
      setLoading(false);
    }
  }, [page, module, risk, appliedQuery]);

  useEffect(() => {
    void load();
  }, [load]);

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <>
      <PageHeader
        title="History"
        description="Everything you have analysed. Stored locally, and readable without an internet connection."
      />

      <Card className="mb-6">
        <div className="grid gap-4 sm:grid-cols-4">
          <div>
            <label htmlFor="f-module" className="dg-label">
              Module
            </label>
            <select
              id="f-module"
              className="dg-input"
              value={module}
              onChange={(e) => {
                setPage(1);
                setModule(e.target.value);
              }}
            >
              <option value="">All modules</option>
              {MODULES.map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="f-risk" className="dg-label">
              Risk
            </label>
            <select
              id="f-risk"
              className="dg-input"
              value={risk}
              onChange={(e) => {
                setPage(1);
                setRisk(e.target.value);
              }}
            >
              <option value="">Any level</option>
              {RISK_LEVELS.map((r) => (
                <option key={r} value={r}>
                  {riskStyle(r).label}
                </option>
              ))}
            </select>
          </div>

          <div className="sm:col-span-2">
            <label htmlFor="f-q" className="dg-label">
              Search
            </label>
            <input
              id="f-q"
              className="dg-input"
              placeholder="Search the preview of what you submitted"
              value={query}
              onChange={(e) => {
                setPage(1);
                setQuery(e.target.value);
              }}
            />
          </div>
        </div>

        {(module || risk || query) && (
          <div className="mt-4 flex items-center justify-between gap-3 border-t border-line pt-3">
            <span className="text-[12px] text-ink-4">
              Filters are applied to the list below.
            </span>
            <Button
              variant="ghost"
              onClick={() => {
                setModule("");
                setRisk("");
                setQuery("");
                setPage(1);
              }}
            >
              Clear filters
            </Button>
          </div>
        )}
      </Card>

      {error && <ErrorBanner message={error} onRetry={load} />}
      {loading && <Spinner label="Loading history" />}

      {!loading && !error && items.length === 0 && (
        <EmptyState
          title="Nothing matches"
          body="No analyses match these filters. Clear them, or run a new check from the Detect, Verify, Protect or Moderate pages."
          action={
            module || risk || query ? (
              <Button
                variant="secondary"
                onClick={() => {
                  setModule("");
                  setRisk("");
                  setQuery("");
                  setPage(1);
                }}
              >
                Clear filters
              </Button>
            ) : undefined
          }
        />
      )}

      {!loading && items.length > 0 && (
        <>
          <Card className="!p-0">
            <ul className="divide-y divide-line">
              {items.map((a) => (
                <li
                  key={a.id}
                  className="flex flex-wrap items-center gap-3 px-5 py-3 transition-colors hover:bg-sunk/60"
                >
                  <span className="dg-badge dg-badge-neutral w-[76px] shrink-0 justify-center">
                    {a.module}
                  </span>
                  <button
                    type="button"
                    onClick={async () => {
                      try {
                        setOpen(await api.getAnalysisReport(a.id));
                      } catch (err) {
                        setError(err instanceof Error ? err.message : "Could not open that analysis.");
                      }
                    }}
                    className="min-w-0 flex-1 truncate text-left text-[13.5px] hover:underline"
                  >
                    {a.inputPreview}
                  </button>
                  <RiskBadge level={a.riskLevel} label={a.riskLabel} />
                  <span className="w-16 shrink-0 text-right text-[11.5px] tabular-nums text-ink-4">
                    {formatRelative(a.createdAt)}
                  </span>
                  <Button
                    variant="ghost"
                    onClick={async () => {
                      if (
                        !window.confirm(
                          `Delete this analysis permanently?\n\n${a.inputPreview}\n\nAny saved report made from it is deleted too. This cannot be undone.`,
                        )
                      ) {
                        return;
                      }
                      try {
                        await api.deleteAnalysis(a.id);
                        await load();
                      } catch (err) {
                        setError(err instanceof Error ? err.message : "Could not delete that analysis.");
                      }
                    }}
                  >
                    Delete
                  </Button>
                </li>
              ))}
            </ul>
          </Card>

          {totalPages > 1 && (
            <div className="mt-5 flex items-center justify-between gap-3 text-[13px]">
              <Button variant="secondary" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>
                Previous
              </Button>
              <span className="text-ink-4">
                Page {page} of {totalPages} · {total} total
              </span>
              <Button variant="secondary" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)}>
                Next
              </Button>
            </div>
          )}
        </>
      )}

      {open && (
        <Modal title="Analysis detail" onClose={() => setOpen(null)}>
          <AnalysisResult analysis={open} />
        </Modal>
      )}
    </>
  );
}