/**
 * Reports: named, saved analyses with export.
 */

import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../lib/api";
import type { AnalysisDetailView, ReportView } from "../lib/api";
import { Button, Card, EmptyState, ErrorBanner, Modal, NoticeBanner, PageHeader, Spinner } from "../components/ui";
import { AnalysisResult } from "../components/AnalysisResult";
import { formatRelative } from "./Dashboard";

interface OpenReport {
  report: ReportView;
  analysis: AnalysisDetailView;
}

export function Reports() {
  const [reports, setReports] = useState<ReportView[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [open, setOpen] = useState<OpenReport | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setReports(await api.listReports());
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load your reports.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function openReport(id: string) {
    try {
      setOpen(await api.getReport(id));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not open that report.");
    }
  }

  async function exportToFile(id: string) {
    setNotice(null);
    try {
      const result = await api.exportReportToFile(id);
      setNotice(result.ok ? `Saved as ${result.path}.` : "Export cancelled.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not export that report.");
    }
  }

  return (
    <>
      <PageHeader
        title="Reports"
        description="Analyses you have chosen to keep. Reports stay on this machine and are never made public."
      />

      {error && <ErrorBanner message={error} onRetry={load} />}
      {notice && <NoticeBanner>{notice}</NoticeBanner>}

      {loading && <Spinner label="Loading reports" />}
      {!loading && reports.length === 0 && (
        <EmptyState
          title="No saved reports"
          body='Run an analysis and choose "Save as report" to keep a named copy you can export later.'
          action={
            <Link to="/detect">
              <Button>Run a check</Button>
            </Link>
          }
        />
      )}

      {reports.length > 0 && (
        <Card className="!p-0">
          <ul className="divide-y divide-line">
            {reports.map((r) => (
              <li
                key={r.id}
                className="flex flex-wrap items-center gap-3 px-5 py-3.5 transition-colors hover:bg-sunk/60"
              >
                <div className="min-w-0 flex-1">
                  <p className="truncate text-[13.5px] font-medium">{r.title}</p>
                  <p className="mt-0.5 flex items-center gap-2 text-[11px] uppercase tracking-wider text-ink-4">
                    <span className="dg-badge dg-badge-neutral">{r.module}</span>
                    <span className="tabular-nums">{formatRelative(r.createdAt)}</span>
                  </p>
                </div>
                <Button variant="secondary" onClick={() => openReport(r.id)}>
                  Open
                </Button>
                <Button variant="secondary" onClick={() => exportToFile(r.id)}>
                  Export
                </Button>
                <Button
                  variant="ghost"
                  onClick={async () => {
                    if (!window.confirm(`Delete the report "${r.title}"? This cannot be undone.`)) return;
                    try {
                      await api.deleteReport(r.id);
                      await load();
                    } catch (err) {
                      setError(err instanceof Error ? err.message : "Could not delete that report.");
                    }
                  }}
                >
                  Delete
                </Button>
              </li>
            ))}
          </ul>
        </Card>
      )}

      {open && (
        <Modal title={open.report.title} onClose={() => setOpen(null)}>
          <AnalysisResult analysis={open.analysis} />
        </Modal>
      )}
    </>
  );
}