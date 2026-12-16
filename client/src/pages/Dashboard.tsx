/**
 * Dashboard.
 *
 * Every number here comes from the local database or the live application
 * status. There are no placeholder counters, no "users protected" figures and
 * no global threat statistics, because this application cannot know those and
 * inventing them would be the easiest lie to tell.
 */

import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import type { AnalysisSummaryView, AppStatus, StatsView } from "@nalorel/shared";
import { api } from "../lib/api";
import { Button, Card, EmptyState, ErrorBanner, PageHeader, SectionTitle, Spinner } from "../components/ui";
import { RiskBadge } from "../components/RiskBadge";

const QUICK = [
  { to: "/detect?mode=url", label: "Check a link", body: "Scan a URL for phishing and scam indicators." },
  { to: "/detect?mode=message", label: "Review a message", body: "Check a suspicious message you received." },
  { to: "/verify", label: "Verify a claim", body: "Find out whether something online is true." },
  { to: "/protect?tab=policy", label: "Read a privacy policy", body: "See what a service does with your data." },
  { to: "/protect?tab=checklist", label: "Security checklist", body: "Work through ten practical steps." },
  { to: "/moderate", label: "Review an incident", body: "Look at a message that may be harmful." },
];

export function Dashboard({
  status,
  onNavigate,
}: {
  status: AppStatus | null;
  onNavigate: () => void;
}) {
  const [stats, setStats] = useState<StatsView | null>(null);
  const [recent, setRecent] = useState<AnalysisSummaryView[]>([]);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [s, history] = await Promise.all([
        api.getAnalysisStats(),
        api.getAnalysisHistory({ page: 1, pageSize: 6 }),
      ]);
      setStats(s);
      setRecent(history.items);
      setError(null);
      onNavigate();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load your dashboard.");
    }
  }, [onNavigate]);

  useEffect(() => {
    void load();
  }, [load]);

  const checklistPct =
    status && status.checklistTotal > 0
      ? Math.round((status.checklistCompleted / status.checklistTotal) * 100)
      : 0;

  return (
    <>
      <PageHeader
        title="Dashboard"
        description="Everything below is read from this machine's own database. Nothing is uploaded to count it."
      />

      {error && <ErrorBanner message={error} onRetry={load} />}

      {/*
       * Status strip.
       *
       * Still one bordered grid with 1px gaps rather than four separately
       * bordered cards, because it reads as one table of facts instead of four
       * widgets competing for attention. The accent rule along the top is what
       * marks it as the headline row of the page.
       */}
      <div className="mb-9 grid gap-px border border-t-2 border-line border-t-brand-fill bg-line sm:grid-cols-2 lg:grid-cols-4">
        <StatCell label="Analyses stored" value={stats?.totalAnalyses ?? "—"} hint="On this machine" />
        <StatCell label="Saved reports" value={stats?.totalReports ?? "—"} hint="Named and kept" />
        <StatCell
          label="Checklist"
          value={status ? `${checklistPct}%` : "—"}
          hint={status ? `${status.checklistCompleted} of ${status.checklistTotal} done` : "Loading"}
        />
        <StatCell
          label="Open incidents"
          value={status?.openModerationCases ?? "—"}
          hint="Awaiting your decision"
        />
      </div>

      {/* Quick actions */}
      <SectionTitle>Start something</SectionTitle>
      <div className="mb-9 grid gap-px border border-line bg-line sm:grid-cols-2 lg:grid-cols-3">
        {QUICK.map((q, i) => (
          <Link
            key={`${q.to}-${i}`}
            to={q.to}
            className="group relative bg-surface p-4 transition-colors hover:bg-brand-tint focus-visible:bg-brand-tint"
          >
            <div className="flex items-baseline justify-between gap-3">
              <span className="text-[13.5px] font-medium transition-colors group-hover:text-brand-tint-ink group-focus-visible:text-brand-tint-ink">
                {q.label}
              </span>
              {/* Only appears on hover/focus: these are links, and they should look it. */}
              <span
                aria-hidden="true"
                className="translate-x-1 text-brand opacity-0 transition-all group-hover:translate-x-0 group-hover:opacity-100 group-focus-visible:translate-x-0 group-focus-visible:opacity-100"
              >
                →
              </span>
            </div>
            <div className="mt-1 text-[12.5px] leading-relaxed text-ink-4">{q.body}</div>
          </Link>
        ))}
      </div>

      {/* Recent activity */}
      <SectionTitle>Recent activity</SectionTitle>
      {!stats && !error && <Spinner label="Reading your history" />}
      {stats && recent.length === 0 && (
        <EmptyState
          title="Nothing analysed yet"
          body="When you check a link, verify a claim or review a message, it appears here so you can find it again — including offline."
          action={
            <Link to="/detect">
              <Button>Check your first link</Button>
            </Link>
          }
        />
      )}

      {recent.length > 0 && (
        <Card className="!p-0">
          <ul className="divide-y divide-line">
            {recent.map((a) => (
              <li key={a.id} className="flex flex-wrap items-center gap-3 px-5 py-3.5">
                <span className="dg-badge dg-badge-neutral w-[76px] shrink-0 justify-center">
                  {a.module}
                </span>
                <span className="min-w-0 flex-1 truncate text-[13.5px]">{a.inputPreview}</span>
                <RiskBadge level={a.riskLevel} label={a.riskLabel} />
                <span className="w-16 shrink-0 text-right text-[11.5px] tabular-nums text-ink-4">
                  {formatRelative(a.createdAt)}
                </span>
              </li>
            ))}
          </ul>
        </Card>
      )}
    </>
  );
}

/**
 * A statistic cell.
 *
 * The strip is built as a single bordered grid with 1px gaps rather than four
 * separately-shadowed cards, which reads as one table instead of four widgets.
 */
function StatCell({ label, value, hint }: { label: string; value: string | number; hint: string }) {
  return (
    <div className="bg-surface p-4">
      <div className="text-[10px] font-semibold uppercase tracking-wider text-ink-4">{label}</div>
      <div className="mt-1.5 text-[26px] font-semibold tabular-nums leading-none text-ink">{value}</div>
      <div className="mt-1.5 text-[11.5px] text-ink-4">{hint}</div>
    </div>
  );
}

export function formatRelative(iso: string): string {
  // SQLite writes `YYYY-MM-DD HH:MM:SS` in UTC with no zone marker.
  const normalised = iso.endsWith("Z") ? iso : `${iso.replace(" ", "T")}Z`;
  const then = new Date(normalised).getTime();
  if (Number.isNaN(then)) return iso;

  const mins = Math.floor((Date.now() - then) / 60_000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  if (days < 30) return `${days}d ago`;
  return new Date(then).toLocaleDateString();
}
