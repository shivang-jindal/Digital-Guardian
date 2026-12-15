/**
 * Activity: what this install has actually done.
 *
 * The application has written `audit_events` since it was first built - every
 * analysis created, report exported, credential set, history cleared - and has
 * never shown any of it. This screen is a read of rows that already exist.
 *
 * Nothing is collected to fill it. That distinction matters: a log you have to
 * switch on is a log that is off when you need it, and a log that is always on
 * but reveals nothing is worse than no log. This one is always on and records
 * outcomes rather than content, so opening it cannot leak what was analysed.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import { Button, Card, EmptyState, ErrorBanner, PageHeader, ScopeNotice, Spinner } from "../components/ui";
import { api } from "../lib/api";
import {
  ACTIVITY_GROUPS,
  activityGroupFor,
  type ActivityEntryView,
  type ActivityGroup,
} from "@nalorel/shared";

const GROUP_LABEL: Record<ActivityGroup, string> = {
  analysis: "Analyses",
  report: "Reports",
  case: "Incident cases",
  settings: "Settings",
  credential: "Stored keys",
  session: "Sign-in",
  data: "Data",
  media: "Media files",
  authenticator: "Authenticator",
  other: "Other",
};

/** Turn `analysis.deleted` into something readable without losing the key. */
function describe(event: string): string {
  const [subject, action] = event.split(".");
  const actions: Record<string, string> = {
    created: "was created",
    completed: "finished",
    failed: "failed",
    deleted: "was deleted",
    cleared: "was cleared",
    exported: "was exported",
    updated: "was updated",
    set: "was set",
    enabled: "was enabled",
    disabled: "was disabled",
    added: "was added",
    removed: "was removed",
  };
  const subjects: Record<string, string> = {
    analysis: "An analysis",
    report: "A report",
    case: "An incident case",
    settings: "Settings",
    credential: "A stored key",
    caseNote: "A case note",
    auth: "The session",
    history: "History",
    data: "The data store",
    media: "A file inspection",
    totp: "An authenticator account",
    external: "An external provider",
  };
  const subjectText = subjects[subject ?? ""] ?? subject ?? "Something";
  const actionText = actions[action ?? ""] ?? action ?? "changed";
  return `${subjectText} ${actionText}`;
}

function formatWhen(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function Activity() {
  const [entries, setEntries] = useState<ActivityEntryView[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [filter, setFilter] = useState<ActivityGroup | "all">("all");

  const load = useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      setEntries(await api.listActivity({ limit: 500 }));
    } catch (err) {
      setError(err instanceof Error ? err.message : "The activity log could not be read.");
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const grouped = useMemo(() => {
    const source = entries ?? [];
    return source.map((entry) => ({ ...entry, group: activityGroupFor(entry.event) }));
  }, [entries]);

  const visible = filter === "all" ? grouped : grouped.filter((e) => e.group === filter);

  const usedGroups = useMemo(() => {
    const present = new Set(grouped.map((e) => e.group));
    return ACTIVITY_GROUPS.filter((g) => present.has(g));
  }, [grouped]);

  return (
    <>
      <PageHeader
        title="Activity"
        description="What this copy of Digital Guardian has done, newest first. Written as the events happened - nothing here was collected when you opened this screen."
        action={
          <Button variant="secondary" onClick={() => void load()} loading={busy}>
            Refresh
          </Button>
        }
      />

      <div className="space-y-5">
        {error && <ErrorBanner message={error} onRetry={() => void load()} />}

        <ScopeNotice>
          <strong>Outcomes, not content.</strong> This log records that an analysis was created or a
          key was set - never what was analysed, and never the value of anything stored. It lives in
          the application&apos;s SQLite file, which is not encrypted, so it deliberately holds as
          little as it can while still being useful.
        </ScopeNotice>

        <div className="flex flex-wrap gap-1.5" role="group" aria-label="Filter by kind of activity">
          <Button
            variant={filter === "all" ? "primary" : "secondary"}
            onClick={() => setFilter("all")}
          >
            All
          </Button>
          {usedGroups.map((group) => (
            <Button
              key={group}
              variant={filter === group ? "primary" : "secondary"}
              onClick={() => setFilter(group)}
            >
              {GROUP_LABEL[group]}
            </Button>
          ))}
        </div>

        {!entries && !error && <Spinner label="Reading the log" />}

        {entries && visible.length === 0 && (
          <EmptyState
            title={filter === "all" ? "Nothing recorded yet" : `No ${GROUP_LABEL[filter].toLowerCase()} yet`}
            body={
              filter === "all"
                ? "This install has not changed anything since the database was created. Analyses, reports, saved keys and cleared history all appear here as they happen."
                : "Switch back to All to see everything else that has happened."
            }
            action={
              filter === "all" ? undefined : (
                <Button variant="secondary" onClick={() => setFilter("all")}>
                  Show everything
                </Button>
              )
            }
          />
        )}

        {entries && visible.length > 0 && (
          <Card>
            <p className="dg-hint">
              {visible.length} of {entries.length} recorded event{entries.length === 1 ? "" : "s"}.
            </p>
            <ol className="mt-3 divide-y divide-line">
              {visible.map((entry) => (
                <li key={entry.id} className="flex flex-wrap items-baseline gap-x-4 gap-y-1 py-2.5">
                  <span className="w-44 shrink-0 text-[12px] tabular-nums text-ink-4">
                    {formatWhen(entry.createdAt)}
                  </span>
                  <span className="min-w-0 flex-1 text-[13.5px] text-ink">{describe(entry.event)}</span>
                  <span className="text-[11.5px] uppercase tracking-wide text-ink-4">
                    {GROUP_LABEL[entry.group]}
                    {entry.entityType ? ` · ${entry.entityType}` : ""}
                  </span>
                </li>
              ))}
            </ol>
          </Card>
        )}

        <Card>
          <h2 className="text-[15px] font-semibold">What is not here</h2>
          <ul className="mt-3 space-y-1.5 text-[12.5px] leading-relaxed text-ink-4">
            <li>— The text, URL or file that any analysis looked at.</li>
            <li>— Any stored secret, key or code.</li>
            <li>— Page views, session length or anything else that would make this telemetry.</li>
            <li>— Events from before this database was created; there is no import from an earlier install.</li>
          </ul>
        </Card>
      </div>
    </>
  );
}
