/**
 * Media inspection: what a file carries, not what it depicts.
 *
 * The split this screen draws is the honest one. Everything shown here comes
 * from reading bytes - the format, the name, the metadata, what follows the
 * end of the file. Nothing shown here speaks to whether the picture is real,
 * because no pixel was examined, and the limitations say exactly that rather
 * than letting a tidy-looking report imply more than it knows.
 *
 * The file is chosen through the operating system's dialog inside the main
 * process. This screen never names a path and cannot be pointed at anything
 * the user did not select.
 */

import { useState } from "react";
import { Button, Card, EmptyState, ErrorBanner, PageHeader, ScopeNotice, Spinner } from "../components/ui";
import { SeverityBadge } from "../components/RiskBadge";
import { api } from "../lib/api";
import type { MediaFinding, MediaInspection, MediaMetadataEntry, MediaMetadataGroup } from "@nalorel/shared";

const GROUP_LABEL: Record<MediaMetadataGroup, string> = {
  capture: "When",
  device: "Device",
  software: "Software",
  location: "Where",
  image: "The image",
  document: "The document",
  other: "Other details",
};

const GROUP_ORDER: MediaMetadataGroup[] = ["capture", "location", "device", "software", "image", "document", "other"];

function formatBytes(size: number): string {
  if (size < 1024) return `${size} bytes`;
  if (size < 1_048_576) return `${(size / 1024).toFixed(1)} KB`;
  return `${(size / 1_048_576).toFixed(1)} MB`;
}

function FindingRow({ finding }: { finding: MediaFinding }) {
  return (
    <li className="border-l-2 border-line py-3 pl-3.5 first:pt-0">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-[13.5px] font-medium text-ink">{finding.title}</span>
        <SeverityBadge severity={finding.severity} />
        <span className="text-[11px] uppercase tracking-wide text-ink-4">{finding.category}</span>
      </div>
      <p className="mt-1.5 text-[12.5px] leading-relaxed text-ink-3">{finding.explanation}</p>
      {finding.evidence && (
        <p className="mt-1.5 font-mono text-[11.5px] text-ink-4">{finding.evidence}</p>
      )}
      {finding.recommendedAction && (
        <p className="mt-1.5 text-[12.5px] leading-relaxed text-ink">
          <span className="font-medium">What to do: </span>
          {finding.recommendedAction}
        </p>
      )}
    </li>
  );
}

function MetadataTable({ metadata }: { metadata: MediaMetadataEntry[] }) {
  const grouped = GROUP_ORDER.map((group) => ({
    group,
    rows: metadata.filter((m) => m.group === group),
  })).filter((g) => g.rows.length > 0);

  return (
    <div className="space-y-5">
      {grouped.map(({ group, rows }) => (
        <div key={group}>
          <h3 className="dg-eyebrow">{GROUP_LABEL[group]}</h3>
          <dl className="mt-2 divide-y divide-line">
            {rows.map((row) => (
              <div key={row.key} className="flex flex-wrap gap-x-4 gap-y-0.5 py-2">
                <dt className="w-52 shrink-0 text-[12.5px] text-ink-4">{row.label}</dt>
                <dd className="min-w-0 flex-1 break-words text-[13px] text-ink">
                  {row.value}
                  {row.private && (
                    <span className="ml-2 border border-rule px-1.5 py-px text-[10px] uppercase tracking-wide text-ink-4">
                      identifies you
                    </span>
                  )}
                </dd>
              </div>
            ))}
          </dl>
        </div>
      ))}
    </div>
  );
}

export function Media() {
  const [inspection, setInspection] = useState<MediaInspection | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      const result = await api.inspectMedia();
      setInspection(result.canceled ? null : result.inspection);
    } catch (err) {
      setError(err instanceof Error ? err.message : "That file could not be inspected.");
    } finally {
      setBusy(false);
    }
  };

  const privateCount = inspection?.metadata.filter((m) => m.private).length ?? 0;

  return (
    <>
      <PageHeader
        title="File inspection"
        description="What an image or document says about itself: what the bytes really are, what the name claims, and what travels with it."
        action={
          <Button onClick={() => void run()} loading={busy}>
            {inspection ? "Inspect another file" : "Choose a file to inspect"}
          </Button>
        }
      />

      <div className="space-y-5">
        {error && <ErrorBanner message={error} onRetry={() => void run()} />}

        <ScopeNotice>
          <strong>Local only.</strong> The file is read on this machine. Nothing is uploaded, no
          provider is contacted, and only the file you pick through the dialog is opened - this
          screen cannot name a path of its own.
        </ScopeNotice>

        {busy && <Spinner label="Reading the file" />}

        {!inspection && !busy && !error && (
          <EmptyState
            title="No file selected yet"
            body="Pick an image or document and Digital Guardian will check what it is made of: whether the extension matches the bytes, what metadata it carries, and whether anything sits past the end of it."
          />
        )}

        {inspection && (
          <>
            <Card>
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="min-w-0">
                  <h2 className="break-words text-[15px] font-semibold text-ink">{inspection.filename}</h2>
                  <p className="mt-1 text-[12.5px] text-ink-4">
                    {formatBytes(inspection.sizeBytes)} · inspected{" "}
                    {new Date(inspection.inspectedAt).toLocaleString()}
                  </p>
                </div>
                <span
                  className={`shrink-0 border px-2.5 py-1 text-[11.5px] font-semibold uppercase tracking-wide ${
                    inspection.executable
                      ? "border-red-300 bg-red-50 text-red-800 dark:border-red-800 dark:bg-red-950 dark:text-red-300"
                      : inspection.typeMismatch
                        ? "border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-300"
                        : "border-rule text-ink-3"
                  }`}
                >
                  {inspection.actualKind}
                </span>
              </div>

              <dl className="mt-4 grid gap-x-6 gap-y-2 border-t border-line pt-4 sm:grid-cols-2">
                <div className="flex gap-2 text-[13px]">
                  <dt className="text-ink-4">Name says</dt>
                  <dd className="font-medium text-ink">{inspection.extension || "no extension"}</dd>
                </div>
                <div className="flex gap-2 text-[13px]">
                  <dt className="text-ink-4">Bytes say</dt>
                  <dd className="font-medium text-ink">{inspection.actualKind}</dd>
                </div>
                <div className="flex gap-2 text-[13px]">
                  <dt className="text-ink-4">Match</dt>
                  <dd className="font-medium text-ink">
                    {inspection.typeMismatch ? "No - the name and the contents disagree" : "Yes"}
                  </dd>
                </div>
                <div className="flex gap-2 text-[13px]">
                  <dt className="text-ink-4">Location recorded</dt>
                  <dd className="font-medium text-ink">
                    {inspection.geotagged === null
                      ? "This format has no such field"
                      : inspection.geotagged
                        ? "Yes"
                        : "No"}
                  </dd>
                </div>
              </dl>
            </Card>

            <Card>
              <h2 className="text-[15px] font-semibold">
                Findings ({inspection.findings.length})
              </h2>
              <ul className="mt-4 space-y-3">
                {inspection.findings.map((finding) => (
                  <FindingRow key={finding.id} finding={finding} />
                ))}
              </ul>
            </Card>

            {inspection.metadata.length > 0 ? (
              <Card>
                <h2 className="text-[15px] font-semibold">
                  What the file carries ({inspection.metadata.length})
                </h2>
                {privateCount > 0 && (
                  <p className="mt-1.5 text-[12.5px] text-ink-3">
                    {privateCount} of these identify a person, a device or a place.
                  </p>
                )}
                <div className="mt-4">
                  <MetadataTable metadata={inspection.metadata} />
                </div>
              </Card>
            ) : (
              <Card>
                <h2 className="text-[15px] font-semibold">What the file carries</h2>
                <p className="mt-2 text-[13px] leading-relaxed text-ink-3">
                  Nothing readable was found. That is common - most messaging apps strip metadata on
                  upload, and plenty of tools never write it in the first place. It does not mean the
                  file came from anywhere in particular.
                </p>
              </Card>
            )}

            <Card>
              <h2 className="text-[15px] font-semibold">What this check cannot tell you</h2>
              <ul className="mt-3 space-y-2">
                {inspection.limitations.map((line) => (
                  <li key={line} className="flex gap-2.5 text-[12.5px] leading-relaxed text-ink-3">
                    <span aria-hidden className="mt-[7px] h-1 w-1 shrink-0 bg-ink-4" />
                    {line}
                  </li>
                ))}
              </ul>
            </Card>
          </>
        )}
      </div>
    </>
  );
}
