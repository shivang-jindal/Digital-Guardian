/**
 * Photo metadata scrubber (paid feature).
 *
 * The main process opens the OS file dialog, reads the image, strips EXIF
 * metadata, and returns the clean bytes. The renderer offers them as a
 * download. The original file is never modified.
 */

import { useCallback, useEffect, useState } from "react";
import { Button, Card, EmptyState, ErrorBanner, PageHeader, PaidFeatureGate, ScopeNotice, Spinner } from "../components/ui";
import { api } from "../lib/api";
import type { PhotoScrubResult } from "../lib/api";

function downloadBase64(filename: string, base64: string, mime: string) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  const blob = new Blob([bytes], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function PhotoScrubber() {
  const [status, setStatus] = useState<{ active: boolean; tier: string } | null>(null);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<Extract<PhotoScrubResult, { canceled: false }> | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadStatus = useCallback(async () => {
    try {
      const s = await api.getLicenseStatus();
      setStatus({ active: s.active, tier: s.tier });
    } catch {
      setStatus({ active: false, tier: "none" });
    }
  }, []);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  const run = async () => {
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const r = await api.scrubPhoto({ stripGps: true, stripSoftware: true, stripTimestamps: true });
      if (r.canceled) {
        return;
      }
      setResult(r);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not scrub the photo.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <>
      <PageHeader
        title="Photo metadata scrubber"
        description="Remove GPS location, camera details, software and timestamps from a photo. Paid feature."
      />

      <div className="max-w-2xl space-y-5">
        {status && status.tier !== "supporter" && (
          <PaidFeatureGate feature="Photo metadata scrubber" />
        )}
        {error && <ErrorBanner message={error} onRetry={run} />}

        <Card>
          <p className="text-[13.5px] leading-relaxed text-ink-3">
            Choose a photo through the OS dialog. Its EXIF metadata - location, camera serial, software,
            timestamps - is stripped, and you get a clean copy. <strong>The original file is never modified.</strong>
          </p>
          <div className="mt-4">
            <Button onClick={run} loading={loading}>
              Choose and scrub a photo
            </Button>
          </div>
        </Card>

        {loading && <Spinner label="Reading and scrubbing photo" />}

        {!loading && !result && !error && (
          <EmptyState
            title="Nothing scrubbed yet"
            body="Click the button above to choose a photo. You will be asked where to save the clean copy."
          />
        )}

        {result && (
          <Card>
            <div className="border-l-4 border-emerald-600 bg-emerald-50 px-4 py-3.5 dark:bg-emerald-950/50">
              <h2 className="text-[15px] font-semibold text-ink">Scrubbed photo ready</h2>
              <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
                {result.originalSizeBytes} bytes → {result.scrubbedSizeBytes} bytes.
              </p>
            </div>
            <dl className="mt-4 divide-y divide-line">
              <div className="flex flex-wrap gap-x-4 gap-y-1 py-3">
                <dt className="w-48 shrink-0 text-[12.5px] text-ink-4">GPS removed</dt>
                <dd className="min-w-0 flex-1 text-[13.5px] font-medium text-ink">
                  {result.stripped.gps ? "Yes" : "No"}
                </dd>
              </div>
              <div className="flex flex-wrap gap-x-4 gap-y-1 py-3">
                <dt className="w-48 shrink-0 text-[12.5px] text-ink-4">Software removed</dt>
                <dd className="min-w-0 flex-1 text-[13.5px] font-medium text-ink">
                  {result.stripped.software ? "Yes" : "No"}
                </dd>
              </div>
              <div className="flex flex-wrap gap-x-4 gap-y-1 py-3">
                <dt className="w-48 shrink-0 text-[12.5px] text-ink-4">Timestamps removed</dt>
                <dd className="min-w-0 flex-1 text-[13.5px] font-medium text-ink">
                  {result.stripped.timestamps ? "Yes" : "No"}
                </dd>
              </div>
              <div className="flex flex-wrap gap-x-4 gap-y-1 py-3">
                <dt className="w-48 shrink-0 text-[12.5px] text-ink-4">Remaining metadata</dt>
                <dd className="min-w-0 flex-1 text-[13.5px] text-ink">
                  {result.remaining.length === 0
                    ? "None"
                    : result.remaining.map((r) => r.label).join(", ")}
                </dd>
              </div>
            </dl>
            <div className="mt-4">
              <Button
                onClick={() => {
                  if (result.scrubbedData && result.outputPath) {
                    const ext = result.outputPath.split(".").pop() ?? "jpg";
                    const mime = ext === "png" ? "image/png" : ext === "webp" ? "image/webp" : "image/jpeg";
                    downloadBase64(result.outputPath, result.scrubbedData, mime);
                  }
                }}
              >
                Download scrubbed copy
              </Button>
            </div>
          </Card>
        )}

        <ScopeNotice>
          <strong>What this cannot do.</strong> JPEG EXIF is stripped. Other formats (PNG, WebP, GIF, TIFF)
          may retain metadata because no safe, dependency-free stripper exists for them - the result says so
          honestly rather than claiming success.
        </ScopeNotice>
      </div>
    </>
  );
}
