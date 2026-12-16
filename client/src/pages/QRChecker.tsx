/**
 * QR code safety checker (paid feature).
 *
 * Decodes a QR image client-side using jsQR (MIT), then sends the decoded text
 * to the main process, which inspects it for phishing and malware indicators.
 * The image itself never leaves this machine.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import { Button, Card, EmptyState, ErrorBanner, PageHeader, PaidFeatureGate, ScopeNotice, Spinner } from "../components/ui";
import { api } from "../lib/api";
import type { QrSafetyCheckResult } from "../lib/api";

async function decodeQrFromFile(file: File): Promise<string> {
  const jsQR = (await import("jsqr")).default;

  const bitmap = await createImageBitmap(file);
  const canvas = document.createElement("canvas");
  canvas.width = bitmap.width;
  canvas.height = bitmap.height;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) throw new Error("Could not read the image.");
  ctx.drawImage(bitmap, 0, 0);
  const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
  const code = jsQR(imageData.data, imageData.width, imageData.height);

  if (!code) throw new Error("No QR code found in that image.");
  return code.data;
}

export function QRChecker() {
  const [status, setStatus] = useState<{ active: boolean; tier: string } | null>(null);
  const [loading, setLoading] = useState(false);
  const [decoding, setDecoding] = useState(false);
  const [result, setResult] = useState<QrSafetyCheckResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [fileName, setFileName] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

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

  const handleFile = async (file: File) => {
    setLoading(true);
    setDecoding(true);
    setError(null);
    setResult(null);
    setFileName(file.name);
    try {
      const content = await decodeQrFromFile(file);
      setDecoding(false);
      const r = await api.checkQrSafety({ content });
      setResult(r);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not decode the QR code.");
    } finally {
      setLoading(false);
      setDecoding(false);
    }
  };

  const onInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    // Clear the picker so choosing the same image again still fires onChange.
    e.target.value = "";
    if (file) void handleFile(file);
  };

  return (
    <>
      <PageHeader
        title="QR code safety checker"
        description="Decode a QR code and inspect where it would take you. Paid feature."
      />

      <div className="max-w-2xl space-y-5">
        {status && status.tier !== "supporter" && (
          <PaidFeatureGate feature="QR code safety checker" />
        )}
        {error && <ErrorBanner message={error} />}

        <Card>
          <p className="text-[13.5px] leading-relaxed text-ink-3">
            Choose an image containing a QR code. It is decoded on this machine with jsQR; the decoded text is
            checked for phishing and malware indicators. <strong>The image never leaves this machine.</strong>
          </p>
          <div className="mt-4">
            <input
              ref={inputRef}
              type="file"
              accept="image/*"
              onChange={onInputChange}
              className="hidden"
              aria-label="Choose a QR code image"
            />
            <Button onClick={() => inputRef.current?.click()} loading={loading}>
              Choose QR image
            </Button>
            {fileName && (
              <span className="ml-3 text-[13px] text-ink-4">{fileName}</span>
            )}
          </div>
        </Card>

        {loading && <Spinner label={decoding ? "Decoding QR code" : "Checking safety"} />}

        {!loading && !result && !error && (
          <EmptyState
            title="Nothing checked yet"
            body="Choose an image above. The QR code is decoded locally, and the destination is checked before you visit it."
          />
        )}

        {result && (
          <Card>
            <div
              className={`border-l-2 px-4 py-3.5 ${
                result.verdict === "danger"
                  ? "border-danger bg-danger-tint"
                  : result.verdict === "caution"
                    ? "border-warn bg-warn-tint"
                    : "border-brand bg-brand-tint"
              }`}
            >
              <h2 className="dg-card-title capitalize">
                {result.verdict === "safe" ? "No issues detected" : result.verdict}
              </h2>
              <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
                {result.isUrl ? (
                  <>
                    Points to <span className="font-mono font-medium text-ink">{result.domains[0]}</span>
                  </>
                ) : (
                  "Not a URL - no link-based risks."
                )}
              </p>
            </div>
            <div className="mt-4">
              <h3 className="text-[13px] font-semibold text-ink-3">Decoded content</h3>
              <pre className="mt-2 whitespace-pre-wrap break-all border border-line bg-sunk p-3 font-mono text-[12.5px] text-ink">
                {result.content}
              </pre>
            </div>
            {result.reasons.length > 0 && (
              <div className="mt-4">
                <h3 className="text-[13px] font-semibold text-ink-3">Findings</h3>
                <ul className="mt-2 space-y-1.5">
                  {result.reasons.map((r) => (
                    <li key={r} className="flex gap-2 text-[13px] leading-relaxed text-ink-3">
                      <span aria-hidden className="mt-[7px] h-1 w-1 shrink-0 bg-ink-4" />
                      {r}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </Card>
        )}

        {result && (
          <ScopeNotice>
            <strong>What this cannot tell you.</strong> {result.limitations[0]}
          </ScopeNotice>
        )}
      </div>
    </>
  );
}
