/**
 * Licence.
 *
 * Digital Guardian is free software with a free tier that keeps every original
 * feature fully functional - no countdown, no lockout, no time limit. An
 * optional paid tier adds premium features (leaked password check, photo
 * scrubbing, password generation, QR checking, encrypted vault) and automation.
 *
 * Nothing on this page counts down, and nothing can be clicked that would
 * charge anyone anything.
 */

import { useCallback, useEffect, useState } from "react";
import { Button, Card, ErrorBanner, NoticeBanner, PageHeader, ScopeNotice, Spinner } from "../components/ui";
import { api } from "../lib/api";
import type { LicenseStatus } from "../lib/api";

const PAID_FEATURES = [
  "Leaked password check - breach lookup using k-anonymity",
  "Photo metadata scrubber - strip EXIF location and timestamps",
  "Password & passphrase generator - strong random values with entropy estimates",
  "QR code safety checker - decode and inspect destinations",
  "Encrypted vault - notes and files stored with the OS credential store",
  "Automation - scheduled scans and batch processing",
];

export function Licence() {
  const [status, setStatus] = useState<LicenseStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [coupon, setCoupon] = useState("");
  const [redeeming, setRedeeming] = useState(false);

  const load = useCallback(async () => {
    try {
      setStatus(await api.getLicenseStatus());
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not read the licence status.");
    }
  }, []);

  const redeem = async () => {
    if (!coupon.trim()) return;
    setRedeeming(true);
    setNotice(null);
    setError(null);
    try {
      const result = await api.redeemCoupon({ code: coupon });
      setNotice(result.message);
      setStatus(result.status);
      if (result.ok) setCoupon("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not redeem that code.");
    } finally {
      setRedeeming(false);
    }
  };

  useEffect(() => {
    void load();
  }, [load]);

  const isPaid = status?.tier === "supporter";

  return (
    <>
      <PageHeader
        title="Licence"
        description="Digital Guardian is free software. The free tier keeps every original feature; an optional paid tier adds premium tools."
      />

      <div className="max-w-2xl space-y-5">
        {error && <ErrorBanner message={error} onRetry={load} />}
        {notice && <NoticeBanner>{notice}</NoticeBanner>}

        {!status ? (
          <Spinner label="Checking your licence" />
        ) : (
          <>
            <Card>
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <h2 className="text-[15px] font-semibold">
                    {isPaid ? "Paid tier active" : "Free tier"}
                  </h2>
                  <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
                    {isPaid
                      ? "All premium features and automation are available."
                      : "Every original feature is available in full, with no limit on how many analyses you run. Premium tools are optional and gated behind the paid tier."}
                  </p>
                </div>
                <span className="bg-[#ecfdf5] px-2 py-[3px] text-[10px] font-bold uppercase tracking-wider text-[#065f46]">
                  {isPaid ? "Paid" : "Free"}
                </span>
              </div>

              {!status.active && (
                <p className="mt-4 border-l-2 border-[#fcd34d] bg-[#fffbeb] px-3.5 py-2.5 text-[12.5px] leading-relaxed text-[#92400e] dark:bg-[#2a1f0a] dark:text-[#fcd34d]">
                  This build reports that access is restricted. That should not be possible - the free tier never
                  locks anybody out. Please report it, because it means something is wrong with this installation.
                </p>
              )}

              {status.reason && (
                <p className="mt-4 text-[12.5px] leading-relaxed text-ink-4">{status.reason}</p>
              )}

              {status.simulation && status.couponCode && (
                <p className="mt-4 border-l-2 border-brand-fill bg-brand-tint px-3.5 py-2.5 text-[12.5px] leading-relaxed text-brand-tint-ink">
                  Paid tier activated by coupon <strong>{status.couponCode}</strong> (simulation). No payment was
                  taken - this behaves exactly like a paid activation.
                </p>
              )}
            </Card>

            {!isPaid && (
              <Card>
                <h2 className="text-[15px] font-semibold">Redeem a code</h2>
                <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
                  Have a code for the paid tier? Enter it below. Payment is not wired up yet, so codes activate a
                  simulated paid tier - the premium features unlock exactly as they would with a real purchase.
                </p>
                <div className="mt-4 flex gap-2">
                  <input
                    type="text"
                    value={coupon}
                    onChange={(e) => setCoupon(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") void redeem();
                    }}
                    placeholder="Enter code"
                    maxLength={64}
                    className="dg-input min-w-0 flex-1"
                    aria-label="Coupon code"
                  />
                  <Button onClick={redeem} loading={redeeming} disabled={!coupon.trim()}>
                    Redeem
                  </Button>
                </div>
                <p className="dg-hint mt-2">
                  Codes are stored encrypted with your operating system credential store and survive a restart.
                </p>
              </Card>
            )}

            <Card>
              <h2 className="text-[15px] font-semibold">What the paid tier adds</h2>
              <ul className="mt-4 space-y-2.5 text-[13.5px] leading-relaxed text-ink-3">
                {PAID_FEATURES.map((f) => (
                  <li key={f}>{f}</li>
                ))}
              </ul>
            </Card>

            <Card>
              <h2 className="text-[15px] font-semibold">What this means</h2>
              <ul className="mt-4 space-y-2.5 text-[13.5px] leading-relaxed text-ink-3">
                <li>No trial, so nothing expires and no countdown is running on the free tier.</li>
                <li>
                  Paid features are optional - the free tier does not lose any existing functionality when they
                  are unavailable.
                </li>
                <li>No payment is collected anywhere in this application.</li>
                <li>
                  Your analyses, reports and checks are read and written locally, and none of them is reported to
                  anyone. Only the sign-in itself reaches Google, so it can renew the session.
                </li>
              </ul>
            </Card>

            <Card>
              <h2 className="text-[15px] font-semibold">Reinstalling</h2>
              <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
                Install it on as many machines as you like, and keep your analyses in their own data folder - use
                <strong> Settings → Your data</strong> to export or clear them.
              </p>
            </Card>

            <ScopeNotice>
              If you want to support the project, the most useful thing is telling people it exists and reporting
              the problems it gets wrong. A safety tool that quietly gets things wrong is worse than one that admits
              uncertainty, so bug reports are worth more than money here.
            </ScopeNotice>
          </>
        )}
      </div>
    </>
  );
}
