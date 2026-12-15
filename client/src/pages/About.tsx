/**
 * About: version, platform, data location, and an honest account of limits.
 *
 * This page exists because a security tool that hides its own limitations is
 * asking for trust it has not earned.
 */

import { Card, PageHeader, ScopeNotice } from "../components/ui";
import type { AppStatus } from "../lib/api";

export function About({ status }: { status: AppStatus | null }) {
  return (
    <>
      <PageHeader
        title="About"
        description="What this application is, where your data lives, and what it cannot do."
      />

      <div className="space-y-5">
        <Card>
          <h2 className="text-[15px] font-semibold">Digital Guardian</h2>
 <p className="mt-1 text-[13px] text-ink-4">
            A safer way to navigate the digital world.
          </p>
          <p className="mt-4 text-[13.5px] leading-relaxed text-[#44403c] dark:text-[#d6d3cd]">
            Four tools in one place: check links and messages for scam and phishing patterns, investigate claims against
            published sources, understand what a service does with your data, and review messages that may be harmful.
          </p>
        </Card>

        <Card>
          <h2 className="text-[15px] font-semibold">What this application cannot do</h2>
          <ul className="mt-3 list-disc space-y-2 pl-5 text-[13.5px] leading-relaxed text-[#44403c] dark:text-[#d6d3cd]">
            <li>It cannot guarantee that a website is safe. It can only report the indicators its checks found.</li>
            <li>
              It cannot prove a claim is true or false. It shows you what published sources say and how they relate to
              the claim, including when they disagree.
            </li>
            <li>
              It cannot detect all synthetic or manipulated media. Media forensics is not implemented in this release and
              is reported as unavailable rather than guessed at.
            </li>
            <li>It does not scan your installed software, your browser history, or your other accounts.</li>
            <li>
              It does not monitor you. There is no telemetry, and analysis history never leaves this machine unless you
              export it yourself.
            </li>
          </ul>
        </Card>

        <Card>
          <h2 className="text-[15px] font-semibold">Where your data lives</h2>
          <dl className="mt-4 space-y-3">
            <Row
              label="Analysis database"
              value={status?.databasePath ?? "Loading…"}
              note="Analyses, findings, reports, settings and incidents. Deleted when you delete them, or when retention expires."
            />
            <Row
              label="Provider keys and sign-in"
              value="Encrypted with your operating system's credential store"
              note="Held in a separate file, never in the database. Never included in exports or logs."
            />
            <Row
              label="Analysis history"
              value={status ? `Deleted automatically after ${status.retentionDays} days` : "Loading…"}
              note="Adjustable in Settings, or clear everything outright."
            />
          </dl>
        </Card>

        <Card>
          <h2 className="text-[15px] font-semibold">Installation details</h2>
          <dl className="mt-4 space-y-3">
            <Row label="Version" value={status?.version ?? "—"} />
            <Row label="Platform" value={status ? `${status.platform} (${status.arch})` : "—"} />
          </dl>
        </Card>

        <ScopeNotice>
          Digital Guardian is a decision-support tool. It shows you evidence and reasoning so you can decide. It does not make
          the decision for you, and it does not act on your behalf.
        </ScopeNotice>
      </div>
    </>
  );
}

function Row({ label, value, note }: { label: string; value: string; note?: string }) {
  return (
    <div className="border-b border-[#eeece7] pb-3 last:border-0 dark:border-[#2a2926]">
      <dt className="text-[13px] font-medium">{label}</dt>
 <dd className="mt-0.5 break-all text-[13px] text-ink-3">
        {value}
        {note && <span className="mt-1 block text-[11.5px] leading-relaxed">{note}</span>}
      </dd>
    </div>
  );
}