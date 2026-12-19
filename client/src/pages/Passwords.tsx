/**
 * Password strength auditor.
 *
 * THIS SCREEN HAS NO NETWORK CALL AND NO IPC CHANNEL.
 *
 * `auditPassword` is imported from `@nalorel/shared` and evaluated in this
 * process, so the password is never serialised, never sent to the main
 * process, never written to a log and never leaves the machine. That is the
 * entire reason the function lives in `shared` instead of behind a channel:
 * the obvious design - send it over, get a score back - puts the one value a
 * user is trying to protect onto a process boundary for no benefit, because
 * the computation is pure.
 *
 * The visible cost is that the scoring rules ship in the renderer bundle and
 * can be read out of it. Those rules are a published heuristic rather than a
 * secret; the password is the secret. That trade is stated on the page too.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import { Button, Card, EmptyState, ErrorBanner, NoticeBanner, PageHeader, ScopeNotice } from "../components/ui";
import { SeverityBadge } from "../components/RiskBadge";
import { api } from "../lib/api";
import type { PasswordSummary, PasswordDetail } from "@nalorel/shared";
import { auditPassword, describeCrackTime, type PasswordAudit, type VaultAuditSummary } from "@nalorel/shared";

const SCORE_TONE = [
  { bar: "bg-danger", chip: "border-danger-tint-line bg-danger-tint text-danger-tint-ink" },
  { bar: "bg-danger", chip: "border-danger-tint-line bg-danger-tint text-danger-tint-ink" },
  { bar: "bg-warn", chip: "border-warn-tint-line bg-warn-tint text-warn-tint-ink" },
  { bar: "bg-brand", chip: "border-brand-tint-line bg-brand-tint text-brand-tint-ink" },
  { bar: "bg-brand", chip: "border-brand-tint-line bg-brand-tint text-brand-tint-ink" },
] as const;

const VERDICT_COPY: Record<PasswordAudit["verdict"], { title: string; body: string }> = {
  replace: {
    title: "Do not use this password",
    body: "Something here makes it guessable by tools that are run routinely, not just by someone who knows you.",
  },
  improve: {
    title: "Usable, but worth strengthening",
    body: "It would hold up against casual guessing. It is not comfortably ahead of an attacker with a stolen hash.",
  },
  acceptable: {
    title: "Strong enough to keep",
    body: "Against an offline attacker this is a long way from being guessed. The remaining risk is reuse somewhere else, which no local check can see.",
  },
};

export function Passwords() {
  const [value, setValue] = useState("");
  const [revealed, setRevealed] = useState(false);

  // Local password manager state. Nothing here is fetched from a network.
  const [entries, setEntries] = useState<PasswordSummary[]>([]);
  const [storeNote, setStoreNote] = useState("");
  const [detail, setDetail] = useState<PasswordDetail | null>(null);
  const [form, setForm] = useState({ title: "", site: "", username: "", password: "", notes: "" });
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ text: string; ok: boolean } | null>(null);
  const [auditing, setAuditing] = useState(false);
  const [vaultAudit, setVaultAudit] = useState<(VaultAuditSummary & { available: boolean }) | null>(null);
  const [vaultAuditError, setVaultAuditError] = useState<string | null>(null);

  const loadEntries = useCallback(async () => {
    try {
      const result = await api.passwordList();
      setEntries(result.entries);
      setStoreNote(result.note);
    } catch {
      setStoreNote("The local store could not be read.");
    }
  }, []);

  useEffect(() => { void loadEntries(); }, [loadEntries]);

  async function openEntry(id: string) {
    setBusy(true);
    setMessage(null);
    try {
      const result = await api.passwordGet({ id });
      if (result.ok && result.entry) {
        setDetail(result.entry);
        setForm({
          title: result.entry.title,
          site: result.entry.site,
          username: result.entry.username,
          password: result.entry.password,
          notes: result.entry.notes,
        });
      }
      else setMessage({ text: result.message, ok: false });
    } catch (err) {
      setMessage({ text: err instanceof Error ? err.message : "Could not open that entry.", ok: false });
    } finally {
      setBusy(false);
    }
  }

  async function saveEntry() {
    setBusy(true);
    setMessage(null);
    try {
      const result = detail
        ? await api.passwordUpdate({ id: detail.id, ...form })
        : await api.passwordAdd(form);
      setMessage({ text: result.message, ok: result.ok });
      if (result.ok) {
        setForm({ title: "", site: "", username: "", password: "", notes: "" });
        setDetail(null);
        await loadEntries();
      }
    } catch (err) {
      setMessage({ text: err instanceof Error ? err.message : "Could not save that entry.", ok: false });
    } finally {
      setBusy(false);
    }
  }

  async function removeEntry(id: string) {
    if (!window.confirm("Delete this saved password from this device?")) return;
    setBusy(true);
    try {
      const result = await api.passwordDelete({ id });
      setMessage({ text: result.message, ok: result.ok });
      if (result.ok) {
        setDetail(null);
        await loadEntries();
      }
    } catch (err) {
      setMessage({ text: err instanceof Error ? err.message : "Could not delete that entry.", ok: false });
    } finally {
      setBusy(false);
    }
  }

  /**
   * Reviews the saved entries. The scoring runs in the main process on the
   * decrypted values; only titles, scores and reuse relationships come back.
   */
  async function runVaultAudit() {
    setAuditing(true);
    setVaultAuditError(null);
    try {
      setVaultAudit(await api.passwordAudit());
    } catch (err) {
      setVaultAuditError(err instanceof Error ? err.message : "The saved passwords could not be reviewed.");
    } finally {
      setAuditing(false);
    }
  }

  // Evaluated in this process, on every keystroke. Nothing is debounced over a
  // boundary because nothing crosses one.
  const audit = useMemo(() => (value ? auditPassword(value) : null), [value]);
  const tone = SCORE_TONE[audit?.score ?? 0] ?? SCORE_TONE[0];
  const verdict = audit ? VERDICT_COPY[audit.verdict] : null;

  return (
    <>
      <PageHeader
        title="Password check"
        description="Test how guessable a password is, on this machine, without typing it anywhere else."
      />

      <div className="max-w-2xl space-y-5">
        <Card>
          <label htmlFor="password-input" className="text-[13.5px] font-medium text-ink">
            Password to check
          </label>
          <div className="mt-2 flex gap-2">
            <input
              id="password-input"
              type={revealed ? "text" : "password"}
              className="dg-input min-w-0 flex-1 font-mono"
              value={value}
              onChange={(e) => setValue(e.target.value)}
              autoComplete="off"
              autoCapitalize="off"
              autoCorrect="off"
              spellCheck={false}
              aria-describedby="password-privacy"
            />
            <Button variant="secondary" onClick={() => setRevealed((r) => !r)}>
              {revealed ? "Hide" : "Show"}
            </Button>
          </div>

          <p id="password-privacy" className="dg-hint mt-2">
            Nothing is sent anywhere. The check runs in this window, the value is never passed to the
            rest of the application, and it is not stored, logged or remembered when you clear it.
          </p>

          {audit && (
            <div className="mt-5">
              {/* The meter is decorative; the label below carries the meaning. */}
              <div className="flex gap-1" aria-hidden="true">
                {[0, 1, 2, 3, 4].map((step) => (
                  <span
                    key={step}
                    className={`h-1.5 flex-1 ${step <= audit.score ? tone.bar : "bg-line"}`}
                  />
                ))}
              </div>
              <div className="mt-3 flex flex-wrap items-center gap-3">
                <span
                  className={`dg-badge ${tone.chip}`}
                >
                  {audit.label}
                </span>
                <span className="text-[13.5px] text-ink-3">
                  {audit.length} character{audit.length === 1 ? "" : "s"} · about{" "}
                  <span className="font-semibold text-ink">{Math.round(audit.entropyBits)} bits</span>{" "}
                  of entropy
                </span>
              </div>
              {/* `aria-live` so a screen reader is told the assessment changed
                  rather than having to go hunting for it after each keystroke. */}
              <p aria-live="polite" className="sr-only">
                {audit.label}. {verdict?.title}.
              </p>
            </div>
          )}
        </Card>

        {!audit && (
          <EmptyState
            title="Nothing to check yet"
            body="Type a password above. It is assessed as you type and never leaves this window - there is no server on the other end of this screen."
          />
        )}

        {audit && verdict && (
          <Card>
            <div
              className={`border-l-2 px-4 py-3.5 ${
                audit.verdict === "acceptable"
                  ? "border-brand bg-brand-tint"
                  : audit.verdict === "improve"
                    ? "border-warn bg-warn-tint"
                    : "border-danger bg-danger-tint"
              }`}
            >
              <h2 className="dg-card-title">{verdict.title}</h2>
              <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">{verdict.body}</p>
            </div>
          </Card>
        )}

        {audit && audit.issues.length > 0 && (
          <Card>
            <h2 className="dg-card-title">
              What is wrong ({audit.issues.length})
            </h2>
            <ul className="mt-4 space-y-4">
              {audit.issues.map((issue) => (
                <li key={issue.id} className="border-l-2 border-line pl-3.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-[13.5px] font-medium text-ink">{issue.title}</span>
                    <SeverityBadge severity={issue.severity} />
                  </div>
                  <p className="mt-1.5 text-[12.5px] leading-relaxed text-ink-3">{issue.detail}</p>
                  {issue.fix && (
                    <p className="mt-1.5 text-[12.5px] leading-relaxed text-ink">
                      <span className="font-medium">Fix: </span>
                      {issue.fix}
                    </p>
                  )}
                </li>
              ))}
            </ul>
          </Card>
        )}

        {audit && audit.strengths.length > 0 && (
          <Card>
            <h2 className="dg-card-title">What it does well</h2>
            <ul className="mt-3 space-y-2">
              {audit.strengths.map((strength) => (
                <li key={strength} className="flex gap-2.5 text-[13.5px] leading-relaxed text-ink-3">
                  <span aria-hidden className="mt-[7px] h-1 w-1 shrink-0 bg-brand" />
                  {strength}
                </li>
              ))}
            </ul>
          </Card>
        )}

        {audit && (
          <Card>
            <h2 className="dg-card-title">How long it would take to guess</h2>
            <dl className="mt-4 divide-y divide-line">
              <div className="flex flex-wrap gap-x-4 gap-y-1 py-3">
                <dt className="w-56 shrink-0 text-[12.5px] text-ink-4">
                  Against a well-run service
                </dt>
                <dd className="min-w-0 flex-1 text-[13.5px] font-medium text-ink">
                  {describeCrackTime(audit.crackTime.slowHashSeconds)}
                </dd>
              </div>
              <div className="flex flex-wrap gap-x-4 gap-y-1 py-3">
                <dt className="w-56 shrink-0 text-[12.5px] text-ink-4">
                  Against a badly-run one
                </dt>
                <dd className="min-w-0 flex-1 text-[13.5px] font-medium text-ink">
                  {describeCrackTime(audit.crackTime.fastHashSeconds)}
                </dd>
              </div>
            </dl>
            <p className="dg-hint mt-2">{audit.crackTime.assumption}</p>
          </Card>
        )}

        <ScopeNotice>
          <strong>What this cannot tell you.</strong> It estimates how guessable a password is from
          its shape. It does not know whether you use the same password on five other sites, whether
          it appeared in a breach, or whether someone is watching you type it. Those are the ways
          accounts are actually taken, and none of them are visible from here.
          <br />
          <br />
          A password manager with a long random password per site solves all three. This check is
          for the handful of passwords you have to remember yourself.
        </ScopeNotice>

        <Card>
          <h2 className="dg-card-title">Why nothing is sent</h2>
          <p className="mt-2 text-[13.5px] leading-relaxed text-ink-3">
            A password checker that uploads what it is checking has told an attacker where to look.
            The scoring rules run inside this window - you can watch the score change as you type,
            which is only possible because there is no round trip to make.
          </p>
          <p className="mt-2 text-[13.5px] leading-relaxed text-ink-3">
            The cost is that those rules are readable from the application&apos;s own files. They are
            a published heuristic rather than a secret; a password would be a secret, which is why it
            stays here.
          </p>
        </Card>

        <Card>
          <h2 className="dg-card-title">Saved passwords</h2>
          <p className="mt-1 text-[13px] text-ink-3">{storeNote || "Loading local store…"}</p>
          <p className="dg-hint mt-1">
            Entries stay on this device and are protected by its secure storage. Nothing is uploaded or synchronised.
          </p>

          {message && (message.ok ? <NoticeBanner>{message.text}</NoticeBanner> : <ErrorBanner message={message.text} />)}

          <div className="mt-4 grid gap-2">
            <input
              className="dg-input"
              placeholder="Title (e.g. email)"
              aria-label="Entry title"
              value={form.title}
              onChange={(e) => setForm({ ...form, title: e.target.value })}
            />
            <div className="grid gap-2 sm:grid-cols-2">
              <input className="dg-input" placeholder="Site" aria-label="Site" value={form.site} onChange={(e) => setForm({ ...form, site: e.target.value })} />
              <input className="dg-input" placeholder="Username" aria-label="Username" value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} />
            </div>
            <input
              type="password"
              className="dg-input"
              placeholder="Password"
              aria-label="Password"
              value={form.password}
              onChange={(e) => setForm({ ...form, password: e.target.value })}
            />
            <input
              className="dg-input"
              placeholder="Notes (optional)"
              aria-label="Notes (optional)"
              value={form.notes}
              onChange={(e) => setForm({ ...form, notes: e.target.value })}
            />
            <div className="flex flex-wrap gap-2">
              <Button loading={busy} disabled={!form.title || !form.password} onClick={() => void saveEntry()}>
                {detail ? "Update entry" : "Save on this device"}
              </Button>
              {detail && <Button variant="secondary" onClick={() => { setDetail(null); setForm({ title: "", site: "", username: "", password: "", notes: "" }); }}>Cancel edit</Button>}
            </div>
          </div>

          {entries.length === 0 ? (
            <p className="mt-4 text-[13px] text-ink-4">No passwords saved yet.</p>
          ) : (
            <ul className="mt-4 divide-y divide-line">
              {entries.map((entry) => (
                <li key={entry.id} className="flex flex-wrap items-center justify-between gap-3 py-3">
                  <div className="min-w-0">
                    <p className="text-[13px] font-medium text-ink">{entry.title}</p>
                    <p className="truncate text-[12px] text-ink-4">{entry.site || "—"} · {entry.username || "—"}</p>
                  </div>
                  <div className="flex gap-2">
                    <Button variant="secondary" loading={busy} onClick={() => void openEntry(entry.id)}>Open</Button>
                    <Button variant="secondary" loading={busy} onClick={() => void removeEntry(entry.id)}>Delete</Button>
                  </div>
                </li>
              ))}
            </ul>
          )}

          {detail && (
            <div className="mt-4 border border-line bg-sunk p-3">
              <p className="text-[12.5px] text-ink-3">Editing “{detail.title}”</p>
              <p className="mt-2 break-all font-mono text-[12px] text-ink">Password: {detail.password}</p>
            </div>
          )}
        </Card>

        <Card>
          <h2 className="dg-card-title">Review saved passwords</h2>
          <p className="mt-1 text-[13px] leading-relaxed text-ink-3">
            Scores every saved entry and finds passwords reused across entries. The check runs in the
            main process on the decrypted values; this window only receives titles and scores, never a
            password.
          </p>
          <Button className="mt-3" loading={auditing} onClick={() => void runVaultAudit()}>
            Check saved passwords
          </Button>

          {vaultAuditError && <ErrorBanner message={vaultAuditError} />}

          {vaultAudit && (
            <div className="mt-4 space-y-4">
              <p className="text-[13px] text-ink-3">
                {vaultAudit.note} Reviewed {vaultAudit.checked} saved{" "}
                {vaultAudit.checked === 1 ? "entry" : "entries"}.
              </p>

              <section>
                <h3 className="text-[13px] font-medium text-ink">
                  Weak ({vaultAudit.weak.length})
                </h3>
                {vaultAudit.weak.length === 0 ? (
                  <p className="mt-1 text-[12.5px] text-ink-4">No weak entries.</p>
                ) : (
                  <ul className="mt-1 divide-y divide-line">
                    {vaultAudit.weak.map((entry) => (
                      <li key={entry.id} className="flex flex-wrap items-center gap-2 py-2">
                        <span className="text-[13px] font-medium">{entry.title}</span>
                        <span className="dg-badge dg-badge-warn">{entry.label}</span>
                        {entry.site && <span className="text-[12px] text-ink-4">{entry.site}</span>}
                      </li>
                    ))}
                  </ul>
                )}
              </section>

              <section>
                <h3 className="text-[13px] font-medium text-ink">
                  Reused ({vaultAudit.reused.length})
                </h3>
                {vaultAudit.reused.length === 0 ? (
                  <p className="mt-1 text-[12.5px] text-ink-4">No password is shared between entries.</p>
                ) : (
                  <ul className="mt-1 divide-y divide-line">
                    {vaultAudit.reused.map((entry) => (
                      <li key={entry.id} className="py-2">
                        <span className="text-[13px] font-medium">{entry.title}</span>
                        <p className="text-[12px] text-ink-4">
                          shares its password with {entry.reusedWith.join(", ")}
                        </p>
                      </li>
                    ))}
                  </ul>
                )}
              </section>
            </div>
          )}
        </Card>
      </div>
    </>
  );
}
