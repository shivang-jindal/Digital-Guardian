/**
 * Authenticator: time-based one-time passwords (RFC 6238).
 *
 * THE RULE THIS SCREEN ENFORCES
 *
 * A saved key is never displayed. There is no eye icon, no "reveal", no copy
 * button and no export, because no channel returns a stored secret - the
 * renderer can ask for the code that is valid now and for labels, and nothing
 * else. Anything else on this page would be a lie about what exists.
 *
 * ROLLOVER
 *
 * Codes expire every 30 seconds by default. The countdown ticks here, in the
 * renderer, so a whole second does not elapse between two IPC calls; when a
 * code reaches zero the fresh one is fetched from the main process, which is
 * the only place the secret exists. Ticking locally is what keeps the display
 * honest without asking for the secret to do the arithmetic with.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import { Button, Card, EmptyState, ErrorBanner, PageHeader, ScopeNotice, Spinner } from "../components/ui";
import { api } from "../lib/api";
import type { AuthenticatorEntry, TotpCode, TotpStoreStatus } from "@nalorel/shared";

interface CodeRow {
  code: TotpCode;
  /**
   * When this code stops being valid, fixed at fetch time. The countdown is
   * always computed from this rather than by subtracting ticks, so a throttled
   * background timer cannot leave an expired code looking valid.
   */
  expiresAt: number;
}

export function Authenticator() {
  const [status, setStatus] = useState<TotpStoreStatus | null>(null);
  const [accounts, setAccounts] = useState<AuthenticatorEntry[] | null>(null);
  const [codes, setCodes] = useState<Record<string, CodeRow>>({});
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Add form
  const [label, setLabel] = useState("");
  const [secret, setSecret] = useState("");
  const [revealed, setRevealed] = useState(false);
  const [adding, setAdding] = useState(false);
  const [addError, setAddError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Inline rename. Only the label and issuer are editable: the key, digit
  // count and period belong to the enrollment, not to this form.
  const [renamingId, setRenamingId] = useState<string | null>(null);
  const [renameLabel, setRenameLabel] = useState("");
  const [renameIssuer, setRenameIssuer] = useState("");
  const [renameError, setRenameError] = useState<string | null>(null);
  const [renaming, setRenaming] = useState(false);

  const codesRef = useRef(codes);
  codesRef.current = codes;

  const loadCodes = useCallback(async (ids: string[]) => {
    const settled = await Promise.allSettled(ids.map((id) => api.getCurrentTotpCode(id)));
    const next: Record<string, CodeRow> = {};
    const fetchedAt = Date.now();
    settled.forEach((result, index) => {
      const id = ids[index];
      if (!id) return;
      if (result.status === "fulfilled") {
        next[id] = {
          code: result.value,
          expiresAt: fetchedAt + result.value.secondsRemaining * 1000,
        };
      }
    });
    // Merge rather than replace: a rollover refetches only the expired codes
    // and must not blank the rows that are still valid.
    setCodes((current) => ({ ...current, ...next }));
  }, []);

  const refresh = useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      const [nextStatus, nextAccounts] = await Promise.all([api.totpStatus(), api.listTotpAccounts()]);
      setStatus(nextStatus);
      setAccounts(nextAccounts);
      await loadCodes(nextAccounts.map((a) => a.id));
    } catch (err) {
      setError(err instanceof Error ? err.message : "The authenticator could not be read.");
    } finally {
      setBusy(false);
    }
  }, [loadCodes]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  // Tick once a second. Every displayed countdown is recomputed from when its
  // code was fetched rather than by subtracting one per tick, so a throttled
  // background timer cannot leave a stale code looking valid. Expired codes are
  // refetched in one batch rather than one call each.
  useEffect(() => {
    const timer = window.setInterval(() => {
      setCodes((current) => {
        const ids = Object.keys(current);
        if (ids.length === 0) return current;

        const now = Date.now();
        const next: Record<string, CodeRow> = {};
        const expired: string[] = [];
        for (const id of ids) {
          const row = current[id];
          if (!row) continue;
          const remaining = Math.max(0, Math.ceil((row.expiresAt - now) / 1000));
          if (remaining <= 0) expired.push(id);
          else next[id] = { ...row, code: { ...row.code, secondsRemaining: remaining } };
        }
        if (expired.length > 0) void loadCodes(expired);
        return next;
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [loadCodes]);

  const add = async (event: React.FormEvent) => {
    event.preventDefault();
    setAdding(true);
    setAddError(null);
    setNotice(null);
    try {
      const code = await api.addTotpAccount({ label: label.trim(), secret: secret.trim() });
      setNotice(`Saved. Its first code is ${code.code} - check it against the service before you close this screen.`);
      setLabel("");
      setSecret("");
      await refresh();
    } catch (err) {
      setAddError(err instanceof Error ? err.message : "That account could not be saved.");
    } finally {
      setAdding(false);
    }
  };

  const remove = async (account: AuthenticatorEntry) => {
    if (
      !window.confirm(
        `Remove ${account.issuer ? `${account.issuer}: ` : ""}${account.label} from this computer?\n\n` +
          "You will need the service's setup screen to add it again - the key cannot be read back out.",
      )
    ) {
      return;
    }
    setError(null);
    try {
      await api.removeTotpAccount(account.id);
      setNotice("Account removed.");
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "That account could not be removed.");
    }
  };

  const beginRename = (account: AuthenticatorEntry) => {
    setRenamingId(account.id);
    setRenameLabel(account.label);
    setRenameIssuer(account.issuer ?? "");
    setRenameError(null);
    setNotice(null);
  };

  const saveRename = async (account: AuthenticatorEntry) => {
    setRenaming(true);
    setRenameError(null);
    try {
      await api.renameTotpAccount({
        id: account.id,
        label: renameLabel.trim(),
        issuer: renameIssuer.trim() === "" ? null : renameIssuer.trim(),
      });
      setRenamingId(null);
      setNotice("Account renamed. Its key and code settings are unchanged.");
      await refresh();
    } catch (err) {
      setRenameError(err instanceof Error ? err.message : "That account could not be renamed.");
    } finally {
      setRenaming(false);
    }
  };

  return (
    <>
      <PageHeader
        title="Authenticator"
        description="Six-digit codes for the accounts that use two-step sign-in, generated on this machine."
      />

      <div className="space-y-5">
        {error && <ErrorBanner message={error} onRetry={() => void refresh()} />}
        {notice && (
          <div className="border border-rule bg-sunk px-4 py-3 text-[13px] text-ink">{notice}</div>
        )}

        {status && !status.available && (
          <ErrorBanner
            message={
              status.reason ??
              "This system has no OS-backed secure storage, so authentication keys cannot be saved here."
            }
          />
        )}

        <ScopeNotice>
          <strong>The keys never come back out.</strong> Once saved, an account&apos;s secret is held
          in this operating system&apos;s encrypted credential store and cannot be displayed, copied
          or exported - only the current code can be asked for. Adding an account again from the
          service is the only way to get the key elsewhere, which is the point.
        </ScopeNotice>

        {!accounts && !error && <Spinner label="Reading the authenticator" />}

        {accounts && (
          <Card>
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <h2 className="dg-card-title">
                Accounts ({accounts.length})
              </h2>
              <Button variant="secondary" onClick={() => void refresh()} loading={busy}>
                Refresh
              </Button>
            </div>

            {accounts.length === 0 && (
              <p className="mt-3 text-[13px] leading-relaxed text-ink-3">
                Nothing stored here yet. Add an account below using the key or the text of the QR
                code the service shows you.
              </p>
            )}

            {accounts.length > 0 && (
              <ul className="mt-4 divide-y divide-line">
                {accounts.map((account) => {
                  const row = codes[account.id];
                  const seconds = row?.code.secondsRemaining ?? 0;
                  const period = row?.code.periodSeconds ?? 30;
                  const urgent = seconds <= 5;
                  return (
                    <li key={account.id} className="flex flex-wrap items-center gap-4 py-3.5">
                      <div className="min-w-0 flex-1">
                        {renamingId === account.id ? (
                          <div className="space-y-2">
                            <div className="flex flex-wrap gap-2">
                              <input
                                className="dg-input min-w-0 flex-1"
                                aria-label="Account name"
                                value={renameLabel}
                                onChange={(e) => setRenameLabel(e.target.value)}
                                maxLength={64}
                                placeholder="Account name"
                              />
                              <input
                                className="dg-input min-w-0 flex-1"
                                aria-label="Issuer (optional)"
                                value={renameIssuer}
                                onChange={(e) => setRenameIssuer(e.target.value)}
                                maxLength={64}
                                placeholder="Issuer (optional)"
                              />
                            </div>
                            {renameError && (
                              <p role="alert" className="text-[12px] text-danger">
                                {renameError}
                              </p>
                            )}
                            <div className="flex gap-2">
                              <Button variant="secondary" onClick={() => setRenamingId(null)}>
                                Cancel
                              </Button>
                              <Button
                                onClick={() => void saveRename(account)}
                                loading={renaming}
                                disabled={renameLabel.trim() === ""}
                              >
                                Save name
                              </Button>
                            </div>
                          </div>
                        ) : (
                          <>
                            <p className="truncate text-[13.5px] font-medium text-ink">
                              {account.label}
                            </p>
                            <p className="text-[12px] text-ink-4">
                              {account.issuer ?? "No issuer"}
                              {row ? ` · refreshes in ${seconds}s` : " · code unavailable"}
                            </p>
                          </>
                        )}
                      </div>

                      <span
                        className={`font-mono text-2xl tabular-nums tracking-[0.2em] ${
                          urgent ? "text-danger" : "text-ink"
                        }`}
                      >
                        {row?.code.code ?? "— — —"}
                      </span>

                      {/* A plain progress bar; the number above carries the value. */}
                      <span
                        className="h-1.5 w-24 shrink-0 bg-line"
                        role="progressbar"
                        aria-label={`Time left for ${account.label}'s code`}
                        aria-valuemin={0}
                        aria-valuemax={period}
                        aria-valuenow={seconds}
                      >
                        <span
                          className={`block h-full ${urgent ? "bg-danger" : "bg-brand"}`}
                          style={{ width: `${Math.max(0, (seconds / period) * 100)}%` }}
                        />
                      </span>

                      {renamingId !== account.id && (
                        <Button variant="secondary" onClick={() => beginRename(account)}>
                          Edit name
                        </Button>
                      )}
                      <Button variant="danger" onClick={() => void remove(account)}>
                        Remove
                      </Button>
                    </li>
                  );
                })}
              </ul>
            )}
          </Card>
        )}

        {status?.available && (
          <Card>
            <h2 className="dg-card-title">Add an account</h2>
            <p className="mt-1.5 text-[12.5px] leading-relaxed text-ink-3">
              Paste the key from the service&apos;s setup screen, or the whole{" "}
              <code className="font-mono">otpauth://</code> line that a QR code contains - the
              issuer, digits and timing are taken from it when present, so they match what the
              service enrolled.
            </p>

            <form className="mt-4 space-y-4" onSubmit={(e) => void add(e)}>
              <div>
                <label htmlFor="totp-label" className="text-[13.5px] font-medium text-ink">
                  Name
                </label>
                <input
                  id="totp-label"
                  className="dg-input mt-1.5 w-full"
                  value={label}
                  onChange={(e) => setLabel(e.target.value)}
                  placeholder="Work email"
                  maxLength={64}
                  required
                />
              </div>

              <div>
                <label htmlFor="totp-secret" className="text-[13.5px] font-medium text-ink">
                  Key or otpauth link
                </label>
                <input
                  id="totp-secret"
                  type={revealed ? "text" : "password"}
                  className="dg-input mt-1.5 w-full font-mono"
                  value={secret}
                  onChange={(e) => setSecret(e.target.value)}
                  placeholder="JBSWY3DPEHPK3PXP"
                  autoComplete="off"
                  spellCheck={false}
                  required
                  minLength={8}
                />
                <div className="mt-2 flex items-center justify-between gap-3">
                  <p className="dg-hint">
                    Encrypted with this system&apos;s credential store the moment you save it.
                  </p>
                  <Button type="button" variant="secondary" onClick={() => setRevealed((r) => !r)}>
                    {revealed ? "Hide" : "Show"}
                  </Button>
                </div>
              </div>

              {addError && <ErrorBanner message={addError} />}

              <Button type="submit" loading={adding}>
                Save account
              </Button>
            </form>
          </Card>
        )}

        {accounts && accounts.length === 0 && status?.available === false && (
          <EmptyState
            title="Not available on this system"
            body="Digital Guardian will not write authentication keys without the operating system's encrypted storage. Turning that off would trade a second factor for a file anyone can copy."
          />
        )}

        <Card>
          <h2 className="dg-card-title">What this is and is not</h2>
          <ul className="mt-3 space-y-2">
            <li className="flex gap-2.5 text-[12.5px] leading-relaxed text-ink-3">
              <span aria-hidden className="mt-[7px] h-1 w-1 shrink-0 bg-ink-4" />
              Codes are generated here from the key, offline. No service is contacted to produce
              one, so this works with no network at all.
            </li>
            <li className="flex gap-2.5 text-[12.5px] leading-relaxed text-ink-3">
              <span aria-hidden className="mt-[7px] h-1 w-1 shrink-0 bg-ink-4" />
              Removing an account here does not switch two-step sign-in off at the service - it only
              deletes the copy on this computer.
            </li>
            <li className="flex gap-2.5 text-[12.5px] leading-relaxed text-ink-3">
              <span aria-hidden className="mt-[7px] h-1 w-1 shrink-0 bg-ink-4" />
              These are codes, not backups. If this machine is lost, the service's own recovery
              method is what gets you back in.
            </li>
          </ul>
        </Card>
      </div>
    </>
  );
}
