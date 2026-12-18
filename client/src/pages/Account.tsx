/**
 * Account: Google sign-in, and the application's lock screen.
 *
 * This is the only data-bearing screen reachable while signed out, which is why
 * it carries the Firebase configuration editor: a fresh install has no session
 * and no other way to obtain one.
 *
 * Sign-in is REQUIRED. Every other screen resolves to this one until a session
 * exists, and the main process refuses its IPC without one - so the copy here
 * has to be accurate rather than reassuring. It still states plainly that
 * signing in uploads nothing, because &quot;sign in to my account&quot; and &quot;this
 * uploads my private messages&quot; are very different things and the interface
 * should not blur them.
 */

import { useCallback, useEffect, useState } from "react";
import { Button, Card, ErrorBanner, NoticeBanner, PageHeader, ScopeNotice } from "../components/ui";
import { api } from "../lib/api";
import { resetFirebaseClient, signInWithGoogle, signOut } from "../lib/auth";
import type { AuthStatus, FirebaseConfig, LocalAuthStatus } from "../lib/api";

const EMPTY: FirebaseConfig = {
  apiKey: "",
  authDomain: "",
  projectId: "",
  appId: "",
  clientId: "",
};

export function Account({ onAuthChange }: { onAuthChange?: (status: AuthStatus) => void }) {
  const [status, setStatus] = useState<AuthStatus | null>(null);
  const [config, setConfig] = useState<FirebaseConfig | null>(null);
  const [local, setLocal] = useState<LocalAuthStatus | null>(null);
  const [localPass, setLocalPass] = useState("");
  const [localHint, setLocalHint] = useState("");
  const [localUnlockPass, setLocalUnlockPass] = useState("");
  const [draft, setDraft] = useState<FirebaseConfig>(EMPTY);
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  /**
   * The single path auth state takes when it changes.
   *
   * Routing is keyed off this value, so a sign-in that only updated local state
   * would leave the router believing the user is still locked out.
   */
  const apply = useCallback(
    (next: AuthStatus) => {
      setStatus(next);
      onAuthChange?.(next);
    },
    [onAuthChange],
  );

  const load = useCallback(async () => {
    try {
      apply(await api.getAuthStatus());
      setLocal(await api.localAuthStatus());
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not read the account status.");
    }
  }, [apply]);

  useEffect(() => {
    void load();
  }, [load]);

  // Read the effective config for the readiness panel. This is pre-auth by
  // design: a signed-out install must be able to explain why it is locked.
  // It is loaded even when sign-in is not fully configured, so the editor can
  // prefill the built-in project values and only the missing piece is typed.
  useEffect(() => {
    void api.getAuthConfig().then(setConfig).catch(() => undefined);
  }, []);

  async function signIn() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const current = await api.getAuthStatus();
      if (!current.configured) throw new Error("Google sign-in is not available on this install.");
      if (!current.callbackRegistered) {
        throw new Error(
          "This install cannot receive the sign-in link back. Reinstall Digital Guardian, or try sign-in from a browser test build.",
        );
      }
      apply(await signInWithGoogle());
      setNotice("Signed in.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sign-in did not complete.");
    } finally {
      setBusy(false);
    }
  }

  async function doSignOut() {
    setBusy(true);
    setError(null);
    try {
      apply(await signOut());
      setNotice("Signed out. Your analyses are untouched.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not sign out.");
    } finally {
      setBusy(false);
    }
  }

  async function refreshAfterLocal(result: { ok: boolean; message: string }) {
    setNotice(result.message);
    if (result.ok) {
      apply(await api.getAuthStatus());
      setLocal(await api.localAuthStatus());
      setLocalPass("");
      setLocalUnlockPass("");
    } else {
      setError(result.message);
    }
  }

  async function doLocalSetup() {
    setBusy(true);
    setError(null);
    try {
      await refreshAfterLocal(await api.localAuthSetup({ passphrase: localPass, hint: localHint }));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not set up the offline unlock.");
    } finally {
      setBusy(false);
    }
  }

  async function doLocalUnlock() {
    setBusy(true);
    setError(null);
    try {
      await refreshAfterLocal(await api.localAuthUnlock({ passphrase: localUnlockPass }));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not unlock.");
    } finally {
      setBusy(false);
    }
  }

  async function doLocalClear() {
    if (!window.confirm("Remove the offline unlock and sign out? You will need to set it up again.")) return;
    setBusy(true);
    try {
      await refreshAfterLocal(await api.localAuthClear());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not remove the offline unlock.");
    } finally {
      setBusy(false);
    }
  }

  async function saveConfig() {
    setBusy(true);
    setError(null);
    try {
      apply(await api.setAuthConfig(draft));
      // Read the effective config back: the readiness panel and the next edit
      // must show what is actually stored, not the values from before the save.
      setConfig(await api.getAuthConfig());
      setEditing(false);
      setNotice("Saved. You can now sign in with Google.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save that configuration.");
    } finally {
      setBusy(false);
    }
  }

  async function clearConfig() {
    setBusy(true);
    try {
      apply(await api.clearAuthConfig());
      resetFirebaseClient();
      setConfig(await api.getAuthConfig());
      setDraft(EMPTY);
      setEditing(false);
      setNotice("Sign-in configuration removed.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not remove the configuration.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <PageHeader
        title="Account"
        description="Digital Guardian stays locked until you unlock it here — offline with a passphrase, or with an optional account sign-in."
      />

      <div className="max-w-2xl space-y-5">
        {error && <ErrorBanner message={error} />}
        {notice && <NoticeBanner>{notice}</NoticeBanner>}

        <Card>
          <h2 className="dg-card-title">Status</h2>
          {!status ? (
            <p className="mt-2 text-[13.5px] text-ink-3">Checking…</p>
          ) : status.signedIn ? (
            <>
              <div className="mt-4 flex items-center gap-3.5">
                {status.photoUrl && (
                  <img src={status.photoUrl} alt="" className="h-10 w-10 border border-rule object-cover" referrerPolicy="no-referrer" />
                )}
                <div>
                  <div className="text-[14px] font-medium">{status.displayName ?? "Signed in"}</div>
                  {status.email && (
                    <div className="text-[12px] text-ink-4">
                      {status.email}
                      {status.emailVerified ? " · verified by Google" : " · not verified by Google"}
                    </div>
                  )}
                </div>
              </div>
              <div className="mt-5">
                <Button variant="secondary" loading={busy} onClick={doSignOut}>
                  Sign out
                </Button>
              </div>
            </>
          ) : (
            <>
              <p className="mt-2 text-[13.5px] leading-relaxed text-ink-3">
                {status.unavailableReason ?? "Not signed in."}
              </p>
              <div className="mt-5">
                <Button loading={busy} disabled={!status.configured} onClick={signIn}>
                  Sign in with Google
                </Button>
              </div>
              {!status.callbackRegistered && (
                <p className="dg-callout-warn mt-4">
                  Sign-in cannot complete on this install because the callback link is not registered. Reinstalling
                  usually fixes it. Until it does, the rest of the application stays locked.
                </p>
              )}
            </>
          )}
        </Card>

        {local && (
          <Card>
            <h2 className="dg-card-title">Use offline — no Google, no network</h2>
            <p className="mt-1 text-[13px] leading-relaxed text-ink-3">{local.note}</p>
            {!local.available ? (
              <p className="dg-callout-warn mt-3">
                This system has no OS-backed secure storage. The app will not store a passphrase verifier in plaintext,
                so offline unlock is unavailable here.
              </p>
            ) : !local.configured ? (
              <div className="mt-4 grid gap-2">
                <input
                  type="password"
                  className="dg-input"
                  placeholder="Choose a passphrase (10+ characters)"
                  aria-label="Choose an offline unlock passphrase, at least 10 characters"
                  value={localPass}
                  onChange={(e) => setLocalPass(e.target.value)}
                />
                <input
                  className="dg-input"
                  placeholder="Hint (optional)"
                  aria-label="Passphrase hint (optional)"
                  value={localHint}
                  onChange={(e) => setLocalHint(e.target.value)}
                />
                <div>
                  <Button loading={busy} disabled={localPass.length < 10} onClick={() => void doLocalSetup()}>
                    Set up offline unlock
                  </Button>
                </div>
                <p className="dg-hint">
                  Your passphrase is protected by your device's secure storage. Nothing is sent anywhere, and you can
                  remove it at any time.
                </p>
              </div>
            ) : (
              <div className="mt-4 grid gap-2">
                {status?.signedIn ? (
                  <p className="text-[13px] text-brand">Unlocked — the whole app is available offline.</p>
                ) : (
                  <>
                    {local.hint && <p className="text-[12.5px] text-ink-3">Hint: {local.hint}</p>}
                    <input
                      type="password"
                      className="dg-input"
                      placeholder="Passphrase"
                      aria-label="Offline unlock passphrase"
                      value={localUnlockPass}
                      onChange={(e) => setLocalUnlockPass(e.target.value)}
                    />
                    <div>
                      <Button loading={busy} disabled={!localUnlockPass} onClick={() => void doLocalUnlock()}>
                        Unlock offline
                      </Button>
                    </div>
                    <p className="dg-hint">
                      {local.lockedUntil && local.lockedUntil > Date.now()
                        ? `Locked until ${new Date(local.lockedUntil).toLocaleTimeString()}.`
                        : `${local.attemptsRemaining} attempt(s) remaining.`}
                    </p>
                  </>
                )}
                <div>
                  <Button variant="secondary" loading={busy} onClick={() => void doLocalClear()}>
                    Remove offline unlock
                  </Button>
                </div>
              </div>
            )}
          </Card>
        )}

        {status && (
          <Card>
            <h2 className="dg-card-title">Setup readiness</h2>
            <ul className="mt-3 divide-y divide-line text-[13px]">
              <li className="flex items-center justify-between gap-3 py-2.5">
                <span>Account sign-in configured</span>
                <span className={status.configured ? "text-brand" : "text-danger"}>
                  {status.configured ? "ready" : "missing"}
                </span>
              </li>
              <li className="flex items-center justify-between gap-3 py-2.5">
                <span>OAuth callback registered (nalorelauth://)</span>
                <span className={status.callbackRegistered ? "text-brand" : "text-warn"}>
                  {status.callbackRegistered ? "ready" : "not registered"}
                </span>
              </li>
              <li className="py-2.5">
                <span className="text-ink-3">Sites allowed for account sign-in</span>
                <p className="mt-1 break-words font-mono text-[11.5px] text-ink-4">
                  {config?.authDomain ?? "your-project.firebaseapp.com"}, localhost
                </p>
              </li>
              <li className="flex items-center justify-between gap-3 py-2.5">
                <span>Local session</span>
                <span className="font-mono text-[11.5px] text-ink-4">
                  {status.signedIn && status.expiresAt
                    ? `expires ${new Date(status.expiresAt).toLocaleString()}`
                    : "none — app locked"}
                </span>
              </li>
            </ul>
            <ScopeNotice>
              A "ready" flag means the local configuration is usable. It cannot check your account provider's settings:
              confirm sign-in is enabled and both sites above are allowed there. If they are not, account sign-in will
              be refused while offline unlock continues to work.
            </ScopeNotice>
          </Card>
        )}

        {status?.configured && !status.signedIn && (
          <Card>
            <h2 className="dg-card-title">What signing in does and does not do</h2>
            <ul className="mt-3 space-y-2 text-[13.5px] leading-relaxed text-ink-2">
              <li>It records which Google account is linked to this install.</li>
              <li>
                It does <strong>not</strong> upload your analyses, reports or incident records. They stay on this
                machine.
              </li>
              <li>It does not change any analysis result or give the product more data to work with.</li>
            </ul>
          </Card>
        )}

        {status && (
          <Card>
            <div className="flex items-center justify-between gap-3">
              <h2 className="dg-card-title">Account sign-in configuration</h2>
              {status.configured && editing && (
                <Button variant="ghost" loading={busy} onClick={clearConfig}>
                  Reset to default
                </Button>
              )}
            </div>

            {!status.configured && !editing && (
              <>
                <p className="mt-2 text-[13.5px] leading-relaxed text-ink-3">
                  Paste the web configuration from your account provider. These values are not secrets — they identify
                  the project and are designed to ship in a client. Never paste a private server key here.
                </p>
                <Button className="mt-4" onClick={() => { setDraft(config ?? EMPTY); setEditing(true); }}>
                  Add configuration
                </Button>
              </>
            )}

            {editing && (
              <div className="mt-5 space-y-4">
                <Field
                  id="fb-apiKey"
                  label="API key"
                  hint="Web configuration from your account provider"
                  value={draft.apiKey}
                  onChange={(v) => setDraft((d) => ({ ...d, apiKey: v }))}
                />
                <Field
                  id="fb-authDomain"
                  label="Auth domain"
                  hint="Usually your-project.firebaseapp.com"
                  value={draft.authDomain}
                  onChange={(v) => setDraft((d) => ({ ...d, authDomain: v }))}
                />
                <Field
                  id="fb-projectId"
                  label="Project ID"
                  value={draft.projectId}
                  onChange={(v) => setDraft((d) => ({ ...d, projectId: v }))}
                />
                <Field
                  id="fb-appId"
                  label="App ID"
                  value={draft.appId}
                  onChange={(v) => setDraft((d) => ({ ...d, appId: v }))}
                />
                <Field
                  id="fb-clientId"
                  label="OAuth web client ID"
                  hint="Authentication → Sign-in method → Google. Cannot be derived from the project ID, and guessing it fails with an opaque redirect_uri_mismatch."
                  value={draft.clientId}
                  onChange={(v) => setDraft((d) => ({ ...d, clientId: v }))}
                />
                <div className="flex gap-2">
                  <Button
                    loading={busy}
                    onClick={saveConfig}
                    // The same fields firebaseConfigSchema requires: enabling
                    // Save on a payload it will reject only produces an error.
                    disabled={!draft.apiKey || !draft.authDomain || !draft.projectId || !draft.appId || !draft.clientId}
                  >
                    Save
                  </Button>
                  <Button
                    variant="ghost"
                    onClick={() => {
                      setEditing(false);
                      setDraft(EMPTY);
                    }}
                  >
                    Cancel
                  </Button>
                </div>
              </div>
            )}

            {status.configured && !editing && (
              <div className="mt-2 flex flex-wrap items-center justify-between gap-3">
                <p className="text-[13px] text-ink-4">
                  Using the built-in account configuration. Change it if you are deploying your own build.
                </p>
                <Button
                  variant="secondary"
                  onClick={() => {
                    setDraft(config ?? EMPTY);
                    setEditing(true);
                  }}
                >
                  Edit configuration
                </Button>
              </div>
            )}
          </Card>
        )}

        <ScopeNotice>
          Signing in is required. It unlocks the application - it does not send it anything. Your analyses, reports
          and incident records stay on this machine. Because the session is renewed through Google, being offline
          for longer than the session lasts will ask you to sign in again.
        </ScopeNotice>
      </div>
    </>
  );
}

function Field({
  id,
  label,
  hint,
  value,
  onChange,
}: {
  id: string;
  label: string;
  hint?: string;
  value: string;
  onChange: (value: string) => void;
}) {
  return (
    <div>
      <label htmlFor={id} className="dg-label">
        {label}
      </label>
      <input
        id={id}
        className="dg-input font-mono text-[11.5px]"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        autoComplete="off"
        spellCheck={false}
      />
      {hint && <p className="dg-hint">{hint}</p>}
    </div>
  );
}