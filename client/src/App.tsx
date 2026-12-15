/**
 * Application root.
 *
 * Holds the two pieces of state every page needs - application status and the
 * user's theme - and owns theme application, so no page has to remember to do it.
 */

import { lazy, Suspense, useCallback, useEffect, useState, type ReactNode } from "react";
import { Link, Navigate, Route, Routes } from "react-router-dom";
import type { AppStatus, AuthStatus } from "@nalorel/shared";
import { api } from "./lib/api";
import { tryRefreshSession } from "./lib/auth";
import { Layout } from "./components/Layout";
import { Button, EmptyState, ErrorBanner, Spinner } from "./components/ui";

const Dashboard = lazy(() => import("./pages/Dashboard").then((m) => ({ default: m.Dashboard })));
const Detect = lazy(() => import("./pages/Detect").then((m) => ({ default: m.Detect })));
const Verify = lazy(() => import("./pages/Verify").then((m) => ({ default: m.Verify })));
const Protect = lazy(() => import("./pages/Protect").then((m) => ({ default: m.Protect })));
const Moderate = lazy(() => import("./pages/Moderate").then((m) => ({ default: m.Moderate })));
const History = lazy(() => import("./pages/History").then((m) => ({ default: m.History })));
const Reports = lazy(() => import("./pages/Reports").then((m) => ({ default: m.Reports })));
const Settings = lazy(() => import("./pages/Settings").then((m) => ({ default: m.Settings })));
const Account = lazy(() => import("./pages/Account").then((m) => ({ default: m.Account })));
const Email = lazy(() => import("./pages/Email").then((m) => ({ default: m.Email })));
const Protection = lazy(() => import("./pages/Protection").then((m) => ({ default: m.Protection })));
const Scan = lazy(() => import("./pages/Scan").then((m) => ({ default: m.Scan })));
const Vpn = lazy(() => import("./pages/Vpn").then((m) => ({ default: m.Vpn })));
const Licence = lazy(() => import("./pages/Licence").then((m) => ({ default: m.Licence })));
const About = lazy(() => import("./pages/About").then((m) => ({ default: m.About })));
const Activity = lazy(() => import("./pages/Activity").then((m) => ({ default: m.Activity })));
const Passwords = lazy(() => import("./pages/Passwords").then((m) => ({ default: m.Passwords })));
const Media = lazy(() => import("./pages/Media").then((m) => ({ default: m.Media })));
const Authenticator = lazy(() => import("./pages/Authenticator").then((m) => ({ default: m.Authenticator })));
const Exposure = lazy(() => import("./pages/Exposure").then((m) => ({ default: m.Exposure })));
const LeakedPassword = lazy(() => import("./pages/LeakedPassword").then((m) => ({ default: m.LeakedPassword })));
const PhotoScrubber = lazy(() => import("./pages/PhotoScrubber").then((m) => ({ default: m.PhotoScrubber })));
const PasswordGenerator = lazy(() => import("./pages/PasswordGenerator").then((m) => ({ default: m.PasswordGenerator })));
const QRChecker = lazy(() => import("./pages/QRChecker").then((m) => ({ default: m.QRChecker })));
const Vault = lazy(() => import("./pages/Vault").then((m) => ({ default: m.Vault })));
const SecurityCentre = lazy(() => import("./pages/SecurityCentre").then((m) => ({ default: m.SecurityCentre })));
const Antivirus = lazy(() => import("./pages/Antivirus").then((m) => ({ default: m.Antivirus })));
const Hardening = lazy(() => import("./pages/Hardening").then((m) => ({ default: m.Hardening })));
const SystemProtection = lazy(() => import("./pages/SystemProtection").then((m) => ({ default: m.SystemProtection })));
const OurShield = lazy(() => import("./pages/OurShield").then((m) => ({ default: m.OurShield })));

export function App() {
  const [status, setStatus] = useState<AppStatus | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [theme, setTheme] = useState<"light" | "dark" | "system">("system");

  // Sign-in state decides which screens exist at all. It is fetched separately
  // from `status` because it is the one piece of state the router blocks on.
  const [auth, setAuth] = useState<AuthStatus | null>(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  const loadAuth = useCallback(async () => {
    try {
      let next = await api.getAuthStatus();

      /*
       * The stored session dies with Google's token - about an hour - while the
       * Firebase SDK can usually renew it for much longer. So renew rather than
       * lock: an expired session that costs a silent round trip is a completely
       * different experience from being thrown back to a sign-in screen every
       * hour, which is what happens if this is left out.
       *
       * Refreshing while STILL signed in but close to expiry is deliberate. A
       * refresh that waits until after expiry opens a window in which the
       * router has already redirected to the lock screen, so the user sees the
       * application blink shut even though renewal succeeded a second later.
       */
      const expiringSoon =
        next.signedIn && next.expiresAt !== null && next.expiresAt - Date.now() < 5 * 60_000;

      if (next.configured && (!next.signedIn || expiringSoon)) {
        next = (await tryRefreshSession()) ?? next;
      }

      setAuth(next);
      setAuthError(null);
    } catch (err) {
      // Deliberately does NOT fail open. A status read that could not complete
      // leaves `auth` null, so the application stays locked rather than
      // granting access on the strength of an error. The message is surfaced so
      // it reads as a fault instead of as "you are signed out".
      setAuthError(err instanceof Error ? err.message : "Could not read the sign-in status.");
      setAuth(null);
    } finally {
      // Set on both paths, so a failed read shows the lock screen rather than
      // leaving the application on an endless "checking" state.
      setAuthChecked(true);
    }
  }, []);

  const loadStatus = useCallback(async () => {
    try {
      const next = await api.getApplicationStatus();
      setStatus(next);
      setStatusError(null);
      setTheme(next.theme);
    } catch (err) {
      setStatusError(err instanceof Error ? err.message : "Could not read the application status.");
    }
  }, []);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  useEffect(() => {
    void loadAuth();
  }, [loadAuth]);

  /**
   * Apply the theme to the document root.
   *
   * `system` is resolved through the OS media query and keeps following it, so
   * a user who flips their desktop to dark mode does not also have to flip it
   * here.
   */
  useEffect(() => {
    const root = document.documentElement;

    const apply = (resolved: "light" | "dark") => {
      root.classList.toggle("dark", resolved === "dark");
    };

    if (theme === "system") {
      const query = window.matchMedia("(prefers-color-scheme: dark)");
      apply(query.matches ? "dark" : "light");
      const listener = (e: MediaQueryListEvent) => apply(e.matches ? "dark" : "light");
      query.addEventListener("change", listener);
      return () => query.removeEventListener("change", listener);
    }

    apply(theme);
  }, [theme]);

  /**
   * `null` and `false` are both treated as signed out, and that is the point:
   * an unknown session must resolve to locked, never to open.
   */
  const signedIn = auth?.signedIn === true;

  /**
   * Keep the session alive while the application is open.
   *
   * The check is cheap - a local file read - and the network round trip only
   * happens once the token is genuinely near expiry, so this is not a request
   * every minute. When signed out it never runs at all, which means a locked
   * application makes no network calls whatsoever.
   */
  useEffect(() => {
    if (!authChecked || !signedIn) return;
    const timer = setInterval(() => void loadAuth(), 60_000);
    return () => clearInterval(timer);
  }, [authChecked, signedIn, loadAuth]);

  const requireSession = (element: ReactNode): ReactNode =>
    signedIn ? element : <Navigate to="/account" replace />;

  return (
    <Layout status={status}>
      {statusError && (
        <div className="mb-6">
          <ErrorBanner message={statusError} onRetry={loadStatus} retryLabel="Reconnect" />
        </div>
      )}
      {authError && (
        <div className="mb-6">
          <ErrorBanner message={authError} onRetry={loadAuth} retryLabel="Retry" />
        </div>
      )}
      {!authChecked ? (
        // Deliberately no routes at all until sign-in state is known: rendering
        // them first and redirecting afterwards would flash a protected screen
        // and then take it away, which looks exactly like a bug.
        <div className="dg-card">
          <Spinner label="Checking sign-in" />
        </div>
      ) : (
        <Suspense
          fallback={
            <div className="dg-card" role="status" aria-live="polite">
              <Spinner label="Loading this screen" />
            </div>
          }
        >
          <Routes>
          {/*
           * Reachable while signed out. Account is the lock screen: it is where
           * sign-in happens and where the Firebase project gets configured, so
           * it must work before a session exists. The other two describe the
           * application rather than the user's data.
           */}
          <Route path="/account" element={<Account onAuthChange={setAuth} />} />
          <Route path="/licence" element={<Licence />} />
          <Route path="/about" element={<About status={status} />} />

          {/*
           * Every remaining screen holds user data - analyses, reports,
           * incident cases, stored provider keys, VPN profiles. Signed out they
           * all resolve to the lock screen rather than to an error, because a
           * user who follows a stale bookmark should be asked to sign in, not
           * told something went wrong.
           */}
          <Route path="/" element={requireSession(<Dashboard status={status} onNavigate={loadStatus} />)} />
          <Route path="/detect" element={requireSession(<Detect />)} />
          <Route path="/verify" element={requireSession(<Verify />)} />
          <Route path="/protect" element={requireSession(<Protect />)} />
          <Route path="/moderate" element={requireSession(<Moderate />)} />
          <Route path="/history" element={requireSession(<History />)} />
          <Route path="/reports" element={requireSession(<Reports />)} />
          <Route path="/protection" element={requireSession(<Protection />)} />
          <Route path="/scan" element={requireSession(<Scan />)} />
          <Route path="/email" element={requireSession(<Email />)} />
          <Route path="/vpn" element={requireSession(<Vpn />)} />
          {/*
           * The five screens added in October 2026. Each reads or changes
           * something only a signed-in user may reach - the audit trail, the
           * stored authenticator keys, this machine's listening ports - so none
           * of them sits with the routes that must work before a session exists.
           */}
          <Route path="/activity" element={requireSession(<Activity />)} />
          <Route path="/passwords" element={requireSession(<Passwords />)} />
          <Route path="/media" element={requireSession(<Media />)} />
          <Route path="/authenticator" element={requireSession(<Authenticator />)} />
          <Route path="/network" element={requireSession(<Exposure />)} />
          {/*
           * Paid features. Reachable only when the paid tier is enabled; the
           * main process refuses the IPC call otherwise, and the pages show a
           * clear message rather than a broken control.
           */}
          <Route path="/leaked-password" element={requireSession(<LeakedPassword />)} />
          <Route path="/photo-scrubber" element={requireSession(<PhotoScrubber />)} />
          <Route path="/password-generator" element={requireSession(<PasswordGenerator />)} />
          <Route path="/qr-checker" element={requireSession(<QRChecker />)} />
          <Route path="/vault" element={requireSession(<Vault />)} />
          {/* The old /security page was merged into the Security Centre; the
              redirect keeps existing bookmarks and links working. */}
          <Route path="/security" element={<Navigate to="/security-centre" replace />} />
          <Route path="/security-centre" element={requireSession(<SecurityCentre />)} />
          <Route path="/antivirus" element={requireSession(<Antivirus />)} />
          <Route path="/hardening" element={requireSession(<Hardening />)} />
          <Route path="/system-protection" element={requireSession(<SystemProtection />)} />
          <Route path="/our-shield" element={requireSession(<OurShield />)} />
          <Route
            path="/settings"
            element={requireSession(<Settings theme={theme} onThemeChange={setTheme} status={status} />)}
          />

          <Route
            path="*"
            element={
              signedIn ? (
                <EmptyState
                  title="Page not found"
                  body="That page does not exist. Use the sidebar to get back to a working screen."
                  action={
                    <Link to="/">
                      <Button>Go to the dashboard</Button>
                    </Link>
                  }
                />
              ) : (
                <Navigate to="/account" replace />
              )
            }
          />
          </Routes>
        </Suspense>
      )}
    </Layout>
  );
}
