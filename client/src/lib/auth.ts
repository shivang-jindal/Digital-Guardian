/**
 * Google sign-in in the renderer.
 *
 * The renderer's role is narrow and specific:
 *
 *   1. ask the main process to build an OAuth URL
 *   2. open it in the system browser (the main process does this)
 *   3. wait for the main process to report a session
 *
 * The renderer never holds a session token. It uses the Firebase SDK for one
 * thing only: exchanging the ID token Google issued for a Firebase credential,
 * and it immediately hands the result back to the main process, which stores
 * only a hashed subject and the display fields.
 *
 * Why `signInWithPopup` is deliberately NOT used: the window policy denies every
 * `window.open`, and that denial is a real security control. This flow keeps the
 * control intact by using the system browser instead.
 */

import { initializeApp, type FirebaseApp } from "firebase/app";
import { getAuth, deleteUser, onAuthStateChanged, type Auth, type User } from "firebase/auth";
import type { AuthStatus, FirebaseConfig } from "@nalorel/shared";
import { api } from "./api";

let app: FirebaseApp | null = null;
let auth: Auth | null = null;

function firebaseFor(config: FirebaseConfig): Auth {
  if (!app) {
    app = initializeApp({
      apiKey: config.apiKey,
      authDomain: config.authDomain,
      projectId: config.projectId,
      appId: config.appId,
      ...(config.messagingSenderId ? { messagingSenderId: config.messagingSenderId } : {}),
    });
  }
  if (!auth) auth = getAuth(app);
  return auth;
}

/**
 * Poll for the session the main process stored.
 *
 * There is no push channel for this: the deep link is handled in the main
 * process, and a short poll is far simpler to reason about than adding a
 * dedicated IPC event that only exists during a login. It stops on its own
 * whether the flow succeeded, failed or was abandoned.
 */
async function waitForSession(timeoutMs: number): Promise<AuthStatus> {
  const deadline = Date.now() + timeoutMs;

  while (Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 1000));
    const status = await api.getAuthStatus();
    if (status.signedIn) return status;
  }
  throw new ApiErrorLike(
    "signin_timeout",
    "Sign-in did not complete. If you cancelled in the browser, try again.",
  );
}

/** Mirrors `ApiError` without importing it, to keep this module standalone. */
class ApiErrorLike extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "ApiErrorLike";
  }
}

export async function signInWithGoogle(config: FirebaseConfig): Promise<AuthStatus> {
  const { url } = await api.beginGoogleSignIn();
  await api.openExternal(url);

  // The browser round trip takes far longer than a normal request.
  return waitForSession(5 * 60_000);
}

/**
 * Refresh the Firebase session in the background.
 *
 * Only called when the main process already holds an expired session, so this
 * is the "stay signed in" path rather than a new sign-in.
 */
/**
 * Wait for Firebase to finish restoring its persisted user.
 *
 * `currentUser` is null for a moment after `getAuth()` even when a user IS
 * persisted on disk, because restoring from IndexedDB is asynchronous. Reading
 * it immediately makes a perfectly good refresh look like "no session" - which
 * is how a user ends up signed out on every restart for no reason.
 */
function waitForRestoredUser(firebaseAuth: Auth): Promise<User | null> {
  return new Promise((resolve) => {
    const unsubscribe = onAuthStateChanged(firebaseAuth, (user) => {
      unsubscribe();
      resolve(user);
    });
  });
}

export async function refreshSession(config: FirebaseConfig): Promise<AuthStatus> {
  const firebaseAuth = firebaseFor(config);
  const user = await waitForRestoredUser(firebaseAuth);
  if (!user) {
    throw new ApiErrorLike("not_signed_in", "There is no stored Google session to refresh.");
  }
  await user.getIdToken(true);
  const idToken = await user.getIdToken();
  return api.completeGoogleSignIn(idToken);
}

/**
 * Renew the stored session if there is one to renew, and never throw.
 *
 * The main-process session expires with Google's token - about an hour - while
 * the Firebase SDK keeps a refreshable user for far longer. Without this the
 * application reports the user as signed out shortly after every restart, or
 * after the app has simply been open a while, even though they never signed
 * out. Since sign-in now gates every screen, that would read as a broken app
 * rather than as an expired token.
 *
 * Returns null in every non-renewal case: fresh install, signed out on
 * purpose, offline, or a different Firebase project. All of those mean "stay
 * as you are", not "tell the user something failed".
 */
export async function tryRefreshSession(): Promise<AuthStatus | null> {
  try {
    const config = await api.getAuthConfig();
    return await refreshSession(config);
  } catch {
    return null;
  }
}

export async function signOut(): Promise<AuthStatus> {
  // Clear the Firebase side first so the SDK does not leave a usable credential
  // behind in its own storage, which the main process knows nothing about.
  // `deleteUser` needs a recent login and often fails; `signOut` is the call
  // that actually clears local state, and it always succeeds.
  if (auth) {
    try {
      if (auth.currentUser) await deleteUser(auth.currentUser);
    } catch {
      // Expected without a recent sign-in. The local sign-out below still runs.
    }
    try {
      auth.signOut();
    } catch {
      // Nothing further to do; the main process is the source of truth.
    }
  }
  return api.signOut();
}

/** Test seam, and useful if the user re-enters a different Firebase project. */
export function resetFirebaseClient(): void {
  app = null;
  auth = null;
}