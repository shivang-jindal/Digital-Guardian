/**
 * Digital Guardian's Firebase project, compiled in.
 *
 * WHY THIS IS SAFE TO SHIP
 *
 * A Firebase *web* configuration is not a secret. Every Firebase web app ships
 * these six values to every visitor; `apiKey` identifies the project, it does
 * not grant access to it. Authorisation is enforced by Firebase Security Rules
 * and by accepting only tokens Google has signed. Baking the values in is the
 * documented, intended usage - hiding them achieves nothing but inconvenience.
 *
 * What must NEVER appear in this file, or anywhere else in a shipped binary, is
 * a service-account private key. Desktop installers are extractable, so an
 * "encrypted" key inside one should be assumed public. See SECURITY.md.
 *
 * If Digital Guardian is ever deployed to more than one Firebase project, this becomes the
 * default and the user can override it from Settings.
 */

import type { FirebaseConfig } from "@nalorel/shared";

export const DEFAULT_FIREBASE_CONFIG: FirebaseConfig = {
  apiKey: "AIzaSyARiystwHlevMcBQQRtmhn6ABlLz72Dzos",
  authDomain: "nexhub-github.firebaseapp.com",
  projectId: "nexhub-github",
  appId: "1:558198861790:web:14a32a2207482437c1b74f",
  // OAuth 2.0 Web client ID. Comes from Firebase console → Authentication →
  // Sign-in method → Google → Web client ID. It is NOT part of the Firebase
  // web app config and cannot be derived from the project ID, so it is left
  // empty here and supplied once from Account → Account sign-in configuration.
  clientId: "",
  messagingSenderId: "558198861790",
};

/**
 * URLs that must be allowlisted in the Firebase console before Google sign-in
 * works. Surfaced in the Account screen, because this is by far the most common
 * cause of a `redirect_uri_mismatch` and it is configured in a different place
 * than the app itself.
 */
export const REQUIRED_AUTHORIZED_DOMAINS = [
  "nexhub-github.firebaseapp.com",
  "localhost",
];

/**
 * The custom scheme the OAuth return trip is registered under.
 *
 * Declared here as well as in the installer config, so the two cannot drift
 * apart silently. Electron reads this at build time via `extraMetadata`
 * (see electron-builder.yml) and at runtime via `setAsDefaultProtocolClient`.
 */
export const AUTH_CALLBACK_SCHEME = "nalorelauth";
