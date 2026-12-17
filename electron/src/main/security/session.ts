/**
 * Session-level hardening.
 *
 * The renderer has no legitimate need for any web platform permission: it
 * shows local data and opens links in the system browser. Every permission is
 * therefore denied explicitly rather than left to Chromium's defaults, so a
 * future dependency or injected script cannot ask for the camera, microphone,
 * notifications, geolocation or clipboard *read* access and receive it.
 *
 * The one exception is writing to the clipboard: the Copy buttons on the
 * analysis and password screens use `navigator.clipboard.writeText`, which
 * Chromium gates behind `clipboard-sanitized-write`. Denying it does not
 * protect anything the renderer cannot already see - it only breaks the button.
 */

import type { Session } from "electron";

/** The single permission the renderer is allowed: writing to the clipboard. */
export const ALLOWED_PERMISSIONS = ["clipboard-sanitized-write"] as const;

const allowed = new Set<string>(ALLOWED_PERMISSIONS);

/**
 * Permissions the renderer is denied. Kept explicit for review; the handlers
 * deny anything not in ALLOWED_PERMISSIONS, including names added by a future
 * Electron version.
 */
export const DENIED_PERMISSIONS = [
  "media",
  "geolocation",
  "notifications",
  "midi",
  "midiSysex",
  "pointerLock",
  "fullscreen",
  "openExternal",
  "speaker-selection",
  "clipboard-read",
  "display-capture",
  "idle-detection",
  "keyboardLock",
] as const;

/** Apply the deny-by-default policy to a session. */
export function hardenSession(session: Session): void {
  session.setPermissionRequestHandler((_webContents, permission, callback) => {
    callback(allowed.has(permission));
  });

  session.setPermissionCheckHandler((_webContents, permission) => allowed.has(permission));

  // WebUSB / WebHID / WebSerial / WebMIDI device access is never needed here.
  if (typeof session.setDevicePermissionHandler === "function") {
    session.setDevicePermissionHandler(() => false);
  }
}
