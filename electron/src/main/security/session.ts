/**
 * Session-level hardening.
 *
 * The renderer has no legitimate need for any web platform permission: it
 * shows local data and opens links in the system browser. Every permission is
 * therefore denied explicitly rather than left to Chromium's defaults, so a
 * future dependency or injected script cannot ask for the camera, microphone,
 * notifications, geolocation or clipboard access and receive it.
 */

import type { Session } from "electron";

/** Permissions the renderer is denied. Kept explicit for review. */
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
  "clipboard-sanitized-write",
  "display-capture",
  "idle-detection",
  "keyboardLock",
] as const;

/** Apply the deny-all policy to a session. */
export function hardenSession(session: Session): void {
  session.setPermissionRequestHandler((_webContents, _permission, callback) => {
    callback(false);
  });

  session.setPermissionCheckHandler(() => false);

  // WebUSB / WebHID / WebSerial / WebMIDI device access is never needed here.
  if (typeof session.setDevicePermissionHandler === "function") {
    session.setDevicePermissionHandler(() => false);
  }
}
