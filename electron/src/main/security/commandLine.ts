/**
 * Strip switches that weaken the application when someone launches it with
 * them. An attacker who controls the launch command can try to re-enable
 * debugging or disable the browser's own protections; removing the switches
 * makes those attempts fail instead of silently working.
 *
 * This is hardening, not a boundary: a determined attacker with the same OS
 * account can always inspect an installed copy. It closes the easy path.
 */

/** Switches removed before the app starts. */
export const DANGEROUS_SWITCHES = [
  // Remote debugging exposes a full CDP session over HTTP/WebSocket.
  "remote-debugging-port",
  "remote-debugging-pipe",
  // Disabling the same-origin policy or TLS checks weakens the renderer.
  "disable-web-security",
  "ignore-certificate-errors",
  "allow-running-insecure-content",
] as const;

export interface SwitchHost {
  hasSwitch(name: string): boolean;
  removeSwitch(name: string): void;
}

/** Remove every dangerous switch, returning the ones actually found. */
export function stripDangerousSwitches(host: SwitchHost): string[] {
  const removed: string[] = [];
  for (const name of DANGEROUS_SWITCHES) {
    try {
      if (!host.hasSwitch(name)) continue;
      host.removeSwitch(name);
      removed.push(name);
    } catch {
      // A command-line API that refuses the removal must not stop startup.
    }
  }
  return removed;
}
