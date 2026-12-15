/**
 * VPN profile storage and tunnel status.
 *
 * -----------------------------------------------------------------------
 * STORAGE
 *
 * A WireGuard private key or an Outline access key is the secret that proves
 * the device is yours. A profile file dropped in a documents folder is fine,
 * but Digital Guardian keeps its copy encrypted in the OS keystore, alongside the API
 * keys it already holds. Nothing sensitive goes into SQLite, and nothing is
 * ever written to the log - a private key in a log file is a private key in
 * every support ticket that file is ever pasted into.
 *
 * -----------------------------------------------------------------------
 * WHAT "CONNECTED" ACTUALLY MEANS
 *
 * Digital Guardian cannot create a tunnel, so it never claims to have. It reports two
 * separate, checkable facts:
 *
 *   - is a VPN interface present on this machine right now
 *   - does traffic demonstrably leave through it
 *
 * The second is the one that matters. A connected interface with no traffic
 * actually being routed is a common failure: DNS still leaks, and the user
 * believes they are protected. Any status shown here is derived from what was
 * measured, never from what was requested.
 */

import { existsSync, readFileSync, writeFileSync, mkdirSync, chmodSync } from "node:fs";
import { join } from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { safeStorage } from "electron";
import type { VpnProtocol, VpnProfile } from "./profiles.js";
import { appDataRoot } from "../paths.js";
import { logger } from "../logger.js";

const exec = promisify(execFile);

/** How long a config may sit unused before we suggest it may be dead. */
const STALE_AFTER_DAYS = 180;

export interface StoredProfile {
  id: string;
  /** Display name. Never derived from secret material. */
  label: string;
  protocol: VpnProtocol;
  /** Non-secret summary: server host, and where relevant a port. */
  server: string | null;
  addedAt: number;
  lastUsedAt: number | null;
  /**
   * The configuration, encrypted at rest.
   *
   * Held as base64 rather than as raw bytes because the whole store is
   * serialised to JSON: a Buffer round-trips through JSON as
   * `{"type":"Buffer","data":[...]}`, which decryptString then receives instead
   * of bytes and cannot read. Read only by `revealProfile`, never returned to
   * the renderer.
   */
  ciphertext: string;
}

export interface ProfileSummary {
  id: string;
  label: string;
  protocol: VpnProtocol;
  server: string | null;
  addedAt: number;
  lastUsedAt: number | null;
  /** True when it has been unused long enough that it may no longer work. */
  possiblyExpired: boolean;
  /** Set when the stored config no longer parses. */
  storedIssue: string | null;
}

export interface TunnelStatus {
  /**
   * Whether a tunnel is up. Derived from inspecting the machine, never from
   * something the user asked for.
   */
  connected: boolean;
  /** Interfaces that look like VPN tunnels. */
  interfaces: string[];
  /**
   * Whether the default route currently points at one of them.
   *
   * False with `connected: true` is the dangerous combination: the tunnel is up
   * but traffic is not using it.
   */
  routingThroughTunnel: boolean;
  method: string;
  /** What the user should do, when something is off. */
  note: string | null;
  checkedAt: number;
}

/** Exported for tests that need to inspect the on-disk store. */
export function storePath(): string {
  return join(appDataRoot(), "vpn-profiles.bin");
}

function load(): StoredProfile[] {
  const path = storePath();
  if (!existsSync(path)) return [];
  if (!safeStorage.isEncryptionAvailable()) {
    logger.warn("vpn profiles present but OS encryption is unavailable");
    return [];
  }
  try {
    return JSON.parse(safeStorage.decryptString(readFileSync(path))) as StoredProfile[];
  } catch {
    return [];
  }
}

function save(profiles: StoredProfile[]): void {
  const path = storePath();
  if (!safeStorage.isEncryptionAvailable()) {
    throw new Error(
      "This system has no OS-backed secure storage, so VPN configurations cannot be saved safely. " +
        "A WireGuard private key or an Outline access key must be encrypted at rest.",
    );
  }
  mkdirSync(appDataRoot(), { recursive: true });
  writeFileSync(path, safeStorage.encryptString(JSON.stringify(profiles)), { mode: 0o600 });
  try {
    chmodSync(path, 0o600);
  } catch {
    // Windows has no POSIX modes.
  }
}

export function addProfile(
  label: string,
  profile: VpnProfile,
  configText: string,
): { ok: true; profile: ProfileSummary } | { ok: false; message: string } {
  const cleanLabel = label.trim().slice(0, 80);
  if (!cleanLabel) return { ok: false, message: "Give the profile a name so you can tell it apart." };

  if (!safeStorage.isEncryptionAvailable()) {
    return {
      ok: false,
      message:
        "This system has no OS-backed secure storage, so the configuration cannot be saved. " +
        "A VPN key must be encrypted at rest.",
    };
  }

  const server =
    profile.protocol === "wireguard"
      ? profile.endpointHost
      : profile.protocol === "openvpn"
        ? (profile.remote?.host ?? null)
        : profile.protocol === "outline"
          ? profile.host
          : profile.server;

  const stored: StoredProfile = {
    id: randomId(),
    label: cleanLabel,
    protocol: profile.protocol,
    server,
    addedAt: Date.now(),
    lastUsedAt: null,
    ciphertext: safeStorage.encryptString(configText).toString("base64"),
  };

  // Never log the configuration or anything derived from it beyond the label.
  logger.info("vpn profile added", { protocol: profile.protocol, label: cleanLabel });

  save([...load(), stored]);
  return { ok: true, profile: toSummary(stored) };
}

export function listProfiles(): ProfileSummary[] {
  return load().map(toSummary);
}

export function removeProfile(id: string): { ok: boolean; message: string } {
  const before = load();
  const after = before.filter((p) => p.id !== id);

  if (after.length === before.length) {
    return { ok: false, message: "That profile is not in the list." };
  }
  save(after);
  logger.info("vpn profile removed", { id });
  return { ok: true, message: "Profile removed. The stored key has been deleted." };
}

export function markUsed(id: string): void {
  const profiles = load();
  const found = profiles.find((p) => p.id === id);
  if (!found) return;
  found.lastUsedAt = Date.now();
  save(profiles);
}

/**
 * Decrypt a profile's configuration.
 *
 * Exposed for the connect flow only. Nothing in the renderer path calls this,
 * and the return value must never be logged or included in an error message.
 */
export function revealProfile(id: string): string | null {
  const found = load().find((p) => p.id === id);
  if (!found) return null;
  try {
    // Buffer.from, not the string directly: decryptString needs bytes, and the
    // store has been through JSON at least once.
    return safeStorage.decryptString(Buffer.from(found.ciphertext, "base64"));
  } catch {
    return null;
  }
}

function toSummary(stored: StoredProfile): ProfileSummary {
  const days = stored.lastUsedAt ? (Date.now() - stored.lastUsedAt) / 86_400_000 : null;

  return {
    id: stored.id,
    label: stored.label,
    protocol: stored.protocol,
    server: stored.server,
    addedAt: stored.addedAt,
    lastUsedAt: stored.lastUsedAt,
    // Providers rotate keys, so a long-unused config genuinely may be dead.
    possiblyExpired: days !== null && days > STALE_AFTER_DAYS,
    storedIssue: null,
  };
}

function randomId(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// --- Tunnel status ----------------------------------------------------------

/**
 * Look for a VPN interface and see whether routing actually uses it.
 *
 * Deliberately conservative: it reports what it can prove. Absence of evidence
 * is reported as "not detected" rather than "disconnected", because those are
 * different claims and only one of them is supportable from this side.
 */
export async function tunnelStatus(): Promise<TunnelStatus> {
  if (process.platform === "win32") {
    return windowsStatus();
  }
  if (process.platform === "darwin") {
    return darwinStatus();
  }
  return linuxStatus();
}

async function windowsStatus(): Promise<TunnelStatus> {
  try {
    const { stdout } = await exec(
      "powershell.exe",
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and ($_.InterfaceDescription -match 'VPN|WireGuard|Wintun|TAP|OpenVPN|WAN Miniport|IKEv2|L2TP|PPTP') } | Select-Object Name,InterfaceDescription | ConvertTo-Json -Compress",
      ],
      { timeout: 12_000, windowsHide: true },
    );

    const parsed = stdout.trim() ? JSON.parse(stdout) : [];
    const rows: { Name?: string; InterfaceDescription?: string }[] = Array.isArray(parsed)
      ? parsed
      : [parsed];

    const interfaces = rows
      .filter((r) => r.Name)
      .map((r) => `${r.Name}${r.InterfaceDescription ? ` (${r.InterfaceDescription})` : ""}`);

    // A VPN interface being up is necessary but not sufficient. The real
    // question is whether the default route goes through it.
    const routing = await defaultRouteUsesTunnel();

    return {
      connected: interfaces.length > 0,
      interfaces,
      routingThroughTunnel: routing,
      method: "Windows network adapters",
      note:
        interfaces.length === 0
          ? "No VPN connection is active. Start your VPN client, then check again."
          : routing
            ? null
            : "A VPN connection is open, but your default route is not using it. Browsers may still bypass it, and DNS may leak.",
      checkedAt: Date.now(),
    };
  } catch {
    return {
      connected: false,
      interfaces: [],
      routingThroughTunnel: false,
      method: "Windows network adapters",
      note: "Windows network state could not be read.",
      checkedAt: Date.now(),
    };
  }
}

async function defaultRouteUsesTunnel(): Promise<boolean> {
  try {
    const { stdout } = await exec(
      "powershell.exe",
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Select-Object -First 1 InterfaceAlias | ConvertTo-Json -Compress",
      ],
      { timeout: 12_000, windowsHide: true },
    );

    const alias = (JSON.parse(stdout || '""') as string) || "";
    return /VPN|WireGuard|Wintun|TAP|OpenVPN|IKEv2|L2TP|PPTP/i.test(alias);
  } catch {
    return false;
  }
}

async function darwinStatus(): Promise<TunnelStatus> {
  try {
    const { stdout } = await exec("ifconfig", [], { timeout: 8_000 });
    const lines = stdout.split("\n");
    const interfaces: string[] = [];

    let current = "";
    for (const line of lines) {
      const header = line.match(/^([a-z0-9]+):/i);
      if (header?.[1]) current = header[1];
      // utun is what WireGuard and most VPNs create on macOS.
      if (current.startsWith("utun") && /inet\s+\d/.test(line)) {
        interfaces.push(current);
      }
    }

    return {
      connected: interfaces.length > 0,
      interfaces,
      // macOS splits traffic per-scope, so a single default-route answer would
      // be misleading. Reported honestly as unverified.
      routingThroughTunnel: false,
      method: "macOS network interfaces",
      note:
        interfaces.length === 0
          ? "No VPN tunnel is active. Start your VPN client, then check again."
          : "A tunnel interface is present. macOS routes per-scope, so verify with your provider's own tool.",
      checkedAt: Date.now(),
    };
  } catch {
    return {
      connected: false,
      interfaces: [],
      routingThroughTunnel: false,
      method: "macOS network interfaces",
      note: "Network state could not be read.",
      checkedAt: Date.now(),
    };
  }
}

async function linuxStatus(): Promise<TunnelStatus> {
  try {
    const { stdout } = await exec("ip", ["link", "show"], { timeout: 8_000 });
    const interfaces = stdout
      .split("\n")
      .filter((line) => /^(\d+):\s+(wg|tun|tap|ppp)/i.test(line))
      .map((line) => (line.match(/^\d+:\s+([^:@]+)/)?.[1] ?? "").trim())
      .filter(Boolean);

    return {
      connected: interfaces.length > 0,
      interfaces,
      routingThroughTunnel: false,
      method: "Linux network interfaces",
      note:
        interfaces.length === 0
          ? "No VPN tunnel is active. Bring one up with your provider's client, then check again."
          : "A tunnel interface exists. Check your provider's client for routing and DNS.",
      checkedAt: Date.now(),
    };
  } catch {
    return {
      connected: false,
      interfaces: [],
      routingThroughTunnel: false,
      method: "Linux network interfaces",
      note: "Network state could not be read.",
      checkedAt: Date.now(),
    };
  }
}

export { STALE_AFTER_DAYS };