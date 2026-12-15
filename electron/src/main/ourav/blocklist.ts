/**
 * Digital Guardian's own active blocklist.
 *
 * We own the list and the policy. Blocking is applied through mechanisms the OS
 * provides to every application:
 *   - domains -> the system hosts file, inside a clearly marked, reversible block
 *   - IPs     -> outbound Windows Firewall rules named DG-BL-*
 *
 * Everything is reversible: Revert removes exactly our hosts block and our
 * DG-BL-* firewall rules, leaving the OS as it was. This is not a kernel driver
 * and does not hide itself or block the user's OS settings.
 */

import { randomUUID } from "node:crypto";
import { existsSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { isIP } from "node:net";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { appDataRoot } from "../paths.js";
import { logger } from "../logger.js";

const exec = promisify(execFile);

export type BlockType = "domain" | "ip";

export interface BlockEntry {
  id: string;
  type: BlockType;
  value: string;
  reason: string;
  addedAt: string;
  enabled: boolean;
}

export type NewBlockEntry = Omit<BlockEntry, "id" | "addedAt">;

const BEGIN = "# BEGIN DIGITAL GUARDIAN SHIELD BLOCKLIST";
const END = "# END DIGITAL GUARDIAN SHIELD BLOCKLIST";

function listPath(): string {
  return join(appDataRoot(), "our-av", "blocklist.json");
}

function hostsPath(): string {
  return join(process.env.SystemRoot ?? "C:\\Windows", "System32", "drivers", "etc", "hosts");
}

function readList(): BlockEntry[] {
  const path = listPath();
  if (!existsSync(path)) return [];
  try {
    const parsed = JSON.parse(readFileSync(path, "utf8")) as unknown;
    return Array.isArray(parsed) ? (parsed as BlockEntry[]) : [];
  } catch {
    return [];
  }
}

function writeList(entries: BlockEntry[]): void {
  const path = listPath();
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, JSON.stringify(entries, null, 2), { mode: 0o600 });
}

/** Validate and normalise a domain or IP. */
export function validateEntry(value: string, type: BlockType): string | null {
  const v = value.trim().toLowerCase();
  if (!v || v.length > 253) return "Value is empty or too long.";
  if (type === "ip") return isIP(v) === 0 ? "Enter a valid IPv4 or IPv6 address." : null;
  const domain = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/;
  return domain.test(v) ? null : "Enter a valid domain such as example.com.";
}

export function listBlockEntries(): BlockEntry[] {
  return readList();
}

export function addBlockEntry(input: NewBlockEntry): { ok: boolean; message: string; entry?: BlockEntry } {
  const error = validateEntry(input.value, input.type);
  if (error) return { ok: false, message: error };
  const value = input.value.trim().toLowerCase();
  if (readList().some((e) => e.value === value && e.type === input.type)) {
    return { ok: false, message: "That domain or IP is already in the blocklist." };
  }
  const entry: BlockEntry = {
    ...input,
    value,
    id: randomUUID(),
    addedAt: new Date().toISOString(),
  };
  writeList([entry, ...readList()]);
  logger.info("our-av blocklist entry added", { type: entry.type, value: entry.value });
  return { ok: true, message: "Added to our blocklist. Apply it to start blocking.", entry };
}

export function removeBlockEntry(id: string): { ok: boolean; message: string } {
  const list = readList();
  if (!list.some((e) => e.id === id)) return { ok: false, message: "That entry does not exist." };
  writeList(list.filter((e) => e.id !== id));
  return { ok: true, message: "Removed from our blocklist. Apply to update the OS." };
}

export function setBlockEnabled(id: string, enabled: boolean): { ok: boolean; message: string } {
  const list = readList();
  const entry = list.find((e) => e.id === id);
  if (!entry) return { ok: false, message: "That entry does not exist." };
  entry.enabled = enabled;
  writeList(list);
  return { ok: true, message: enabled ? "Entry enabled." : "Entry disabled." };
}

/** Replace the marked hosts block, preserving everything else byte-for-byte. */
function rewriteHosts(domains: string[]): void {
  const path = hostsPath();
  const original = existsSync(path) ? readFileSync(path, "utf8") : "";
  const withoutOurBlock = original.replace(
    new RegExp(`${escapeRegex(BEGIN)}[\\s\\S]*?${escapeRegex(END)}\\r?\\n?`, "g"),
    "",
  );
  const lines = domains.length
    ? [`${BEGIN}`, ...domains.map((d) => `0.0.0.0 ${d}`), `${END}`, ""]
    : [];
  const next = withoutOurBlock.replace(/\s*$/, "") + (lines.length ? "\n" + lines.join("\n") : "\n");
  writeFileSync(path, next, "utf8");
}

function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export interface BlockApplyResult {
  ok: boolean;
  platform: string;
  domainsApplied: number;
  ipsApplied: number;
  message: string;
  note: string;
}

/** Apply our blocklist: domains to hosts, IPs to Windows Firewall. */
export async function applyBlocklist(): Promise<BlockApplyResult> {
  const enabled = readList().filter((e) => e.enabled);
  if (process.platform !== "win32") {
    return {
      ok: false,
      platform: process.platform,
      domainsApplied: 0,
      ipsApplied: 0,
      message: "Active blocking requires Windows.",
      note: "Our policy is saved but cannot be enforced on this platform.",
    };
  }

  const domains = enabled.filter((e) => e.type === "domain").map((e) => e.value);
  const ips = enabled.filter((e) => e.type === "ip");
  let domainsApplied = 0;
  let ipsApplied = 0;
  const problems: string[] = [];

  try {
    rewriteHosts(domains);
    domainsApplied = domains.length;
  } catch (err) {
    problems.push(`hosts file (run as administrator): ${err instanceof Error ? err.message : String(err)}`);
  }

  for (const entry of ips) {
    const name = `DG-BL-${entry.id}`;
    await exec("netsh", ["advfirewall", "firewall", "delete", "rule", `name=${name}`], {
      timeout: 20_000,
      windowsHide: true,
    }).catch(() => undefined);
    try {
      await exec(
        "netsh",
        ["advfirewall", "firewall", "add", "rule", `name=${name}`, "dir=out", "action=block", `remoteip=${entry.value}`, "enable=yes"],
        { timeout: 20_000, windowsHide: true },
      );
      ipsApplied++;
    } catch (err) {
      problems.push(`${entry.value}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  logger.info("our-av blocklist applied", { domainsApplied, ipsApplied });
  return {
    ok: problems.length === 0,
    platform: process.platform,
    domainsApplied,
    ipsApplied,
    message: problems.length === 0
      ? `Blocking ${domainsApplied} domain(s) and ${ipsApplied} IP(s).`
      : `Applied partially: ${problems.join("; ")}`,
    note:
      "Domains are mapped to 0.0.0.0 in the hosts file; IPs are blocked by outbound DG-BL-* Windows Firewall rules. " +
      "Both are reverted by Revert. DNS caches may need a moment or an ipconfig /flushdns to clear.",
  };
}

/** Remove our hosts block and all DG-BL-* firewall rules. */
export async function revertBlocklist(): Promise<{ ok: boolean; message: string }> {
  if (process.platform !== "win32") return { ok: false, message: "Reverting requires Windows." };
  let hostsOk = true;
  try {
    rewriteHosts([]);
  } catch {
    hostsOk = false;
  }
  let rulesRemoved = 0;
  try {
    const { stdout } = await exec(
      "powershell.exe",
      [
        "-NoProfile", "-NonInteractive", "-Command",
        "$r = Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like 'DG-BL-*' }; " +
        "$count = @($r).Count; $r | Remove-NetFirewallRule -ErrorAction SilentlyContinue; Write-Output $count",
      ],
      { timeout: 30_000, windowsHide: true },
    );
    rulesRemoved = Number.parseInt(stdout.trim(), 10) || 0;
  } catch {
    // Report what we could not do rather than claiming full success.
  }
  logger.info("our-av blocklist reverted", { hostsOk, rulesRemoved });
  return {
    ok: hostsOk,
    message: `Removed our hosts block${hostsOk ? "" : " (could not write hosts file - run as administrator)"} and ${rulesRemoved} DG-BL firewall rule(s).`,
  };
}

export interface ConnectionMatch {
  address: string;
  port: number | null;
  ruleValue: string;
}

/** Read live connections and flag any to an IP on our enabled blocklist. */
export async function checkConnections(): Promise<{
  available: boolean;
  checked: number;
  matches: ConnectionMatch[];
  note: string;
}> {
  if (process.platform !== "win32") {
    return { available: false, checked: 0, matches: [], note: "Live connection checks require Windows." };
  }
  const enabledIps = new Set(readList().filter((e) => e.enabled && e.type === "ip").map((e) => e.value));
  try {
    const { stdout } = await exec(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-Command", "Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Select-Object RemoteAddress,RemotePort | ConvertTo-Json -Compress"],
      { timeout: 20_000, windowsHide: true },
    );
    const raw = stdout.trim();
    const parsed = raw ? (JSON.parse(raw) as unknown) : [];
    const rows = Array.isArray(parsed) ? parsed : [parsed];
    const matches: ConnectionMatch[] = [];
    for (const row of rows) {
      if (typeof row !== "object" || row === null) continue;
      const r = row as { RemoteAddress?: unknown; RemotePort?: unknown };
      const address = typeof r.RemoteAddress === "string" ? r.RemoteAddress : null;
      if (!address || !enabledIps.has(address)) continue;
      matches.push({
        address,
        port: typeof r.RemotePort === "number" ? r.RemotePort : null,
        ruleValue: address,
      });
    }
    return {
      available: true,
      checked: rows.length,
      matches,
      note: "Read-only check of established connections against our enabled IP blocklist. Future connections to these IPs are blocked by our firewall rules; an existing connection shown here can be ended by the user in Resource Monitor.",
    };
  } catch (err) {
    return {
      available: false,
      checked: 0,
      matches: [],
      note: `Could not read connections: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}
