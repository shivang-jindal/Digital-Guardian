/**
 * Digital Guardian's own firewall rule set.
 *
 * We own the POLICY: rules are defined, stored, validated and presented by this
 * module. The actual packet filtering is performed by the operating system's
 * firewall, because no user-space application filters packets itself - that is
 * true of every commercial firewall product too. On Windows we apply our rules
 * with Microsoft's `netsh advfirewall` command, passing arguments as an array
 * so no shell interpolation is possible. Every rule is named with a `DG-`
 * prefix and can be reverted in "Windows Firewall with Advanced Security".
 *
 * HONEST LIMIT
 * This is a rule-management layer, not a signed kernel driver. It cannot provide
 * real-time, boot-time, or tamper-resistant filtering. It does not hide itself
 * or block the user's OS settings.
 */

import { randomUUID } from "node:crypto";
import { existsSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, isAbsolute, join } from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { isIP } from "node:net";
import { appDataRoot } from "../paths.js";
import { logger } from "../logger.js";

const exec = promisify(execFile);

export type FirewallDirection = "in" | "out";
export type FirewallAction = "allow" | "block";
export type FirewallProtocol = "tcp" | "udp" | "any";

export interface OurFirewallRule {
  id: string;
  name: string;
  direction: FirewallDirection;
  action: FirewallAction;
  protocol: FirewallProtocol;
  /** Local port, or null for all ports. */
  port: number | null;
  /** Remote IPv4/IPv6 address or CIDR, or null for any. */
  remoteAddress: string | null;
  /** Absolute program path, or null for all programs. */
  program: string | null;
  enabled: boolean;
  createdAt: string;
}

export type NewFirewallRule = Omit<OurFirewallRule, "id" | "createdAt">;

function rulesPath(): string {
  return join(appDataRoot(), "our-av", "firewall.json");
}

function readRules(): OurFirewallRule[] {
  const path = rulesPath();
  if (!existsSync(path)) return [];
  try {
    const parsed = JSON.parse(readFileSync(path, "utf8")) as unknown;
    return Array.isArray(parsed) ? (parsed as OurFirewallRule[]) : [];
  } catch {
    return [];
  }
}

function writeRules(rules: OurFirewallRule[]): void {
  const path = rulesPath();
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, JSON.stringify(rules, null, 2), { mode: 0o600 });
}

function validRemoteAddress(value: string | null): boolean {
  if (value === null || value === "*" || value.toLowerCase() === "any") return true;
  const [ip, bits] = value.split("/");
  if (!ip || isIP(ip) === 0) return false;
  if (bits !== undefined) {
    const n = Number(bits);
    const max = isIP(ip) === 6 ? 128 : 32;
    if (!Number.isInteger(n) || n < 0 || n > max) return false;
  }
  return true;
}

/** Validate a rule before it is stored or applied. Returns an error or null. */
export function validateRule(rule: NewFirewallRule): string | null {
  if (typeof rule.name !== "string" || rule.name.trim().length < 1 || rule.name.length > 80) {
    return "Rule name must be 1-80 characters.";
  }
  if (/[\r\n]/.test(rule.name)) return "Rule name cannot contain line breaks.";
  if (!["in", "out"].includes(rule.direction)) return "Direction must be in or out.";
  if (!["allow", "block"].includes(rule.action)) return "Action must be allow or block.";
  if (!["tcp", "udp", "any"].includes(rule.protocol)) return "Protocol must be tcp, udp or any.";
  if (rule.port !== null && (!Number.isInteger(rule.port) || rule.port < 1 || rule.port > 65535)) {
    return "Port must be a whole number between 1 and 65535.";
  }
  if (rule.protocol === "any" && rule.port !== null) {
    return "A specific port requires the tcp or udp protocol.";
  }
  if (!validRemoteAddress(rule.remoteAddress)) return "Remote address must be a valid IP or CIDR range.";
  if (rule.program !== null && (!isAbsolute(rule.program) || /["\r\n]/.test(rule.program))) {
    return "Program must be an absolute path.";
  }
  return null;
}

export function listFirewallRules(): OurFirewallRule[] {
  return readRules();
}

export function addFirewallRule(input: NewFirewallRule): { ok: boolean; message: string; rule?: OurFirewallRule } {
  const error = validateRule(input);
  if (error) return { ok: false, message: error };
  const rule: OurFirewallRule = {
    ...input,
    name: input.name.trim(),
    id: randomUUID(),
    createdAt: new Date().toISOString(),
  };
  writeRules([rule, ...readRules()]);
  logger.info("our-av firewall rule added", { id: rule.id });
  return { ok: true, message: "Rule saved. Apply it to send it to the OS firewall.", rule };
}

export function removeFirewallRule(id: string): { ok: boolean; message: string } {
  const rules = readRules();
  if (!rules.some((r) => r.id === id)) return { ok: false, message: "That rule does not exist." };
  writeRules(rules.filter((r) => r.id !== id));
  return { ok: true, message: "Rule removed from our policy." };
}

export function setFirewallRuleEnabled(id: string, enabled: boolean): { ok: boolean; message: string } {
  const rules = readRules();
  const rule = rules.find((r) => r.id === id);
  if (!rule) return { ok: false, message: "That rule does not exist." };
  rule.enabled = enabled;
  writeRules(rules);
  return { ok: true, message: enabled ? "Rule enabled." : "Rule disabled." };
}

function ruleOsName(rule: OurFirewallRule): string {
  return `DG-${rule.id}`;
}

/** Apply one rule to the Windows Firewall. Arguments are passed as an array. */
async function applyOne(rule: OurFirewallRule): Promise<{ ok: boolean; message: string }> {
  const name = ruleOsName(rule);
  // Remove any previous version of this rule first so our policy is authoritative.
  await exec("netsh", ["advfirewall", "firewall", "delete", "rule", `name=${name}`], {
    timeout: 20_000,
    windowsHide: true,
  }).catch(() => undefined);

  const args = [
    "advfirewall",
    "firewall",
    "add",
    "rule",
    `name=${name}`,
    `dir=${rule.direction}`,
    `action=${rule.action}`,
    `enable=${rule.enabled ? "yes" : "no"}`,
  ];
  if (rule.protocol !== "any") args.push(`protocol=${rule.protocol}`);
  if (rule.port !== null) args.push(rule.direction === "in" ? `localport=${rule.port}` : `remoteport=${rule.port}`);
  if (rule.remoteAddress) args.push(`remoteip=${rule.remoteAddress}`);
  if (rule.program) args.push(`program=${rule.program}`);

  try {
    await exec("netsh", args, { timeout: 20_000, windowsHide: true });
    logger.info("our-av firewall rule applied", { id: rule.id });
    return { ok: true, message: "Applied to Windows Firewall." };
  } catch (err) {
    return { ok: false, message: `Could not apply (administrator rights may be required): ${err instanceof Error ? err.message : String(err)}` };
  }
}

/** Apply all enabled rules. Returns a per-rule outcome for the UI. */
export async function syncFirewallRules(): Promise<{
  ok: boolean;
  platform: string;
  results: { id: string; name: string; ok: boolean; message: string }[];
  note: string;
}> {
  const rules = readRules().filter((r) => r.enabled);
  if (process.platform !== "win32") {
    return {
      ok: false,
      platform: process.platform,
      results: [],
      note: "Applying rules requires the Windows Firewall command-line tool. On this platform the policy is saved but cannot be enforced by us.",
    };
  }
  const results: { id: string; name: string; ok: boolean; message: string }[] = [];
  for (const rule of rules) {
    const outcome = await applyOne(rule);
    results.push({ id: rule.id, name: rule.name, ...outcome });
  }
  return {
    ok: results.every((r) => r.ok),
    platform: process.platform,
    results,
    note: "Rules are named DG-* in Windows Firewall with Advanced Security and can be reverted there. The OS kernel performs the actual filtering.",
  };
}

/** Remove all DG-* rules we previously applied, leaving the OS as it was. */
export async function revertFirewallRules(): Promise<{ ok: boolean; message: string }> {
  if (process.platform !== "win32") {
    return { ok: false, message: "Reverting requires Windows Firewall." };
  }
  const names = readRules().map((r) => ruleOsName(r));
  let removed = 0;
  for (const name of names) {
    const result = await exec("netsh", ["advfirewall", "firewall", "delete", "rule", `name=${name}`], {
      timeout: 20_000,
      windowsHide: true,
    }).then(() => true).catch(() => false);
    if (result) removed++;
  }
  logger.info("our-av firewall rules reverted", { removed });
  return { ok: true, message: `Removed ${removed} Digital Guardian rule(s) from Windows Firewall.` };
}
