/**
 * False-positive handling.
 *
 * A user can suppress a specific rule or a specific file hash. Suppression is
 * stored locally, listed in the UI, and removable at any time. It is applied
 * only to *heuristic* findings - an exact signature match is never silently
 * hidden, because that would turn a known detection into a blind spot.
 */

import { existsSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { appDataRoot } from "../paths.js";
import type { Detection } from "./engine.js";

export interface Suppression {
  id: string;
  /** Rule id (e.g. "pe-packer-section") or a 64-hex SHA-256. */
  value: string;
  reason: string;
  createdAt: string;
}

function path(): string {
  return join(appDataRoot(), "our-av", "suppressions.json");
}

export function listSuppressions(): Suppression[] {
  const file = path();
  if (!existsSync(file)) return [];
  try {
    const parsed = JSON.parse(readFileSync(file, "utf8")) as unknown;
    return Array.isArray(parsed) ? (parsed as Suppression[]) : [];
  } catch {
    return [];
  }
}

function write(list: Suppression[]): void {
  const file = path();
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, JSON.stringify(list, null, 2), { mode: 0o600 });
}

export function addSuppression(value: string, reason: string): { ok: boolean; message: string } {
  const trimmed = value.trim();
  const validHash = /^[a-f0-9]{64}$/i.test(trimmed);
  const validRule = /^[a-z0-9][a-z0-9:_-]{0,127}$/i.test(trimmed);
  const cleanReason = reason.trim();
  if ((!validHash && !validRule) || cleanReason.length < 3 || cleanReason.length > 300) {
    return { ok: false, message: "Enter a valid rule id or SHA-256 hash and a reason (3–300 characters)." };
  }
  const list = listSuppressions();
  const normalizedValue = trimmed.toLowerCase();
  if (list.some((s) => s.value.toLowerCase() === normalizedValue)) return { ok: false, message: "That suppression already exists." };
  write([{ id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`, value: normalizedValue, reason: cleanReason, createdAt: new Date().toISOString() }, ...list]);
  return { ok: true, message: "Suppression added. It can be removed at any time." };
}

export function removeSuppression(id: string): { ok: boolean; message: string } {
  const list = listSuppressions();
  if (!list.some((s) => s.id === id)) return { ok: false, message: "That suppression does not exist." };
  write(list.filter((s) => s.id !== id));
  return { ok: true, message: "Suppression removed." };
}

/** Apply suppressions to heuristic findings only. */
export function applySuppressions(detections: Detection[]): Detection[] {
  const values = new Set(listSuppressions().map((s) => s.value.toLowerCase()));
  if (values.size === 0) return detections;
  return detections.filter(
    (d) => d.source === "signature" || (!values.has(d.rule.toLowerCase()) && !(d.sha256 && values.has(d.sha256.toLowerCase()))),
  );
}
