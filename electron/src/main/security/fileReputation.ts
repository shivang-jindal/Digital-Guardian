/**
 * Cloud file reputation via VirusTotal (hash-only).
 *
 * Computes a SHA-256 of a file and sends ONLY the hash to VirusTotal's v3 API.
 * The file's contents never leave the machine. This adds a second opinion on a
 * file that the local OS antivirus has already been asked about.
 *
 * HONESTY:
 *   - a key is required (free VirusTotal API key); without one this reports
 *     "not configured" and never pretends a file is clean;
 *   - "not detected" means no engine in VirusTotal flagged that exact hash -
 *     it is NOT a guarantee the file is safe;
 *   - lookups are read-only and best-effort; failures never block the app.
 */

import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { getCredential } from "./credentials.js";
import { logger } from "../logger.js";

export interface FileReputationResult {
  hash: string;
  configured: boolean;
  found: boolean;
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  /** The engines that flagged it, when any did. */
  detectedBy: string[];
  message: string;
}

const VT_URL = "https://www.virustotal.com/api/v3/files/";
const TIMEOUT_MS = 12_000;

/** Hash a file locally. Returns null when the file cannot be read. */
export async function hashOnly(path: string): Promise<string | null> {
  try {
    return createHash("sha256").update(await readFile(path)).digest("hex");
  } catch (err) {
    logger.warn("could not hash file for reputation", { error: err instanceof Error ? err.message : String(err) });
    return null;
  }
}

export function isConfigured(): boolean {
  return Boolean(getCredential("virusTotal")?.apiKey);
}

export async function checkFileReputation(path: string): Promise<FileReputationResult> {
  const key = getCredential("virusTotal")?.apiKey;
  if (!key) {
    return {
      hash: "",
      configured: false,
      found: false,
      malicious: 0,
      suspicious: 0,
      harmless: 0,
      undetected: 0,
      detectedBy: [],
      message: "No VirusTotal API key configured. Add a free key in Settings → External services to enable file reputation.",
    };
  }

  const hash = await hashOnly(path);
  if (!hash) {
    return {
      hash: "",
      configured: true,
      found: false,
      malicious: 0,
      suspicious: 0,
      harmless: 0,
      undetected: 0,
      detectedBy: [],
      message: "The file could not be read, so no hash was computed.",
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const response = await fetch(`${VT_URL}${hash}`, {
      headers: { "x-apikey": key },
      signal: controller.signal,
    });
    if (response.status === 404) {
      return {
        hash,
        configured: true,
        found: false,
        malicious: 0,
        suspicious: 0,
        harmless: 0,
        undetected: 0,
        detectedBy: [],
        message: "VirusTotal has never seen this exact file hash. Nothing is known about it.",
      };
    }
    if (!response.ok) {
      throw new Error(`VirusTotal returned HTTP ${response.status}`);
    }
    const body = (await response.json()) as {
      data?: { attributes?: { last_analysis_stats?: Record<string, number>; last_analysis_results?: Record<string, { category?: string }> } };
    };
    const stats = body.data?.attributes?.last_analysis_stats ?? {};
    const results = body.data?.attributes?.last_analysis_results ?? {};
    const detectedBy = Object.entries(results)
      .filter(([, v]) => v.category === "malicious" || v.category === "suspicious")
      .map(([engine]) => engine);
    const malicious = stats.malicious ?? 0;
    const suspicious = stats.suspicious ?? 0;
    return {
      hash,
      configured: true,
      found: true,
      malicious,
      suspicious,
      harmless: stats.harmless ?? 0,
      undetected: stats.undetected ?? 0,
      detectedBy,
      message:
        malicious + suspicious > 0
          ? `${malicious + suspicious} security engines flagged this file hash. Treat it as high risk unless you know otherwise.`
          : "No engine flagged this exact hash. That is not proof the file is safe - only that it is not currently detected.",
    };
  } catch (err) {
    logger.warn("VirusTotal lookup failed", { error: err instanceof Error ? err.message : String(err) });
    return {
      hash,
      configured: true,
      found: false,
      malicious: 0,
      suspicious: 0,
      harmless: 0,
      undetected: 0,
      detectedBy: [],
      message: `The reputation lookup failed: ${err instanceof Error ? err.message : String(err)}. The file was not uploaded.`,
    };
  } finally {
    clearTimeout(timer);
  }
}
