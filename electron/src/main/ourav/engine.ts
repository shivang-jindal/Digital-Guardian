/**
 * Digital Guardian's own antivirus scan engine - optimised.
 *
 * No external engine is consulted. Every detection comes from our signature
 * database (exact SHA-256 match) or our heuristic rules.
 *
 * EFFICIENCY DESIGN
 *   - one streaming pass per file: the full stream is hashed while the first
 *     2 MB are kept for heuristics, so memory stays bounded on large files;
 *   - a metadata-keyed result cache (path + size + mtime + signature version)
 *     makes rescans and the real-time shield skip unchanged files entirely;
 *   - files are hashed in small parallel batches;
 *   - signature lookups are O(1) via the indexed map in signatures.ts.
 *
 * HONEST REPORTING
 * An exact signature match is reported as "malicious". A heuristic match is
 * always "suspicious"/"info" and is presented as something to review, never as
 * proof. A run that finds nothing says "no rules matched" rather than "your
 * system is clean" - absence of detection by our rules is not a guarantee.
 */

import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { readdir, stat } from "node:fs/promises";
import { basename, join, resolve, sep } from "node:path";
import { appDataRoot } from "../paths.js";
import { logger } from "../logger.js";
import { matchSignature, signatureCount, signatureVersion } from "./signatures.js";
import { analyzeBuffer } from "./heuristics.js";
import { analyzeContent } from "./patterns.js";
import { assessRisk, type RiskAssessment } from "./risk.js";
import { applySuppressions } from "./suppressions.js";

export type DetectionSeverity = "malicious" | "suspicious" | "info";

export interface Detection {
  path: string;
  name: string;
  sha256?: string;
  rule: string;
  severity: DetectionSeverity;
  detail: string;
  source: "signature" | "heuristic";
}

export interface OurScanState {
  state: "idle" | "running" | "completed" | "cancelled" | "error";
  target: string | null;
  startedAt: string | null;
  finishedAt: string | null;
  scanned: number;
  detections: Detection[];
  message: string;
  signatureVersion: number;
  signatureCount: number;
  risk: RiskAssessment | null;
  /** True when the user stopped the scan before it finished. */
  canceled: boolean;
}

const MAX_FILES = 200_000;
const MAX_FILE_BYTES = 50 * 1024 * 1024;
const SAMPLE_BYTES = 2 * 1024 * 1024;
const MAX_DEPTH = 30;
const CONCURRENCY = 8;
const MAX_CACHE_ENTRIES = 50_000;

/** Bumped whenever detection rules or analyzers change. */
export const ENGINE_RULES_VERSION = 3;

let cancelRequested = false;
const SKIP_DIRS = new Set([
  "node_modules", ".git", "$Recycle.Bin", "System Volume Information", "Windows", "AppData",
]);

let state: OurScanState = {
  state: "idle",
  target: null,
  startedAt: null,
  finishedAt: null,
  scanned: 0,
  detections: [],
  message: "No scan has been run by Digital Guardian's own engine yet.",
  signatureVersion: 0,
  signatureCount: 0,
  risk: null,
  canceled: false,
};

// --- Result cache ------------------------------------------------------------

interface CacheEntry {
  size: number;
  mtimeMs: number;
  sigVersion: number;
  detections: Detection[];
}
const cache = new Map<string, CacheEntry>();
let cacheHits = 0;
let cacheMisses = 0;

export function getOurEngineStats(): {
  cachedFiles: number; hits: number; misses: number; concurrency: number; rulesVersion: number; canceled: boolean;
} {
  return {
    cachedFiles: cache.size,
    hits: cacheHits,
    misses: cacheMisses,
    concurrency: CONCURRENCY,
    rulesVersion: ENGINE_RULES_VERSION,
    canceled: cancelRequested,
  };
}

/** Ask a running scan to stop at the next file boundary. */
export function cancelOurScan(): { ok: boolean; message: string } {
  if (state.state !== "running") return { ok: false, message: "No scan is running." };
  cancelRequested = true;
  return { ok: true, message: "Cancellation requested; the scan will stop after the current file batch." };
}

/** Hash a whole file in one streaming pass while retaining a sample for rules. */
function hashAndSample(path: string): Promise<{ hash: string; sample: Buffer }> {
  return new Promise((resolve, reject) => {
    const hasher = createHash("sha256");
    const chunks: Buffer[] = [];
    let sampled = 0;
    const stream = createReadStream(path, { highWaterMark: 512 * 1024 });
    stream.on("data", (chunk: string | Buffer) => {
      const buffer = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
      hasher.update(buffer);
      if (sampled < SAMPLE_BYTES) {
        const take = Math.min(buffer.length, SAMPLE_BYTES - sampled);
        chunks.push(buffer.subarray(0, take));
        sampled += take;
      }
    });
    stream.on("end", () => resolve({ hash: hasher.digest("hex"), sample: Buffer.concat(chunks) }));
    stream.on("error", reject);
  });
}

/** Scan a single file in-process. Exported for direct use and tests. */
export async function scanOneFile(path: string): Promise<Detection[]> {
  let info;
  try {
    info = await stat(path);
  } catch {
    return [];
  }
  if (!info.isFile() || info.size > MAX_FILE_BYTES) return [];

  const sigVersion = signatureVersion();
  const cached = cache.get(path);
  if (cached && cached.size === info.size && cached.mtimeMs === info.mtimeMs && cached.sigVersion === sigVersion) {
    cacheHits++;
    return cached.detections.slice();
  }
  cacheMisses++;

  let hash: string;
  let sample: Buffer;
  try {
    ({ hash, sample } = await hashAndSample(path));
  } catch {
    return [];
  }

  const detections: Detection[] = [];
  const signature = matchSignature(hash);
  if (signature) {
    detections.push({
      path,
      name: signature.name,
      sha256: hash,
      rule: `signature:${signature.sha256.slice(0, 12)}`,
      severity: signature.severity,
      detail: signature.description,
      source: "signature",
    });
  }
  const heuristics = applySuppressions(
    [...analyzeBuffer(basename(path), sample), ...analyzeContent(basename(path), sample)].map((f) => ({
      path,
      name: basename(path),
      sha256: hash,
      rule: f.rule,
      severity: f.severity,
      detail: f.detail,
      source: "heuristic" as const,
    })),
  );
  detections.push(...heuristics);

  if (cache.size >= MAX_CACHE_ENTRIES) {
    // Drop the oldest entry; insertion order is maintained by Map.
    cache.delete(cache.keys().next().value as string);
  }
  cache.set(path, { size: info.size, mtimeMs: info.mtimeMs, sigVersion, detections: detections.slice() });
  return detections;
}

export function getOurScanStatus(): OurScanState {
  return { ...state, detections: state.detections.slice() };
}

function isQuarantineDir(path: string): boolean {
  const q = resolve(join(appDataRoot(), "our-av", "quarantine"));
  const p = resolve(path);
  return p === q || p.startsWith(q + sep);
}

/** Walk a directory with bounded parallelism, collecting detections. */
async function walk(root: string, onDetection: (d: Detection) => void): Promise<number> {
  let scanned = 0;
  const stack: { path: string; depth: number }[] = [{ path: root, depth: 0 }];
  let batch: string[] = [];

  const flush = async (): Promise<void> => {
    if (batch.length === 0) return;
    const results = await Promise.all(batch.map((p) => scanOneFile(p)));
    for (const detections of results) {
      for (const d of detections) onDetection(d);
    }
    batch = [];
  };

  while (stack.length > 0 && scanned < MAX_FILES) {
    if (cancelRequested) break;
    const current = stack.pop()!;
    if (current.depth > MAX_DEPTH || isQuarantineDir(current.path)) continue;

    let entries;
    try {
      entries = await readdir(current.path, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (scanned >= MAX_FILES || cancelRequested) break;
      const full = join(current.path, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name.toLowerCase())) stack.push({ path: full, depth: current.depth + 1 });
      } else if (entry.isFile()) {
        scanned++;
        batch.push(full);
        if (batch.length >= CONCURRENCY) await flush();
      }
    }
  }
  await flush();
  return scanned;
}

/** Start a scan in the background and return immediately. */
export async function startOurScan(target: string): Promise<{ started: boolean; message: string }> {
  if (state.state === "running") {
    return { started: false, message: "A Digital Guardian scan is already running." };
  }
  cancelRequested = false;
  state = {
    state: "running",
    target,
    startedAt: new Date().toISOString(),
    finishedAt: null,
    scanned: 0,
    detections: [],
    message: `Scanning ${target} with Digital Guardian's own engine.`,
    signatureVersion: signatureVersion(),
    signatureCount: signatureCount(),
    risk: null,
    canceled: false,
  };

  void (async () => {
    try {
      const info = await stat(target).catch(() => null);
      if (!info) {
        state = { ...state, state: "error", finishedAt: new Date().toISOString(), message: "That path does not exist." };
        return;
      }
      const found: Detection[] = [];
      let scanned: number;
      if (info.isDirectory()) {
        scanned = await walk(target, (d) => found.push(d));
      } else {
        found.push(...(await scanOneFile(target)));
        scanned = 1;
      }
      const wasCanceled = cancelRequested;
      const malicious = found.filter((d) => d.severity === "malicious").length;
      const suspicious = found.filter((d) => d.severity === "suspicious").length;
      const stats = getOurEngineStats();
      state = {
        ...state,
        state: wasCanceled ? "cancelled" : "completed",
        canceled: wasCanceled,
        finishedAt: new Date().toISOString(),
        scanned,
        detections: found,
        risk: assessRisk(found),
        message:
          `${wasCanceled ? "Scan stopped by user. " : ""}` +
          `Scanned ${scanned} file${scanned === 1 ? "" : "s"}: ${malicious} signature match(es), ${suspicious} suspicious finding(s). ` +
          `${stats.hits} unchanged file(s) reused from cache. No rules matched is not a guarantee of safety.`,
      };
      logger.info("our-av scan finished", { scanned, detections: found.length, cacheHits: stats.hits });
    } catch (err) {
      state = {
        ...state,
        state: "error",
        finishedAt: new Date().toISOString(),
        message: `Scan failed: ${err instanceof Error ? err.message : String(err)}`,
      };
      logger.warn("our-av scan failed", { error: String(err) });
    }
  })();

  return { started: true, message: state.message };
}
