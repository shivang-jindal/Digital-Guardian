/**
 * First-party heuristic detection rules.
 *
 * These are Digital Guardian's own rules. They do not call out to any external
 * engine. Each rule returns a finding with a severity of "suspicious" or
 * "info" - NEVER a definitive "malicious" verdict based on heuristics alone.
 * A heuristic is a reason to look at a file, not proof it is harmful, and the UI
 * must present these as "review before removing".
 *
 * The rules cover common, observable malware techniques:
 *   - executable content disguised with a document/media extension
 *   - packed or encrypted payloads (very high byte entropy)
 *   - suspicious Windows API strings in a portable executable
 *   - obfuscated PowerShell / script downloaders
 *   - autorun / persistence markers
 */

export type HeuristicSeverity = "suspicious" | "info";

export interface HeuristicFinding {
  rule: string;
  severity: HeuristicSeverity;
  detail: string;
}

const EXECUTABLE_EXT = new Set([
  ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".js", ".jse",
  ".wsf", ".wsh", ".ps1", ".hta", ".jar", ".msi", ".msp", ".dll",
]);
const DOCUMENT_EXT = new Set([
  ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf",
  ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".txt", ".mp3", ".mp4",
  ".avi", ".zip", ".rar", ".7z",
]);
const SCRIPT_EXT = new Set([".ps1", ".bat", ".cmd", ".vbs", ".js", ".jse", ".wsf", ".hta"]);

function extOf(name: string): string {
  const i = name.lastIndexOf(".");
  return i >= 0 ? name.slice(i).toLowerCase() : "";
}

/** Compute Shannon entropy (bits per byte) over the first `limit` bytes. */
export function shannonEntropy(data: Buffer, limit = 1_048_576): number {
  const sample = data.subarray(0, Math.min(data.length, limit));
  if (sample.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < sample.length; i++) {
    const byte = sample[i] ?? 0;
    counts[byte] = (counts[byte] ?? 0) + 1;
  }
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    const c = counts[i]!;
    if (c === 0) continue;
    const p = c / sample.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/** Rule: executable/script content disguised behind a document extension. */
export function doubleExtensionFinding(filename: string): HeuristicFinding | null {
  const lower = filename.toLowerCase();
  const ext = extOf(lower);
  if (!EXECUTABLE_EXT.has(ext)) return null;
  const without = lower.slice(0, lower.length - ext.length);
  const previous = extOf(without);
  if (!DOCUMENT_EXT.has(previous)) return null;
  return {
    rule: "double-extension",
    severity: "suspicious",
    detail: `Name ends in "${previous}${ext}" - executable content disguised as a document. This is a common trick to get a file opened.`,
  };
}

/** Rule: very high byte entropy suggests a packed or encrypted payload. */
export function entropyFinding(data: Buffer): HeuristicFinding | null {
  if (data.length < 1024) return null;
  const entropy = shannonEntropy(data);
  if (entropy < 7.6) return null;
  return {
    rule: "high-entropy",
    severity: "info",
    detail: `Byte entropy ${entropy.toFixed(2)}/8 is very high - the content may be packed or encrypted. Many legitimate installers are too; review before acting.`,
  };
}

const SUSPICIOUS_APIS = [
  "CreateRemoteThread",
  "VirtualAllocEx",
  "WriteProcessMemory",
  "OpenProcess",
  "URLDownloadToFile",
  "WinExec",
  "ShellExecute",
  "AdjustTokenPrivileges",
];

/** Rule: a PE carrying several process-injection / downloader API names. */
export function peApiFinding(data: Buffer): HeuristicFinding | null {
  if (data.length < 2 || data[0] !== 0x4d || data[1] !== 0x5a) return null; // "MZ"
  const text = data.subarray(0, Math.min(data.length, 2_097_152)).toString("latin1");
  const hits = SUSPICIOUS_APIS.filter((api) => text.includes(api));
  if (hits.length < 3) return null;
  return {
    rule: "pe-suspicious-apis",
    severity: "suspicious",
    detail: `Portable executable references ${hits.length} injection/downloader APIs (${hits.slice(0, 4).join(", ")}). Legitimate tools can too - review before acting.`,
  };
}

const SCRIPT_MARKERS = [
  "-encodedcommand",
  "frombase64string",
  "invoke-expression",
  "downloadstring",
  "downloadfile",
  "new-object system.net.webclient",
];

/** Rule: obfuscated / downloader script content. */
export function scriptObfuscationFinding(filename: string, data: Buffer): HeuristicFinding | null {
  if (!SCRIPT_EXT.has(extOf(filename.toLowerCase()))) return null;
  const text = data.subarray(0, Math.min(data.length, 1_048_576)).toString("utf8").toLowerCase();
  const hits = SCRIPT_MARKERS.filter((m) => text.includes(m));
  if (hits.length === 0) return null;
  const shortForm = text.includes(" -enc ") || text.includes(" -enc\t");
  if (hits.length < 2 && !shortForm) return null;
  return {
    rule: "script-obfuscation",
    severity: "suspicious",
    detail: `Script uses obfuscation/download markers (${hits.slice(0, 3).join(", ") || "-enc"}). Review before running.`,
  };
}

const PERSISTENCE_MARKERS = [
  "software\\microsoft\\windows\\currentversion\\run",
  "/currentversion/run",
  "startup\\",
  "schtasks /create",
];

/** Rule: content that sets up autorun / scheduled persistence. */
export function persistenceFinding(data: Buffer): HeuristicFinding | null {
  const text = data.subarray(0, Math.min(data.length, 1_048_576)).toString("utf8").toLowerCase();
  const hit = PERSISTENCE_MARKERS.find((m) => text.includes(m));
  if (!hit) return null;
  return {
    rule: "persistence-marker",
    severity: "suspicious",
    detail: "Content references an autorun or scheduled-task location. This can be legitimate configuration - review before acting.",
  };
}

/** Run every rule. Returns an empty array when nothing matched. */
export function analyzeBuffer(filename: string, data: Buffer): HeuristicFinding[] {
  const findings: HeuristicFinding[] = [];
  const add = (f: HeuristicFinding | null) => {
    if (f) findings.push(f);
  };
  add(doubleExtensionFinding(filename));
  add(entropyFinding(data));
  add(peApiFinding(data));
  add(scriptObfuscationFinding(filename, data));
  add(persistenceFinding(data));
  return findings;
}
