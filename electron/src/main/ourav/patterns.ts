/**
 * First-party byte-pattern and file-format analyzers.
 *
 * These are our own rules, patterned on the techniques commercial engines use:
 *  - partial byte patterns with wildcards (hex signatures), matched in memory;
 *  - PE structural heuristics (suspicious section names, entry point location,
 *    import table, overlay) - the same class of checks early heuristic engines
 *    used and that still appear in modern ones;
 *  - document/script analysis (OLE2 VBA macros, embedded PDF JavaScript,
 *    downloader URLs, base64 blobs, encoders);
 *  - ZIP container inspection with bounded entries.
 *
 * Every result is a REVIEW finding. Only an exact SHA-256 signature match may
 * legitimately be called "malicious" in our engine. These rules raise risk,
 * never proof - false positives are a real cost we do not hide.
 */

import { unzipSync } from "node:zlib";

export type FindingSeverity = "suspicious" | "info";

export interface Finding {
  rule: string;
  severity: FindingSeverity;
  detail: string;
}

/** Hex byte pattern with `??` wildcards, e.g. "4D 5A ?? ?? 50 45 00 00". */
export interface BytePattern {
  id: string;
  name: string;
  hex: string;
  detail: string;
}

/** Our bundled partial-pattern rules. Deliberately conservative. */
export const BYTE_PATTERNS: BytePattern[] = [
  {
    id: "mz-pe-header",
    name: "Portable executable",
    hex: "4D 5A ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 50 45 00 00",
    detail: "File is a Windows PE image; full structural analysis applies.",
  },
  {
    id: "mz-dos-stub",
    name: "DOS executable",
    hex: "4D 5A 90 00 03 00 00 00 04 00 00 00 FF FF 00 00",
    detail: "Legacy DOS executable stub, often used as a dropper carrier.",
  },
  {
    id: "pk-zip",
    name: "ZIP archive",
    hex: "50 4B 03 04",
    detail: "ZIP container; entries are inspected separately.",
  },
  {
    id: "ole2-cfb",
    name: "OLE2 compound document",
    hex: "D0 CF 11 E0 A1 B1 1A E1",
    detail: "OLE2 container; macros are checked when present.",
  },
  {
    id: "pdf-header",
    name: "PDF document",
    hex: "25 50 44 46 2D",
    detail: "PDF document; embedded scripts are checked when present.",
  },
  {
    id: "elf-header",
    name: "ELF binary",
    hex: "7F 45 4C 46",
    detail: "ELF executable image.",
  },
  {
    id: "self-extracting-script",
    name: "Script appended to PE",
    hex: "4D 5A",
    detail: "Executable with appended content - inspect overlay.",
  },
];

export function matchesPattern(data: Buffer, pattern: BytePattern): boolean {
  const bytes = pattern.hex.trim().split(/\s+/).map((h) => h.toUpperCase());
  if (bytes.some((h) => h !== "??" && !/^[0-9A-F]{2}$/.test(h))) return false;
  outer: for (let offset = 0; offset <= data.length - bytes.length; offset++) {
    for (let i = 0; i < bytes.length; i++) {
      const token = bytes[i]!;
      if (token === "??") continue;
      if (data[offset + i] !== Number.parseInt(token, 16)) continue outer;
    }
    return true;
  }
  return false;
}

/** Apply all byte patterns. Bounded to the first 4 MB. */
export function bytePatternFindings(data: Buffer): Finding[] {
  const sample = data.subarray(0, 4 * 1024 * 1024);
  return BYTE_PATTERNS.filter((p) => p.name !== "Executable with appended content")
    .filter((p) => p.id !== "self-extracting-script")
    .filter((p) => matchesPattern(sample, p))
    .map((p) => ({ rule: `pattern:${p.id}`, severity: "info" as const, detail: p.detail }));
}

// --- PE structural analysis --------------------------------------------------

const SUSPICIOUS_SECTIONS = [
  ".UPX0", ".UPX1", ".aspack", ".nsp1", ".nsp2", ".petite", ".themida",
  ".vmp0", ".vmp1", ".confuser", ".crypt", ".packer", ".y0da", ".RLPack",
];

/** Parse enough of a PE header to read section names and the entry point. */
export function peFindings(data: Buffer): Finding[] {
  const findings: Finding[] = [];
  if (data.length < 0x40 || data[0] !== 0x4d || data[1] !== 0x5a) return findings;
  const peOffset = data.readUInt32LE(0x3c);
  if (peOffset + 24 > data.length || data.readUInt32LE(peOffset) !== 0x00004550) return findings;

  const numberOfSections = data.readUInt16LE(peOffset + 6);
  const optionalHeaderSize = data.readUInt16LE(peOffset + 20);
  const optional = peOffset + 24;
  if (optional + optionalHeaderSize > data.length) return findings;

  const is64 = data.readUInt16LE(optional) === 0x20b;
  const entryRva = is64 ? data.readUInt32LE(optional + 16) : data.readUInt32LE(optional + 16);
  const sectionTable = optional + optionalHeaderSize;
  const sections: { name: string; virtualAddress: number; virtualSize: number; rawSize: number; rawOffset: number }[] = [];
  for (let i = 0; i < Math.min(numberOfSections, 64); i++) {
    const at = sectionTable + i * 40;
    if (at + 40 > data.length) break;
    const name = data.subarray(at, at + 8).toString("latin1").replace(/\0+$/, "");
    sections.push({
      name,
      virtualAddress: data.readUInt32LE(at + 12),
      virtualSize: data.readUInt32LE(at + 8),
      rawSize: data.readUInt32LE(at + 16),
      rawOffset: data.readUInt32LE(at + 20),
    });
  }

  const packed = sections.filter((s) => SUSPICIOUS_SECTIONS.some((x) => s.name.toLowerCase().startsWith(x.toLowerCase())));
  if (packed.length > 0) {
    findings.push({
      rule: "pe-packer-section",
      severity: "suspicious",
      detail: `PE has packer/crypter section names (${packed.map((s) => s.name).join(", ")}). Many legitimate installers are packed too - review before acting.`,
    });
  }

  const entrySection = sections.find(
    (s) => entryRva >= s.virtualAddress && entryRva < s.virtualAddress + Math.max(s.virtualSize, s.rawSize),
  );
  if (entrySection && !/(^|\.)(text|code|init|start)($|\.?)/i.test(entrySection.name) && entrySection.name !== "") {
    findings.push({
      rule: "pe-entrypoint-unusual-section",
      severity: "suspicious",
      detail: `Entry point is in section "${entrySection.name}" rather than a code section - a classic relocated-payload pattern.`,
    });
  }

  const last = sections.reduce<{ rawOffset: number; rawSize: number } | null>(
    (acc, s) => (!acc || s.rawOffset + s.rawSize > acc.rawOffset + acc.rawSize ? s : acc),
    null,
  );
  if (last && last.rawOffset + last.rawSize + 64 < data.length) {
    findings.push({
      rule: "pe-overlay",
      severity: "info",
      detail: `PE has ${data.length - last.rawOffset - last.rawSize} bytes appended after its last section. Installers do this legitimately; droppers do too.`,
    });
  }
  return findings;
}

// --- Document and script analysis --------------------------------------------

const MACRO_MARKERS = ["VBA", "VBA7", "PROJECT", "dir", "_VBA_PROJECT"];
const MACRO_KEYWORDS = [
  "AutoOpen", "AutoClose", "Document_Open", "Workbook_Open", "Shell(",
  "CreateObject", "WScript.Shell", "powershell", "URLDownloadToFile",
  "Environ(", "Chr(", "StrReverse", "CallByName",
];

export function documentFindings(data: Buffer, filename: string): Finding[] {
  const findings: Finding[] = [];
  const lower = filename.toLowerCase();
  const text = data.subarray(0, Math.min(data.length, 4 * 1024 * 1024)).toString("latin1");

  if (data.subarray(0, 8).equals(Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]))) {
    const hasVba = MACRO_MARKERS.some((m) => text.includes(m));
    if (hasVba) {
      findings.push({ rule: "ole2-vba-project", severity: "suspicious", detail: "OLE2 document contains a VBA project - macros are present." });
      const hits = MACRO_KEYWORDS.filter((k) => text.toLowerCase().includes(k.toLowerCase()));
      if (hits.length >= 2) {
        findings.push({
          rule: "ole2-macro-behavior",
          severity: "suspicious",
          detail: `VBA macro references execution markers (${hits.slice(0, 4).join(", ")}). Review before enabling macros.`,
        });
      }
    }
  }

  if (lower.endsWith(".pdf") || text.startsWith("%PDF")) {
    const js = (text.match(/\/JavaScript/gi) ?? []).length + (text.match(/\/JS\s*\(/gi) ?? []).length;
    const launch = (text.match(/\/Launch/gi) ?? []).length;
    if (js > 0) findings.push({ rule: "pdf-javascript", severity: "suspicious", detail: "PDF contains embedded JavaScript." });
    if (launch > 0) findings.push({ rule: "pdf-launch-action", severity: "suspicious", detail: "PDF contains a launch action, which can execute a program or file." });
  }
  return findings;
}

const SCRIPT_EXT = /\.(ps1|bat|cmd|vbs|js|jse|wsf|hta|sh)$/i;
const DOWNLOADER_URLS = /https?:\/\/[^\s"'`]{4,}/gi;
const LONG_BASE64 = /[A-Za-z0-9+/]{200,}={0,2}/;
const ENCODERS = ["FromBase64String", "atob(", " XOR ", "-enc ", "IEX", "Invoke-Expression", "eval("];

export function scriptFindings(data: Buffer, filename: string): Finding[] {
  const findings: Finding[] = [];
  if (!SCRIPT_EXT.test(filename)) return findings;
  const text = data.subarray(0, Math.min(data.length, 2 * 1024 * 1024)).toString("utf8");

  const urls = [...new Set(text.match(DOWNLOADER_URLS) ?? [])].slice(0, 10);
  if (urls.length > 0) {
    findings.push({ rule: "script-urls", severity: "info", detail: `Script references ${urls.length} URL(s). Review where they point.` });
  }
  if (LONG_BASE64.test(text)) {
    findings.push({ rule: "script-base64-blob", severity: "suspicious", detail: "Script contains a long base64 blob - commonly used to hide a payload." });
  }
  const encoders = ENCODERS.filter((e) => text.toLowerCase().includes(e.toLowerCase()));
  if (encoders.length >= 2) {
    findings.push({ rule: "script-encoder-chain", severity: "suspicious", detail: `Script combines encoding/execution markers (${encoders.slice(0, 4).join(", ")}).` });
  }
  return findings;
}

/** Inspect ZIP containers without extracting. Bounded to 30 entries / 20 MB. */
export function zipFindings(data: Buffer): Finding[] {
  const findings: Finding[] = [];
  if (data.length < 4 || data[0] !== 0x50 || data[1] !== 0x4b) return findings;
  let entries: Uint8Array;
  try {
    entries = unzipSync(data.subarray(0, 20 * 1024 * 1024), {});
  } catch {
    return findings;
  }
  const names = Object.keys(entries).slice(0, 30);
  const executables = names.filter((n) => /\.(exe|scr|dll|bat|cmd|ps1|vbs|js|jar|hta)$/i.test(n));
  if (executables.length > 0) {
    findings.push({
      rule: "zip-executable-content",
      severity: "suspicious",
      detail: `Archive contains executable content (${executables.slice(0, 5).join(", ")}). Extract only into a scanned folder.`,
    });
  }
  if (names.some((n) => n.includes("..") || n.includes("\\"))) {
    findings.push({ rule: "zip-traversal-name", severity: "suspicious", detail: "Archive contains an entry with a path-traversal style name." });
  }
  return findings;
}

/** Run every analyzer over one file's content. */
export function analyzeContent(filename: string, data: Buffer): Finding[] {
  return [
    ...bytePatternFindings(data),
    ...peFindings(data),
    ...documentFindings(data, filename),
    ...scriptFindings(data, filename),
    ...zipFindings(data),
  ];
}
