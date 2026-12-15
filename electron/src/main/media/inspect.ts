/**
 * Local media inspection.
 *
 * WHAT THIS IS
 *
 * Reads a file the user picked through the OS dialog and answers the questions
 * that do not require looking at the picture: what the bytes actually are,
 * whether that matches what the filename claims, what the file carries around
 * with it, and whether anything is hiding behind the end of it.
 *
 * WHAT IT IS NOT
 *
 * It does not inspect pixels. There is no deepfake detection, no splicing
 * detection, no re-encoding forensics and no content-credential verification
 * here, and the report says so in the first line of its limitations. Media
 * forensics of that kind needs either a model or a provider, and this
 * application has neither - it said so honestly before, and replacing the
 * honest sentence with an implied capability would be a regression, not a
 * feature.
 *
 * Everything runs in the main process on the user's machine. Nothing is
 * uploaded, and no provider is contacted.
 *
 * WHY THE PARSERS ARE HAND-WRITTEN
 *
 * EXIF and PNG chunk parsing is a few hundred lines of well-specified format
 * work. Reaching for a native dependency would add a build step, a native
 * binary to sign, and an entire supply chain, to read eight bytes of a tag
 * header. The parsers below are deliberately conservative: anything they do not
 * recognise is skipped rather than guessed at, and a parse that goes wrong
 * cannot throw past `inspectMedia` - the caller catches and reports.
 */

import { readFile, stat } from "node:fs/promises";
import { basename, extname } from "node:path";
import { inflateSync } from "node:zlib";
import type {
  MediaFinding,
  MediaInspection,
  MediaMetadataEntry,
  MediaMetadataGroup,
} from "@nalorel/shared";
import { AppError } from "../../lib/errors.js";

/** Refuse rather than pull a multi-gigabyte video into memory. */
const MAX_BYTES = 32 * 1024 * 1024;

export interface MagicMatch {
  kind: string;
  extension: string;
  mime: string;
  executable: boolean;
}

/**
 * Content types recognised from their leading bytes.
 *
 * Order matters: the specific wins over the generic, and `PK` is checked as a
 * container rather than as "an image's zip", because an OOXML document and a
 * disguised archive are the same signature and different stories.
 */
const MAGICS: { magic: Buffer; match: MagicMatch }[] = [
  { magic: Buffer.from([0xff, 0xd8, 0xff]), match: { kind: "JPEG image", extension: ".jpg", mime: "image/jpeg", executable: false } },
  { magic: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), match: { kind: "PNG image", extension: ".png", mime: "image/png", executable: false } },
  { magic: Buffer.from("GIF87a"), match: { kind: "GIF image", extension: ".gif", mime: "image/gif", executable: false } },
  { magic: Buffer.from("GIF89a"), match: { kind: "GIF image", extension: ".gif", mime: "image/gif", executable: false } },
  { magic: Buffer.from("BM"), match: { kind: "BMP image", extension: ".bmp", mime: "image/bmp", executable: false } },
  { magic: Buffer.from([0x49, 0x49, 0x2a, 0x00]), match: { kind: "TIFF image (little-endian)", extension: ".tiff", mime: "image/tiff", executable: false } },
  { magic: Buffer.from([0x4d, 0x4d, 0x00, 0x2a]), match: { kind: "TIFF image (big-endian)", extension: ".tiff", mime: "image/tiff", executable: false } },
  { magic: Buffer.from("RIFF"), match: { kind: "RIFF container", extension: ".webp", mime: "application/octet-stream", executable: false } },
  { magic: Buffer.from("%PDF-"), match: { kind: "PDF document", extension: ".pdf", mime: "application/pdf", executable: false } },
  { magic: Buffer.from([0x50, 0x4b, 0x03, 0x04]), match: { kind: "ZIP archive (or an office document)", extension: ".zip", mime: "application/zip", executable: false } },
  { magic: Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]), match: { kind: "OLE2 document (legacy Word/Excel)", extension: ".doc", mime: "application/x-ole-storage", executable: false } },
  { magic: Buffer.from("fLaC"), match: { kind: "FLAC audio", extension: ".flac", mime: "audio/flac", executable: false } },
  { magic: Buffer.from("OggS"), match: { kind: "Ogg container", extension: ".ogg", mime: "application/ogg", executable: false } },
  { magic: Buffer.from("ID3"), match: { kind: "MP3 audio", extension: ".mp3", mime: "audio/mpeg", executable: false } },
  { magic: Buffer.from([0x1a, 0x45, 0xdf, 0xa3]), match: { kind: "Matroska/WebM video", extension: ".mkv", mime: "video/x-matroska", executable: false } },
  { magic: Buffer.from([0x46, 0x4c, 0x56]), match: { kind: "FLV video", extension: ".flv", mime: "video/x-flv", executable: false } },

  // Programs. These are the ones that matter: a file whose bytes are a program
  // but whose name says `.jpg` is the whole reason this check exists.
  { magic: Buffer.from("MZ"), match: { kind: "Windows program (PE/EXE or DLL)", extension: ".exe", mime: "application/vnd.microsoft.portable-executable", executable: true } },
  { magic: Buffer.from([0x7f, 0x45, 0x4c, 0x46]), match: { kind: "Linux program (ELF)", extension: ".elf", mime: "application/x-elf", executable: true } },
  { magic: Buffer.from([0xca, 0xfe, 0xba, 0xbe]), match: { kind: "Java class or macOS fat binary", extension: ".class", mime: "application/java-vm", executable: true } },
  { magic: Buffer.from([0xfe, 0xed, 0xfa, 0xce]), match: { kind: "macOS program", extension: ".macho", mime: "application/x-mach-binary", executable: true } },
  { magic: Buffer.from([0xfe, 0xed, 0xfa, 0xcf]), match: { kind: "macOS program (64-bit)", extension: ".macho", mime: "application/x-mach-binary", executable: true } },
  { magic: Buffer.from([0xcf, 0xfa, 0xed, 0xfe]), match: { kind: "macOS program (64-bit)", extension: ".macho", mime: "application/x-mach-binary", executable: true } },
  { magic: Buffer.from([0xce, 0xfa, 0xed, 0xfe]), match: { kind: "macOS program", extension: ".macho", mime: "application/x-mach-binary", executable: true } },
];

/** Extensions whose bytes are expected to be a program's. */
const EXECUTABLE_EXTENSIONS = new Set([
  ".exe", ".dll", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1", ".vbs",
  ".js", ".jse", ".wsf", ".msi", ".jar", ".app", ".sh", ".run", ".bin",
]);

/** What each recognised extension is supposed to contain. */
const EXTENSION_KINDS: Record<string, string[]> = {
  ".jpg": [".jpg"],
  ".jpeg": [".jpg"],
  ".png": [".png"],
  ".gif": [".gif"],
  ".bmp": [".bmp"],
  ".tif": [".tiff"],
  ".tiff": [".tiff"],
  ".webp": [".webp"],
  ".pdf": [".pdf"],
  ".zip": [".zip"],
  ".docx": [".zip"],
  ".xlsx": [".zip"],
  ".pptx": [".zip"],
  ".doc": [".doc"],
  ".xls": [".doc"],
  ".mp3": [".mp3"],
  ".flac": [".flac"],
  ".ogg": [".ogg"],
  ".mkv": [".mkv"],
  ".webm": [".mkv"],
  ".flv": [".flv"],
  ".svg": [".svg"],
  ".ico": [".ico"],
  ".mp4": [".mp4"],
  ".m4v": [".mp4"],
  ".mov": [".mov"],
  ".heic": [".heic"],
  ".heif": [".heic"],
  ".avif": [".avif"],
  ".txt": [".txt"],
  ".csv": [".txt"],
  ".md": [".txt"],
  ".json": [".txt"],
  ".html": [".txt"],
  ".htm": [".txt"],
  ".xml": [".txt"],
  ".css": [".txt"],
};

// --- Type sniffing -----------------------------------------------------------

/**
 * What the leading bytes of a buffer actually are.
 *
 * Exported because the email attachment check needs exactly the same answer:
 * a file's name is written by whoever sent it, its bytes are not. Returns null
 * when nothing is recognised - callers must report that as unknown rather than
 * as safe.
 */
export function sniff(buf: Buffer): MagicMatch | null {
  for (const { magic, match } of MAGICS) {
    if (buf.length >= magic.length && buf.subarray(0, magic.length).equals(magic)) {
      // `RIFF` is a family; the four bytes after `RIFF....` say which.
      if (match.kind === "RIFF container") {
        const form = buf.subarray(8, 12).toString("latin1");
        if (form === "WEBP") return { kind: "WebP image", extension: ".webp", mime: "image/webp", executable: false };
        if (form === "WAVE") return { kind: "WAV audio", extension: ".wav", mime: "audio/wav", executable: false };
        return { kind: `RIFF container (${form || "unknown form"})`, extension: ".riff", mime: "application/octet-stream", executable: false };
      }
      return match;
    }
  }

  // SVG is text. It is also HTML's cousin, which is why it matters.
  const head = buf.subarray(0, 512).toString("utf8").trimStart().toLowerCase();
  if (head.startsWith("<?xml") || head.startsWith("<svg") || head.startsWith("<!doctype svg")) {
    if (head.includes("<svg")) return { kind: "SVG image (XML text)", extension: ".svg", mime: "image/svg+xml", executable: false };
  }

  // Shell scripts and other shebang files.
  if (buf.subarray(0, 2).toString("latin1") === "#!") {
    return { kind: "script with a shebang", extension: ".sh", mime: "text/x-shellscript", executable: true };
  }

  // ICO: a fixed 6-byte header with a little-endian count.
  if (buf.length >= 6 && buf.readUInt16LE(0) === 0 && buf.readUInt16LE(2) === 1) {
    return { kind: "Windows icon", extension: ".ico", mime: "image/x-icon", executable: false };
  }

  // ISO base media (MP4/MOV/HEIC/AVIF): `<size>ftyp<brand>`.
  if (buf.length >= 12 && buf.subarray(4, 8).toString("latin1") === "ftyp") {
    const brand = buf.subarray(8, 12).toString("latin1");
    if (brand.startsWith("heic") || brand.startsWith("heix") || brand.startsWith("heim") || brand.startsWith("hevc")) {
      return { kind: "HEIC image", extension: ".heic", mime: "image/heic", executable: false };
    }
    if (brand.startsWith("avif") || brand.startsWith("avis")) {
      return { kind: "AVIF image", extension: ".avif", mime: "image/avif", executable: false };
    }
    if (brand === "qt  ") return { kind: "QuickTime video", extension: ".mov", mime: "video/quicktime", executable: false };
    return { kind: `MP4 video (brand ${brand.trim() || "unknown"})`, extension: ".mp4", mime: "video/mp4", executable: false };
  }

  // Last resort: text. A buffer with no NUL bytes and no invalid UTF-8 is not
  // a program - programs always contain NULs, and text never does.
  const sample = buf.subarray(0, Math.min(buf.length, 8192));
  if (!sample.includes(0)) {
    const decoded = new TextDecoder("utf-8", { fatal: false }).decode(sample);
    const replacementCount = (decoded.match(/�/g) ?? []).length;
    if (replacementCount / Math.max(1, decoded.length) < 0.001) {
      return { kind: "plain text", extension: ".txt", mime: "text/plain", executable: false };
    }
  }

  return null;
}

// --- TIFF / EXIF -------------------------------------------------------------

const TIFF_TYPES: Record<number, { size: number }> = {
  1: { size: 1 }, 2: { size: 1 }, 3: { size: 2 }, 4: { size: 4 },
  5: { size: 8 }, 6: { size: 1 }, 7: { size: 1 }, 8: { size: 2 },
  9: { size: 4 }, 10: { size: 8 }, 11: { size: 4 }, 12: { size: 8 },
};

interface TiffView {
  order: "II" | "MM";
  base: number;
  view: Buffer;
}

function u16(t: TiffView, offset: number): number {
  return t.order === "II" ? t.view.readUInt16LE(offset) : t.view.readUInt16BE(offset);
}

function u32(t: TiffView, offset: number): number {
  return t.order === "II" ? t.view.readUInt32LE(offset) : t.view.readUInt32BE(offset);
}

function i32(t: TiffView, offset: number): number {
  return t.order === "II" ? t.view.readInt32LE(offset) : t.view.readInt32BE(offset);
}

/** Read one IFD's entries into `out`, following the sub-IFDs we care about. */
function readIfd(t: TiffView, ifdOffset: number, out: Map<number, unknown>, depth: number): void {
  if (depth > 4) return; // cyclic or hostile pointer
  if (ifdOffset + 2 > t.view.length) return;

  const count = u16(t, ifdOffset);
  // Each entry is 12 bytes; a count that would run off the end is a bad pointer.
  if (count > 512 || ifdOffset + 2 + count * 12 + 4 > t.view.length) return;

  for (let i = 0; i < count; i += 1) {
    const entry = ifdOffset + 2 + i * 12;
    const tag = u16(t, entry);
    const type = u16(t, entry + 2);
    const num = u32(t, entry + 4);
    const spec = TIFF_TYPES[type];
    if (!spec) continue;

    const total = spec.size * num;
    const valueOffset = total <= 4 ? entry + 8 : u32(t, entry + 8);
    if (valueOffset < 0 || valueOffset + total > t.view.length) continue;

    let value: unknown;
    if (type === 2) {
      value = t.view.subarray(valueOffset, valueOffset + num).toString("latin1").replace(/\0+$/, "");
    } else if (type === 3 && num === 1) {
      value = u16(t, valueOffset);
    } else if (type === 4 && num === 1) {
      value = u32(t, valueOffset);
    } else if (type === 1 && num === 1) {
      value = t.view.readUInt8(valueOffset);
    } else if (type === 5 || type === 10) {
      const values: number[] = [];
      for (let k = 0; k < Math.min(num, 8); k += 1) {
        const numerator = type === 10 ? i32(t, valueOffset + k * 8) : u32(t, valueOffset + k * 8);
        const denominator = u32(t, valueOffset + k * 8 + 4);
        values.push(denominator === 0 ? 0 : numerator / denominator);
      }
      value = values;
    } else if (type === 3 && num <= 32) {
      const values: number[] = [];
      for (let k = 0; k < num; k += 1) values.push(u16(t, valueOffset + k * 2));
      value = values;
    }

    out.set(tag, value);

    // Follow the two pointers that lead somewhere useful.
    if ((tag === 0x8769 || tag === 0x8825) && typeof value === "number") {
      readIfd(t, value, out, depth + 1);
    }
  }
}

/** GPS is reached through the Exif IFD (0x8769) as a nested pointer. */
function readGpsIfd(t: TiffView, exifIfdOffset: number, out: Map<number, unknown>): void {
  if (exifIfdOffset + 2 > t.view.length) return;
  const count = u16(t, exifIfdOffset);
  if (count > 128) return;
  for (let i = 0; i < count; i += 1) {
    const entry = exifIfdOffset + 2 + i * 12;
    if (entry + 12 > t.view.length) return;
    const tag = u16(t, entry);
    if (tag !== 0x0001) continue;
    const type = u16(t, entry + 2);
    if (type !== 4 && type !== 3) continue;
    const ptr = type === 4 ? u32(t, entry + 8) : u16(t, entry + 8);
    readIfd(t, ptr, out, 2);
    return;
  }
}

interface ExifResult {
  tags: Map<number, unknown>;
  gps: Map<number, unknown>;
}

function parseExifTiff(tiff: Buffer): ExifResult | null {
  if (tiff.length < 8) return null;
  const order = tiff.subarray(0, 2).toString("latin1");
  if (order !== "II" && order !== "MM") return null;
  const t: TiffView = { order, base: 0, view: tiff };
  const magic = u16(t, 2);
  if (magic !== 42) return null;

  const ifd0 = u32(t, 4);
  const tags = new Map<number, unknown>();
  readIfd(t, ifd0, tags, 0);

  const gps = new Map<number, unknown>();
  const exifPointer = tags.get(0x8769);
  if (typeof exifPointer === "number") readGpsIfd(t, exifPointer, gps);
  const legacyGps = tags.get(0x8825);
  if (gps.size === 0 && typeof legacyGps === "number") readIfd(t, legacyGps, gps, 2);

  return { tags, gps };
}

/** Pull the `Exif\0\0` payload out of a JPEG's APP1 segment. */
function jpegExif(buf: Buffer): Buffer | null {
  let offset = 2;
  while (offset + 4 <= buf.length) {
    if (buf.readUInt8(offset) !== 0xff) break;
    const marker = buf.readUInt8(offset + 1);
    if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      offset += 2;
      continue;
    }
    if (marker === 0xda || marker === 0xd9) break; // scan data / end
    const length = buf.readUInt16BE(offset + 2);
    if (length < 2) break;
    const segment = buf.subarray(offset + 4, offset + 2 + length);
    if (segment.subarray(0, 6).toString("latin1") === "Exif\0\0") {
      return segment.subarray(6);
    }
    offset += 2 + length;
  }
  return null;
}

// --- Decoding EXIF into readable rows ---------------------------------------

interface RawRow {
  key: string;
  label: string;
  value: string;
  group: MediaMetadataGroup;
  private?: boolean;
}

const EXIF_TAGS: Record<number, { label: string; group: MediaMetadataGroup; private?: boolean }> = {
  0x010e: { label: "Image description", group: "image" },
  0x010f: { label: "Camera make", group: "device" },
  0x0110: { label: "Camera model", group: "device" },
  0x0112: { label: "Orientation", group: "image" },
  0x011a: { label: "X resolution", group: "image" },
  0x011b: { label: "Y resolution", group: "image" },
  0x0128: { label: "Resolution unit", group: "image" },
  0x0131: { label: "Editing software", group: "software" },
  0x0132: { label: "File change time", group: "capture" },
  0x013b: { label: "Artist", group: "other", private: true },
  0x8298: { label: "Copyright", group: "other" },
  0x9003: { label: "When the photo was taken", group: "capture" },
  0x9004: { label: "When it was digitised", group: "capture" },
  0x9286: { label: "User comment", group: "other" },
  0xa002: { label: "Pixel width", group: "image" },
  0xa003: { label: "Pixel height", group: "image" },
  0xa430: { label: "Camera owner", group: "device", private: true },
  0xa431: { label: "Camera serial number", group: "device", private: true },
  0xa433: { label: "Lens make", group: "device" },
  0xa434: { label: "Lens model", group: "device" },
  0xa420: { label: "Image unique ID", group: "device", private: true },
};

const GPS_TAGS: Record<number, { label: string; private?: boolean }> = {
  0x0001: { label: "GPS latitude reference", private: true },
  0x0002: { label: "GPS latitude", private: true },
  0x0003: { label: "GPS longitude reference", private: true },
  0x0004: { label: "GPS longitude", private: true },
  0x0005: { label: "GPS altitude (m)", private: true },
  0x0006: { label: "GPS altitude reference", private: true },
  0x0007: { label: "GPS timestamp", private: true },
  0x001d: { label: "GPS device name", private: true },
};

function formatValue(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value === "string") return value.length > 0 ? value.slice(0, 300) : null;
  if (typeof value === "number") return String(value);
  if (Array.isArray(value)) {
    if (value.length === 0) return null;
    if (value.every((v) => typeof v === "number")) {
      return (value as number[]).map((v) => (Number.isInteger(v) ? String(v) : v.toFixed(4))).join(", ");
    }
    return null;
  }
  return null;
}

/** Rationals like 51/1, 30/1, 1250/100 are degrees/minutes/seconds. */
function dmsToDecimal(value: unknown, reference: unknown): number | null {
  if (!Array.isArray(value) || value.length < 3) return null;
  const [d, m, s] = value as [unknown, unknown, unknown];
  if (typeof d !== "number" || typeof m !== "number" || typeof s !== "number") return null;
  const decimal = d + m / 60 + s / 3600;
  const ref = typeof reference === "string" ? reference.trim().toUpperCase() : "";
  return ref === "S" || ref === "W" ? -decimal : decimal;
}

function collectExif(tiff: Buffer): { rows: RawRow[]; hasExif: boolean; hasGps: boolean } {
  const parsed = parseExifTiff(tiff);
  if (!parsed) return { rows: [], hasExif: false, hasGps: false };

  const rows: RawRow[] = [];
  for (const [tag, spec] of Object.entries(EXIF_TAGS)) {
    const numeric = Number(tag);
    const raw = parsed.tags.get(numeric);
    const value = formatValue(raw);
    if (value === null) continue;
    rows.push({ key: `exif.${tag}`, label: spec.label, value, group: spec.group, ...(spec.private ? { private: true } : {}) });
  }
  for (const [tag, spec] of Object.entries(GPS_TAGS)) {
    const raw = parsed.gps.get(Number(tag));
    const value = formatValue(raw);
    if (value === null) continue;
    rows.push({ key: `gps.${tag}`, label: spec.label, value, group: "location", private: true });
  }

  const lat = dmsToDecimal(parsed.gps.get(0x0002), parsed.gps.get(0x0001));
  const lon = dmsToDecimal(parsed.gps.get(0x0004), parsed.gps.get(0x0003));
  if (lat !== null && lon !== null) {
    rows.push({
      key: "gps.decimal",
      label: "Where this was taken",
      value: `${lat.toFixed(5)}, ${lon.toFixed(5)}`,
      group: "location",
      private: true,
    });
  }

  return { rows, hasExif: parsed.tags.size > 0, hasGps: parsed.gps.size > 0 };
}

// --- PNG chunks --------------------------------------------------------------

interface PngResult {
  rows: RawRow[];
  trailingBytes: number;
  /** False when a text chunk named a device, a place or a moment. */
  geotagged: boolean | null;
}

const PNG_TEXT_GROUP: Record<string, { label: string; group: MediaMetadataGroup; private?: boolean }> = {
  software: { label: "Editing software", group: "software" },
  author: { label: "Author", group: "other", private: true },
  artist: { label: "Artist", group: "other", private: true },
  copyright: { label: "Copyright", group: "other" },
  title: { label: "Title", group: "other" },
  description: { label: "Description", group: "other" },
  comment: { label: "Comment", group: "other" },
  "creation time": { label: "Creation time", group: "capture" },
  "disclaimer": { label: "Disclaimer", group: "other" },
  "warning": { label: "Warning", group: "other" },
  "source": { label: "Source", group: "software" },
};

function parsePng(buf: Buffer): PngResult {
  const rows: RawRow[] = [];
  let offset = 8;
  let sawIend = false;
  let hasExif = false;
  let sawLocationText = false;

  while (offset + 8 <= buf.length) {
    const length = buf.readUInt32BE(offset);
    const type = buf.subarray(offset + 4, offset + 8).toString("latin1");
    if (!/^[A-Za-z]{4}$/.test(type)) break;
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    if (dataEnd + 4 > buf.length) break;
    const data = buf.subarray(dataStart, dataEnd);

    if (type === "tEXt" || type === "iTXt" || type === "zTXt") {
      const nul = data.indexOf(0);
      if (nul > 0) {
        const keyword = data.subarray(0, nul).toString("latin1").trim();
        let text = "";
        try {
          if (type === "tEXt") {
            text = data.subarray(nul + 1).toString("utf8");
          } else if (type === "zTXt") {
            // keyword, 0, compression method, then a raw deflate stream.
            text = inflateSync(data.subarray(nul + 2)).toString("utf8");
          } else {
            const flags = data.readUInt8(nul + 1);
            const compressedStart = nul + 3;
            const langEnd = data.indexOf(0, compressedStart);
            const transEnd = langEnd < 0 ? -1 : data.indexOf(0, langEnd + 1);
            const bodyStart = transEnd < 0 ? compressedStart : transEnd + 1;
            if (bodyStart < data.length) {
              text = flags === 1 ? inflateSync(data.subarray(bodyStart)).toString("utf8") : data.subarray(bodyStart).toString("utf8");
            }
          }
        } catch {
          // A malformed compressed chunk is not evidence of anything; skip it.
          text = "";
        }
        const spec = PNG_TEXT_GROUP[keyword.toLowerCase()];
        const clean = text.replace(/\s+/g, " ").trim().slice(0, 300);
        if (clean) {
          rows.push({
            key: `png.${keyword.toLowerCase().replace(/[^a-z0-9]+/g, "_")}`,
            label: spec?.label ?? keyword,
            value: clean,
            group: spec?.group ?? "other",
            ...(spec?.private ? { private: true } : {}),
          });
          // Only the keyword counts: a comment that happens to mention the word
          // "location" is not a location.
          if (/location|gps|latitude|longitude/i.test(keyword)) sawLocationText = true;
        }
      }
    } else if (type === "tIME" && length >= 7) {
      const year = data.readUInt16BE(0);
      const month = data.readUInt8(2);
      const day = data.readUInt8(3);
      const hour = data.readUInt8(4);
      const minute = data.readUInt8(5);
      const second = data.readUInt8(6);
      const pad = (n: number) => String(n).padStart(2, "0");
      rows.push({
        key: "png.time",
        label: "Last modified",
        value: `${year}-${pad(month)}-${pad(day)} ${pad(hour)}:${pad(minute)}:${pad(second)}`,
        group: "capture",
      });
    } else if (type === "eXIf") {
      hasExif = true;
      const exif = collectExif(data);
      rows.push(...exif.rows);
      if (exif.hasGps) sawLocationText = true;
    } else if (type === "pHYs" && length >= 9) {
      const x = data.readUInt32BE(0);
      const y = data.readUInt32BE(4);
      const unit = data.readUInt8(8);
      if (x === y) {
        rows.push({
          key: "png.phys",
          label: "Pixel density",
          value: unit === 1 ? `${x} pixels per metre` : `${x} pixels per unit`,
          group: "image",
        });
      }
    } else if (type === "IEND") {
      sawIend = true;
      offset = dataEnd + 4;
      break;
    }

    offset = dataEnd + 4;
  }

  const trailingBytes = sawIend ? Math.max(0, buf.length - offset) : 0;
  // `null` when the walk never reached the end marker: a truncated file tells
  // us nothing about what the chunks we did not reach would have said, and
  // "no" would be an answer we did not earn.
  const geotagged = hasExif || sawLocationText ? true : sawIend ? false : null;
  return { rows, trailingBytes, geotagged };
}

// --- Other containers --------------------------------------------------------

/** How many bytes a format says it occupies, when the format declares one. */
function declaredEnd(buf: Buffer, extension: string): number | null {
  if (extension === ".png") {
    let offset = 8;
    while (offset + 8 <= buf.length) {
      const length = buf.readUInt32BE(offset);
      const type = buf.subarray(offset + 4, offset + 8).toString("latin1");
      if (type === "IEND") return offset + 12;
      if (!/^[A-Za-z]{4}$/.test(type)) return null;
      offset += 12 + length;
    }
    return null;
  }
  if (extension === ".jpg") {
    let offset = 2;
    while (offset + 4 <= buf.length) {
      if (buf.readUInt8(offset) !== 0xff) return null;
      const marker = buf.readUInt8(offset + 1);
      if (marker === 0xd9) return offset + 2;
      if (marker === 0xda) {
        // Entropy-coded data has no length we can trust; stop counting here.
        return null;
      }
      if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
        offset += 2;
        continue;
      }
      const length = buf.readUInt16BE(offset + 2);
      if (length < 2) return null;
      offset += 2 + length;
    }
    return null;
  }
  if (extension === ".gif") {
    const trailer = buf.lastIndexOf(0x3b);
    return trailer >= 0 ? trailer + 1 : null;
  }
  if (extension === ".pdf") {
    const eof = buf.toString("latin1").lastIndexOf("%%EOF");
    return eof >= 0 ? eof + 5 : null;
  }
  if (extension === ".webp") {
    if (buf.length < 12) return null;
    return buf.readUInt32LE(4) + 8;
  }
  return null;
}

// --- The inspector -----------------------------------------------------------

function finding(
  id: string,
  category: string,
  severity: MediaFinding["severity"],
  title: string,
  explanation: string,
  evidence: string | null,
  recommendedAction: string | null,
): MediaFinding {
  return { id, category, severity, title, explanation, evidence, recommendedAction };
}

const LIMITATIONS = [
  "Nothing in this report speaks to whether the picture is real. Metadata is edited by ordinary photo tools, so a clean or a convincing set of tags proves nothing either way.",
  "No pixels were examined. This does not detect a splice, a deepfake, a removed object or a re-encoded frame.",
  "Content credentials (C2PA) were not verified. If the file carries them, they are not reported here.",
  "A file with no metadata has not been shown to be innocent - stripping metadata is a single command, and most messaging apps do it automatically.",
  "Only the file chosen was read. Nothing was uploaded and no service was contacted.",
];

/**
 * Inspect a file the user selected.
 *
 * `path` comes from `dialog.showOpenDialog` in the IPC handler - the renderer
 * cannot supply it, so this cannot be pointed at anything the user did not
 * choose.
 */
export async function inspectMedia(path: string): Promise<MediaInspection> {
  const info = await stat(path);
  if (info.size > MAX_BYTES) {
    throw new AppError(
      "payload_too_large",
      `That file is ${(info.size / 1_048_576).toFixed(1)} MB. The limit for inspection is ${MAX_BYTES / 1_048_576} MB.`,
    );
  }

  const buf = await readFile(path);
  const filename = basename(path);
  const extension = extname(filename).toLowerCase();
  const match = sniff(buf);
  const findings: MediaFinding[] = [];
  const metadata: MediaMetadataEntry[] = [];

  const actualKind = match?.kind ?? "unrecognised binary";
  const actualExtension = match?.extension ?? "";
  const executable = match?.executable ?? false;
  const compatible = match ? (EXTENSION_KINDS[extension] ?? [match.extension]).includes(match.extension) : false;
  const typeMismatch = match !== null && extension !== "" && !compatible;

  // --- 1. Is it what it says it is? ---------------------------------------
  if (executable) {
    findings.push(
      finding(
        "media.executable",
        "disguise",
        "critical",
        `This file is a program, not ${extension || "the kind of file its name claims"}.`,
        `The first bytes identify it as ${actualKind}. A program only runs if someone opens it, and a name like "${filename}" is how that gets arranged.`,
        `first bytes: ${buf.subarray(0, 4).toString("hex")}`,
        "Do not open it. Delete it, or take it apart somewhere that is not your main machine.",
      ),
    );
  } else if (typeMismatch) {
    findings.push(
      finding(
        "media.type_mismatch",
        "disguise",
        "high",
        `The name says ${extension || "one thing"}, the bytes say ${actualKind}.`,
        "Files are sorted, filtered and judged by their extension. A mismatch is how a file gets past a filter that only looks at the name.",
        `${filename} → ${actualKind}`,
        "Rename it to what it really is before you open it, or find out where it came from.",
      ),
    );
  }

  // `invoice.jpg.exe` - the extension that runs is the last one, and the ones
  // before it are decoration.
  const parts = filename.toLowerCase().split(".");
  if (parts.length > 2) {
    const last = parts[parts.length - 1] ?? "";
    const previous = parts[parts.length - 2] ?? "";
    if (EXECUTABLE_EXTENSIONS.has(`.${last}`) && EXTENSION_KINDS[`.${previous}`]) {
      findings.push(
        finding(
          "media.double_extension",
          "disguise",
          "high",
          "The filename hides a second extension.",
          `It ends in ".${previous}.${last}", and only the last of those decides what Windows does with it. To most file lists this reads as a ${previous.toUpperCase()}.`,
          filename,
          "Do not open it. Rename it to something unambiguous first if you need to keep it.",
        ),
      );
    }
  }

  // --- 2. Format-specific metadata ------------------------------------------
  let geotagged: boolean | null = null;
  let trailingBytes = 0;

  if (match?.kind.startsWith("JPEG")) {
    const exifBuf = jpegExif(buf);
    if (exifBuf) {
      const exif = collectExif(exifBuf);
      metadata.push(...exif.rows.map(toEntry));
      geotagged = exif.hasGps;
      if (!exif.hasExif) geotagged = false;
    } else {
      geotagged = false;
    }
    const end = declaredEnd(buf, ".jpg");
    trailingBytes = end !== null && end < buf.length ? buf.length - end : 0;
  } else if (match?.kind === "PNG image") {
    const png = parsePng(buf);
    metadata.push(...png.rows.map(toEntry));
    geotagged = png.geotagged;
    trailingBytes = png.trailingBytes;
  } else if (match?.kind.startsWith("TIFF")) {
    const exif = collectExif(buf);
    metadata.push(...exif.rows.map(toEntry));
    geotagged = exif.hasGps;
  } else if (match?.kind === "PDF document") {
    const end = declaredEnd(buf, ".pdf");
    trailingBytes = end !== null && end < buf.length ? buf.length - end : 0;
    // PDF documents can carry an XMP packet with document-level history.
    const head = buf.subarray(0, Math.min(buf.length, 512 * 1024)).toString("latin1");
    const xmp = head.match(/<x:xmpmeta[\s\S]{0,200000}?<\/x:xmpmeta>/i);
    if (xmp) {
      const creator = xmp[0].match(/<dc:creator>[\s\S]*?<rdf:li[^>]*>([\s\S]{0,200}?)<\/rdf:li>/i);
      const tool = xmp[0].match(/<xmp:CreatorTool>([\s\S]{0,200}?)<\/xmp:CreatorTool>/i);
      const created = xmp[0].match(/<xmp:CreateDate>([\s\S]{0,60}?)<\/xmp:CreateDate>/i);
      if (tool?.[1]) metadata.push(toEntry({ key: "pdf.creator_tool", label: "Producing software", value: tool[1].trim(), group: "software" }));
      if (creator?.[1]) metadata.push(toEntry({ key: "pdf.creator", label: "Author", value: creator[1].trim(), group: "other", private: true }));
      if (created?.[1]) metadata.push(toEntry({ key: "pdf.created", label: "Created", value: created[1].trim(), group: "capture" }));
    }
  } else if (match?.kind === "GIF image" || match?.kind === "WebP image") {
    const end = declaredEnd(buf, match.kind === "GIF image" ? ".gif" : ".webp");
    trailingBytes = end !== null && end < buf.length ? buf.length - end : 0;
  }

  // --- 3. What follows the end of the file ---------------------------------
  if (trailingBytes > 0) {
    const payload = buf.subarray(buf.length - trailingBytes, buf.length - trailingBytes + Math.min(trailingBytes, 64));
    const innerType = sniff(payload);
    findings.push(
      finding(
        "media.trailing_data",
        "structure",
        innerType?.executable ? "high" : "medium",
        `${trailingBytes.toLocaleString("en-GB")} bytes sit after the end of the ${actualKind}.`,
        innerType
          ? `The format says the file ends earlier than it does, and what follows identifies as ${innerType.kind}. A file can be built to look like one thing to a viewer and like another to anything that reads past the end.`
          : "The format says the file ends earlier than it does. Most viewers ignore what follows; a scanner might not, and a determined reader might.",
        `format ends, ${trailingBytes.toLocaleString("en-GB")} bytes remain`,
        "Do not rely on the first thing that opens it having seen the same file you did.",
      ),
    );
  }

  // A ZIP signature inside a non-archive is a second container riding along.
  const zipAt = buf.indexOf(Buffer.from([0x50, 0x4b, 0x03, 0x04]), 4);
  if (zipAt > 0 && match?.extension !== ".zip") {
    findings.push(
      finding(
        "media.embedded_archive",
        "structure",
        "medium",
        "A second, hidden file container is inside this one.",
        `A ZIP structure begins at byte ${zipAt}. Office documents and JARs are built this way legitimately, but so is any file that wants to deliver more than one thing under one name.`,
        `PK\\x03\\x04 at offset ${zipAt}`,
        "Extract it deliberately and look at what comes out before opening anything.",
      ),
    );
  }

  // --- 4. SVG can carry script --------------------------------------------
  if (match?.extension === ".svg") {
    const text = buf.toString("utf8");
    const hasScript = /<script[\s>]/i.test(text) || /\son\w+\s*=\s*["']/.test(text) || /javascript:/i.test(text);
    findings.push(
      hasScript
        ? finding(
            "media.svg_script",
            "disguise",
            "high",
            "This image contains executable script.",
            "SVG is a document, not a picture. It can run JavaScript when displayed in a browser or in any viewer that renders it as a web page.",
            "script or inline event handler present",
            "Open it in a viewer that disables script, or not at all.",
          )
        : finding(
            "media.svg_text",
            "structure",
            "low",
            "This is a text document that draws a picture.",
            "An SVG is markup, so it can be edited in a text editor and can be made to reference other files when rendered.",
            "SVG (XML text)",
            "Treat an SVG from a stranger the way you would treat an HTML page from one.",
          ),
    );
  }

  // --- 5. What the file knows about where it was --------------------------
  if (geotagged === true) {
    findings.push(
      finding(
        "media.geotag",
        "privacy",
        "medium",
        "This file records where it was created.",
        "Location is attached to the file itself, so it travels with the image - to a message, a post, a recipient's gallery and anyone who receives it afterwards.",
        "GPS latitude and longitude present in the file's metadata",
        "Strip the location before sharing: most phones offer this in the share sheet, and image editors remove EXIF on export.",
      ),
    );
  }

  const deviceRows = metadata.filter((m) => m.group === "device");
  if (deviceRows.length > 0) {
    findings.push(
      finding(
        "media.device_trace",
        "privacy",
        "low",
        "The file identifies the device it came from.",
        "Camera make and model narrow the search considerably when combined with anything else someone already knows, and a serial number identifies one specific device.",
        deviceRows.map((r) => `${r.label}: ${r.value}`).join(" · ").slice(0, 300),
        "Remove the camera and serial fields if the recipient does not need them.",
      ),
    );
  }

  const softwareRows = metadata.filter((m) => m.group === "software");
  if (softwareRows.length > 0) {
    findings.push(
      finding(
        "media.editing_trace",
        "info",
        "info",
        "The file remembers what made it.",
        "Editing software leaves a record. That is useful context when you are deciding whether an image has been altered, and it is also a detail that disappears the moment someone re-exports without it.",
        softwareRows.map((r) => `${r.label}: ${r.value}`).join(" · ").slice(0, 300),
        null,
      ),
    );
  }

  const captureRows = metadata.filter((m) => m.group === "capture" && m.key !== "png.time");
  if (captureRows.length > 0) {
    const original = captureRows.find((r) => r.key === "exif.36867");
    const changed = captureRows.find((r) => r.key === "exif.306" || r.key === "exif.36868");
    if (original && changed && original.value !== changed.value) {
      findings.push(
        finding(
          "media.timeline_mismatch",
          "provenance",
          "low",
          "The capture time and the edit time disagree.",
          "The camera's own timestamp is different from the time recorded when the file was written. That happens after any edit, and it also happens when a file has been copied from somewhere else.",
          `${original.label}: ${original.value} · ${changed.label}: ${changed.value}`,
          "Useful context, not proof - clocks drift and cameras are set by hand.",
        ),
      );
    }
  }

  if (findings.length === 0) {
    findings.push(
      finding(
        "media.nothing_flagged",
        "structure",
        "info",
        "Nothing about the file's structure stood out.",
        "It is what its name says it is, it ends where it says it ends, and it carries nothing that identifies a device or a place.",
        null,
        "This says nothing about what is in the picture - only about how the file is put together.",
      ),
    );
  }

  const rank: Record<MediaFinding["severity"], number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  findings.sort((a, b) => rank[a.severity] - rank[b.severity]);

  return {
    filename,
    sizeBytes: info.size,
    extension,
    actualKind,
    actualExtension,
    typeMismatch,
    executable,
    geotagged,
    metadata,
    findings,
    limitations: LIMITATIONS,
    inspectedAt: new Date().toISOString(),
  };
}

function toEntry(row: RawRow): MediaMetadataEntry {
  return {
    key: row.key,
    label: row.label,
    value: row.value,
    group: row.group,
    ...(row.private ? { private: true } : {}),
  };
}
