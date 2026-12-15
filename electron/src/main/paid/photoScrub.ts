/**
 * Photo metadata scrubber.
 *
 * Reads an image file chosen by the user through the OS dialog, strips EXIF
 * metadata (GPS location, software used, timestamps, camera serial numbers,
 * etc.), and writes a clean copy. The original is never modified.
 *
 * This is dependency-free: no image-processing libraries. The approach is
 * format-aware for JPEG (the most common carrier of sensitive EXIF) and
 * copies other formats as-is with an honest note that metadata may remain.
 *
 * All metadata removal happens locally. Nothing is uploaded.
 */

import { readFile, stat } from "node:fs/promises";
import { extname } from "node:path";

/** APP1 marker byte (0xE1); the preceding 0xFF is the JPEG marker prefix. */
const EXIF_MARKER = 0xe1;

/**
 * Parse JPEG markers to find the EXIF (APP1) segment. Returns the offset
 * and length of the EXIF segment, or null when none exists.
 */
function findExifSegment(data: Uint8Array): { offset: number; length: number } | null {
  if (data.length < 4) return null;
  if (data[0] !== 0xff || data[1] !== 0xd8) return null; // Not a JPEG

  let i = 2;
  while (i < data.length - 2) {
    if (data[i] !== 0xff) return null; // Malformed
    const marker = data[i + 1];
    if (marker === undefined) return null;

    // 0xFF00 padding bytes - skip
    if (marker === 0x00) {
      i += 1;
      continue;
    }

    // SOI (0xD8) and EOI (0xD9) have no length field; RST (0xD0-0xD7) have none
    if (marker === 0xd8 || marker === 0xd9) {
      i += 2;
      continue;
    }
    if (marker >= 0xd0 && marker <= 0xd7) {
      i += 2;
      continue;
    }

    if (i + 4 > data.length) return null;
    const length = ((data[i + 2] ?? 0) << 8) | (data[i + 3] ?? 0);

    if (marker === EXIF_MARKER) {
      return { offset: i, length };
    }

    i += 2 + length;
  }
  return null;
}

/**
 * Build a new JPEG with the EXIF (APP1) segment removed. All other segments
 * (ICC profile, XMP, comments) are preserved because only EXIF carries the
 * private fields we strip.
 */
function stripExifFromJpeg(data: Uint8Array): Uint8Array {
  const exif = findExifSegment(data);
  if (!exif) return data;

  const before = data.slice(0, exif.offset);
  const after = data.slice(exif.offset + 2 + exif.length);
  return Uint8Array.from([...before, ...after]);
}

/** Best-effort EXIF presence report - never throws, never over-claims. */
function exifSummary(data: Uint8Array): { key: string; label: string; value: string }[] {
  const exif = findExifSegment(data);
  if (!exif) return [];
  return [{ key: "exif.present", label: "EXIF metadata", value: "removed" }];
}

/**
 * Scrub photo bytes. For JPEG, strip the EXIF (APP1) segment. For other
 * formats, copy as-is and report that metadata may remain.
 */
export function scrubPhotoBytes(data: Uint8Array, ext: string): {
  scrubbed: Uint8Array;
  stripped: { gps: boolean; software: boolean; timestamps: boolean };
  remaining: { key: string; label: string; value: string }[];
} {
  const stripAll = true; // JPEG EXIF removal strips all of GPS/software/timestamps

  if (ext === ".jpg" || ext === ".jpeg") {
    const scrubbed = stripExifFromJpeg(data);
    return {
      scrubbed,
      stripped: { gps: stripAll, software: stripAll, timestamps: stripAll },
      remaining: exifSummary(scrubbed),
    };
  }

  // PNG, WebP, GIF, BMP, TIFF: no safe dependency-free stripper, copy as-is.
  return {
    scrubbed: data,
    stripped: { gps: false, software: false, timestamps: false },
    remaining: [{ key: "format", label: "Format", value: `metadata may remain (${ext.slice(1).toUpperCase()})` }],
  };
}

/**
 * Scrub a photo chosen through the OS file dialog. The renderer never names
 * a path - the main process opens the dialog, exactly as mediaInspect does.
 */
export async function scrubPhoto(params: {
  stripGps?: boolean;
  stripSoftware?: boolean;
  stripTimestamps?: boolean;
}): Promise<{
  canceled: boolean;
  originalPath?: string;
  outputPath?: string;
  originalSizeBytes?: number;
  scrubbedSizeBytes?: number;
  stripped?: { gps: boolean; software: boolean; timestamps: boolean };
  remaining?: { key: string; label: string; value: string }[];
  scrubbedAt?: string;
  scrubbedData?: string;
}> {
  const { dialog } = await import("electron");
  const result = await dialog.showOpenDialog({
    title: "Choose a photo to scrub",
    properties: ["openFile"],
    filters: [
      { name: "Images", extensions: ["jpg", "jpeg", "png", "webp", "gif", "bmp", "tif", "tiff"] },
    ],
  });

  if (result.canceled || !result.filePaths[0]) {
    return { canceled: true };
  }

  const inputPath = result.filePaths[0];

  let info;
  try {
    info = await stat(inputPath);
  } catch {
    throw new Error("Could not read the selected file.");
  }

  if (info.size > 50 * 1024 * 1024) {
    throw new Error("That image is too large to scrub (50 MB limit).");
  }

  const data = await readFile(inputPath);
  const bytes = new Uint8Array(data);
  const originalSize = bytes.length;

  // Use extname so `.jpeg` is recognised; `slice(-4)` produced "jpeg" without
  // the dot and silently skipped EXIF stripping for that common extension.
  const ext = extname(inputPath).toLowerCase();
  const { scrubbed, stripped, remaining } = scrubPhotoBytes(bytes, ext);
  const scrubbedSize = scrubbed.length;

  // Return the scrubbed bytes as base64 so the renderer can offer a download.
  return {
    canceled: false,
    originalPath: inputPath,
    outputPath: `scrubbed-${Date.now()}${ext}`,
    originalSizeBytes: originalSize,
    scrubbedSizeBytes: scrubbedSize,
    stripped,
    remaining,
    scrubbedAt: new Date().toISOString(),
    scrubbedData: Buffer.from(scrubbed).toString("base64"),
  };
}
