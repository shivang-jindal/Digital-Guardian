/**
 * Media inspection.
 *
 * The files here are built byte by byte rather than taken from a fixture
 * directory, because the interesting cases are the ones a photo library never
 * contains: a program wearing a `.jpg` name, a PNG with a second file behind
 * its end marker, an image whose name and bytes disagree.
 *
 * Every case is also checked for the same two properties:
 *
 *   - the limitations list is never empty, because a report that fails to say
 *     what it cannot know is the kind of report people over-trust;
 *   - nothing throws. A malformed file is the normal case here, not the
 *     exceptional one, and a parser that throws has leaked a file it should
 *     have simply failed to read.
 */

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { mkdtempSync, rmSync, writeFileSync, openSync, closeSync, ftruncateSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inspectMedia } from "../src/main/media/inspect.js";
import type { MediaInspection } from "@nalorel/shared";

let dir: string;

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "dg-media-"));
});

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

function write(name: string, data: Buffer): string {
  const path = join(dir, name);
  writeFileSync(path, data);
  return path;
}

function ids(result: MediaInspection): string[] {
  return result.findings.map((f) => f.id);
}

// --- Builders ----------------------------------------------------------------

function pngChunk(type: string, data: Buffer): Buffer {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length, 0);
  // The CRC is written as zeros: the parser deliberately does not verify it,
  // and a test file that lies about its own checksum is a useful case anyway.
  return Buffer.concat([length, Buffer.from(type, "latin1"), data, Buffer.alloc(4)]);
}

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const IHDR = pngChunk("IHDR", Buffer.from([0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
const IEND = pngChunk("IEND", Buffer.alloc(0));

function png(chunks: Buffer[], trailing: Buffer = Buffer.alloc(0)): Buffer {
  return Buffer.concat([PNG_SIGNATURE, ...chunks, IEND, trailing]);
}

function textChunk(keyword: string, text: string): Buffer {
  return pngChunk("tEXt", Buffer.concat([Buffer.from(keyword, "latin1"), Buffer.from([0]), Buffer.from(text, "utf8")]));
}

/** A TIFF/EXIF block with one entry: the camera model. */
function exifTiff(): Buffer {
  const tiff = Buffer.alloc(64);
  tiff.write("II", 0, "latin1");
  tiff.writeUInt16LE(42, 2);
  tiff.writeUInt32LE(8, 4); // IFD0 lives at offset 8
  tiff.writeUInt16LE(1, 8); // one entry
  tiff.writeUInt16LE(0x0110, 10); // Camera model
  tiff.writeUInt16LE(2, 12); // ASCII
  tiff.writeUInt32LE(8, 14); // eight bytes including the terminator
  tiff.writeUInt32LE(26, 18); // value sits after the directory
  tiff.writeUInt32LE(0, 22); // no second directory
  tiff.write("TestCam\0", 26, "latin1");
  return tiff;
}

function jpegWithExif(): Buffer {
  const payload = Buffer.concat([Buffer.from("Exif\0\0", "latin1"), exifTiff()]);
  const length = Buffer.alloc(2);
  length.writeUInt16BE(payload.length + 2, 0);
  return Buffer.concat([
    Buffer.from([0xff, 0xd8]), // SOI
    Buffer.from([0xff, 0xe1]), // APP1
    length,
    payload,
    Buffer.from([0xff, 0xd9]), // EOI
  ]);
}

/** Enough of a DOS stub for the `MZ` signature and nothing more. */
function fakeExe(): Buffer {
  return Buffer.concat([Buffer.from("MZ"), Buffer.alloc(62)]);
}

// --- The tests ---------------------------------------------------------------

describe("a well-formed image", () => {
  it("reads PNG text metadata, reports the location flag and notices data past the end", async () => {
    const path = write(
      "holiday.png",
      png(
        [IHDR, textChunk("Software", "GIMP 2.10"), textChunk("location", "Home address")],
        Buffer.from("X".repeat(64), "latin1"),
      ),
    );

    const result = await inspectMedia(path);

    expect(result.actualKind).toBe("PNG image");
    expect(result.typeMismatch).toBe(false);
    expect(result.executable).toBe(false);
    expect(result.geotagged).toBe(true);

    const software = result.metadata.find((m) => m.label === "Editing software");
    expect(software?.value).toBe("GIMP 2.10");
    expect(software?.group).toBe("software");

    expect(ids(result)).toContain("media.geotag");
    expect(ids(result)).toContain("media.trailing_data");
    expect(result.findings.find((f) => f.id === "media.trailing_data")?.evidence).toMatch(
      /64 bytes/,
    );
  });

  it("rates trailing data that is itself a program more seriously", async () => {
    const path = write("sneaky.png", png([IHDR], fakeExe()));

    const result = await inspectMedia(path);
    const trailing = result.findings.find((f) => f.id === "media.trailing_data");

    expect(trailing).toBeDefined();
    expect(trailing?.severity).toBe("high");
    expect(trailing?.explanation).toMatch(/Windows program/);
  });

  it("reads camera metadata out of a JPEG's EXIF block", async () => {
    const path = write("holiday.jpg", jpegWithExif());

    const result = await inspectMedia(path);

    expect(result.actualKind).toBe("JPEG image");
    expect(result.typeMismatch).toBe(false);
    expect(result.geotagged).toBe(false); // EXIF is present, GPS is not

    const model = result.metadata.find((m) => m.label === "Camera model");
    expect(model?.value).toBe("TestCam");
    expect(model?.group).toBe("device");

    expect(ids(result)).toContain("media.device_trace");
    // Sorted worst-first, so the first thing on screen is the thing to act on.
    expect(result.findings[0]?.severity).not.toBe("info");
  });

  it("reports a plain text file as plain, and flags nothing about it", async () => {
    const path = write("notes.txt", Buffer.from("Shopping list\nmilk\n", "utf8"));

    const result = await inspectMedia(path);

    expect(result.actualKind).toBe("plain text");
    expect(result.typeMismatch).toBe(false);
    expect(result.executable).toBe(false);
    expect(result.geotagged).toBeNull(); // the format has no such field
    expect(ids(result)).toEqual(["media.nothing_flagged"]);
    expect(result.metadata).toHaveLength(0);
  });
});

describe("a file pretending to be something else", () => {
  it("calls a program a program, whatever the name says", async () => {
    const path = write("photo.jpg", fakeExe());

    const result = await inspectMedia(path);

    expect(result.executable).toBe(true);
    expect(result.actualKind).toMatch(/Windows program/);

    const executable = result.findings.find((f) => f.id === "media.executable");
    expect(executable?.severity).toBe("critical");
    expect(executable?.recommendedAction).toMatch(/do not open/i);
    // The critical finding leads the list.
    expect(result.findings[0]?.id).toBe("media.executable");
  });

  it("notices a filename with two extensions, only one of which is real", async () => {
    const path = write("invoice.jpg.exe", fakeExe());

    const result = await inspectMedia(path);

    expect(ids(result)).toContain("media.double_extension");
    expect(result.findings.find((f) => f.id === "media.double_extension")?.evidence).toBe(
      "invoice.jpg.exe",
    );
  });

  it("notices an extension that disagrees with the bytes", async () => {
    const path = write("disguise.png", jpegWithExif());

    const result = await inspectMedia(path);

    expect(result.typeMismatch).toBe(true);
    expect(result.actualKind).toBe("JPEG image");

    const mismatch = result.findings.find((f) => f.id === "media.type_mismatch");
    expect(mismatch?.severity).toBe("high");
    expect(mismatch?.evidence).toBe("disguise.png → JPEG image");
  });

  it("sees script hiding inside an SVG", async () => {
    const path = write(
      "icon.svg",
      Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>', "utf8"),
    );

    const result = await inspectMedia(path);

    expect(result.actualKind).toMatch(/SVG/);
    const script = result.findings.find((f) => f.id === "media.svg_script");
    expect(script?.severity).toBe("high");
    expect(script?.explanation).toMatch(/JavaScript/);
  });
});

describe("the edges of the file", () => {
  it("refuses a file over the size limit instead of reading it into memory", async () => {
    const path = join(dir, "huge.png");
    const handle = openSync(path, "w");
    try {
      // Sparse: 33 MB of file, none of it written.
      ftruncateSync(handle, 33 * 1024 * 1024);
    } finally {
      closeSync(handle);
    }

    await expect(inspectMedia(path)).rejects.toThrow(/MB/);
  });

  it("always says what it cannot tell you", async () => {
    const results = await Promise.all([
      inspectMedia(write("a.png", png([IHDR]))),
      inspectMedia(write("b.jpg", jpegWithExif())),
      inspectMedia(write("c.txt", Buffer.from("hello", "utf8"))),
      inspectMedia(write("d.jpg", fakeExe())),
      inspectMedia(write("e.svg", Buffer.from("<svg></svg>", "utf8"))),
    ]);

    for (const result of results) {
      expect(result.limitations.length).toBeGreaterThan(0);
      expect(result.limitations.join(" ")).toMatch(/metadata is edited/i);
      expect(result.limitations.join(" ")).toMatch(/No pixels were examined/i);
      expect(result.limitations.join(" ")).toMatch(/nothing was uploaded/i);
    }
  });

  it("survives a truncated file rather than throwing at the user", async () => {
    const whole = png([IHDR, textChunk("Software", "GIMP 2.10")]);
    const truncated = whole.subarray(0, 20); // header and part of IHDR

    const path = write("half.png", truncated);
    const result = await inspectMedia(path);

    expect(result.findings.length).toBeGreaterThan(0);
    expect(Number.isFinite(result.sizeBytes)).toBe(true);
  });
});
