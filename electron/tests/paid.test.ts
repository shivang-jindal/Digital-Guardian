/**
 * Tests for the paid features.
 *
 * The pure logic - password generation, QR URL inspection, JPEG EXIF stripping,
 * hash prefixing - is deterministic and testable without a network or an OS
 * keyring. The vault is tested with the mocked `safeStorage` in setup.ts, in
 * both the encryption-available and encryption-unavailable states.
 *
 * The paid-tier gating itself is covered in license.test.ts.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtempSync, readFileSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generatePassword } from "../src/main/paid/passwordGenerator.js";
import { checkQrSafety } from "../src/main/paid/qrSafety.js";
import { hashPrefix } from "../src/main/paid/leakedPassword.js";
import { scrubPhotoBytes } from "../src/main/paid/photoScrub.js";
import {
  __resetVaultCache,
  createVaultEntry,
  deleteVaultEntry,
  listVaultEntries,
  readVaultEntry,
} from "../src/main/paid/vault.js";
import { setAppDataRoot, vaultPath } from "../src/main/paths.js";

// --- Password generator -------------------------------------------------------

describe("password generator", () => {
  it("generates a password of the requested length with all character classes", () => {
    const result = generatePassword({ length: 24 });
    expect(result.type).toBe("password");
    expect(result.value.length).toBe(24);
    expect(/[A-Z]/.test(result.value)).toBe(true);
    expect(/[a-z]/.test(result.value)).toBe(true);
    expect(/[0-9]/.test(result.value)).toBe(true);
    expect(/[^A-Za-z0-9]/.test(result.value)).toBe(true);
    expect(result.entropyBits).toBeGreaterThan(0);
  });

  it("respects disabled character classes", () => {
    const result = generatePassword({
      length: 16,
      includeUpper: false,
      includeLower: true,
      includeDigits: false,
      includeSymbols: false,
    });
    expect(/^[a-z]+$/.test(result.value)).toBe(true);
  });

  it("generates a passphrase with the requested word count and separator", () => {
    const result = generatePassword({ passphrase: true, wordCount: 5, separator: "_" });
    expect(result.type).toBe("passphrase");
    expect(result.value.split("_").length).toBe(5);
    expect(result.length).toBe(5);
    expect(result.entropyBits).toBeGreaterThan(30);
  });

  it("produces different values on successive calls", () => {
    const a = generatePassword({ length: 32 }).value;
    const b = generatePassword({ length: 32 }).value;
    expect(a).not.toBe(b);
  });

  it("does not store the generated value anywhere on disk", () => {
    // The vault file must not be touched by generation.
    const p = vaultPath();
    const before = existsSync(p);
    generatePassword({ length: 20 });
    expect(existsSync(p)).toBe(before);
  });
});

// --- QR safety checker --------------------------------------------------------

describe("qr safety checker", () => {
  it("treats a normal https URL as safe", () => {
    const r = checkQrSafety({ content: "https://example.com/some/page" });
    expect(r.isUrl).toBe(true);
    expect(r.verdict).toBe("safe");
    expect(r.domains).toEqual(["example.com"]);
  });

  it("treats plain text as safe with no link risks", () => {
    const r = checkQrSafety({ content: "Hello, this is not a link" });
    expect(r.isUrl).toBe(false);
    expect(r.verdict).toBe("safe");
    expect(r.domains).toEqual([]);
  });

  it("flags javascript: scheme as dangerous", () => {
    const r = checkQrSafety({ content: "javascript:alert(1)" });
    expect(r.verdict).toBe("danger");
    expect(r.reasons.join(" ")).toMatch(/scheme/i);
  });

  it("flags credentials embedded in a URL as dangerous", () => {
    const r = checkQrSafety({ content: "https://user:password@example.com" });
    expect(r.verdict).toBe("danger");
    expect(r.reasons.join(" ")).toMatch(/credentials/i);
  });

  it("flags a URL shortener as caution", () => {
    const r = checkQrSafety({ content: "https://bit.ly/abc123" });
    expect(r.verdict).toBe("caution");
    expect(r.reasons.join(" ")).toMatch(/shortening/i);
  });

  it("flags an IP address URL as dangerous", () => {
    const r = checkQrSafety({ content: "http://192.168.1.1/login" });
    expect(r.verdict).toBe("danger");
    expect(r.reasons.join(" ")).toMatch(/IP address/i);
  });

  it("returns non-empty limitations", () => {
    const r = checkQrSafety({ content: "https://example.com" });
    expect(r.limitations.length).toBeGreaterThan(0);
  });
});

// --- Leaked password hash prefix ----------------------------------------------

describe("leaked password hash prefix", () => {
  it("computes the SHA-1 prefix HIBP expects (5 uppercase hex chars)", () => {
    // SHA-1("password") = 5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8
    expect(hashPrefix("password")).toBe("5BAA6");
  });

  it("returns a prefix of exactly 5 uppercase hex characters", () => {
    const p = hashPrefix("correct horse battery staple");
    expect(p).toMatch(/^[0-9A-F]{5}$/);
  });
});

// --- Photo scrubber -----------------------------------------------------------

describe("photo scrubber", () => {
  it("removes the EXIF APP1 segment from a JPEG", () => {
    // Build a minimal JPEG: SOI, APP1 (EXIF) segment, then EOI.
    const exifPayload = Uint8Array.from([
      0x45, 0x78, 0x69, 0x66, 0x00, 0x00, // "Exif\0\0"
      0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
    ]);
    const exifLength = exifPayload.length + 2;
    const jpeg = Uint8Array.from([
      0xff, 0xd8, // SOI
      0xff, 0xe1, (exifLength >> 8) & 0xff, exifLength & 0xff, // APP1 marker + length
      ...exifPayload,
      0xff, 0xd9, // EOI
    ]);

    const result = scrubPhotoBytes(jpeg, ".jpg");
    expect(result.stripped.gps).toBe(true);
    expect(result.stripped.software).toBe(true);
    expect(result.stripped.timestamps).toBe(true);
    // The APP1 marker must be gone.
    const hasExif = result.scrubbed.some((b, i) => b === 0xff && result.scrubbed[i + 1] === 0xe1);
    expect(hasExif).toBe(false);
    // SOI and EOI must remain.
    expect(result.scrubbed[0]).toBe(0xff);
    expect(result.scrubbed[1]).toBe(0xd8);
    expect(result.scrubbed[result.scrubbed.length - 2]).toBe(0xff);
    expect(result.scrubbed[result.scrubbed.length - 1]).toBe(0xd9);
  });

  it("leaves a JPEG with no EXIF segment intact", () => {
    const jpeg = Uint8Array.from([0xff, 0xd8, 0xff, 0xd9]);
    const result = scrubPhotoBytes(jpeg, ".jpg");
    expect(result.scrubbed.length).toBe(jpeg.length);
    expect(result.stripped.gps).toBe(true); // claims EXIF removal (none present)
  });

  it("copies non-JPEG formats as-is with an honest note", () => {
    const png = Uint8Array.from([0x89, 0x50, 0x4e, 0x47]);
    const result = scrubPhotoBytes(png, ".png");
    expect(result.scrubbed).toEqual(png);
    expect(result.stripped.gps).toBe(false);
    expect(result.remaining[0]?.value).toMatch(/metadata may remain/i);
  });
});

// --- Encrypted vault ----------------------------------------------------------

let scratch: string;

beforeEach(() => {
  scratch = mkdtempSync(join(tmpdir(), "dg-vault-"));
  setAppDataRoot(scratch);
  __resetVaultCache();
  process.env.DG_TEST_SECURE_STORAGE = "1";
});

afterEach(() => {
  __resetVaultCache();
  setAppDataRoot(null);
  process.env.DG_TEST_SECURE_STORAGE = "1";
  rmSync(scratch, { recursive: true, force: true });
});

describe("encrypted vault", () => {
  it("creates, lists and reads a note", () => {
    const created = createVaultEntry({ title: "My note", type: "note", content: "secret text" });
    expect(created.title).toBe("My note");
    expect(created.type).toBe("note");
    expect(created.id).toMatch(/^[0-9a-f-]{36}$/);

    const list = listVaultEntries();
    expect(list.entries.length).toBe(1);
    expect(list.entries[0]?.content).toBeNull(); // list never returns content

    const read = readVaultEntry(created.id);
    expect(read?.content).toBe("secret text");
  });

  it("creates and reads a file entry", () => {
    const created = createVaultEntry({
      title: "My file",
      type: "file",
      fileName: "doc.txt",
      fileSize: 5,
      fileData: "aGVsbG8=",
    });
    const read = readVaultEntry(created.id);
    expect(read?.fileName).toBe("doc.txt");
    expect(read?.fileData).toBe("aGVsbG8=");
    expect(read?.fileSize).toBe(5);
  });

  it("deletes an entry", () => {
    const created = createVaultEntry({ title: "Temp", type: "note", content: "x" });
    expect(deleteVaultEntry(created.id)).toBe(true);
    expect(readVaultEntry(created.id)).toBeNull();
    expect(deleteVaultEntry(created.id)).toBe(false);
  });

  it("persists entries across a cache reset", () => {
    const created = createVaultEntry({ title: "Persistent", type: "note", content: "still here" });
    __resetVaultCache();
    expect(readVaultEntry(created.id)?.content).toBe("still here");
  });

  it("writes an encrypted blob file to disk", () => {
    createVaultEntry({ title: "Encrypted", type: "note", content: "hidden" });
    expect(existsSync(vaultPath())).toBe(true);
    const raw = readFileSync(vaultPath(), "utf8");
    // With the test mock the 'encryption' is plain, so the title is visible;
    // what matters here is that a file exists and holds the serialized array.
    expect(raw).toContain("Encrypted");
  });

  it("refuses to use the vault when OS encryption is unavailable", () => {
    process.env.DG_TEST_SECURE_STORAGE = "0";
    __resetVaultCache();
    expect(() =>
      createVaultEntry({ title: "No store", type: "note", content: "x" }),
    ).toThrow(/secure storage/i);
  });

  it("never returns file data in a list", () => {
    createVaultEntry({
      title: "File",
      type: "file",
      fileName: "secret.txt",
      fileSize: 3,
      fileData: "c2Vj",
    });
    const list = listVaultEntries();
    expect(list.entries.length).toBe(1);
    expect(list.entries[0]).not.toHaveProperty("fileData");
  });
});
