/**
 * Hosts-file filter tests.
 *
 * The hosts file is a file the whole operating system depends on. A malformed
 * one can stop name resolution on a machine entirely, which is a far worse
 * outcome than not blocking ads at all. So these tests are mostly about
 * refusing bad input and never touching anything the user did not ask us to
 * touch.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtempSync, rmSync, writeFileSync, readFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const MARKER_BEGIN = "# >>> nalorel protection >>>";
const MARKER_END = "# <<< nalorel protection <<<";

/**
 * A hosts file as it typically looks on a real machine, with entries the user
 * or another tool added. None of it belongs to us.
 */
const EXISTING = [
  "# Copyright (c) Microsoft Corp.",
  "#",
  "127.0.0.1       localhost",
  "::1             localhost",
  "",
  "10.0.0.5        my-nas      # someone set this up",
  "",
].join("\n");

describe("hostname validation", () => {
  beforeEach(() => {
    process.env.SystemRoot = mkdtempSync(join(tmpdir(), "nalorel-hosts-"));
  });

  afterEach(() => {
    delete process.env.SystemRoot;
  });

  it("rejects a value that is not a hostname", async () => {
    const { install } = await import("../src/main/protection/hostsFilter.js");

    // A URL, a wildcard and an IP are all things a caller might realistically
    // pass, and all three can break resolution if written verbatim.
    for (const bad of [
      "https://ads.example.com/path",
      "*.ads.example.com",
      "0.0.0.0",
      "ads.example.com extra",
      "# comment",
    ]) {
      const result = install([bad]);
      expect(result.ok, `should refuse ${bad}`).toBe(false);
      expect(result.message).toMatch(/refusing|not plain hostnames/i);
    }

    // An empty list is refused for a different reason: there is nothing to
    // block, and writing an empty block would be pointless churn.
    const empty = install([]);
    expect(empty.ok).toBe(false);
    expect(empty.message).toMatch(/nothing to block/i);
  });

  it("accepts ordinary hostnames", async () => {
    const { install } = await import("../src/main/protection/hostsFilter.js");
    const dir = mkdtempSync(join(tmpdir(), "nalorel-hosts2-"));
    process.env.SystemRoot = dir;

    // Write a real file so the permission check has something to read.
    const etc = join(dir, "System32", "drivers", "etc");
    mkdirSync(etc, { recursive: true });
    writeFileSync(join(etc, "hosts"), EXISTING);

    const result = install(["doubleclick.net", "googletagmanager.com"]);
    expect(result.ok).toBe(true);
    rmSync(dir, { recursive: true, force: true });
  });

  it("refuses an empty list rather than writing an empty block", async () => {
    const { install } = await import("../src/main/protection/hostsFilter.js");
    const result = install([]);
    expect(result.ok).toBe(false);
    expect(result.message).toMatch(/nothing to block/i);
  });
});

describe("managed region handling", () => {
  it("leaves a file with no managed region untouched", async () => {
    const { stripManagedRegion } = await import("../src/main/protection/hostsFilter.js");
    expect(stripManagedRegion(EXISTING)).toBe(EXISTING);
  });

  it("removes only our own block", async () => {
    const { stripManagedRegion } = await import("../src/main/protection/hostsFilter.js");

    const withBlock = `${EXISTING}\n${MARKER_BEGIN}\n0.0.0.0 doubleclick.net\n${MARKER_END}\n`;
    const stripped = stripManagedRegion(withBlock);

    expect(stripped).not.toContain(MARKER_BEGIN);
    expect(stripped).not.toContain("doubleclick.net");
  });

  it("never removes entries it did not write", async () => {
    const { stripManagedRegion } = await import("../src/main/protection/hostsFilter.js");

    const withBlock = `${EXISTING}\n${MARKER_BEGIN}\n0.0.0.0 doubleclick.net\n${MARKER_END}\n`;
    const stripped = stripManagedRegion(withBlock);

    // The user's own entries must survive. Losing these is data loss.
    expect(stripped).toContain("127.0.0.1       localhost");
    expect(stripped).toContain("10.0.0.5        my-nas");
    expect(stripped).toContain("# Copyright (c) Microsoft Corp.");
  });

  it("handles a block that appears mid-file", async () => {
    const { stripManagedRegion } = await import("../src/main/protection/hostsFilter.js");

    const content = [
      "127.0.0.1 before",
      MARKER_BEGIN,
      "0.0.0.0 ads.example",
      MARKER_END,
      "127.0.0.1 after",
    ].join("\n");

    const stripped = stripManagedRegion(content);
    expect(stripped).toContain("127.0.0.1 before");
    expect(stripped).toContain("127.0.0.1 after");
    expect(stripped).not.toContain("ads.example");
  });

  it("is idempotent", async () => {
    const { stripManagedRegion } = await import("../src/main/protection/hostsFilter.js");
    const withBlock = `${EXISTING}\n${MARKER_BEGIN}\n0.0.0.0 a.example\n${MARKER_END}\n`;

    const once = stripManagedRegion(withBlock);
    expect(stripManagedRegion(once)).toBe(once);
  });
});

describe("status reporting", () => {
  beforeEach(() => {
    process.env.SystemRoot = mkdtempSync(join(tmpdir(), "nalorel-hosts3-"));
  });

  afterEach(() => {
    delete process.env.SystemRoot;
  });

  it("reports the hosts file path for this platform", async () => {
    const { status } = await import("../src/main/protection/hostsFilter.js");
    const result = status(["a.example"], 3);

    expect(result.hostsPath).toMatch(/hosts$/i);
    expect(result.hostnameCount).toBe(1);
    expect(result.unrepresentableRules).toBe(3);
  });

  it("reports not-installed rather than throwing when there is no file", async () => {
    const { status } = await import("../src/main/protection/hostsFilter.js");
    const result = status([]);

    expect(result.installed).toBe(false);
    expect(result.hostnameCount).toBe(0);
  });
});

describe("uninstall", () => {
  it("succeeds when nothing is installed", async () => {
    const dir = mkdtempSync(join(tmpdir(), "nalorel-hosts4-"));
    process.env.SystemRoot = dir;
    const etc = join(dir, "System32", "drivers", "etc");
    mkdirSync(etc, { recursive: true });
    writeFileSync(join(etc, "hosts"), EXISTING);

    const { uninstall } = await import("../src/main/protection/hostsFilter.js");
    const result = uninstall();

    // The desired end state is already true, so this is a success. Telling the
    // user it failed would be confusing and would not change anything.
    expect(result.ok).toBe(true);
    expect(result.status.installed).toBe(false);

    // And critically, the file is untouched.
    expect(readFileSync(join(etc, "hosts"), "utf8")).toBe(EXISTING);
    rmSync(dir, { recursive: true, force: true });
    delete process.env.SystemRoot;
  });
});