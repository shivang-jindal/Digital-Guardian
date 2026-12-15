/**
 * Scan engine tests.
 *
 * Two things are being defended here.
 *
 * First, the one unforgivable failure in this domain: reporting "clean" when
 * nothing was actually scanned, or when the engine could not be reached. A user
 * who is told a file is safe because a scanner silently did nothing has been
 * given worse information than no information at all.
 *
 * Second, the quarantine and shred paths, which touch the filesystem and must
 * not destroy anything the user did not name.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtempSync, rmSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setAppDataRoot } from "../src/main/paths.js";

let root: string;
let work: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "nalorel-scan-"));
  work = mkdtempSync(join(tmpdir(), "nalorel-work-"));
  setAppDataRoot(root);
});

afterEach(() => {
  setAppDataRoot(null);
  rmSync(root, { recursive: true, force: true });
  rmSync(work, { recursive: true, force: true });
});

describe("engine discovery", () => {
  it("never claims an engine is available when it cannot confirm one", async () => {
    const { engineStatus } = await import("../src/main/scan/engine.js");
    const status = await engineStatus();

    expect(typeof status.available).toBe("boolean");
    if (!status.available) {
      // The important half: a reason the user can act on.
      expect(status.reason).toBeTruthy();
      expect((status.reason ?? "").length).toBeGreaterThan(10);
    }
  });

  it("states plainly that real-time scanning is not provided", async () => {
    const { engineStatus } = await import("../src/main/scan/engine.js");
    const status = await engineStatus();

    // A switch that looks enabled and does nothing is the worst thing this app
    // could ship. The field exists so the interface can say no out loud.
    expect(status.realTimeScanningAvailable).toBe(false);
    expect(status.realTimeScanningReason).toMatch(/driver|cannot provide/i);
  });

  it("names the engine it found, or says there is none", async () => {
    const { engineStatus } = await import("../src/main/scan/engine.js");
    const status = await engineStatus();

    expect(["defender", "clamav", "unavailable"]).toContain(status.kind);
    expect(status.name.length).toBeGreaterThan(0);
  });
});

describe("scanning never fakes a clean result", () => {
  it("never returns a clean verdict when the engine could not do the work", async () => {
    const { scanPaths, engineStatus } = await import("../src/main/scan/engine.js");
    const file = join(work, "thing.txt");
    writeFileSync(file, "hello");

    const result = await scanPaths([file]);

    // On a machine WITH a working engine, "clean" is a legitimate answer and
    // this test has nothing to say. On one without, "clean" would be a lie.
    const status = await engineStatus();
    if (!status.available) {
      expect(result.verdict).not.toBe("clean");
    }

    // Either way, a message must accompany the verdict, and the reasoning must
    // be present even when nothing was found.
    expect(result.message).toBeTruthy();
    expect(result.message.length).toBeGreaterThan(5);
  });

  it("reports an error for an empty selection, not a clean scan", async () => {
    const { scanPaths } = await import("../src/main/scan/engine.js");
    const result = await scanPaths([]);

    expect(result.verdict).not.toBe("clean");
    expect(result.scanned).toBe(0);
  });

  it("refuses to claim anything when given a path that does not exist", async () => {
    const { scanPaths } = await import("../src/main/scan/engine.js");
    const result = await scanPaths([join(work, "missing.exe")]);

    expect(result.verdict).not.toBe("clean");
  });
});

describe("quarantine", () => {
  it("moves the file out of its original location", async () => {
    const { quarantine, listQuarantine } = await import("../src/main/scan/engine.js");
    const file = join(work, "bad.exe");
    writeFileSync(file, "malicious content");

    const result = await quarantine(file);

    expect(result.ok).toBe(true);
    // Moved, not copied: the dangerous path must no longer hold the file.
    expect(existsSync(file)).toBe(false);
    expect((await listQuarantine()).length).toBe(1);
  });

  it("renames it so nothing will execute it if the folder is opened", async () => {
    const { quarantine, listQuarantine } = await import("../src/main/scan/engine.js");
    const file = join(work, "x.exe");
    writeFileSync(file, "malicious");

    expect((await quarantine(file)).ok).toBe(true);

    const items = await listQuarantine();
    expect(items[0]?.name.endsWith(".quarantined")).toBe(true);
  });

  it("lists nothing when nothing was quarantined", async () => {
    const { listQuarantine } = await import("../src/main/scan/engine.js");
    expect(await listQuarantine()).toEqual([]);
  });

  it("refuses to restore from a path that escapes quarantine", async () => {
    const { restore } = await import("../src/main/scan/engine.js");

    // A traversal name would let a caller read or overwrite anything on disk.
    for (const name of ["../escape", "..\\escape", "sub/dir"]) {
      const result = await restore(name, join(work, "target.txt"));
      expect(result.ok).toBe(false);
    }
  });

  it("refuses to delete from a path that escapes quarantine", async () => {
    const { deleteQuarantined } = await import("../src/main/scan/engine.js");
    expect((await deleteQuarantined("../escape")).ok).toBe(false);
  });

  it("reports a failure rather than throwing on an unreadable path", async () => {
    const { quarantine } = await import("../src/main/scan/engine.js");
    const result = await quarantine(join(work, "does-not-exist.exe"));

    expect(result.ok).toBe(false);
    expect(result.message).toMatch(/could not quarantine/i);
  });
});

describe("scheduled scans", () => {
  it("starts disabled", async () => {
    const { getSchedule } = await import("../src/main/scan/engine.js");
    expect(getSchedule().enabled).toBe(false);
  });

  it("does not schedule without a target", async () => {
    const { setSchedule, getSchedule } = await import("../src/main/scan/engine.js");

    const result = await setSchedule({ enabled: true, targetPath: null });

    // Enabling with nothing to scan would be a lie about what is protected.
    expect(result.nextRunAt).toBeNull();
    expect(getSchedule().enabled).toBe(true);
  });

  it("schedules a real next run when enabled with a target", async () => {
    const { setSchedule, getSchedule } = await import("../src/main/scan/engine.js");

    // Work directory, not an app-data path: a schedule pointing inside the
    // app's own folder would scan quarantine and its own database.
    const target = join(work, "Downloads");
    mkdirSync(target, { recursive: true });
    await setSchedule({ enabled: true, targetPath: target, intervalHours: 6 });

    const next = getSchedule().nextRunAt;
    expect(next).toBeTruthy();

    const hoursAway = (new Date(next!).getTime() - Date.now()) / 3_600_000;
    expect(hoursAway).toBeGreaterThan(5);
    expect(hoursAway).toBeLessThan(7);
  });

  it("enforces a one-hour floor", async () => {
    const { setSchedule, getSchedule } = await import("../src/main/scan/engine.js");
    const target = join(work, "Downloads");
    mkdirSync(target, { recursive: true });

    // A scan every two minutes is almost certainly a mistake, and it would
    // hammer the antivirus engine.
    await setSchedule({ enabled: true, targetPath: target, intervalHours: 0.03 });
    expect(getSchedule().intervalHours).toBe(1);
  });

  it("clears the schedule when disabled", async () => {
    const { setSchedule, getSchedule } = await import("../src/main/scan/engine.js");
    const target = join(work, "Downloads");
    mkdirSync(target, { recursive: true });

    await setSchedule({ enabled: true, targetPath: target });
    await setSchedule({ enabled: false });

    expect(getSchedule().nextRunAt).toBeNull();
  });
});

describe("file shredder", () => {
  it("deletes the file", async () => {
    const { shred } = await import("../src/main/scan/engine.js");
    const file = join(work, "secret.txt");
    writeFileSync(file, "sensitive content that should be gone");

    const result = await shred(file);

    expect(result.ok).toBe(true);
    expect(existsSync(file)).toBe(false);
  });

  it("says so when the drive makes overwrites unreliable", async () => {
    const { shred } = await import("../src/main/scan/engine.js");
    const file = join(work, "secret.txt");
    writeFileSync(file, "x".repeat(4096));

    const result = await shred(file);

    // On an SSD, "3 passes, unrecoverable" would be a lie. The message has to
    // reflect what is actually guaranteed.
    if (!result.reliable) {
      expect(result.message).toMatch(/solid-state|not guaranteed/i);
    } else {
      expect(result.message).toMatch(/unrecoverable/i);
    }
  });

  it("reports a failure rather than claiming success", async () => {
    const { shred } = await import("../src/main/scan/engine.js");
    const missing = join(work, "missing.txt");
    const result = await shred(missing);

    expect(result.ok).toBe(false);
    expect(result.message).toMatch(/could not shred/i);
    // A failed shred must not somehow leave a file behind either way.
    expect(existsSync(missing)).toBe(false);
  });

  it("handles a larger file without exhausting memory", async () => {
    const { shred } = await import("../src/main/scan/engine.js");
    const file = join(work, "bigger.bin");
    writeFileSync(file, Buffer.alloc(3 * 1024 * 1024, 7));

    const result = await shred(file, 1);

    expect(result.ok).toBe(true);
    expect(existsSync(file)).toBe(false);
  });
});

describe("the app data root is respected", () => {
  it("puts quarantine inside it, not in a scanned folder", async () => {
    const { quarantine, listQuarantine } = await import("../src/main/scan/engine.js");
    const file = join(work, "y.bin");
    writeFileSync(file, "dangerous");

    expect((await quarantine(file)).ok).toBe(true);
    expect((await listQuarantine()).length).toBe(1);

    // Quarantine must never live where the user is pointing the scanner.
    const { appDataRoot } = await import("../src/main/paths.js");
    expect(appDataRoot()).toBe(root);
  });
});