/**
 * The user-data directory decision.
 *
 * This decides where the database, the credential store and the logs live, so
 * a mistake here is a data-loss bug: an application pointed at an empty
 * directory looks like a fresh install and the user's history is gone from its
 * point of view. The tests model the filesystem in memory so every branch -
 * fresh install, completed migration, failed copy, retry after a partial
 * attempt - can be exercised without a real E: drive.
 */

import { describe, expect, it } from "vitest";
import { chooseUserDataDir, type UserDataOptions } from "../src/main/userData.js";

const LEGACY = "C:/Users/me/AppData/Roaming/Nalorel";
const DRIVE = "E:/Digital Guardian Data";
const STAGING = `${DRIVE}.migrating`;

interface Scenario {
  dirs?: string[];
  /** Directory path -> entry names. A directory with entries is non-empty. */
  contents?: Record<string, string[]>;
  copyFails?: boolean;
}

function setup(scenario: Scenario = {}): {
  options: UserDataOptions;
  dirs: Set<string>;
  contents: Map<string, string[]>;
  calls: string[];
  errors: unknown[];
} {
  const dirs = new Set(scenario.dirs ?? []);
  const contents = new Map(Object.entries(scenario.contents ?? {}));
  const calls: string[] = [];
  const errors: unknown[] = [];

  const options: UserDataOptions = {
    platform: "win32",
    dataDriveAvailable: true,
    legacyPath: LEGACY,
    dataDrivePath: DRIVE,
    exists: (path) => dirs.has(path),
    isEmptyDirectory: (path) => (contents.get(path) ?? []).length === 0,
    mkdir: (path) => {
      dirs.add(path);
      calls.push(`mkdir ${path}`);
    },
    copy: (from, to) => {
      if (scenario.copyFails) throw new Error("disk full");
      dirs.add(to);
      contents.set(to, [...(contents.get(from) ?? [])]);
      calls.push(`copy ${from} -> ${to}`);
    },
    rename: (from, to) => {
      if (!dirs.has(from)) throw new Error(`rename: ${from} does not exist`);
      contents.set(to, contents.get(from) ?? []);
      contents.delete(from);
      dirs.delete(from);
      dirs.add(to);
      calls.push(`rename ${from} -> ${to}`);
    },
    remove: (path) => {
      dirs.delete(path);
      contents.delete(path);
    },
    onError: (error) => errors.push(error),
  };

  return { options, dirs, contents, calls, errors };
}

describe("chooseUserDataDir", () => {
  it("lets DG_USER_DATA_DIR win over everything", () => {
    const { options } = setup({ dirs: [LEGACY, DRIVE] });
    expect(chooseUserDataDir({ ...options, envOverride: "D:/custom" })).toBe("D:/custom");
  });

  it("uses the legacy location off Windows", () => {
    const { options } = setup();
    expect(chooseUserDataDir({ ...options, platform: "darwin" })).toBe(LEGACY);
    expect(chooseUserDataDir({ ...options, platform: "linux" })).toBe(LEGACY);
  });

  it("uses the legacy location when the data drive is not present", () => {
    const { options } = setup();
    expect(chooseUserDataDir({ ...options, dataDriveAvailable: false })).toBe(LEGACY);
  });

  it("creates and uses the data drive on a fresh install", () => {
    const { options, dirs } = setup();
    expect(chooseUserDataDir(options)).toBe(DRIVE);
    expect(dirs.has(DRIVE)).toBe(true);
  });

  it("migrates existing legacy data through staging and swaps it in", () => {
    const { options, contents } = setup({
      dirs: [LEGACY],
      contents: { [LEGACY]: ["database.sqlite", "logs"] },
    });

    expect(chooseUserDataDir(options)).toBe(DRIVE);
    expect(contents.get(DRIVE)).toEqual(["database.sqlite", "logs"]);
    expect(contents.has(STAGING)).toBe(false);
  });

  it("falls back to the legacy location when the copy fails - never to an empty target", () => {
    const { options, errors } = setup({
      dirs: [LEGACY],
      contents: { [LEGACY]: ["database.sqlite"] },
      copyFails: true,
    });

    // The bug this test locks down: the old code set the legacy path in the
    // catch block and then immediately overwrote it with the data drive,
    // pointing the application at an empty directory.
    expect(chooseUserDataDir(options)).toBe(LEGACY);
    expect(errors).toHaveLength(1);
  });

  it("retries the migration when the target exists but is empty", () => {
    // A previous attempt created the directory and then failed: the data is
    // still only in the legacy location, so an empty target must be filled.
    const { options, contents } = setup({
      dirs: [LEGACY, DRIVE],
      contents: { [LEGACY]: ["database.sqlite"], [DRIVE]: [] },
    });

    expect(chooseUserDataDir(options)).toBe(DRIVE);
    expect(contents.get(DRIVE)).toEqual(["database.sqlite"]);
  });

  it("never overwrites a target that already holds data", () => {
    const { options, calls } = setup({
      dirs: [LEGACY, DRIVE],
      contents: { [LEGACY]: ["old.sqlite"], [DRIVE]: ["new.sqlite"] },
    });

    expect(chooseUserDataDir(options)).toBe(DRIVE);
    expect(calls.some((call) => call.startsWith("copy"))).toBe(false);
  });
});
