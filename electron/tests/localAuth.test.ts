/**
 * Offline unlock: setup, unlock, lockout, clear and fail-closed behaviour.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setAppDataRoot } from "../src/main/paths.js";
import { getSession } from "../src/main/security/auth.js";
import {
  localAuthStatus,
  setupLocalAuth,
  unlockLocal,
  clearLocalAuth,
} from "../src/main/security/localAuth.js";

let root: string;
let saved: string | undefined;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "dg-localauth-"));
  setAppDataRoot(root);
  saved = process.env.DG_TEST_SECURE_STORAGE;
  process.env.DG_TEST_SECURE_STORAGE = "1";
});

afterEach(() => {
  setAppDataRoot(null);
  rmSync(root, { recursive: true, force: true });
  if (saved === undefined) delete process.env.DG_TEST_SECURE_STORAGE;
  else process.env.DG_TEST_SECURE_STORAGE = saved;
});

describe("offline unlock", () => {
  it("sets up, unlocks and clears without any network", () => {
    expect(localAuthStatus().configured).toBe(false);
    expect(setupLocalAuth("short", "").ok).toBe(false);

    const setup = setupLocalAuth("correct horse battery staple", "my hint");
    expect(setup.ok).toBe(true);
    expect(getSession()).not.toBeNull();
    expect(localAuthStatus().configured).toBe(true);
    expect(localAuthStatus().hint).toBe("my hint");

    expect(unlockLocal("wrong passphrase").ok).toBe(false);
    expect(unlockLocal("correct horse battery staple").ok).toBe(true);
    expect(clearLocalAuth().ok).toBe(true);
    expect(localAuthStatus().configured).toBe(false);
    expect(getSession()).toBeNull();
  });

  it("counts failed attempts and locks after five", () => {
    setupLocalAuth("a long passphrase here", "");
    for (let i = 0; i < 4; i++) expect(unlockLocal("bad pass").ok).toBe(false);
    expect(localAuthStatus().attemptsRemaining).toBe(1);
    expect(unlockLocal("bad pass").ok).toBe(false);
    expect(localAuthStatus().lockedUntil).toBeGreaterThan(Date.now());
    expect(unlockLocal("a long passphrase here").ok).toBe(false);
  });

  it("fails closed when OS encryption is unavailable", () => {
    delete process.env.DG_TEST_SECURE_STORAGE;
    expect(localAuthStatus().available).toBe(false);
    expect(setupLocalAuth("a long passphrase here", "").ok).toBe(false);
    expect(getSession()).toBeNull();
  });
});
