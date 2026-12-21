/**
 * Local password manager: encrypted storage, list secrecy and CRUD.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setAppDataRoot } from "../src/main/paths.js";
import {
  listPasswords, getPassword, addPassword, updatePassword, deletePassword, clearPasswords,
} from "../src/main/security/passwordManager.js";

let root: string;
let saved: string | undefined;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "dg-pwm-"));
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

describe("local password manager", () => {
  it("stores, lists without secrets, retrieves, updates and deletes", () => {
    const added = addPassword({
      title: "Email", site: "mail.example", username: "person",
      password: "a very long secret", notes: "recovery codes in drawer",
    });
    expect(added.ok).toBe(true);
    expect(listPasswords().entries).toHaveLength(1);
    expect(listPasswords().entries[0]).not.toHaveProperty("password");
    expect(listPasswords().entries[0]).not.toHaveProperty("notes");

    const id = added.id!;
    expect(getPassword(id).entry?.password).toBe("a very long secret");
    expect(updatePassword(id, {
      title: "Email 2", site: "", username: "", password: "new secret", notes: "",
    }).ok).toBe(true);
    expect(getPassword(id).entry?.title).toBe("Email 2");
    expect(getPassword(id).entry?.password).toBe("new secret");

    expect(deletePassword(id).ok).toBe(true);
    expect(listPasswords().entries).toHaveLength(0);
  });

  it("refuses empty required fields", () => {
    expect(addPassword({ title: "", site: "", username: "", password: "x", notes: "" }).ok).toBe(false);
    expect(addPassword({ title: "x", site: "", username: "", password: "", notes: "" }).ok).toBe(false);
  });

  it("fails closed when secure storage is unavailable", () => {
    delete process.env.DG_TEST_SECURE_STORAGE;
    expect(listPasswords().available).toBe(false);
    expect(addPassword({ title: "x", site: "", username: "", password: "secret", notes: "" }).ok).toBe(false);
    expect(getPassword("anything").ok).toBe(false);
  });

  it("never overwrites a store it could not read", () => {
    // A keychain reset or a damaged file makes decryption fail. Reading that as
    // "empty" and then writing would destroy every saved password on the next add.
    const file = join(root, "password-manager.bin");
    writeFileSync(file, "not a readable store");

    const added = addPassword({ title: "New", site: "", username: "", password: "secret", notes: "" });

    expect(added.ok).toBe(false);
    expect(added.message).toMatch(/could not be read/i);
    expect(readFileSync(file, "utf8")).toBe("not a readable store");
  });

  it("clears every entry", () => {
    addPassword({ title: "A", site: "", username: "", password: "one", notes: "" });
    addPassword({ title: "B", site: "", username: "", password: "two", notes: "" });
    expect(clearPasswords().ok).toBe(true);
    expect(listPasswords().entries).toHaveLength(0);
  });
});
