/**
 * Vault review.
 *
 * The review runs on decrypted entries inside the main process; only titles
 * and scores come back. These tests prove the summary is useful and that no
 * password value is ever part of it.
 */

import { describe, expect, it } from "vitest";
import { auditVaultEntries } from "@nalorel/shared";

const STRONG = "correct horse battery staple 42!";
const STRONG_2 = "another unique long passphrase!";
const WEAK = "password123";

describe("auditVaultEntries", () => {
  it("reports weak entries by title and never includes the password", () => {
    const result = auditVaultEntries([
      { id: "1", title: "Bank", site: "bank.example", password: WEAK },
      { id: "2", title: "Email", site: "mail.example", password: STRONG },
    ]);

    expect(result.checked).toBe(2);
    expect(result.weak.map((entry) => entry.title)).toEqual(["Bank"]);
    expect(result.reused).toEqual([]);
    // The summary is what crosses IPC: it must not carry any secret.
    expect(JSON.stringify(result)).not.toContain(WEAK);
    expect(result.note).toBeTruthy();
  });

  it("flags every entry that shares a password, with the other titles", () => {
    const result = auditVaultEntries([
      { id: "1", title: "Bank", site: "", password: STRONG },
      { id: "2", title: "Shop", site: "", password: STRONG },
      { id: "3", title: "Email", site: "", password: STRONG_2 },
    ]);

    expect(result.reused.map((entry) => entry.title).sort()).toEqual(["Bank", "Shop"]);
    const bank = result.reused.find((entry) => entry.title === "Bank");
    expect(bank?.reusedWith).toEqual(["Shop"]);
  });

  it("says there is nothing to review for an empty vault", () => {
    const result = auditVaultEntries([]);
    expect(result).toMatchObject({ checked: 0, weak: [], reused: [] });
    expect(result.note).toMatch(/no saved passwords/i);
  });
});
