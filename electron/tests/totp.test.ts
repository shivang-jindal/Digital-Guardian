/**
 * The authenticator (RFC 6238).
 *
 * Two halves are tested, because they fail differently:
 *
 *   - the CRYPTOGRAPHY, against the test vectors published in RFC 6238
 *     Appendix B. A code that is off by one digit or by thirty seconds is
 *     worse than no code, and the user's only symptom is a login that never
 *     works;
 *   - the PROMISE, that a saved secret is never handed back. That is a
 *     structural property, so it is asserted structurally: the list type has no
 *     secret field, the returned JSON does not contain the secret, and there is
 *     no code path here that could produce one.
 *
 * The store is also exercised in both OS states - with encryption available and
 * without - because the important behaviour is the one that runs on a machine
 * with no keyring: refuse, rather than write the key in plaintext.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  __resetAuthenticatorCache,
  addAccount,
  codeFor,
  decodeBase32,
  generateCode,
  listAccounts,
  parseOtpauthUri,
  removeAccount,
  renameAccount,
  storeStatus,
} from "../src/main/security/totp.js";
import { setAppDataRoot } from "../src/main/paths.js";

/** RFC 6238's shared secret: ASCII "12345678901234567890". */
const RFC_SECRET = Buffer.from("12345678901234567890", "ascii");
const RFC_SECRET_BASE32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

let scratch: string;

beforeEach(() => {
  scratch = mkdtempSync(join(tmpdir(), "dg-totp-"));
  setAppDataRoot(scratch);
  __resetAuthenticatorCache();
  // Mirrors a desktop with a working credential store; the tests that want the
  // other state turn it off themselves.
  process.env.DG_TEST_SECURE_STORAGE = "1";
});

afterEach(() => {
  __resetAuthenticatorCache();
  setAppDataRoot(null);
  process.env.DG_TEST_SECURE_STORAGE = "1";
  rmSync(scratch, { recursive: true, force: true });
});

describe("base32", () => {
  it("decodes the RFC's own example", () => {
    expect(decodeBase32("MZXW6YTBOI").toString("ascii")).toBe("foobar");
    expect(decodeBase32(RFC_SECRET_BASE32).equals(RFC_SECRET)).toBe(true);
  });

  it("accepts the shapes secrets arrive in: lowercase, spaces, dashes, padding", () => {
    const expected = decodeBase32("MZXW6YTBOI");

    expect(decodeBase32("mzxw6ytboi").equals(expected)).toBe(true);
    expect(decodeBase32("MZXW 6YTB OI").equals(expected)).toBe(true);
    expect(decodeBase32("MZXW-6YTB-OI").equals(expected)).toBe(true);
    expect(decodeBase32("MZXW6YTBOI======").equals(expected)).toBe(true);
  });

  it("refuses a secret with characters that are not base32", () => {
    // Silently dropping the bad character would produce a DIFFERENT key, which
    // would then generate a code that never matches anything.
    expect(() => decodeBase32("MZXW1YTB")).toThrow(/base32/i);
    expect(() => decodeBase32("")).toThrow(/empty/i);
    expect(() => decodeBase32("!!!!")).toThrow(/base32/i);
  });
});

describe("code generation", () => {
  // RFC 6238 Appendix B, 8 digits, SHA-1 - the reference values every
  // implementation checks itself against.
  it.each([
    [59, "94287082"],
    [1_111_111_109, "07081804"],
    [1_234_567_890, "89005924"],
    [2_000_000_000, "69279037"],
  ])("matches the RFC vector at t=%i", (seconds, expected) => {
    const { code } = generateCode(RFC_SECRET, { digits: 8, periodSeconds: 30 }, seconds * 1000);
    expect(code).toBe(expected);
  });

  it("produces the six-digit form of the same value by default", () => {
    // 10^8 truncation and 10^6 truncation of the same binary cut differ only
    // in the leading digits, so the last six of the RFC's value are its.
    const { code } = generateCode(RFC_SECRET, { digits: 6, periodSeconds: 30 }, 59_000);
    expect(code).toBe("287082");
    expect(code).toHaveLength(6);
  });

  it("counts down to the end of the window and never reports zero", () => {
    const start = generateCode(RFC_SECRET, { digits: 6, periodSeconds: 30 }, 59_000);
    expect(start.secondsRemaining).toBe(1);

    const fresh = generateCode(RFC_SECRET, { digits: 6, periodSeconds: 30 }, 60_000);
    expect(fresh.secondsRemaining).toBe(30);
    expect(fresh.code).not.toBe(start.code);

    const allSeconds = generateCode(RFC_SECRET, { digits: 6, periodSeconds: 30 }, 89_999);
    expect(allSeconds.secondsRemaining).toBe(1);
  });
});

describe("otpauth:// URIs", () => {
  it("reads the whole enrollment line a QR code contains", () => {
    const parsed = parseOtpauthUri(
      "otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQ&issuer=Example&digits=8&period=60",
    );

    expect(parsed).not.toBeNull();
    expect(parsed?.label).toBe("alice@example.com");
    expect(parsed?.issuer).toBe("Example");
    expect(parsed?.secret).toBe("GEZDGNBVGY3TQOJQ");
    // The service enrolled 8 digits and a 60-second period. Second-guessing
    // either produces a code that disagrees with every other authenticator.
    expect(parsed?.digits).toBe(8);
    expect(parsed?.periodSeconds).toBe(60);
  });

  it("falls back to the path when the issuer is only in the path", () => {
    const parsed = parseOtpauthUri("otpauth://totp/Acme:bob?secret=JBSWY3DPEHPK3PXP");
    expect(parsed?.issuer).toBe("Acme");
    expect(parsed?.label).toBe("bob");
    expect(parsed?.digits).toBeNull();
    expect(parsed?.periodSeconds).toBeNull();
  });

  it("refuses anything that is not a TOTP enrollment", () => {
    expect(parseOtpauthUri("not a uri")).toBeNull();
    expect(parseOtpauthUri("https://example.com?secret=X")).toBeNull();
    // HOTP is counter-based: this application has no way to keep a counter in
    // step with the service, so accepting it would hand the user codes that
    // silently stop working.
    expect(parseOtpauthUri("otpauth://hotp/Example:bob?secret=JBSWY3DPEHPK3PXP")).toBeNull();
    expect(parseOtpauthUri("otpauth://totp/Example:bob")).toBeNull();
  });
});

describe("the stored account", () => {
  it("saves, lists and codes an account", () => {
    const saved = addAccount({ label: "Work email", secret: "JBSWY3DPEHPK3PXP" });

    expect(saved.code).toMatch(/^\d{3} \d{3}$/);
    expect(saved.digits).toBe(6);
    expect(saved.periodSeconds).toBe(30);
    expect(saved.secondsRemaining).toBeGreaterThanOrEqual(1);
    expect(saved.secondsRemaining).toBeLessThanOrEqual(30);

    const accounts = listAccounts();
    expect(accounts).toHaveLength(1);
    expect(accounts[0]?.label).toBe("Work email");

    const current = codeFor(saved.id);
    expect(current.code).toMatch(/^\d{3} \d{3}$/);
    expect(current.id).toBe(saved.id);
    // Same window, unless the two calls straddled a rollover - in which case
    // the countdown must have gone back up, which is the property that matters.
    const sameWindow = current.code === saved.code;
    const rolledOver = current.secondsRemaining > saved.secondsRemaining;
    expect(sameWindow || rolledOver).toBe(true);
  });

  it("never returns a stored secret - not in the list, not in the codes", () => {
    const saved = addAccount({ label: "Bank", secret: "JBSWY3DPEHPK3PXP" });

    const listed = listAccounts();
    // Structural, not incidental: the shape has no field that could hold it.
    for (const account of listed) {
      expect(Object.keys(account).sort()).toEqual(["createdAt", "id", "issuer", "label"]);
    }

    const serialised = JSON.stringify({ listed, code: codeFor(saved.id) });
    expect(serialised).not.toContain("JBSWY3DPEHPK3PXP");
    expect(serialised.toLowerCase()).not.toContain("secret");
  });

  it("takes the service's parameters when an otpauth URI is pasted", () => {
    const saved = addAccount({
      label: "Form label",
      secret: "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=8&period=60",
    });

    expect(saved.digits).toBe(8);
    expect(saved.periodSeconds).toBe(60);
    expect(saved.code).toMatch(/^\d{4} \d{4}$/);
    expect(listAccounts()[0]?.label).toBe("alice@example.com");
    expect(listAccounts()[0]?.issuer).toBe("Example");
  });

  it("refuses a secret too short to be real, and one that is not base32", () => {
    expect(() => addAccount({ label: "x", secret: "ABC" })).toThrow(/too short/i);
    expect(() => addAccount({ label: "x", secret: "JBSWY3DP1HPK3PXP" })).toThrow(/base32/i);
  });

  it("reports the count it is holding", () => {
    expect(storeStatus()).toMatchObject({ available: true, count: 0, reason: null });

    addAccount({ label: "One", secret: "JBSWY3DPEHPK3PXP" });
    expect(storeStatus().count).toBe(1);

    addAccount({ label: "Two", secret: "JBSWY3DPEHPK3PXP" });
    expect(storeStatus().count).toBe(2);
  });

  it("removes an account, and then cannot be asked for its code", () => {
    const saved = addAccount({ label: "Temporary", secret: "JBSWY3DPEHPK3PXP" });

    removeAccount(saved.id);

    expect(listAccounts()).toHaveLength(0);
    expect(storeStatus().count).toBe(0);
    expect(() => codeFor(saved.id)).toThrow(/no longer stored/i);
    expect(() => removeAccount(saved.id)).toThrow(/no longer stored/i);
  });

  it("renames an account without touching its secret or code parameters", () => {
    const saved = addAccount({
      label: "Old name",
      secret: "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&digits=8&period=60",
    });

    const renamed = renameAccount({ id: saved.id, label: "  New name  ", issuer: "Acme" });

    expect(renamed).toMatchObject({ id: saved.id, label: "New name", issuer: "Acme" });
    // Same secret-free shape as the list: nothing here could hold a key.
    expect(Object.keys(renamed).sort()).toEqual(["createdAt", "id", "issuer", "label"]);
    expect(listAccounts()[0]).toMatchObject({ label: "New name", issuer: "Acme" });

    // The enrollment parameters still come from the stored account.
    const code = codeFor(saved.id);
    expect(code.digits).toBe(8);
    expect(code.periodSeconds).toBe(60);
  });

  it("keeps the issuer when it is omitted and clears it when null", () => {
    const saved = addAccount({ label: "Bank", secret: "JBSWY3DPEHPK3PXP", issuer: "Acme" });

    expect(renameAccount({ id: saved.id, label: "Bank 2" }).issuer).toBe("Acme");
    expect(renameAccount({ id: saved.id, label: "Bank 3", issuer: null }).issuer).toBeNull();
    expect(renameAccount({ id: saved.id, label: "Bank 4", issuer: "   " }).issuer).toBeNull();
  });

  it("refuses an empty name or an unknown account, changing nothing", () => {
    const saved = addAccount({ label: "Bank", secret: "JBSWY3DPEHPK3PXP" });

    expect(() => renameAccount({ id: saved.id, label: "   " })).toThrow(/name/i);
    expect(() => renameAccount({ id: randomUUID(), label: "x" })).toThrow(/no longer stored/i);
    expect(listAccounts()[0]?.label).toBe("Bank");
  });

  it("refuses to store anything when the OS offers no encryption", () => {
    delete process.env.DG_TEST_SECURE_STORAGE;
    __resetAuthenticatorCache();

    const status = storeStatus();
    expect(status.available).toBe(false);
    expect(status.reason).toMatch(/will not save authentication keys/i);

    // The whole point of the branch: no plaintext fallback, ever.
    expect(() => addAccount({ label: "Bank", secret: "JBSWY3DPEHPK3PXP" })).toThrow(
      /secure storage/i,
    );
    expect(listAccounts()).toHaveLength(0);
    expect(storeStatus().count).toBe(0);
  });
});
