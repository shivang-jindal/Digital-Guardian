/**
 * Security Center tests.
 *
 * Covers the honest, bounded behaviour of the new read-only audits and the
 * hash-only reputation check. Nothing here claims a machine is clean; the tests
 * pin the properties that matter: fail-closed on missing config, no file upload,
 * structural integrity of reports, and non-throwing audits.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { setAppDataRoot } from "../src/main/paths.js";
import { setCredential, clearCredential, __resetCache } from "../src/main/security/credentials.js";
import { checkFileReputation, hashOnly, isConfigured } from "../src/main/security/fileReputation.js";
import { runBrowserAudit } from "../src/main/security/browserAudit.js";
import { runSpywareAudit } from "../src/main/security/spywareAudit.js";
import { listSecurityProducts } from "../src/main/scan/engine.js";

let root: string;
let saved: string | undefined;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "dg-seccenter-"));
  setAppDataRoot(root);
  saved = process.env.DG_TEST_SECURE_STORAGE;
  process.env.DG_TEST_SECURE_STORAGE = "1";
  __resetCache();
});

afterEach(() => {
  setAppDataRoot(null);
  if (saved === undefined) delete process.env.DG_TEST_SECURE_STORAGE;
  else process.env.DG_TEST_SECURE_STORAGE = saved;
  clearCredential("virusTotal");
  __resetCache();
  vi.unstubAllGlobals();
  rmSync(root, { recursive: true, force: true });
});

describe("file reputation", () => {
  it("reports not configured without a key and makes no request", async () => {
    clearCredential("virusTotal");
    expect(isConfigured()).toBe(false);
    const fetchSpy = vi.fn();
    vi.stubGlobal("fetch", fetchSpy);
    const result = await checkFileReputation(join(root, "anything.exe"));
    expect(result.configured).toBe(false);
    expect(result.message).toMatch(/no virustotal api key/i);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("hashes locally and sends ONLY the hash to VirusTotal", async () => {
    setCredential("virusTotal", { apiKey: "test-vt-key" });
    const filePath = join(root, "sample.bin");
    writeFileSync(filePath, Buffer.from("secret file contents that must not be uploaded"));
    const expectedHash = createHash("sha256").update(Buffer.from("secret file contents that must not be uploaded")).digest("hex");

    expect(await hashOnly(filePath)).toBe(expectedHash);

    const fetchSpy = vi.fn(async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        data: {
          attributes: {
            last_analysis_stats: { malicious: 2, suspicious: 0, harmless: 60, undetected: 5 },
            last_analysis_results: { "Engine A": { category: "malicious" }, "Engine B": { category: "harmless" } },
          },
        },
      }),
    }));
    vi.stubGlobal("fetch", fetchSpy);

    const result = await checkFileReputation(filePath);
    expect(result.hash).toBe(expectedHash);
    expect(result.malicious).toBe(2);
    expect(result.detectedBy).toEqual(["Engine A"]);
    const [url, init] = fetchSpy.mock.calls[0] as unknown as [string, { headers: Record<string, string>; body?: string }];
    expect(url).toBe(`https://www.virustotal.com/api/v3/files/${expectedHash}`);
    expect(init.headers["x-apikey"]).toBe("test-vt-key");
    // No body means no file content was sent.
    expect(init.body).toBeUndefined();
  });

  it("treats a 404 as 'unknown hash', not 'safe'", async () => {
    setCredential("virusTotal", { apiKey: "test-vt-key" });
    writeFileSync(join(root, "unknown.bin"), "x");
    vi.stubGlobal("fetch", vi.fn(async () => ({ ok: false, status: 404 })));
    const result = await checkFileReputation(join(root, "unknown.bin"));
    expect(result.found).toBe(false);
    expect(result.message).toMatch(/never seen/i);
    expect(result.message).not.toMatch(/safe/i);
  });

  it("fails open on a network error without claiming safety", async () => {
    setCredential("virusTotal", { apiKey: "test-vt-key" });
    writeFileSync(join(root, "net.bin"), "x");
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("offline"); }));
    const result = await checkFileReputation(join(root, "net.bin"));
    expect(result.found).toBe(false);
    expect(result.message).toMatch(/failed/i);
  });
});

describe("browser audit", () => {
  it("returns a structured report with limitations, never throwing", () => {
    const report = runBrowserAudit();
    expect(report.checkedAt).toBeTruthy();
    expect(Array.isArray(report.browsers)).toBe(true);
    expect(report.limitations.length).toBeGreaterThan(0);
    for (const b of report.browsers) {
      expect(typeof b.found).toBe("boolean");
      for (const s of b.settings) {
        expect(s.value === null || typeof s.value === "boolean").toBe(true);
        expect(s.detail).toBeTruthy();
      }
    }
  });
});

describe("spyware audit", () => {
  it("returns a report-only structure with limitations and no actions", async () => {
    const report = await runSpywareAudit();
    expect(report.checkedAt).toBeTruthy();
    expect(report.platform).toBe(process.platform);
    expect(Array.isArray(report.startupEntries)).toBe(true);
    expect(Array.isArray(report.extensions)).toBe(true);
    expect(Array.isArray(report.findings)).toBe(true);
    expect(report.limitations.length).toBeGreaterThan(0);
    expect(report.limitations.some((l) => /not an antivirus/i.test(l))).toBe(true);
    // Findings must never carry an auto-action field.
    for (const f of report.findings) {
      expect(Object.keys(f)).not.toContain("action");
      expect(Object.keys(f)).not.toContain("removed");
    }
  });
});

describe("security product listing", () => {
  it("never throws and reports availability honestly", async () => {
    const result = await listSecurityProducts();
    expect(Array.isArray(result.products)).toBe(true);
    expect(typeof result.available).toBe("boolean");
    expect(result.note).toBeTruthy();
  });
});
