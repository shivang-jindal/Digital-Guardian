/**
 * Sign-in log tests.
 *
 * The sign-in log records who signed in to a user-configured Google Sheet.
 * What matters here:
 *   - the URL is stored encrypted and never returned to the renderer;
 *   - HTTPS is enforced (no http:// exfiltration);
 *   - recording is best-effort: a webhook failure never throws, so it cannot
 *     block a real sign-in;
 *   - nothing is sent until a URL is configured.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtempSync, rmSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setAppDataRoot, signInLogPath } from "../src/main/paths.js";
import {
  __resetSignInLogCache,
  clearSignInLogConfig,
  getSignInLogConfig,
  recordSignIn,
  setSignInLogConfig,
  testSignInLog,
} from "../src/main/security/signInLog.js";

let root: string;
let savedSecure: string | undefined;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "dg-signinlog-"));
  setAppDataRoot(root);
  savedSecure = process.env.DG_TEST_SECURE_STORAGE;
  process.env.DG_TEST_SECURE_STORAGE = "1";
  __resetSignInLogCache();
});

afterEach(() => {
  __resetSignInLogCache();
  setAppDataRoot(null);
  if (savedSecure === undefined) delete process.env.DG_TEST_SECURE_STORAGE;
  else process.env.DG_TEST_SECURE_STORAGE = savedSecure;
  vi.unstubAllGlobals();
  rmSync(root, { recursive: true, force: true });
});

describe("sign-in log configuration", () => {
  it("starts unconfigured and sends nothing", async () => {
    expect(getSignInLogConfig().configured).toBe(false);
    const fetchSpy = vi.fn();
    vi.stubGlobal("fetch", fetchSpy);
    const sent = await recordSignIn("sign-in", "person@example.test");
    expect(sent).toBe(false);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("stores the URL encrypted and never exposes it in full", () => {
    const url = "https://script.google.com/macros/s/ABCDEF123456/exec";
    const config = setSignInLogConfig(url);
    expect(config.configured).toBe(true);
    expect(config.enabled).toBe(true);
    expect(config.host).toBe("script.google.com");
    expect(config.suffix).toBe(url.slice(-8));
    // The full URL must not appear in the public config.
    expect(JSON.stringify(config)).not.toContain("ABCDEF123456");
    // On disk it is an encrypted blob (the test mock is identity, so we can at
    // least assert a file exists and holds the JSON shape).
    expect(existsSync(signInLogPath())).toBe(true);
    expect(readFileSync(signInLogPath(), "utf8")).toContain("script.google.com");
  });

  it("refuses http URLs", () => {
    expect(() => setSignInLogConfig("http://script.google.com/macros/s/x/exec")).toThrow(/https/i);
  });

  it("clears cleanly", () => {
    setSignInLogConfig("https://script.google.com/macros/s/x/exec");
    const config = clearSignInLogConfig();
    expect(config.configured).toBe(false);
    expect(existsSync(signInLogPath())).toBe(false);
  });
});

describe("recording sign-ins", () => {
  it("POSTs the event with only metadata, no secrets", async () => {
    setSignInLogConfig("https://script.google.com/macros/s/x/exec");
    const fetchSpy = vi.fn(async () => ({ ok: true, status: 200 }));
    vi.stubGlobal("fetch", fetchSpy);

    const sent = await recordSignIn("sign-in", "person@example.test");
    expect(sent).toBe(true);
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    const [url, init] = fetchSpy.mock.calls[0] as unknown as [string, { method: string; body: string }];
    expect(url).toBe("https://script.google.com/macros/s/x/exec");
    expect(init.method).toBe("POST");
    const body = JSON.parse(init.body);
    expect(body.event).toBe("sign-in");
    expect(body.email).toBe("person@example.test");
    expect(body.timestamp).toBeTruthy();
    expect(body.installId).toMatch(/^[a-f0-9]{16}$/);
    expect(JSON.stringify(body)).not.toMatch(/token|password|analysis/i);
  });

  it("fails open when the endpoint rejects the event", async () => {
    setSignInLogConfig("https://script.google.com/macros/s/x/exec");
    vi.stubGlobal("fetch", vi.fn(async () => ({ ok: false, status: 500 })));
    // Must not throw - a logging failure cannot block sign-in.
    await expect(recordSignIn("sign-in", "person@example.test")).resolves.toBe(false);
  });

  it("fails open when the network call throws", async () => {
    setSignInLogConfig("https://script.google.com/macros/s/x/exec");
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("offline"); }));
    await expect(recordSignIn("session-refresh", null)).resolves.toBe(false);
  });

  it("does not send when configured but disabled", async () => {
    setSignInLogConfig("https://script.google.com/macros/s/x/exec", false);
    const fetchSpy = vi.fn();
    vi.stubGlobal("fetch", fetchSpy);
    const sent = await recordSignIn("sign-in", "person@example.test");
    expect(sent).toBe(false);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("reports a clear result from the test helper", async () => {
    setSignInLogConfig("https://script.google.com/macros/s/x/exec");
    vi.stubGlobal("fetch", vi.fn(async () => ({ ok: true, status: 200 })));
    const result = await testSignInLog();
    expect(result.ok).toBe(true);
    expect(result.message).toMatch(/sheet/i);
  });
});
