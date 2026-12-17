/**
 * Launch and navigation hardening: the pure parts that can be tested without
 * a real Chromium session.
 */

import { describe, expect, it } from "vitest";
import { stripDangerousSwitches, DANGEROUS_SWITCHES } from "../src/main/security/commandLine.js";
import { isAppRendererUrl } from "../src/main/window.js";
import { hardenSession } from "../src/main/security/session.js";

function fakeCommandLine(present: string[]) {
  const switches = new Set(present);
  return {
    switches,
    hasSwitch: (name: string) => switches.has(name),
    removeSwitch: (name: string) => switches.delete(name),
  };
}

describe("command-line hardening", () => {
  it("removes remote debugging and weakened-protection switches", () => {
    const host = fakeCommandLine(["remote-debugging-port", "disable-web-security", "enable-features"]);
    const removed = stripDangerousSwitches(host);
    expect(removed).toContain("remote-debugging-port");
    expect(removed).toContain("disable-web-security");
    expect(removed).not.toContain("enable-features");
    expect(host.hasSwitch("remote-debugging-port")).toBe(false);
    expect(host.hasSwitch("enable-features")).toBe(true);
  });

  it("leaves a clean command line alone", () => {
    const host = fakeCommandLine(["enable-features"]);
    expect(stripDangerousSwitches(host)).toEqual([]);
  });

  it("keeps the dangerous list explicit and non-empty", () => {
    expect(DANGEROUS_SWITCHES.length).toBeGreaterThan(0);
    expect(new Set(DANGEROUS_SWITCHES).size).toBe(DANGEROUS_SWITCHES.length);
  });

  it("survives a command-line API that refuses removal", () => {
    const host = {
      hasSwitch: () => true,
      removeSwitch: () => { throw new Error("locked"); },
    };
    expect(stripDangerousSwitches(host)).toEqual([]);
  });
});

describe("renderer navigation policy", () => {
  it("allows the development origin only", () => {
    expect(isAppRendererUrl("http://localhost:5173/")).toBe(true);
    expect(isAppRendererUrl("http://localhost:5173/#/settings")).toBe(true);
  });

  it("refuses a lookalike origin", () => {
    expect(isAppRendererUrl("http://localhost:5173.evil.test/")).toBe(false);
    expect(isAppRendererUrl("https://evil.test/")).toBe(false);
  });

  it("refuses non-web schemes and malformed URLs", () => {
    expect(isAppRendererUrl("javascript:alert(1)")).toBe(false);
    expect(isAppRendererUrl("not a url")).toBe(false);
    expect(isAppRendererUrl("data:text/html,<script>alert(1)</script>")).toBe(false);
  });

  it("refuses a local file outside the renderer directory", () => {
    expect(isAppRendererUrl("file:///C:/Windows/win.ini")).toBe(false);
    expect(isAppRendererUrl("file:///C:/Users/someone/Downloads/page.html")).toBe(false);
  });
});

describe("session permission policy", () => {
  /** A Session double that exposes the handlers the policy installs. */
  function fakeSession() {
    type RequestHandler = (wc: unknown, permission: string, callback: (granted: boolean) => void) => void;
    type CheckHandler = (wc: unknown, permission: string) => boolean;
    let request: RequestHandler | null = null;
    let check: CheckHandler | null = null;
    let device: (() => boolean) | null = null;

    const session = {
      setPermissionRequestHandler: (handler: RequestHandler) => { request = handler; },
      setPermissionCheckHandler: (handler: CheckHandler) => { check = handler; },
      setDevicePermissionHandler: (handler: () => boolean) => { device = handler; },
    };

    return {
      session,
      request: (permission: string) =>
        new Promise<boolean>((resolve) => request!(null, permission, resolve)),
      check: (permission: string) => check!(null, permission),
      device: () => device!(),
    };
  }

  it("keeps clipboard writes working - the Copy buttons depend on them", async () => {
    const fake = fakeSession();
    hardenSession(fake.session as never);

    // Writing to the clipboard is what "Copy summary" does. Denying it makes
    // the button fail with NotAllowedError in the shipped application.
    expect(fake.check("clipboard-sanitized-write")).toBe(true);
    await expect(fake.request("clipboard-sanitized-write")).resolves.toBe(true);
  });

  it("still denies clipboard reads and every device or sensor", async () => {
    const fake = fakeSession();
    hardenSession(fake.session as never);

    expect(fake.check("clipboard-read")).toBe(false);
    expect(fake.check("media")).toBe(false);
    expect(fake.check("geolocation")).toBe(false);
    await expect(fake.request("media")).resolves.toBe(false);
    await expect(fake.request("geolocation")).resolves.toBe(false);
    expect(fake.device()).toBe(false);
  });
});
