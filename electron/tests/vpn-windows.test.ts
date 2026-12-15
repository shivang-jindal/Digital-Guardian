/**
 * Windows native VPN tests.
 *
 * Validation is tested directly. Everything that would touch the machine - the
 * PowerShell calls - is deliberately NOT exercised, because a test suite that
 * creates and removes real VPN profiles on a developer's machine is not a test
 * suite, it is a liability.
 *
 * What is verified here is the part that decides whether Digital Guardian attempts a
 * system change at all, plus the two properties that matter most: a bad value
 * is refused with something the user can act on, and no credential can reach a
 * command line.
 */

import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { validateConnection, SUPPORTED_TYPES } from "../src/main/vpn/windows.js";

const VALID = {
  name: "Work VPN",
  serverAddress: "vpn.example.com",
  tunnelType: "IKEv2" as const,
  username: "EXAMPLE\\jsmith",
  password: "hunter2",
  splitTunnel: false,
};

describe("Windows VPN validation", () => {
  it("accepts a complete, well-formed connection", () => {
    expect(validateConnection(VALID)).toEqual([]);
  });

  it("accepts an IP address as well as a hostname", () => {
    expect(validateConnection({ ...VALID, serverAddress: "203.0.113.10" })).toEqual([]);
  });

  it("accepts every tunnel type it offers", () => {
    for (const type of SUPPORTED_TYPES) {
      expect(validateConnection({ ...VALID, tunnelType: type })).toEqual([]);
    }
  });

  it("requires a name", () => {
    expect(validateConnection({ ...VALID, name: "   " }).some((i) => i.field === "name")).toBe(true);
  });

  it("requires a server address", () => {
    expect(validateConnection({ ...VALID, serverAddress: "" }).some((i) => i.field === "serverAddress")).toBe(
      true,
    );
  });

  it("rejects a server address that is not a hostname or IP", () => {
    for (const bad of ["not a host", "vpn..example", "-bad.example.com", "http://vpn.example.com"]) {
      expect(
        validateConnection({ ...VALID, serverAddress: bad }).some((i) => i.field === "serverAddress"),
        `should refuse ${bad}`,
      ).toBe(true);
    }
  });

  it("requires a username", () => {
    expect(validateConnection({ ...VALID, username: "" }).some((i) => i.field === "username")).toBe(true);
  });

  it("requires a password or a certificate", () => {
    expect(validateConnection({ ...VALID, password: "" }).some((i) => i.field === "password")).toBe(true);
  });

  it("accepts certificate authentication with no password", () => {
    const thumbprint = "a".repeat(40);
    const issues = validateConnection({ ...VALID, password: "", certificateThumbprint: thumbprint });
    expect(issues.some((i) => i.field === "password")).toBe(false);
  });

  it("rejects a malformed certificate thumbprint", () => {
    for (const bad of ["abc", "z".repeat(40), "a".repeat(39)]) {
      expect(
        validateConnection({ ...VALID, certificateThumbprint: bad }).some(
          (i) => i.field === "certificateThumbprint",
        ),
      ).toBe(true);
    }
  });

  it("refuses PPTP, and explains why rather than just failing", () => {
    const issues = validateConnection({ ...VALID, tunnelType: "PPTP" as never });
    const tunnelIssue = issues.find((i) => i.field === "tunnelType");

    expect(tunnelIssue).toBeDefined();
    // A bare "unsupported" leaves someone with an old org config guessing.
    expect(tunnelIssue?.message).toMatch(/MS-CHAPv2|2012/);
    expect(tunnelIssue?.message.length).toBeGreaterThan(80);
  });

  it("reports every problem at once, not just the first", () => {
    // Making the user fix one field per attempt is miserable.
    const issues = validateConnection({ name: "", serverAddress: "", username: "", password: "" });
    expect(issues.length).toBeGreaterThanOrEqual(3);
  });

  it("never returns an empty message for an empty field", () => {
    for (const issue of validateConnection({})) {
      expect(issue.message.length).toBeGreaterThan(10);
    }
  });
});

describe("credential handling", () => {
  const source = readFileSync(join(__dirname, "..", "src", "main", "vpn", "windows.ts"), "utf8");

  it("never passes a password to rasdial on the command line", () => {
    // Command-line arguments are readable by any process through the process
    // list. `rasdial "VPN" user password` would publish the password to the
    // whole machine for the duration of the call.
    expect(source).not.toMatch(/rasdial[^"']*password/i);
    expect(source).not.toMatch(/\[\s*name\s*,\s*username\s*,\s*password\s*\]/);
  });

  it("hands credentials to Windows rather than keeping them", () => {
    expect(source).toMatch(/RememberCredential/);
  });

  it("sends the payload on stdin, not in the command string", () => {
    // Interpolation into a script string would make a server address
    // containing a semicolon or a quote able to run arbitrary PowerShell.
    expect(source).toMatch(/stdin/);
    expect(source).not.toMatch(/\$\{payload\}/);
  });

  it("logs no payload anywhere", () => {
    const loggerCalls = source.match(/logger\.(info|warn|error)\([^)]*\)/g) ?? [];
    for (const call of loggerCalls) {
      expect(call).not.toMatch(/password/i);
    }
  });
});

describe("supported tunnel types", () => {
  it("offers only modern protocols", () => {
    expect(SUPPORTED_TYPES).toEqual(["IKEv2", "SSTP", "L2TP"]);
  });

  it("does not include PPTP", () => {
    expect(SUPPORTED_TYPES).not.toContain("PPTP");
  });
});

/**
 * Integration against the real machine.
 *
 * Read-only by design: availability and listing. Nothing is created, connected
 * or removed, so this is safe to run anywhere - including CI, where it
 * correctly reports that the feature is unavailable rather than failing.
 *
 * What it proves is that the PowerShell path actually resolves the cmdlets and
 * returns a coherent answer, which no amount of unit testing can establish.
 */
describe("Windows VPN availability (read-only)", () => {
  /*
   * These two drive real PowerShell, and the module gives each call 45 seconds
   * before giving up (the cmdlets are slow to load on a busy or constrained
   * machine). Vitest's 30-second default is shorter than that, so on a slow
   * machine the test would time out before the code under test ever could -
   * a failure of the harness, not of the product. The explicit timeout lets the
   * function's own bound decide.
   */
  it("returns a coherent answer on this machine", async () => {
    const { windowsAvailability } = await import("../src/main/vpn/windows.js");
    const availability = await windowsAvailability();

    expect(typeof availability.available).toBe("boolean");
    expect(Array.isArray(availability.cmdlets)).toBe(true);
    expect(Array.isArray(availability.servicesRunning)).toBe(true);
    expect(Array.isArray(availability.supportedTypes)).toBe(true);

    // The reason is required whenever it is unavailable, so the interface can
    // say something useful instead of rendering an empty card.
    if (!availability.available) {
      expect(availability.reason).toBeTruthy();
      expect((availability.reason ?? "").length).toBeGreaterThan(20);
    }

    // Always stated, whether or not it is available.
    expect(availability.pptpReason).toMatch(/2012/);
  }, 120_000);

  it("lists connections without throwing, on any platform", async () => {
    const { listWindowsConnections } = await import("../src/main/vpn/windows.js");

    const connections = await listWindowsConnections();
    expect(Array.isArray(connections)).toBe(true);

    // Off Windows this is empty rather than an error, so the interface still
    // renders.
    if (process.platform !== "win32") {
      expect(connections).toEqual([]);
    } else {
      for (const connection of connections) {
        expect(typeof connection.name).toBe("string");
        expect(typeof connection.status).toBe("string");
      }
    }
  }, 120_000);
});