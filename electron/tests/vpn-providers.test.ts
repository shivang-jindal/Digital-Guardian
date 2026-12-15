/**
 * Provider preset tests.
 *
 * The risk in this file is not crashes. It is confidently wrong data: a
 * provider listed as supporting a protocol it does not, or a default port that
 * does not match what the server is actually listening on. Either produces a
 * connection that silently never comes up, and the user concludes the app is
 * broken.
 *
 * So the assertions are about internal consistency and about the properties
 * that must hold for the list to be truthful, rather than about any specific
 * provider's commercial arrangements.
 */

import { describe, expect, it } from "vitest";
import {
  PROVIDERS,
  PROTOCOLS,
  canConfigureHere,
  findProtocol,
  findProvider,
} from "../src/main/vpn/providers.js";

describe("provider list", () => {
  it("is not empty", () => {
    expect(PROVIDERS.length).toBeGreaterThan(3);
  });

  it("has no duplicate ids", () => {
    const ids = PROVIDERS.map((p) => p.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("has no duplicate names", () => {
    const names = PROVIDERS.map((p) => p.name.toLowerCase());
    expect(new Set(names).size).toBe(names.length);
  });

  it("every provider supports at least one protocol", () => {
    for (const provider of PROVIDERS) {
      expect(provider.protocols.length, `${provider.name} has no protocols`).toBeGreaterThan(0);
    }
  });

  it("only lists protocols that exist in the protocol table", () => {
    const known = new Set(PROTOCOLS.map((p) => p.protocol));
    for (const provider of PROVIDERS) {
      for (const protocol of provider.protocols) {
        expect(known.has(protocol), `${provider.name} lists unknown protocol ${protocol}`).toBe(true);
      }
    }
  });

  it("never lists PPTP", () => {
    // Nothing supports it, and offering it would be misleading on top of
    // everything else wrong with it.
    for (const provider of PROVIDERS) {
      expect(provider.protocols).not.toContain("pptp" as never);
    }
  });

  it("tells the user where to find their credentials", () => {
    for (const provider of PROVIDERS) {
      // A vague pointer here is the single most likely reason this feature
      // fails for someone.
      expect(provider.credentialsPage.length, `${provider.name}`).toBeGreaterThan(60);
      expect(provider.credentialsPage).toMatch(/sign in|account/i);
    }
  });

  it("links to documentation over HTTPS", () => {
    for (const provider of PROVIDERS) {
      expect(provider.docsUrl, `${provider.name}`).toMatch(/^https:\/\//);
    }
  });

  it("has no affiliate links", () => {
    // Anything with a tracking parameter would make this a recommendation the
    // user did not ask for, and would taint the privacy claim.
    for (const provider of PROVIDERS) {
      expect(provider.docsUrl, `${provider.name}`).not.toMatch(/[?&](ref|aff|affiliate|tag)=/i);
      expect(provider.docsUrl).not.toMatch(/utm_/i);
    }
  });

  it("marks per-device-key providers honestly", () => {
    // Mullvad and IVPN have no shared username and password at all. Asking
    // someone for one would send them hunting for something that does not
    // exist.
    const perDevice = PROVIDERS.filter((p) => p.perDeviceKeys);
    expect(perDevice.length).toBeGreaterThan(0);

    for (const provider of PROVIDERS) {
      if (provider.perDeviceKeys) {
        // Such a provider cannot meaningfully offer IKEv2 with a username.
        expect(
          provider.protocols.includes("ikev2"),
          `${provider.name} uses per-device keys and should not offer username-based IKEv2`,
        ).toBe(false);
      }
    }
  });

  it("only marks IKEv2 as needing a certificate when that is plausible", () => {
    for (const provider of PROVIDERS) {
      if (provider.ikev2NeedsCertificate) {
        expect(
          provider.protocols.includes("ikev2"),
          `${provider.name} is flagged for a certificate but does not offer IKEv2`,
        ).toBe(true);
      }
    }
  });
});

describe("protocol table", () => {
  it("uses IANA default ports", () => {
    const expected: Record<string, number> = {
      ikev2: 500,
      l2tp: 1701,
      openvpn: 1194,
      wireguard: 51820,
    };

    for (const [protocol, port] of Object.entries(expected)) {
      expect(findProtocol(protocol as never)?.defaultPort, protocol).toBe(port);
    }
  });

  it("marks only IKEv2 and L2TP as natively configurable on Windows", () => {
    // The distinction matters: it decides whether Digital Guardian can do it itself or
    // must tell the user to install something first.
    expect(findProtocol("ikev2")?.windowsNative).toBe(true);
    expect(findProtocol("l2tp")?.windowsNative).toBe(true);
    expect(findProtocol("openvpn")?.windowsNative).toBe(false);
    expect(findProtocol("wireguard")?.windowsNative).toBe(false);
  });

  it("states what each protocol needs and what it costs", () => {
    for (const protocol of PROTOCOLS) {
      expect(protocol.requires.length, protocol.protocol).toBeGreaterThan(30);
      // A protocol presented without trade-offs reads as a recommendation.
      expect(protocol.tradeOff.length, protocol.protocol).toBeGreaterThan(30);
    }
  });

  it("has no duplicate protocols", () => {
    const protocols = PROTOCOLS.map((p) => p.protocol);
    expect(new Set(protocols).size).toBe(protocols.length);
  });
});

describe("lookups", () => {
  it("finds a provider by id", () => {
    expect(findProvider("nordvpn")?.name).toBe("NordVPN");
  });

  it("returns null rather than throwing on an unknown id", () => {
    expect(findProvider("does-not-exist")).toBeNull();
    expect(findProvider("")).toBeNull();
  });

  it("finds a protocol by name", () => {
    expect(findProtocol("wireguard")?.name).toBe("WireGuard");
  });

  it("answers whether it can configure here, honestly per platform", () => {
    const native = canConfigureHere("ikev2");
    expect(native).toBe(process.platform === "win32");

    // Nothing is native off Windows, whatever the protocol.
    if (process.platform !== "win32") {
      expect(canConfigureHere("l2tp")).toBe(false);
    }
    expect(canConfigureHere("wireguard")).toBe(false);
  });
});