/**
 * VPN profile tests.
 *
 * Two failure modes matter here and they pull in opposite directions:
 *
 *   - **False acceptance**: a config the user pastes is reported as valid when
 *     it cannot possibly work. They then spend an evening wondering why.
 *   - **False rejection**: a working config is refused. Worse, because they
 *     conclude Digital Guardian is broken and stop using it.
 *
 * So both are tested deliberately, with configs shaped like the ones providers
 * actually hand out - including the malformed and hostile ones.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateKeyPairSync } from "node:crypto";
import { setAppDataRoot } from "../src/main/paths.js";
import {
  detectProtocol,
  parseAnyVpn,
  parseOpenVpn,
  parseOutline,
  parsePptp,
  parseWireGuard,
  PROTOCOL_INFO,
} from "../src/main/vpn/profiles.js";

let root: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "nalorel-vpn-"));
  setAppDataRoot(root);
  // Profiles are only usable with a keystore; the suite mocks one as available.
  process.env.DG_TEST_SECURE_STORAGE = "1";
});

afterEach(() => {
  setAppDataRoot(null);
  rmSync(root, { recursive: true, force: true });
  delete process.env.DG_TEST_SECURE_STORAGE;
});

/** A realistic wg-quick file, keys generated to the correct 32-byte length. */
function wireGuardConfig(): string {
  const a = generateKeyPairSync("ed25519");
  const b = generateKeyPairSync("ed25519");
  // An Ed25519 SPKI blob is a 12-byte prefix followed by the raw 32-byte key.
  const raw = (key: ReturnType<typeof generateKeyPairSync>["publicKey"]) =>
    key.export({ format: "der", type: "spki" }).subarray(12).toString("base64");

  return [
    "[Interface]",
    `PrivateKey = ${raw(a.publicKey)}`,
    "Address = 10.0.0.2/32",
    "DNS = 1.1.1.1",
    "",
    "[Peer]",
    `PublicKey = ${raw(b.publicKey)}`,
    "Endpoint = vpn.example.com:51820",
    "AllowedIPs = 0.0.0.0/0, ::/0",
    "PersistentKeepalive = 25",
  ].join("\n");
}

const OPENVPN_CONFIG = [
  "client",
  "dev tun",
  "proto udp",
  "remote vpn.example.com 1194",
  "resolv-retry infinite",
  "nobind",
  "persist-key",
  "persist-tun",
  "remote-cert-tls server",
  "auth SHA256",
  "cipher AES-256-GCM",
  "<ca>",
  "-----BEGIN CERTIFICATE-----",
  "MIID...not a real certificate",
  "-----END CERTIFICATE-----",
  "</ca>",
  "<cert>",
  "-----BEGIN CERTIFICATE-----",
  "MIIE...client cert",
  "-----END CERTIFICATE-----",
  "</cert>",
  "<key>",
  "-----BEGIN PRIVATE KEY-----",
    "MIIE...client key",
  "-----END PRIVATE KEY-----",
  "</key>",
].join("\n");

/** Build a real Outline-style ss:// access key. */
function outlineKey(): string {
  const userInfo = Buffer.from("chacha20-ietf-poly1305:hunter2secret").toString("base64");
  return `ss://${userInfo}@203.0.113.9:8388#My VPN`;
}

// --- Protocol detection -----------------------------------------------------

describe("protocol detection", () => {
  it("recognises a WireGuard file", () => {
    expect(detectProtocol(wireGuardConfig())).toBe("wireguard");
  });

  it("recognises an OpenVPN file", () => {
    expect(detectProtocol(OPENVPN_CONFIG)).toBe("openvpn");
  });

  it("recognises both Outline key forms", () => {
    expect(detectProtocol(outlineKey())).toBe("outline");
    expect(detectProtocol('{"server":"1.2.3.4:80","password":"x","method":"aes-256-gcm"}')).toBe("outline");
  });

  it("does not guess when it has no evidence", () => {
    // Guessing a protocol and then validating against the wrong schema is how
    // a good config gets rejected with a confusing message.
    expect(detectProtocol("hello world")).toBeNull();
    expect(detectProtocol("")).toBeNull();
  });
});

// --- WireGuard --------------------------------------------------------------

describe("WireGuard parsing", () => {
  it("accepts a well-formed config", () => {
    const result = parseWireGuard(wireGuardConfig());
    expect(result.ok).toBe(true);
    expect(result.profile?.protocol).toBe("wireguard");
    expect(result.profile && "endpointHost" in result.profile ? result.profile.endpointHost : null).toBe(
      "vpn.example.com",
    );
  });

  it("reads multiple AllowedIPs", () => {
    const result = parseWireGuard(wireGuardConfig());
    const profile = result.profile as { allowedIps: string[] } | null;
    expect(profile?.allowedIps).toEqual(["0.0.0.0/0", "::/0"]);
  });

  it("rejects a missing private key", () => {
    const result = parseWireGuard("[Interface]\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = abc");
    expect(result.ok).toBe(false);
    expect(result.issues.some((i) => /PrivateKey/i.test(i.message))).toBe(true);
  });

  it("rejects a key of the wrong length", () => {
    // This is the most common real problem: a config line that got truncated.
    const result = parseWireGuard(
      "[Interface]\nPrivateKey = abc\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = xyz\nEndpoint = a.b:51820\nAllowedIPs = 0.0.0.0/0",
    );
    expect(result.ok).toBe(false);
    expect(result.issues.some((i) => /not a valid WireGuard key/i.test(i.message))).toBe(true);
  });

  it("catches identical private and public keys", () => {
    // Otherwise this presents as a silent handshake failure with no message.
    const config = wireGuardConfig();
    const privKey = config.match(/PrivateKey = (.+)/)?.[1] ?? "";
    const broken = config.replace(/PublicKey = .+/, `PublicKey = ${privKey}`);

    const result = parseWireGuard(broken);
    expect(result.ok).toBe(false);
    expect(result.issues.some((i) => /identical/i.test(i.message))).toBe(true);
  });

  it("warns when AllowedIPs does not cover everything", () => {
    const config = wireGuardConfig().replace("AllowedIPs = 0.0.0.0/0, ::/0", "AllowedIPs = 10.0.0.0/8");
    const result = parseWireGuard(config);

    // Not an error: split tunnelling is legitimate. But the user should know.
    expect(result.ok).toBe(true);
    expect(result.issues.some((i) => /split-tunnel/i.test(i.remedy ?? ""))).toBe(true);
  });

  it("errors when there is no endpoint", () => {
    const result = parseWireGuard(wireGuardConfig().replace(/Endpoint = .+\n/, ""));
    expect(result.ok).toBe(false);
    expect(result.issues.some((i) => /Endpoint/i.test(i.message))).toBe(true);
  });

  it("handles an IPv6 endpoint", () => {
    const result = parseWireGuard(wireGuardConfig().replace("vpn.example.com:51820", "[2001:db8::1]:51820"));
    expect(result.ok).toBe(true);
  });

  it("ignores comments and blank lines", () => {
    const messy = ["# a comment", "", wireGuardConfig(), "", "# trailing"].join("\n");
    expect(parseWireGuard(messy).ok).toBe(true);
  });

  it("validates only the first of several [Peer] blocks, and says so", () => {
    // wg-quick permits this. Silently validating the last peer would be worse
    // than saying that only the first was checked.
    const config = wireGuardConfig() + "\n\n[Peer]\nPublicKey = another\nEndpoint = b.example:51820";
    const result = parseWireGuard(config);

    expect(result.ok).toBe(true);
    const profile = result.profile as { endpointHost: string | null } | null;
    expect(profile?.endpointHost).toBe("vpn.example.com");
    expect(result.issues.some((i) => /Only the first is checked/i.test(i.message))).toBe(true);
  });
});

// --- OpenVPN ----------------------------------------------------------------

describe("OpenVPN parsing", () => {
  it("accepts a well-formed config", () => {
    const result = parseOpenVpn(OPENVPN_CONFIG);
    expect(result.ok).toBe(true);
    const profile = result.profile as { remote: { host: string; port: number }; cipher: string } | null;
    expect(profile?.remote.host).toBe("vpn.example.com");
    expect(profile?.remote.port).toBe(1194);
    expect(profile?.cipher).toBe("AES-256-GCM");
  });

  it("finds inline certificate blocks", () => {
    const result = parseOpenVpn(OPENVPN_CONFIG);
    const profile = result.profile as { caPresent: boolean; clientCertPresent: boolean } | null;
    expect(profile?.caPresent).toBe(true);
    expect(profile?.clientCertPresent).toBe(true);
  });

  it("errors without a CA certificate", () => {
    // Without this OpenVPN cannot verify the server, and the failure otherwise
    // appears as an unexplained TLS error.
    const result = parseOpenVpn(OPENVPN_CONFIG.replace(/<ca>[\s\S]*?<\/ca>/, ""));
    expect(result.ok).toBe(false);
    expect(result.issues.some((i) => /CA certificate/i.test(i.message))).toBe(true);
  });

  it("refuses a broken cipher", () => {
    const result = parseOpenVpn(OPENVPN_CONFIG.replace("cipher AES-256-GCM", "cipher BF-CBC"));
    expect(result.ok).toBe(false);
    expect(result.issues.some((i) => /broken/i.test(i.message))).toBe(true);
  });

  it("errors without a remote server", () => {
    const result = parseOpenVpn(OPENVPN_CONFIG.replace(/^remote .+$/m, ""));
    expect(result.ok).toBe(false);
    expect(result.issues.some((i) => /remote server/i.test(i.message))).toBe(true);
  });

  it("defaults the port when it is omitted", () => {
    const result = parseOpenVpn(OPENVPN_CONFIG.replace("remote vpn.example.com 1194", "remote vpn.example.com"));
    const profile = result.profile as { remote: { port: number } } | null;
    expect(profile?.remote.port).toBe(1194);
  });

  it("rejects an invalid port", () => {
    const result = parseOpenVpn(OPENVPN_CONFIG.replace("1194", "99999"));
    expect(result.ok).toBe(false);
  });

  it("does not treat certificate body lines as options", () => {
    const result = parseOpenVpn(OPENVPN_CONFIG);
    const profile = result.profile as { rawOptions: string[] } | null;
    // A base64 blob containing the word "remote" must not become a directive.
    expect(profile?.rawOptions.some((o) => o.includes("-----BEGIN"))).toBe(false);
  });

  it("handles a config with no client certificate", () => {
    const result = parseOpenVpn(
      ["client", "dev tun", "proto udp", "remote vpn.example.com 1194", "<ca>", "x", "</ca>"].join("\n"),
    );
    // Password auth exists, so this is a warning, not a rejection.
    expect(result.ok).toBe(true);
    expect(result.issues.some((i) => i.severity === "warning")).toBe(true);
  });
});

// --- Outline ----------------------------------------------------------------

describe("Outline parsing", () => {
  it("decodes a modern access key", () => {
    const result = parseOutline(outlineKey());
    expect(result.ok).toBe(true);
    const profile = result.profile as { method: string; host: string; port: number; name: string | null } | null;
    expect(profile?.method).toBe("chacha20-ietf-poly1305");
    expect(profile?.host).toBe("203.0.113.9");
    expect(profile?.port).toBe(8388);
    expect(profile?.name).toBe("My VPN");
  });

  it("decodes the legacy fully-base64 form", () => {
    const inner = Buffer.from("aes-256-gcm:password123@198.51.100.7:1080").toString("base64");
    const result = parseOutline(`ss://${inner}`);
    expect(result.ok).toBe(true);
    const profile = result.profile as { host: string; port: number } | null;
    expect(profile?.host).toBe("198.51.100.7");
    expect(profile?.port).toBe(1080);
  });

  it("decodes the JSON form", () => {
    const result = parseOutline(
      JSON.stringify({ server: "1.2.3.4:8388", password: "abc", method: "chacha20-ietf-poly1305", name: "x" }),
    );
    expect(result.ok).toBe(true);
    const profile = result.profile as { host: string; port: number } | null;
    expect(profile?.host).toBe("1.2.3.4");
    expect(profile?.port).toBe(8388);
  });

  it("handles an IPv6 endpoint", () => {
    const userInfo = Buffer.from("aes-256-gcm:pw").toString("base64");
    const result = parseOutline(`ss://${userInfo}@[2001:db8::5]:8388`);
    expect(result.ok).toBe(true);
    const profile = result.profile as { host: string; port: number } | null;
    expect(profile?.host).toBe("2001:db8::5");
    expect(profile?.port).toBe(8388);
  });

  it("rejects a truncated key with an actionable message", () => {
    const result = parseOutline("ss://bm90LXZhbGlk");
    expect(result.ok).toBe(false);
    expect(result.issues.some((i) => (i.remedy ?? "").length > 10)).toBe(true);
  });

  it("rejects something that is not an access key", () => {
    const result = parseOutline("just some text");
    expect(result.ok).toBe(false);
    expect(result.issues[0]?.message).toMatch(/does not look like/i);
  });

  it("rejects invalid JSON that looks like a key", () => {
    const result = parseOutline("{not valid json");
    expect(result.ok).toBe(false);
    expect(result.issues[0]?.message).toMatch(/could not be parsed/i);
  });

  it("rejects a JSON key missing its server", () => {
    const result = parseOutline(JSON.stringify({ password: "abc" }));
    expect(result.ok).toBe(false);
  });

  it("rejects an out-of-range port", () => {
    const userInfo = Buffer.from("aes-256-gcm:pw").toString("base64");
    const result = parseOutline(`ss://${userInfo}@1.2.3.4:99999`);
    expect(result.ok).toBe(false);
  });
});

// --- PPTP -------------------------------------------------------------------

describe("PPTP", () => {
  it("is refused, with the reason stated", () => {
    const result = parsePptp();
    expect(result.ok).toBe(false);
    expect(result.profile).toBeNull();

    // A bare "unsupported" would leave someone debugging an old config for an
    // evening. The reason is the whole value of refusing.
    expect(result.blocked?.protocol).toBe("pptp");
    expect(result.blocked?.reason).toMatch(/2012/);
    expect(result.blocked?.reason).toMatch(/Windows 11/);
  });

  it("is marked unsupported in the protocol table", () => {
    expect(PROTOCOL_INFO.pptp.supported).toBe(false);
    expect(PROTOCOL_INFO.wireguard.supported).toBe(true);
  });
});

// --- Dispatch ---------------------------------------------------------------

describe("automatic dispatch", () => {
  it("routes each format to the right parser", () => {
    expect(parseAnyVpn(wireGuardConfig()).profile?.protocol).toBe("wireguard");
    expect(parseAnyVpn(OPENVPN_CONFIG).profile?.protocol).toBe("openvpn");
    expect(parseAnyVpn(outlineKey()).profile?.protocol).toBe("outline");
  });

  it("explains itself when it cannot tell", () => {
    const result = parseAnyVpn("random content");
    expect(result.ok).toBe(false);
    expect(result.issues[0]?.remedy).toMatch(/Interface|remote|ss:\/\//);
  });

  it("never throws on any input", () => {
    const nasty = [
      "",
      "\0\0\0",
      "ss://" + "A".repeat(10_000),
      "[Interface]",
      "a".repeat(50_000),
      "<ca>" + "x".repeat(50_000),
      JSON.stringify({ server: ":::bad:::", password: "" }),
    ];

    for (const input of nasty) {
      expect(() => parseAnyVpn(input)).not.toThrow();
    }
  });
});

describe("profile storage", () => {
  /** A valid config whose private key we can then search for on disk. */
  function secretConfig(): { text: string; privateKey: string } {
    const text = wireGuardConfig();
    const privateKey = text.match(/PrivateKey = (.+)/)?.[1] ?? "";
    return { text, privateKey };
  }

  it("stores a profile and lists it without leaking the key", async () => {
    const { addProfile, listProfiles } = await import("../src/main/vpn/service.js");
    const { parseWireGuard } = await import("../src/main/vpn/profiles.js");

    const { text } = secretConfig();
    const parsed = parseWireGuard(text);
    expect(parsed.profile).not.toBeNull();

    const added = addProfile("Work VPN", parsed.profile!, text);
    expect(added.ok).toBe(true);

    const listed = listProfiles();
    expect(listed).toHaveLength(1);
    expect(listed[0]?.label).toBe("Work VPN");
    expect(listed[0]?.server).toBe("vpn.example.com");

    // The summary the renderer sees must not contain key material.
    expect(JSON.stringify(listed)).not.toContain("PrivateKey");
    expect(JSON.stringify(listed)).not.toContain("PublicKey");
  });

  it("keeps the private key encrypted on disk", async () => {
    const { addProfile } = await import("../src/main/vpn/service.js");
    const { parseWireGuard } = await import("../src/main/vpn/profiles.js");
    const { text, privateKey } = secretConfig();

    addProfile("Work VPN", parseWireGuard(text).profile!, text);

    // A private key sitting in a readable file is a private key in every
    // support screenshot that file is ever pasted into.
    const { readFileSync } = await import("node:fs");
    const { storePath } = await import("../src/main/vpn/service.js") as {
      storePath: () => string;
    };
    const onDisk = readFileSync(storePath());
    expect(onDisk.includes(privateKey)).toBe(false);
  });

  it("returns the key only to the connect flow", async () => {
    const { addProfile, revealProfile } = await import("../src/main/vpn/service.js");
    const { parseWireGuard } = await import("../src/main/vpn/profiles.js");
    const { text } = secretConfig();

    const added = addProfile("Work VPN", parseWireGuard(text).profile!, text);
    if (!added.ok) throw new Error("setup failed");

    expect(revealProfile(added.profile.id)).toContain("PrivateKey");
  });

  it("refuses a nameless profile", async () => {
    const { addProfile } = await import("../src/main/vpn/service.js");
    const { parseWireGuard } = await import("../src/main/vpn/profiles.js");
    const { text } = secretConfig();

    expect(addProfile("   ", parseWireGuard(text).profile!, text).ok).toBe(false);
  });

  it("removes a profile and its stored key", async () => {
    const { addProfile, listProfiles, removeProfile, revealProfile } = await import(
      "../src/main/vpn/service.js"
    );
    const { parseWireGuard } = await import("../src/main/vpn/profiles.js");
    const { text, privateKey } = secretConfig();

    const added = addProfile("Work VPN", parseWireGuard(text).profile!, text);
    if (!added.ok) throw new Error("setup failed");

    expect(listProfiles()).toHaveLength(1);
    expect(removeProfile(added.profile.id).ok).toBe(true);
    expect(listProfiles()).toHaveLength(0);
    // Removal must actually take the secret with it.
    expect(revealProfile(added.profile.id)).toBeNull();
    expect(privateKey.length).toBeGreaterThan(0);
  });

  it("reports removing something that is not there", async () => {
    const { removeProfile } = await import("../src/main/vpn/service.js");
    expect(removeProfile("does-not-exist").ok).toBe(false);
  });
});

describe("the protocol table is honest", () => {
  it("gives every protocol a config hint", () => {
    for (const info of Object.values(PROTOCOL_INFO)) {
      expect(info.configHint.length).toBeGreaterThan(3);
      expect(info.detail.length).toBeGreaterThan(30);
    }
  });

  it("does not claim PPTP is secure", () => {
    expect(PROTOCOL_INFO.pptp.tagline).toMatch(/legacy|not offered/i);
  });
});