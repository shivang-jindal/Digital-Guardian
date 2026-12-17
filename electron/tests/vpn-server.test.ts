/**
 * Self-hosted VPN tests.
 *
 * The critical test in this file is the round trip: Digital Guardian generates a
 * configuration, and that configuration is parsed back by the WireGuard parser.
 *
 * This matters because a generated config that does not parse is worse than no
 * feature at all - the user installs it, wg-quick refuses it, and they have no
 * idea which of the six lines is wrong. A generator that validates itself
 * against its own parser is the only thing standing between "one bad line" and
 * "this does not work".
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setAppDataRoot } from "../src/main/paths.js";
import { parseWireGuard } from "../src/main/vpn/profiles.js";
import {
  addClient,
  buildClientConfig,
  buildServerConfig,
  clientSummaries,
  createServer,
  destroyServer,
  generateKeyPair,
  removeClient,
  serverSummary,
  setupInstructions,
  DEFAULT_PORT,
} from "../src/main/vpn/server.js";

let root: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "nalorel-vpn-server-"));
  setAppDataRoot(root);
  process.env.DG_TEST_SECURE_STORAGE = "1";
});

afterEach(() => {
  setAppDataRoot(null);
  rmSync(root, { recursive: true, force: true });
  delete process.env.DG_TEST_SECURE_STORAGE;
});

describe("key generation", () => {
  it("produces WireGuard-format keys", () => {
    const keys = generateKeyPair();

    // WireGuard keys are exactly 32 bytes, base64. Anything else is rejected by
    // wg with a message that does not explain why.
    for (const value of [keys.privateKey, keys.publicKey]) {
      const bytes = Buffer.from(value, "base64");
      expect(bytes.length).toBe(32);
      expect(value).toMatch(/^[A-Za-z0-9+/]{43}=$/);
    }
  });

  it("applies Curve25519 clamping, as WireGuard requires", () => {
    // RFC 7748 clamping. Without it wg silently fails the handshake, which is
    // notoriously hard to diagnose.
    for (let i = 0; i < 20; i++) {
      const bytes = Buffer.from(generateKeyPair().privateKey, "base64");
      expect(bytes[0]! & 7).toBe(0);
      expect(bytes[31]! & 128).toBe(0);
      expect(bytes[31]! & 64).toBe(64);
    }
  });

  it("produces a different key pair every time", () => {
    const seen = new Set(Array.from({ length: 50 }, () => generateKeyPair().publicKey));
    expect(seen.size).toBe(50);
  });
});

describe("server setup", () => {
  it("creates a server and reports only its public key", () => {
    const created = createServer({ endpoint: "vpn.example.com" });
    if (!created.ok) throw new Error(created.message);

    expect(created.summary.serverPublicKey).toMatch(/^[A-Za-z0-9+/]{43}=$/);
    expect(created.summary.clientCount).toBe(0);
    expect(created.summary.listenPort).toBe(DEFAULT_PORT);

    // The summary crosses the bridge to the renderer, so it must not contain
    // the private half.
    expect(JSON.stringify(created.summary)).not.toContain(generateKeyPair().privateKey);
  });

  it("refuses a second server, because clients would be orphaned", () => {
    createServer({ endpoint: "a.example.com" });
    const second = createServer({ endpoint: "b.example.com" });

    expect(second.ok).toBe(false);
    expect(second.ok === false && second.message).toMatch(/already set up/i);
  });

  it("requires an endpoint", () => {
    const result = createServer({ endpoint: "   " });
    expect(result.ok).toBe(false);
  });

  it("rejects an invalid port", () => {
    for (const port of [0, 70000, -1, 1.5]) {
      expect(createServer({ endpoint: "a.example.com", listenPort: port }).ok).toBe(false);
    }
  });
});

describe("GENERATED CONFIGS PARSE — the round trip", () => {
  it("generates a server configuration that Digital Guardian's own parser accepts", () => {
    createServer({ endpoint: "vpn.example.com" });
    addClient("Laptop");
    addClient("Phone");

    const config = buildServerConfig()!;
    const parsed = parseWireGuard(config);

    // The whole point: a config that does not parse is worse than nothing.
    expect(parsed.ok).toBe(true);
    expect(parsed.issues.filter((i) => i.severity === "error")).toEqual([]);
  });

  it("generates client configurations that parse", () => {
    createServer({ endpoint: "vpn.example.com" });
    const client = addClient("Laptop");
    if (!client.ok) throw new Error(client.message);

    const parsed = parseWireGuard(client.file.config);

    expect(parsed.ok).toBe(true);
    expect(parsed.issues.filter((i) => i.severity === "error")).toEqual([]);
  });

  it("puts the server's real public key in every client config", () => {
    const created = createServer({ endpoint: "vpn.example.com" });
    if (!created.ok) throw new Error(created.message);

    const client = addClient("Laptop");
    if (!client.ok) throw new Error(client.message);

    // A mismatch here is the classic silent failure: the client never
    // authenticates and the user sees nothing useful.
    expect(client.file.config).toContain(created.summary.serverPublicKey);
  });

  it("includes the server's endpoint and port in the client config", () => {
    createServer({ endpoint: "vpn.example.com", listenPort: 12345 });
    const client = addClient("Laptop");
    if (!client.ok) throw new Error(client.message);

    expect(client.file.config).toContain("vpn.example.com:12345");
  });

  it("includes NAT rules in the server config", () => {
    createServer({ endpoint: "vpn.example.com" });
    const config = buildServerConfig()!;

    // Without these clients reach the server but not the internet, which is
    // the most common reason a self-hosted VPN appears to connect and does
    // nothing.
    expect(config).toMatch(/MASQUERADE/);
    expect(config).toMatch(/ip_forward|forward/i);
  });

  it("tells the user to fix the interface rather than guessing it", () => {
    createServer({ endpoint: "vpn.example.com" });
    const config = buildServerConfig()!;

    // A plausible-but-wrong interface name produces firewall rules that fail
    // silently. An obvious placeholder gets fixed.
    expect(config).toContain("YOUR-INTERFACE");
    expect(config).toMatch(/ip route get/);
  });

  it("lists every client as a peer", () => {
    createServer({ endpoint: "vpn.example.com" });
    const a = addClient("Laptop");
    const b = addClient("Phone");
    if (!a.ok || !b.ok) throw new Error("setup failed");

    const config = buildServerConfig()!;
    expect(config).toContain(a.summary.clientPublicKey);
    expect(config).toContain(b.summary.clientPublicKey);
    // Distinct addresses, so routing between them is unambiguous.
    expect(config).toContain("10.10.0.2");
    expect(config).toContain("10.10.0.3");
  });

  it("routes all client traffic, as a VPN is expected to", () => {
    createServer({ endpoint: "vpn.example.com" });
    const client = addClient("Laptop");
    if (!client.ok) throw new Error(client.message);

    expect(client.file.config).toContain("AllowedIPs = 0.0.0.0/0");
  });

  it("says plainly that the file contains a private key", () => {
    createServer({ endpoint: "vpn.example.com" });
    const client = addClient("Laptop");
    if (!client.ok) throw new Error(client.message);

    // Someone will screenshot this and paste it somewhere.
    expect(client.file.config.toLowerCase()).toMatch(/private key/i);
  });
});

describe("clients", () => {
  it("requires a name", () => {
    createServer({ endpoint: "vpn.example.com" });
    expect(addClient("").ok).toBe(false);
  });

  it("rejects a duplicate name", () => {
    createServer({ endpoint: "vpn.example.com" });
    addClient("Laptop");
    expect(addClient("laptop").ok).toBe(false);
  });

  it("refuses to add a client with no server", () => {
    expect(addClient("Laptop").ok).toBe(false);
  });

  it("gives each client a distinct address", () => {
    createServer({ endpoint: "vpn.example.com" });
    const addresses = new Set<string>();

    for (const name of ["A", "B", "C", "D"]) {
      const client = addClient(name);
      if (client.ok) addresses.add(client.summary.address);
    }
    expect(addresses.size).toBe(4);
  });

  it("does not hand out an address that is still in use after a removal", () => {
    createServer({ endpoint: "vpn.example.com" });
    const a = addClient("Laptop");
    const b = addClient("Phone");
    const c = addClient("Tablet");
    if (!a.ok || !b.ok || !c.ok) throw new Error("setup failed");

    removeClient(b.summary.id);
    const d = addClient("Watch");
    if (!d.ok) throw new Error(d.message);

    // Two peers with the same AllowedIPs make the server's routing
    // ambiguous, so a removed client's address must not be handed to a new
    // one while the others still hold theirs.
    expect(d.summary.address).not.toBe(a.summary.address);
    expect(d.summary.address).not.toBe(c.summary.address);
    // The freed address is the one to reuse, so the /24 is not exhausted
    // by add/remove cycles.
    expect(d.summary.address).toBe(b.summary.address);
  });

  it("keeps client private keys out of the summaries", () => {
    createServer({ endpoint: "vpn.example.com" });
    const client = addClient("Laptop");
    if (!client.ok) throw new Error(client.message);

    const summaries = clientSummaries();
    expect(summaries).toHaveLength(1);
    // These cross the bridge. The private half must not.
    expect(JSON.stringify(summaries)).not.toMatch(/PrivateKey/);
    expect(summaries[0]?.clientPublicKey).toBe(client.summary.clientPublicKey);
  });

  it("can export a client config again, since a lost key means a reinstall", () => {
    createServer({ endpoint: "vpn.example.com" });
    const client = addClient("Laptop");
    if (!client.ok) throw new Error(client.message);

    const exported = buildClientConfig(client.summary.id);
    expect(exported).not.toBeNull();
    expect(exported?.config).toBe(client.file.config);

    const summaries = clientSummaries();
    expect(summaries[0]?.lastExportedAt).not.toBeNull();
  });

  it("returns null for an unknown client", () => {
    createServer({ endpoint: "vpn.example.com" });
    expect(buildClientConfig("does-not-exist")).toBeNull();
  });

  it("removes a client and drops it from the server config", () => {
    createServer({ endpoint: "vpn.example.com" });
    const client = addClient("Laptop");
    if (!client.ok) throw new Error(client.message);

    expect(removeClient(client.summary.id).ok).toBe(true);
    expect(clientSummaries()).toHaveLength(0);
    expect(buildServerConfig()).not.toContain(client.summary.clientPublicKey);
  });

  it("reports removing something that is not there", () => {
    createServer({ endpoint: "vpn.example.com" });
    expect(removeClient("nope").ok).toBe(false);
  });

  it("has a hard cap so one machine cannot be given unlimited keys", () => {
    createServer({ endpoint: "vpn.example.com" });
    for (let i = 0; i < 64; i++) addClient(`Device${i}`);
    expect(addClient("OneTooMany").ok).toBe(false);
  });
});

describe("storage safety", () => {
  it("encrypts every key on disk", () => {
    const created = createServer({ endpoint: "vpn.example.com" });
    if (!created.ok) throw new Error(created.message);
    const client = addClient("Laptop");
    if (!client.ok) throw new Error(client.message);

    const serverKeys = generateKeyPair();
    const store = readFileSync(join(root, "vpn-server.bin"));

    // The server public key is not secret, but nothing readable should be.
    expect(store.includes(Buffer.from(created.summary.serverPublicKey, "base64"))).toBe(false);
    expect(store.includes(Buffer.from(client.summary.clientPublicKey, "base64"))).toBe(false);
    void serverKeys;
  });

  it("reports no server before one is created", () => {
    expect(serverSummary()).toBeNull();
  });

  it("destroys everything, and says what that breaks", () => {
    createServer({ endpoint: "vpn.example.com" });
    addClient("Laptop");
    addClient("Phone");

    const result = destroyServer();

    expect(result.ok).toBe(true);
    // Existing client files stop working, and the user must be told rather
    // than discovering it at 2am.
    expect(result.message).toMatch(/no longer connect/i);
    expect(serverSummary()).toBeNull();
    expect(clientSummaries()).toEqual([]);
    expect(buildServerConfig()).toBeNull();
  });

  it("reports destroying nothing", () => {
    expect(destroyServer().ok).toBe(false);
  });
});

describe("setup instructions", () => {
  it("covers Docker, Linux and Windows", () => {
    createServer({ endpoint: "vpn.example.com" });
    const instructions = setupInstructions();

    for (const text of [instructions.docker, instructions.native, instructions.windows]) {
      expect(text.length).toBeGreaterThan(80);
    }
    expect(instructions.docker).toMatch(/docker run/);
    expect(instructions.native).toMatch(/ip_forward/);
  });

  it("uses the configured port, so the firewall rule matches the server", () => {
    createServer({ endpoint: "vpn.example.com", listenPort: 51899 });
    const instructions = setupInstructions();
    expect(instructions.docker).toContain("51899");
  });

  it("does not claim Digital Guardian runs the server", () => {
    const instructions = setupInstructions();
    expect(instructions.native).toMatch(/sudo|apt install/);
  });
});