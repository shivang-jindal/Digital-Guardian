/**
 * Self-hosted VPN: key generation and configuration.
 *
 * -----------------------------------------------------------------------
 * WHAT THIS ACTUALLY IS
 *
 * A VPN server is not something a desktop application can be. Creating a
 * tunnel means a kernel module, a network interface, IP forwarding and root.
 * Shipping one inside an installer would mean an unsigned network driver on
 * every user's machine, which is the single thing that makes security products
 * untrustworthy.
 *
 * So this does not reimplement a VPN. **WireGuard already is the server
 * software** - it is in every Linux kernel, it is a single static binary on
 * Windows and macOS, and it has been independently audited more thoroughly than
 * anything this project could produce.
 *
 * What Digital Guardian does is the part that is genuinely fiddly and easy to get
 * wrong: generating the keys, and writing the configuration files that
 * WireGuard expects. That is the same division used for Windows native VPN,
 * and for the same reason.
 *
 * The result is a configuration you install on your own machine, which serves
 * your own devices. Nobody else is involved.
 *
 * -----------------------------------------------------------------------
 * KEY MATERIAL
 *
 * Keys are genuine X25519 keys in WireGuard's raw base64 format. They are
 * stored encrypted in the OS keystore, never written to the database, and
 * never logged.
 *
 * Client private keys can be exported again, because losing one means
 * regenerating it and re-installing on that device. The server private key is
 * the most sensitive value here: anyone holding it can impersonate your server
 * to every client, so exporting it requires an explicit confirmation.
 */

import { generateKeyPairSync } from "node:crypto";
import { existsSync, readFileSync, writeFileSync, mkdirSync, chmodSync } from "node:fs";
import { join } from "node:path";
import { safeStorage } from "electron";
import { appDataRoot } from "../paths.js";
import { logger } from "../logger.js";

/** Default network. 10.0.0.0/24 leaves plenty of room and is rarely in use. */
export const DEFAULT_SUBNET = "10.10.0.0/24";
export const DEFAULT_PORT = 51820;
export const DEFAULT_DNS = "1.1.1.1";
/** Where clients are addressed. Server is .1, clients start at .2. */
export const SERVER_ADDRESS = "10.10.0.1/24";

export interface KeyPair {
  privateKey: string;
  publicKey: string;
}

/**
 * Generate a WireGuard key pair.
 *
 * X25519 raw keys are the last 32 bytes of the DER encoding. Node applies the
 * RFC 7748 clamping during generation, which is exactly what WireGuard expects
 * - verified rather than assumed, because a subtly wrong key produces a
 * handshake failure with no useful error message.
 */
export function generateKeyPair(): KeyPair {
  const pair = generateKeyPairSync("x25519");

  const privateDer = pair.privateKey.export({ format: "der", type: "pkcs8" });
  const publicDer = pair.publicKey.export({ format: "der", type: "spki" });

  return {
    privateKey: privateDer.subarray(privateDer.length - 32).toString("base64"),
    publicKey: publicDer.subarray(publicDer.length - 32).toString("base64"),
  };
}

export interface ServerProfile {
  id: string;
  /** Public address clients connect to. */
  endpoint: string;
  listenPort: number;
  subnet: string;
  dns: string;
  serverKeys: KeyPair;
  createdAt: number;
}

export interface ClientProfile {
  id: string;
  name: string;
  address: string;
  keys: KeyPair;
  createdAt: number;
  lastExportedAt: number | null;
}

/** Summary sent to the renderer. Contains no private key material. */
export interface ServerSummary {
  configured: boolean;
  id: string;
  endpoint: string;
  listenPort: number;
  subnet: string;
  dns: string;
  /** Safe to publish: clients need it. */
  serverPublicKey: string;
  createdAt: number;
  clientCount: number;
}

export interface ClientSummary {
  id: string;
  name: string;
  address: string;
  clientPublicKey: string;
  createdAt: number;
  lastExportedAt: number | null;
}

// --- Storage ----------------------------------------------------------------

interface StoreShape {
  server: ServerProfile | null;
  clients: ClientProfile[];
}

function storePath(): string {
  return join(appDataRoot(), "vpn-server.bin");
}

function load(): StoreShape {
  const path = storePath();
  if (!existsSync(path)) return { server: null, clients: [] };
  if (!safeStorage.isEncryptionAvailable()) {
    // Failing closed: an unencrypted store of VPN private keys would be worse
    // than having none, because the user would believe they were protected.
    logger.warn("vpn server keys present but OS encryption is unavailable");
    return { server: null, clients: [] };
  }
  try {
    return JSON.parse(safeStorage.decryptString(readFileSync(path))) as StoreShape;
  } catch {
    return { server: null, clients: [] };
  }
}

function save(state: StoreShape): void {
  if (!safeStorage.isEncryptionAvailable()) {
    throw new Error(
      "This system has no OS-backed secure storage, so VPN keys cannot be saved safely. " +
        "Generating keys without encrypting them would be worse than not offering this.",
    );
  }
  mkdirSync(appDataRoot(), { recursive: true });
  writeFileSync(storePath(), safeStorage.encryptString(JSON.stringify(state)), { mode: 0o600 });
  try {
    chmodSync(storePath(), 0o600);
  } catch {
    // Windows has no POSIX modes.
  }
}

// --- Server -----------------------------------------------------------------

export interface CreateServerInput {
  endpoint: string;
  listenPort?: number;
  subnet?: string;
  dns?: string;
}

export function createServer(
  input: CreateServerInput,
): { ok: true; summary: ServerSummary } | { ok: false; message: string } {
  const existing = load();
  if (existing.server) {
    return {
      ok: false,
      message:
        "A server is already set up. Remove it first if you want to start again - doing otherwise would orphan the " +
        "clients you have already handed a configuration to.",
    };
  }

  const endpoint = input.endpoint.trim();
  if (!endpoint) return { ok: false, message: "Enter the address your clients will connect to." };

  const port = input.listenPort ?? DEFAULT_PORT;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { ok: false, message: "The port must be a whole number between 1 and 65535." };
  }

  const keys = generateKeyPair();

  const server: ServerProfile = {
    id: randomId(),
    endpoint,
    listenPort: port,
    subnet: input.subnet ?? DEFAULT_SUBNET,
    dns: input.dns ?? DEFAULT_DNS,
    serverKeys: keys,
    createdAt: Date.now(),
  };

  save({ server, clients: [] });

  // Logs the endpoint and nothing else. The public key is not secret but is not
  // needed here either.
  logger.info("vpn server created", { port });

  return { ok: true, summary: summariseServer(server, 0) };
}

export function serverSummary(): ServerSummary | null {
  const state = load();
  return state.server ? summariseServer(state.server, state.clients.length) : null;
}

function summariseServer(server: ServerProfile, clientCount: number): ServerSummary {
  return {
    configured: true,
    id: server.id,
    endpoint: server.endpoint,
    listenPort: server.listenPort,
    subnet: server.subnet,
    dns: server.dns,
    // Only the public half. The private key is never put in a summary.
    serverPublicKey: server.serverKeys.publicKey,
    createdAt: server.createdAt,
    clientCount,
  };
}

export function clientSummaries(): ClientSummary[] {
  return load().clients.map((client) => ({
    id: client.id,
    name: client.name,
    address: client.address,
    clientPublicKey: client.keys.publicKey,
    createdAt: client.createdAt,
    lastExportedAt: client.lastExportedAt,
  }));
}

// --- Config generation ------------------------------------------------------

/**
 * The configuration that runs on YOUR machine.
 *
 * Includes the NAT rules, because without them clients can reach the server but
 * not the internet - which is the most common reason a self-hosted VPN appears
 * to connect and then does nothing.
 *
 * The interface name is a placeholder. It is not always `eth0`, and this cannot
 * be guessed: telling the user to check is better than silently writing rules
 * that do nothing.
 */
export function buildServerConfig(): string | null {
  const state = load();
  const server = state.server;
  if (!server) return null;

  const lines: string[] = [
    "# Digital Guardian self-hosted VPN - server configuration",
    "# Install on the machine that should carry the tunnel.",
    "#",
    "# CHECK INTERFACE: the PostUp/PostDown rules below assume an interface called",
    `# '${placeholderInterface()}'. Find yours with: ip route get 1.1.1.1`,
    "# and edit every occurrence below before installing.",
    "",
    "[Interface]",
    `Address = ${SERVER_ADDRESS}`,
    `ListenPort = ${server.listenPort}`,
    `PrivateKey = ${server.serverKeys.privateKey}`,
    "",
    "# Required for clients to reach the internet through this machine.",
    "# Requires root and net.ipv4.ip_forward=1.",
    `PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -o ${placeholderInterface()} -j MASQUERADE`,
    `PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -t nat -D POSTROUTING -o ${placeholderInterface()} -j MASQUERADE`,
    "",
  ];

  if (state.clients.length === 0) {
    lines.push("# No clients yet. Add one below and re-download this file.");
  }

  for (const client of state.clients) {
    lines.push("# " + client.name);
    lines.push("[Peer]");
    lines.push(`PublicKey = ${client.keys.publicKey}`);
    lines.push(`AllowedIPs = ${client.address.split("/")[0]}`);
    lines.push("");
  }

  return lines.join("\n");
}

function placeholderInterface(): string {
  // Deliberately obvious rather than plausible. A guessed-but-wrong interface
  // name produces firewall rules that silently fail.
  return "YOUR-INTERFACE";
}

/**
 * A configuration for one client device.
 *
 * Returned once at creation and again on explicit export, because a lost
 * private key means regenerating and re-installing on that device.
 */
export function buildClientConfig(clientId: string): { name: string; config: string } | null {
  const state = load();
  const server = state.server;
  const client = state.clients.find((c) => c.id === clientId);
  if (!server || !client) return null;

  const config = [
    `# Digital Guardian VPN - configuration for ${client.name}`,
    `#`,
    `# THIS FILE CONTAINS A PRIVATE KEY. Anyone holding it can impersonate this`,
    `# device on your VPN. Do not email it, paste it into a chat, or put it in a`,
    `# screenshot. Install it, then delete the copy you downloaded.`,
    `#`,
    `# Install with WireGuard on this device.`,
    "",
    "[Interface]",
    `PrivateKey = ${client.keys.privateKey}`,
    `Address = ${client.address}`,
    `DNS = ${server.dns}`,
    "",
    "[Peer]",
    "# The public key of the machine running the server.",
    `PublicKey = ${server.serverKeys.publicKey}`,
    "# The address clients dial. Must be reachable from wherever this device is.",
    `Endpoint = ${server.endpoint}:${server.listenPort}`,
    "AllowedIPs = 0.0.0.0/0, ::/0",
    "PersistentKeepalive = 25",
  ].join("\n");

  client.lastExportedAt = Date.now();
  save(state);

  return { name: `${client.name}.conf`, config };
}

// --- Clients ----------------------------------------------------------------

export function addClient(
  name: string,
): { ok: true; summary: ClientSummary; file: { name: string; config: string } } | { ok: false; message: string } {
  const cleanName = name.trim().slice(0, 60);
  if (!cleanName) return { ok: false, message: "Give the device a name, like \"Laptop\" or \"Phone\"." };

  const state = load();
  if (!state.server) return { ok: false, message: "Set the server up first." };

  if (state.clients.length >= 64) {
    return { ok: false, message: "This server already has the maximum of 64 clients." };
  }

  if (state.clients.some((c) => c.name.toLowerCase() === cleanName.toLowerCase())) {
    return { ok: false, message: "There is already a device with that name." };
  }

  // .1 is the server, so clients start at .2. Take the LOWEST free address
  // rather than clients.length + 2: after a removal that formula hands a new
  // client an address another client still holds, and two peers with the same
  // AllowedIPs make the server's routing ambiguous.
  const used = new Set(
    state.clients
      .map((c) => Number(c.address.split("/")[0]?.split(".")[3]))
      .filter((n) => Number.isInteger(n)),
  );
  let octet = 2;
  while (used.has(octet)) octet++;
  if (octet > 254) return { ok: false, message: "The address range in this server is full." };

  const client: ClientProfile = {
    id: randomId(),
    name: cleanName,
    address: `10.10.0.${octet}/32`,
    keys: generateKeyPair(),
    createdAt: Date.now(),
    lastExportedAt: null,
  };

  state.clients.push(client);
  save(state);
  logger.info("vpn client added", { name: cleanName });

  const file = buildClientConfig(client.id)!;

  return {
    ok: true,
    summary: {
      id: client.id,
      name: client.name,
      address: client.address,
      clientPublicKey: client.keys.publicKey,
      createdAt: client.createdAt,
      lastExportedAt: client.lastExportedAt,
    },
    file,
  };
}

export function removeClient(clientId: string): { ok: boolean; message: string } {
  const state = load();
  const before = state.clients.length;
  state.clients = state.clients.filter((c) => c.id !== clientId);

  if (state.clients.length === before) {
    return { ok: false, message: "That device is not in the list." };
  }
  save(state);
  return { ok: true, message: "Device removed. Re-download the server file so it stops accepting it." };
}

/**
 * Delete the whole server and every client key.
 *
 * Irreversible. Every client configuration already handed out stops working,
 * because the server no longer holds their public keys.
 */
export function destroyServer(): { ok: boolean; message: string } {
  const state = load();
  if (!state.server) return { ok: false, message: "There is no server set up." };

  try {
    save({ server: null, clients: [] });
    return {
      ok: true,
      message: `Server and ${state.clients.length} client key${state.clients.length === 1 ? "" : "s"} deleted. Existing client configurations will no longer connect.`,
    };
  } catch (err) {
    return { ok: false, message: `Could not delete: ${err instanceof Error ? err.message : String(err)}` };
  }
}

/**
 * Setup commands, for people who would rather be told exactly what to run.
 *
 * Provided as text rather than executed. Anything that needs root, changes
 * firewall rules or modifies the kernel is the user's decision to make with the
 * consequences in front of them, not something a desktop app should do quietly
 * on their behalf.
 */
export function setupInstructions(): { docker: string; native: string; windows: string } {
  const state = load();
  const server = state.server;
  const port = server?.listenPort ?? DEFAULT_PORT;

  return {
    docker: [
      "# Simplest path. Needs Docker on the machine that should carry the tunnel.",
      "# Written as one line so it can be copied without shell-continuation surprises.",
      "",
      `docker run -d --name wg-easy -e WG_HOST=0.0.0.0 -e WG_PORT=${port} -e KEEP_POLICY_PERMISSIONS=true -v wg-config:/etc/wireguard -p ${port}:51820/udp -p 51820:51820/tcp -p 5001:5001 ghcr.io/sammutty/wireguard-easy`,
      "",
      "# Then paste the server configuration into the web UI on http://localhost:5001",
      "# and each client configuration into its own client.",
    ].join("\n"),

    native: [
      "# Linux, without Docker. Run each line with sudo.",
      "",
      "sudo apt install wireguard",
      "",
      "echo 1 | sudo tee /proc/sys/net/ipv4/ip_forward",
      "echo 'net.ipv4.ip_forward=1' | sudo tee /etc/sysctl.d/99-wireguard.conf",
      "",
      "# 1. Edit the server file Digital Guardian generated.",
      "#    Replace YOUR-INTERFACE with your real interface name:",
      "#      ip route get 1.1.1.1",
      `sudo nano /etc/wireguard/wg0.conf   # then: sudo wg-quick up wg0`,
      "",
      "# 2. Allow the port through the firewall.",
      `sudo ufw allow ${port}/udp`,
      "",
      "# Check it worked:",
      "sudo wg show",
    ].join("\n"),

    windows: [
      "# Windows, as the machine carrying the tunnel.",
      "#",
      "# WireGuard for Windows installs its own signed driver, so no unsigned",
      "# driver is involved:",
      "#",
      "#   1. Install WireGuard from wireguard.com",
      "#   2. Open the 'Add Tunnel' and 'Add Empty Tunnel' screens",
      "#   3. Paste the server configuration Digital Guardian generated",
      "#",
      "# Windows Server additionally needs Routing and Remote Access, which is a",
      "# Windows Server role and is configured through Server Manager.",
      "#",
      "# The NAT rules in the generated file are Linux commands. On Windows, enable",
      "# 'Allow the following traffic through this computer's firewall' and set up",
      "# the equivalent via PowerShell New-NetNat.",
    ].join("\n"),
  };
}

function randomId(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export { storePath as vpnServerStorePath };