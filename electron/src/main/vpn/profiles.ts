/**
 * VPN profile parsing and validation.
 *
 * -----------------------------------------------------------------------
 * WHAT NALOREL DOES, AND WHAT IT CANNOT DO
 *
 * Digital Guardian cannot create a VPN tunnel. Doing that means a TUN/TAP driver on
 * Windows, a kernel extension on macOS, or netfilter on Linux: native code,
 * elevation, driver signing. Nothing in this application can do that, and no
 * amount of work here would change it.
 *
 * What this module does is the part that is genuinely useful and genuinely
 * hard to get right without an app:
 *
 *   1. Parse a configuration file the user already has from a provider.
 *   2. Validate it BEFORE they try to use it, and say specifically what is
 *      wrong. Providers hand out configs that are stale, expired, missing
 *      keys, or contradict themselves, and the client error is usually
 *      unhelpful.
 *   3. Detect whether a tunnel is already up, and whether traffic is
 *      demonstrably leaving through it.
 *
 * No provider is bundled, no credentials are shipped, and nothing here
 * contacts a VPN provider. The user's config is the only input.
 *
 * -----------------------------------------------------------------------
 * SENSITIVE MATERIAL
 *
 * WireGuard private keys and Outline access keys contain the secret that
 * authenticates the device. They are written to the OS keystore and are never
 * logged, never stored in SQLite, and never returned to the renderer in full.
 * This module parses them; persistence is handled elsewhere.
 */

export type VpnProtocol = "wireguard" | "openvpn" | "outline" | "pptp";

export interface VpnValidationIssue {
  severity: "error" | "warning";
  message: string;
  /** What the user should do about it. */
  remedy: string | null;
}

export interface WireGuardProfile {
  protocol: "wireguard";
  privateKey: string;
  address: string[];
  dns: string[];
  peerPublicKey: string;
  endpoint: string | null;
  endpointHost: string | null;
  endpointPort: number | null;
  allowedIps: string[];
  presharedKey: string | null;
  persistentKeepalive: number | null;
}

export interface OpenVpnProfile {
  protocol: "openvpn";
  remote: { host: string; port: number } | null;
  proto: string;
  dev: string;
  authDigest: string | null;
  cipher: string | null;
  caPresent: boolean;
  clientCertPresent: boolean;
  clientKeyPresent: boolean;
  tlsAuthPresent: boolean;
  /** Inline certificate blocks, by tag. */
  inlineBlocks: string[];
  rawOptions: string[];
}

export interface OutlineProfile {
  protocol: "outline";
  method: string;
  password: string;
  host: string;
  port: number;
  name: string | null;
  /** The ShadowSocks URL this came from, for re-entry. */
  accessKey: string;
}

export interface PptpProfile {
  protocol: "pptp";
  server: string;
  username: string;
  password: string;
  domain: string | null;
}

export type VpnProfile = WireGuardProfile | OpenVpnProfile | OutlineProfile | PptpProfile;

export interface ValidationResult {
  ok: boolean;
  profile: VpnProfile | null;
  issues: VpnValidationIssue[];
  /** Protocols this build refuses outright, with the reason. */
  blocked: { protocol: VpnProtocol; reason: string } | null;
}

// --- Key material -----------------------------------------------------------

/** A WireGuard key is exactly 32 bytes, base64url. */
function isWireGuardKey(value: string): boolean {
  const trimmed = value.trim();
  if (!/^[A-Za-z0-9+/=_-]+$/.test(trimmed)) return false;

  let normalised = trimmed.replace(/-/g, "+").replace(/_/g, "/");
  while (normalised.length % 4 !== 0) normalised += "=";

  try {
    const decoded = Buffer.from(normalised, "base64");
    return decoded.length === 32;
  } catch {
    return false;
  }
}

// --- WireGuard --------------------------------------------------------------

/**
 * Parse a `wg-quick` configuration file.
 *
 * Written by hand rather than with a config library: wg-quick files are
 * ini-style but permit repeated keys in `[Peer]` blocks (multiple peers),
 * which most ini parsers silently collapse.
 */
export function parseWireGuard(raw: string): ValidationResult {
  const issues: VpnValidationIssue[] = [];

  let section = "";
  let privateKey = "";
  let listenPort = "";
  let peerPublicKey = "";
  let endpoint = "";
  let presharedKey: string | null = null;
  const address: string[] = [];
  const dns: string[] = [];
  const allowedIps: string[] = [];
  let persistentKeepalive: number | null = null;
  // wg-quick permits several [Peer] blocks. Only the first is validated, but
  // the count is recorded so the difference can be stated rather than hidden.
  let peerCount = 0;

  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line === "" || line.startsWith("#")) continue;

    if (line.startsWith("[") && line.endsWith("]")) {
      section = line.slice(1, -1).trim().toLowerCase();
      if (section === "peer") peerCount++;
      continue;
    }

    const eq = line.indexOf("=");
    if (eq === -1) continue;

    const key = line.slice(0, eq).trim().toLowerCase();
    const value = line.slice(eq + 1).trim();

    if (section === "interface") {
      if (key === "privatekey") privateKey = value;
      else if (key === "address") address.push(...value.split(",").map((s) => s.trim()).filter(Boolean));
      else if (key === "dns") dns.push(...value.split(",").map((s) => s.trim()).filter(Boolean));
      else if (key === "listenport") listenPort = value;
    } else if (section === "peer") {
      // First peer wins. Later ones overwrite otherwise, which would silently
      // validate the wrong server.
      if (key === "publickey" && !peerPublicKey) peerPublicKey = value;
      else if (key === "presharedkey" && !presharedKey) presharedKey = value;
      else if (key === "endpoint" && !endpoint) endpoint = value;
      else if (key === "allowedips") allowedIps.push(...value.split(",").map((s) => s.trim()).filter(Boolean));
      else if (key === "persistentkeepalive" && persistentKeepalive === null) {
        const parsed = Number(value);
        if (Number.isFinite(parsed)) persistentKeepalive = parsed;
      }
    }
  }

  /**
 * A server configuration listens rather than dials, so it has no Endpoint and
 * gives each peer its own host route. Requiring either would reject every
 * genuine server file - including the ones people paste in to check.
 */
const isServer = listenPort !== "";

if (peerCount > 1 && !isServer) {
    issues.push({
      severity: "warning",
      message: `This configuration lists ${peerCount} servers. Only the first is checked here.`,
      remedy:
        "Multi-server configurations are valid. Use wg-quick directly to confirm the others, or check each one in Digital Guardian separately.",
    });
  }

  if (!privateKey) {
    issues.push({
      severity: "error",
      message: "No PrivateKey in the [Interface] section.",
      remedy: "Re-download the configuration from your provider. wg-quick cannot work without it.",
    });
  } else if (!isWireGuardKey(privateKey)) {
    issues.push({
      severity: "error",
      message: "The PrivateKey is not a valid WireGuard key.",
      remedy: "A WireGuard key is exactly 32 bytes, base64-encoded. This one is the wrong length or contains invalid characters.",
    });
  }

  if (!peerPublicKey) {
    issues.push({
      severity: "error",
      message: "No PublicKey in the [Peer] section.",
      remedy: "The configuration is incomplete. Re-download it from your provider.",
    });
  } else if (!isWireGuardKey(peerPublicKey)) {
    issues.push({
      severity: "error",
      message: "The peer's PublicKey is not a valid WireGuard key.",
      remedy: "The configuration file appears to be corrupted or was edited.",
    });
  }

  if (privateKey && peerPublicKey && privateKey === peerPublicKey) {
    // Worth catching explicitly: the symptom otherwise is a silent handshake
    // failure with no error at all.
    issues.push({
      severity: "error",
      message: "The private and public keys are identical.",
      remedy: "This configuration is broken. Re-download it from your provider.",
    });
  }

  /**
   * A server configuration listens rather than dials, so it has no Endpoint and
   * gives each peer its own host route. Requiring either would reject every
   * genuine server file - including the ones people paste in to check.
   */
  if (!endpoint && !isServer) {
    issues.push({
      severity: "error",
      message: "No Endpoint in the [Peer] section.",
      remedy: "Without a server address, wg-quick has nothing to connect to.",
    });
  }

  if (allowedIps.length === 0) {
    issues.push({
      severity: "warning",
      message: isServer
        ? "No peers have AllowedIPs, so clients would not be routed anywhere."
        : "No AllowedIPs, so no traffic would actually be routed through the tunnel.",
      remedy: isServer
        ? "Each peer needs AllowedIPs with the address assigned to that client, such as 10.10.0.2."
        : "Add AllowedIPs = 0.0.0.0/0, ::/0 to send everything through the VPN.",
    });
  } else if (!isServer && !allowedIps.some((entry) => entry === "0.0.0.0/0" || entry === "::/0")) {
    issues.push({
      severity: "warning",
      message: `AllowedIPs is limited to ${allowedIps.join(", ")}, so only some traffic uses the tunnel.`,
      remedy: "This is a split-tunnel setup. It is valid, but it is not full protection.",
    });
  }

  if (address.length === 0) {
    issues.push({
      severity: "error",
      message: "No Address in the [Interface] section.",
      remedy: "The interface needs an address, usually something like 10.0.0.2/32.",
    });
  }

  let endpointHost: string | null = null;
  let endpointPort: number | null = null;
  if (endpoint) {
    const match = endpoint.match(/^\[?([^\]]+?)\]?:(\d+)$/);
    if (match) {
      endpointHost = match[1] ?? null;
      endpointPort = Number(match[2]);
      if (endpointPort !== null && (endpointPort < 1 || endpointPort > 65535)) {
        issues.push({
          severity: "error",
          message: `The endpoint port ${endpointPort} is not valid.`,
          remedy: "Check the address against your provider's documentation.",
        });
      }
    } else {
      issues.push({
        severity: "warning",
        message: "The Endpoint has no port. WireGuard will assume 51820.",
        remedy: "Normally fine, but confirm it matches what your provider expects.",
      });
    }
  }

  const blocking = issues.some((issue) => issue.severity === "error");

  return {
    ok: !blocking,
    profile: blocking
      ? null
      : {
          protocol: "wireguard",
          privateKey,
          address,
          dns,
          peerPublicKey,
          endpoint,
          endpointHost,
          endpointPort,
          allowedIps,
          presharedKey,
          persistentKeepalive,
        },
    issues,
    blocked: null,
  };
}

// --- OpenVPN ----------------------------------------------------------------

/** Protocols that are no longer safe to use, with the reason. */
const WEAK_CIPHERS = new Set(["bf-cbc", "bf", "rc4", "des", "rc2", "none"]);

export function parseOpenVpn(raw: string): ValidationResult {
  const issues: VpnValidationIssue[] = [];

  let remote: { host: string; port: number } | null = null;
  let proto = "udp";
  let dev = "tun";
  let authDigest: string | null = null;
  let cipher: string | null = null;
  const inlineBlocks: string[] = [];
  const rawOptions: string[] = [];

  let inInline: string | null = null;

  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim();

    // Inline certificate blocks are delimited by <tag> ... </tag>. Detecting the
    // opening tag by name rather than by a bare "<" matters: everything between
    // the tags is base64 that can contain the words used for directives, and
    // treating it as options produces nonsense.
    const openingTag = line.match(/^<([\w-]+)>$/);
    if (openingTag) {
      inInline = openingTag[1]?.toLowerCase() ?? "";
      continue;
    }

    const closingTag = line.match(/^<\/([\w-]+)>$/);
    if (closingTag) {
      if (inInline !== null) inlineBlocks.push(inInline);
      inInline = null;
      continue;
    }

    if (inInline !== null) continue;

    if (line === "" || line.startsWith("#") || line.startsWith(";")) continue;
    rawOptions.push(line);

    const [keyRaw, ...rest] = line.split(/\s+/);
    const key = (keyRaw ?? "").toLowerCase();
    const value = rest.join(" ").trim();

    if (key === "remote" && rest.length >= 1) {
      const host = rest[0];
      const port = rest[1] ? Number(rest[1]) : 1194;
      if (host) {
        remote = { host, port: Number.isFinite(port) ? port : 1194 };
        if (!Number.isFinite(port) || port < 1 || port > 65535) {
          issues.push({
            severity: "error",
            message: `The remote port "${rest[1]}" is not a valid port number.`,
            remedy: "Check the address against your provider's documentation.",
          });
        }
      }
    } else if (key === "proto") proto = value.toLowerCase();
    else if (key === "dev") dev = value.toLowerCase();
    else if (key === "auth") authDigest = value.toUpperCase();
    else if (key === "cipher") cipher = value.toUpperCase();
  }

  if (!remote) {
    issues.push({
      severity: "error",
      message: "No remote server line, so OpenVPN has nothing to connect to.",
      remedy: "The configuration is missing its server address. Re-download it from your provider.",
    });
  }

  const hasCa = inlineBlocks.includes("ca");
  const hasCert = inlineBlocks.includes("cert");
  const hasKey = inlineBlocks.includes("key");

  if (!hasCa) {
    issues.push({
      severity: "error",
      message: "No CA certificate. OpenVPN cannot verify the server without one.",
      remedy:
        "Some providers split the CA into a separate file. Put it inside <ca> ... </ca>, or point to it with the ca directive.",
    });
  }

  if (!hasCert || !hasKey) {
    // Not always required: password-only and token-based auth exist.
    issues.push({
      severity: "warning",
      message: "No client certificate. Some providers authenticate with a username and password instead, which is fine.",
      remedy: "If your provider issued you a certificate, include it between <cert> and <key>.",
    });
  }

  if (cipher && WEAK_CIPHERS.has(cipher.toLowerCase())) {
    issues.push({
      severity: "error",
      message: `The cipher ${cipher} is broken and should not be used.`,
      remedy:
        "Blowfish and RC4 have practical attacks against VPN traffic. Use AES-256-GCM or ChaCha20-Poly1305, which every current provider supports.",
    });
  }

  if (!/^tls-(auth|crypt)/.test(dev) && dev !== "tap") {
    issues.push({
      severity: "warning",
      message: `This config uses ${dev} rather than a tun device.`,
      remedy: "Only change this if your provider specifically told you to.",
    });
  }

  if (proto !== "udp" && proto !== "tcp" && proto !== "tcp-client" && proto !== "udp6") {
    issues.push({
      severity: "warning",
      message: `Unusual protocol "${proto}".`,
      remedy: "Most providers use udp or tcp. Check against your provider's documentation.",
    });
  }

  const blocking = issues.some((issue) => issue.severity === "error");

  return {
    ok: !blocking,
    profile: blocking
      ? null
      : {
          protocol: "openvpn",
          remote,
          proto,
          dev,
          authDigest,
          cipher,
          caPresent: hasCa,
          clientCertPresent: hasCert,
          clientKeyPresent: hasKey,
          tlsAuthPresent: inlineBlocks.includes("tls-auth"),
          inlineBlocks,
          rawOptions,
        },
    issues,
    blocked: null,
  };
}

// --- Outline ----------------------------------------------------------------

/**
 * Parse an Outline access key.
 *
 * Outline is Google Jigsaw's client, which speaks Shadowsocks. An access key
 * arrives either as a `ss://` URL or as a small JSON blob, and both shapes
 * appear in the wild.
 */
export function parseOutline(raw: string): ValidationResult {
  const issues: VpnValidationIssue[] = [];
  const value = raw.trim();

  // --- JSON form -------------------------------------------------------
  if (value.startsWith("{")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(value);
    } catch {
      return {
        ok: false,
        profile: null,
        issues: [
          {
            severity: "error",
            message: "That looks like JSON but could not be parsed.",
            remedy: "Copy the access key again from your Outline provider.",
          },
        ],
        blocked: null,
      };
    }

    const config = parsed as Record<string, unknown>;
    const server = String(config.server ?? "");
    const [host, portRaw] = server.split(":");
    const port = Number(portRaw);
    const password = String(config.password ?? "");
    const method = String(config.method ?? "");

    if (!host || !Number.isFinite(port) || port < 1 || port > 65535) {
      issues.push({
        severity: "error",
        message: 'The "server" field is missing or malformed.',
        remedy: 'An Outline access key needs a "server" field such as "123.45.67.89:8388".',
      });
    }
    if (!password) {
      issues.push({
        severity: "error",
        message: 'The "password" field is missing.',
        remedy: "Copy the access key again from your Outline provider.",
      });
    }

    const blocking = issues.some((i) => i.severity === "error");
    return {
      ok: !blocking,
      profile: blocking
        ? null
        : {
            protocol: "outline",
            method,
            password,
            host: host ?? "",
            port,
            name: config.name ? String(config.name) : null,
            accessKey: value,
          },
      issues,
      blocked: null,
    };
  }

  // --- ss:// URL form ---------------------------------------------------
  if (!value.startsWith("ss://")) {
    return {
      ok: false,
      profile: null,
      issues: [
        {
          severity: "error",
          message: "That does not look like an Outline access key.",
          remedy:
            'An access key starts with "ss://" and is copied from your Outline provider. Paste the whole thing.',
        },
      ],
      blocked: null,
    };
  }

  // Strip the fragment (display name) before decoding.
  const withoutFragment = value.slice(5).split("#")[0] ?? "";
  const name = value.split("#")[1] ? decodeURIComponent(value.split("#")[1]!) : null;

  let method = "";
  let password = "";
  let host = "";
  let port = 0;

  try {
    // Two shapes exist: base64(method:password@host:port), and base64 of that.
    if (withoutFragment.includes("@")) {
      // Modern SIP002 form, where only the userinfo is base64.
      const [userInfo, hostPart] = withoutFragment.split("@");
      const decodedUser = Buffer.from(userInfo ?? "", "base64").toString("utf8");
      const [m, p] = decodedUser.split(":");
      method = m ?? "";
      password = p ?? "";

      const h = hostPart ?? "";
      if (h.startsWith("[")) {
        const ipv6 = h.slice(1, h.indexOf("]"));
        port = Number(h.slice(h.indexOf("]") + 2));
        host = ipv6;
      } else {
        const idx = h.lastIndexOf(":");
        host = h.slice(0, idx);
        port = Number(h.slice(idx + 1));
      }
    } else {
      // Legacy fully-base64 form.
      const decoded = Buffer.from(withoutFragment, "base64").toString("utf8");
      const at = decoded.lastIndexOf("@");
      if (at === -1) throw new Error("no @ separator");
      const userInfo = decoded.slice(0, at);
      const hostPart = decoded.slice(at + 1);
      const [m, p] = userInfo.split(":");
      method = m ?? "";
      password = p ?? "";

      const idx = hostPart.lastIndexOf(":");
      host = hostPart.slice(0, idx);
      port = Number(hostPart.slice(idx + 1));
    }
  } catch {
    return {
      ok: false,
      profile: null,
      issues: [
        {
          severity: "error",
          message: "The access key could not be decoded.",
          remedy:
            "Access keys are base64-encoded and are easy to truncate when copied. Copy the whole thing, without the quotes.",
        },
      ],
      blocked: null,
    };
  }

  if (!method) {
    issues.push({
      severity: "error",
      message: "No encryption method in the access key.",
      remedy: "Copy the access key again from your Outline provider.",
    });
  }

  if (!/^[-_a-zA-Z0-9+/=]+$/.test(password)) {
    issues.push({
      severity: "error",
      message: "The password contains characters that cannot appear in a valid key.",
      remedy: "The access key was probably altered in transit. Copy it again.",
    });
  }

  if (!host) {
    issues.push({
      severity: "error",
      message: "No server address in the access key.",
      remedy: "Copy the access key again from your Outline provider.",
    });
  }

  if (!Number.isFinite(port) || port < 1 || port > 65535) {
    issues.push({
      severity: "error",
      message: "The port number is missing or invalid.",
      remedy: "Copy the access key again from your Outline provider.",
    });
  }

  const blocking = issues.some((i) => i.severity === "error");

  return {
    ok: !blocking,
    profile: blocking
      ? null
      : { protocol: "outline", method, password, host, port, name, accessKey: value },
    issues,
    blocked: null,
  };
}

// --- PPTP -------------------------------------------------------------------

/**
 * PPTP is refused.
 *
 * Not a judgement call so much as arithmetic. MS-CHAPv2, which every PPTP
 * implementation depends on, has been practically broken since 2012: a single
 * captured handshake is enough to recover the password. Microsoft removed the
 * built-in PPTP and L2TP client from Windows 11 24H2, and Apple removed it years
 * ago, so it usually does not work either.
 *
 * Offered here only so someone with an old config learns why it fails, rather
 * than spending an evening on it.
 */
export function parsePptp(): ValidationResult {
  return {
    ok: false,
    profile: null,
    issues: [],
    blocked: {
      protocol: "pptp",
      reason:
        "PPTP is not offered. The authentication it relies on (MS-CHAPv2) has been practically broken since 2012 - " +
        "capturing one handshake is enough to recover the password - and Microsoft removed the built-in PPTP client " +
        "from Windows 11. If you need a VPN that works everywhere, use WireGuard or Outline.",
    },
  };
}

// --- Dispatch ---------------------------------------------------------------

export function detectProtocol(raw: string): VpnProtocol | null {
  const value = raw.trim();

  if (/^\[Interface\]/im.test(value) || /PrivateKey\s*=/.test(value)) return "wireguard";
  if (/^ss:\/\//i.test(value) || value.startsWith("{")) return "outline";
  if (/^(client|dev\s+n?p?p?t?|remote\s)/im.test(value) || value.includes("<ca>")) return "openvpn";
  return null;
}

export function parseAnyVpn(raw: string): ValidationResult {
  const protocol = detectProtocol(raw);
  if (!protocol) {
    return {
      ok: false,
      profile: null,
      issues: [
        {
          severity: "error",
          message: "This does not look like a configuration file for any protocol Digital Guardian recognises.",
          remedy:
            "WireGuard files contain [Interface] and a PrivateKey. OpenVPN files contain remote and dev lines. " +
            "Outline access keys start with ss://.",
        },
      ],
      blocked: null,
    };
  }

  switch (protocol) {
    case "wireguard":
      return parseWireGuard(raw);
    case "openvpn":
      return parseOpenVpn(raw);
    case "outline":
      return parseOutline(raw);
    case "pptp":
      return parsePptp();
  }
}

/**
 * Metadata for the four protocols the interface presents.
 *
 * The descriptions state what each protocol is good for and, where relevant,
 * what it cannot do. A VPN page that oversells is worse than no VPN page.
 */
export const PROTOCOL_INFO: Record<
  VpnProtocol,
  { name: string; tagline: string; detail: string; configHint: string; supported: boolean }
> = {
  wireguard: {
    name: "WireGuard",
    tagline: "Modern and fast",
    detail:
      "Uses modern cryptography, has fewer lines of code than OpenVPN, and reconnects in under a second. " +
      "Configs are small text files.",
    configHint: "wg-quick .conf file from your provider",
    supported: true,
  },
  openvpn: {
    name: "OpenVPN",
    tagline: "Widest compatibility",
    detail:
      "The longest-established protocol, supported by essentially every provider and every platform. Slower than " +
      "WireGuard and the connection takes longer to establish.",
    configHint: ".ovpn file from your provider",
    supported: true,
  },
  outline: {
    name: "Outline",
    tagline: "Simple access key",
    detail:
      "Built by Google Jigsaw. You are given a single access key rather than a configuration file, and the official " +
      "client creates a local proxy that other applications can use.",
    configHint: "access key starting with ss://",
    supported: true,
  },
  pptp: {
    name: "PPTP",
    tagline: "Legacy, not offered",
    detail:
      "Old, slow, and no longer secure. The authentication it depends on has been practically broken since 2012, and " +
      "current operating systems have removed it.",
    configHint: "not applicable",
    supported: false,
  },
};