/**
 * IP address safety classification.
 *
 * Pure functions, no I/O, no dependencies - which is what makes the SSRF
 * defence testable without touching a network.
 *
 * The rule is deliberately strict and deny-by-default: an address is fetchable
 * only if it is a globally routable unicast address that appears in no special
 * range. Anything unparseable is treated as unsafe.
 */

/** Blocks the cloud metadata endpoints that turn an SSRF into a credential leak. */
export const BLOCKED_HOSTNAMES = new Set([
  "metadata.google.internal",
  "metadata.goog",
  "metadata",
  "instance-data",
  "169.254.169.254",
  "fd00:ec2::254",
]);

interface Ipv4Range {
  cidr: string;
  reason: string;
}

/** Non-public IPv4 space. Comprehensive on purpose. */
const BLOCKED_V4: Ipv4Range[] = [
  { cidr: "0.0.0.0/8", reason: "this network" },
  { cidr: "10.0.0.0/8", reason: "private network" },
  { cidr: "100.64.0.0/10", reason: "carrier-grade NAT" },
  { cidr: "127.0.0.0/8", reason: "loopback" },
  { cidr: "169.254.0.0/16", reason: "link-local, including cloud metadata" },
  { cidr: "172.16.0.0/12", reason: "private network" },
  { cidr: "192.0.0.0/24", reason: "reserved" },
  { cidr: "192.0.2.0/24", reason: "documentation range" },
  { cidr: "192.88.99.0/24", reason: "reserved" },
  { cidr: "192.168.0.0/16", reason: "private network" },
  { cidr: "198.18.0.0/15", reason: "benchmarking" },
  { cidr: "198.51.100.0/24", reason: "documentation range" },
  { cidr: "203.0.113.0/24", reason: "documentation range" },
  { cidr: "224.0.0.0/4", reason: "multicast" },
  { cidr: "240.0.0.0/4", reason: "reserved, includes broadcast" },
];

function parseIpv4(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n > 255) return null;
    // Reject leading zeros: "010.0.0.1" is parsed differently by different
    // resolvers, which is a classic filter-bypass trick.
    if (part.length > 1 && part.startsWith("0")) return null;
    value = (value << 8) | n;
  }
  return value >>> 0;
}

function v4InCidr(ipValue: number, cidr: string): boolean {
  const [base, bitsRaw] = cidr.split("/") as [string, string];
  const bits = Number(bitsRaw);
  const baseValue = parseIpv4(base);
  if (baseValue === null || !Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  if (bits === 0) return true;
  const mask = (0xffffffff << (32 - bits)) >>> 0;
  return (ipValue & mask) >>> 0 === (baseValue & mask) >>> 0;
}

/** Expand an IPv6 string into 8 numeric groups, or null if invalid. */
export function parseIpv6(ip: string): number[] | null {
  let text = ip.trim().toLowerCase();
  if (text.startsWith("[") && text.endsWith("]")) text = text.slice(1, -1);
  // Strip a zone index ("fe80::1%eth0").
  const zone = text.indexOf("%");
  if (zone >= 0) text = text.slice(0, zone);
  if (!text.includes(":")) return null;

  // Embedded IPv4 suffix, e.g. ::ffff:127.0.0.1
  let embeddedV4: number | null = null;
  const lastColon = text.lastIndexOf(":");
  const tail = text.slice(lastColon + 1);
  if (tail.includes(".")) {
    embeddedV4 = parseIpv4(tail);
    if (embeddedV4 === null) return null;
    text = `${text.slice(0, lastColon + 1)}${((embeddedV4 >>> 16) & 0xffff).toString(16)}:${(embeddedV4 & 0xffff).toString(16)}`;
  }

  const doubleColon = text.indexOf("::");
  let head: string[];
  let rear: string[];

  if (doubleColon >= 0) {
    if (text.indexOf("::", doubleColon + 1) >= 0) return null; // more than one "::"
    const headText = text.slice(0, doubleColon);
    const rearText = text.slice(doubleColon + 2);
    head = headText === "" ? [] : headText.split(":");
    rear = rearText === "" ? [] : rearText.split(":");
  } else {
    head = text.split(":");
    rear = [];
  }

  const fill = 8 - head.length - rear.length;
  if (fill < 0) return null;
  if (doubleColon < 0 && fill !== 0) return null;

  const groupsText = doubleColon >= 0 ? [...head, ...new Array<string>(fill).fill("0"), ...rear] : head;
  if (groupsText.length !== 8) return null;

  const groups: number[] = [];
  for (const g of groupsText) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    groups.push(parseInt(g, 16));
  }
  return groups;
}

const V6_LOOPBACK = [0, 0, 0, 0, 0, 0, 0, 1];
const V6_UNSPECIFIED = [0, 0, 0, 0, 0, 0, 0, 0];
/**
 * IPv6 prefix comparison.
 *
 * `prefix` is written in full expanded form and only the leading `bits` bits
 * are compared. Both forms are used in the call sites below so a reader can
 * check the intended range against the specification directly.
 */
function hasPrefix(groups: number[], prefix: number[], bits: number): boolean {
  for (let i = 0; i < 8; i++) {
    const consumed = i * 16;
    if (consumed >= bits) break;
    const width = Math.min(16, bits - consumed);
    const mask = width === 16 ? 0xffff : (0xffff << (16 - width)) & 0xffff;
    if ((groups[i]! & mask) !== (prefix[i]! & mask)) return false;
  }
  return true;
}

/*
 * IPv6 range prefixes, each written as the full 16-bit first group(s).
 * `2002::/16` is group0 = 0x2002, NOT 0x0020/0x0002 - the expanded form is what
 * `parseIpv6` produces and what `hasPrefix` compares.
 */
const V6_ULIKE = [0xfc00, 0, 0, 0, 0, 0, 0, 0]; // fc00::/7  unique local
const V6_LINKLOCAL = [0xfe80, 0, 0, 0, 0, 0, 0, 0]; // fe80::/10 link-local
const V6_MULTICAST = [0xff00, 0, 0, 0, 0, 0, 0, 0]; // ff00::/8  multicast
const V6_NAT64 = [0x0064, 0xff9b, 0, 0, 0, 0, 0, 0]; // 64:ff9b::/96
const V6_6TO4 = [0x2002, 0, 0, 0, 0, 0, 0, 0]; // 2002::/16
const V6_TEREDO = [0x2001, 0x0000, 0, 0, 0, 0, 0, 0]; // 2001::/32 tunnels private IPv4
const V6_SITELOCAL = [0xfec0, 0, 0, 0, 0, 0, 0, 0]; // fec0::/10 deprecated site-local

/** Render two 16-bit groups as a dotted-quad IPv4 string. */
function ipv4FromGroups(groups: [number, number]): string {
  const hi = groups[0] & 0xffff;
  const lo = groups[1] & 0xffff;
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

export interface IpVerdict {
  safe: boolean;
  reason?: string;
  family: 4 | 6 | null;
}

/**
 * Decide whether an address may be contacted by the outbound fetcher.
 *
 * Deny by default: an address that cannot be parsed, or that falls in any
 * special-purpose range, is not safe.
 */
export function classifyIp(ip: string): IpVerdict {
  const trimmed = ip.trim();

  const v4 = parseIpv4(trimmed);
  if (v4 !== null) {
    for (const range of BLOCKED_V4) {
      if (v4InCidr(v4, range.cidr)) return { safe: false, reason: range.reason, family: 4 };
    }
    return { safe: true, family: 4 };
  }

  const v6 = parseIpv6(trimmed);
  if (v6 !== null) {
    const same = (g: number[]) => g.every((value, i) => value === v6[i]);

    if (same(V6_UNSPECIFIED)) return { safe: false, reason: "unspecified address", family: 6 };
    if (same(V6_LOOPBACK)) return { safe: false, reason: "loopback", family: 6 };

    // IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible: classify the embedded v4.
    if (v6.slice(0, 5).every((g) => g === 0) && (v6[5] === 0xffff || v6[5] === 0)) {
      const embedded = [v6[6]!, v6[7]!];
      const dotted = `${(embedded[0]! >> 8) & 0xff}.${embedded[0]! & 0xff}.${(embedded[1]! >> 8) & 0xff}.${embedded[1]! & 0xff}`;
      const verdict = classifyIp(dotted);
      return { ...verdict, family: 6 };
    }

    // NAT64 (64:ff9b::/96): the last 32 bits are an IPv4 address.
    if (hasPrefix(v6, V6_NAT64, 96)) {
      const verdict = classifyIp(ipv4FromGroups([v6[6]!, v6[7]!]));
      return { ...verdict, family: 6 };
    }

    // 6to4 (2002::/16): embeds a v4 address in groups 2-3.
    if (hasPrefix(v6, V6_6TO4, 16)) {
      const verdict = classifyIp(ipv4FromGroups([v6[2]!, v6[3]!]));
      return { ...verdict, family: 6 };
    }

    if (hasPrefix(v6, V6_ULIKE, 7)) return { safe: false, reason: "unique local address", family: 6 };
    if (hasPrefix(v6, V6_SITELOCAL, 10)) return { safe: false, reason: "site-local address", family: 6 };
    if (hasPrefix(v6, V6_LINKLOCAL, 10)) return { safe: false, reason: "link-local", family: 6 };
    if (hasPrefix(v6, V6_MULTICAST, 8)) return { safe: false, reason: "multicast", family: 6 };
    if (hasPrefix(v6, V6_TEREDO, 32)) {
      // Teredo embeds a public IPv4 in the last 32 bits but is a tunnel that can
      // reach otherwise-unroutable destinations; refuse it outright.
      return { safe: false, reason: "Teredo tunnel address", family: 6 };
    }
    // 2001:db8::/32 documentation
    if (v6[0] === 0x2001 && v6[1] === 0x0db8) return { safe: false, reason: "documentation range", family: 6 };

    return { safe: true, family: 6 };
  }

  return { safe: false, reason: "unrecognised address format", family: null };
}

export function isSafeIp(ip: string): boolean {
  return classifyIp(ip).safe;
}

/**
 * Ports that commonly expose internal services. Combined with the address rules
 * this blocks reaching an internal API on a public-looking host, and avoids
 * using the fetcher as a protocol scanner.
 */
export const BLOCKED_PORTS = new Set([
  22, 23, 25, 445, 1433, 1521, 2049, 2375, 2376, 3306, 3389, 5432, 5672, 5900,
  6379, 8080, 8443, 9200, 11211, 27017, 50070,
]);

/** Default ports that are permitted. */
export function isPortAllowed(port: number | null): boolean {
  if (port === null) return true;
  if (port === 80 || port === 443) return true;
  return !BLOCKED_PORTS.has(port);
}
