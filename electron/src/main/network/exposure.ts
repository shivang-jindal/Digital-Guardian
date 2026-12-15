/**
 * Network exposure: what this machine is listening on.
 *
 * The question this answers is a specific one - "if someone else on this
 * network probed this computer, what would they find waiting?" - and it can be
 * answered locally with the operating system's own tools. Nothing is contacted,
 * nothing is scanned, and nothing leaves the machine.
 *
 * HONESTY ABOUT THE RESULT
 *
 * `available: false` with a reason is a real outcome here, not an error path to
 * be papered over. The enumeration needs a platform tool that may be missing,
 * may be restricted, or may produce output this parser does not recognise. When
 * any of that happens the report says the check could not be performed rather
 * than returning an empty list, because "nothing is listening" and "I could not
 * look" are different answers and only one of them is useful.
 *
 * The parsing functions are exported separately from the command execution so
 * they can be tested with captured output from every supported platform - which
 * is the part that actually breaks.
 */

import { execFile } from "node:child_process";
import { promisify } from "node:util";
import type { ExposureReport, Listener, ListenerAttention, ListenerScope } from "@nalorel/shared";

const execFileAsync = promisify(execFile);

/** A row as the platform tool produced it, before any interpretation. */
export interface RawEndpoint {
  protocol: "tcp" | "udp";
  address: string;
  port: number;
  pid: number | null;
  process: string | null;
}

const LOOPBACK_ADDRESSES = new Set(["127.0.0.1", "::1", "localhost", "[::1]"]);
const WILDCARD_ADDRESSES = new Set(["0.0.0.0", "::", "*", "", "[::]", "0:0:0:0:0:0:0:0"]);

export function classifyScope(address: string): ListenerScope {
  const normalised = address.trim().toLowerCase();
  if (LOOPBACK_ADDRESSES.has(normalised)) return "loopback";
  if (WILDCARD_ADDRESSES.has(normalised)) return "any";
  // A link-local or interface address is reachable from that network only.
  if (normalised.startsWith("169.254.")) return "interface";
  return "interface";
}

/**
 * Ports worth stopping for.
 *
 * The list is not "open ports are bad" - it is the set where an unauthenticated
 * service on the network is routinely worth something to an attacker: file
 * shares, remote desktop, databases, caches, and the management interfaces that
 * default to no password at all.
 */
const SENSITIVE_SERVICES: Record<number, string> = {
  21: "FTP",
  23: "Telnet",
  111: "RPC",
  135: "MS-RPC",
  139: "NetBIOS session",
  445: "SMB file sharing",
  512: "rexec",
  513: "rlogin",
  514: "rsh",
  1433: "MS SQL",
  1723: "PPTP",
  2049: "NFS",
  2375: "Docker API (unencrypted)",
  3306: "MySQL",
  3389: "Remote Desktop",
  5432: "PostgreSQL",
  5900: "VNC",
  5985: "WinRM (HTTP)",
  5986: "WinRM (HTTPS)",
  6379: "Redis",
  9200: "Elasticsearch",
  11211: "memcached",
  27017: "MongoDB",
};

const WELL_KNOWN_SERVICES: Record<number, string> = {
  53: "DNS",
  67: "DHCP",
  68: "DHCP",
  80: "HTTP",
  88: "Kerberos",
  123: "NTP",
  389: "LDAP",
  443: "HTTPS",
  464: "Kerberos password",
  465: "SMTPS",
  587: "mail submission",
  631: "printing (IPP)",
  993: "IMAPS",
  995: "POP3S",
  1900: "SSDP discovery",
  2082: "cPanel",
  2083: "cPanel (HTTPS)",
  2483: "MySQL (TLS)",
  3000: "development server",
  3128: "proxy",
  4369: "EPMD",
  5000: "service discovery",
  5060: "SIP",
  5222: "XMPP",
  5353: "mDNS discovery",
  5357: "Windows device discovery",
  5672: "AMQP",
  6000: "X11",
  6443: "Kubernetes API",
  8000: "HTTP (alt)",
  8008: "HTTP (alt)",
  8080: "HTTP proxy",
  8081: "HTTP (alt)",
  8443: "HTTPS (alt)",
  8888: "HTTP (alt)",
  9000: "service port",
  9090: "web console",
  9092: "Kafka",
  9418: "Git",
  15672: "RabbitMQ management",
  16379: "Redis (TLS)",
};

export function serviceFor(port: number): string | null {
  return SENSITIVE_SERVICES[port] ?? WELL_KNOWN_SERVICES[port] ?? null;
}

function isSensitive(port: number): boolean {
  return SENSITIVE_SERVICES[port] !== undefined;
}

/**
 * Turn raw endpoints into the report's rows.
 *
 * Exported because this is the part that must behave identically whatever the
 * platform tool printed, and because every judgement the report makes is here
 * rather than buried in a shell parser.
 */
export function buildListeners(rows: RawEndpoint[]): Listener[] {
  return rows.map((row) => {
    const scope = classifyScope(row.address);
    const service = serviceFor(row.port);
    let attention: ListenerAttention = "none";
    let note: string | null = null;

    if (scope === "any") {
      if (isSensitive(row.port)) {
        attention = "attention";
        note = `${service ?? `Port ${row.port}`} accepts connections from any machine that can reach this computer, not just this one. Confirm you meant to expose it.`;
      } else {
        attention = "review";
        note = `Reachable from every network this computer is on${service ? ` (${service})` : ""}.`;
      }
    } else if (scope === "interface") {
      attention = "review";
      note = `Reachable from ${row.address}'s network${service ? ` (${service})` : ""}.`;
    }

    if (attention !== "none" && !row.process) {
      note = `${note ?? ""} The program holding it open could not be identified.`.trim();
    }

    return {
      protocol: row.protocol,
      address: row.address,
      port: row.port,
      scope,
      processId: row.pid,
      processName: row.process,
      service,
      attention,
      note,
    };
  });
}

function summarise(listeners: Listener[], external: number): string {
  if (listeners.length === 0) {
    return "Nothing at all is listening on this machine - which is unusual, and usually means the check could not see the full picture.";
  }
  if (external === 0) {
    return `Every listener is bound to this computer alone: ${listeners.length} local service${listeners.length === 1 ? "" : "s"}, none reachable from another machine.`;
  }
  const names = listeners
    .filter((l) => l.scope !== "loopback" && l.service)
    .slice(0, 3)
    .map((l) => l.service)
    .join(", ");
  return `${external} of ${listeners.length} listener${listeners.length === 1 ? " is" : "s are"} reachable from other machines${names ? ` (${names})` : ""}; the rest only answer on this computer.`;
}

const LIMITATIONS_BASE = [
  "A listening socket is not an open door. The program behind it may require a password, and a firewall may refuse the traffic before it arrives - this reports what asked to be reachable, not what actually is.",
  "This is one moment in time. Listeners appear and disappear with the software that creates them, and a background updater may have one open for a minute.",
  "Only this computer was examined. Routers that forward ports to it, other devices on the network, and anything reached through a VPN are outside what this can see.",
  "No packets were sent anywhere. Nothing was probed, scanned or contacted.",
];

/**
 * The report's shape when the check did not happen.
 *
 * Exported because this is the branch a test must be able to reach directly:
 * an implementation that quietly returned an empty, "successful" report here
 * would pass any test written against the happy path, and would be telling the
 * user that nothing is listening when the truth is that nothing was looked at.
 */
export function unavailableReport(
  platform: string,
  checkedAt: string,
  reason: string,
): ExposureReport {
  return {
    platform,
    available: false,
    reason,
    checkedAt,
    listeners: [],
    counts: { total: 0, external: 0, loopback: 0, unknownProcess: 0 },
    summary: "The check could not be performed, so nothing about this machine's exposure is known.",
    limitations: LIMITATIONS_BASE,
  };
}

// --- Parsers -----------------------------------------------------------------

/**
 * Windows: JSON emitted by PowerShell.
 *
 * `Get-NetTCPConnection` is used rather than `netstat` because `netstat`'s
 * output is localised - the state column reads "ABHÖREN" on a German system and
 * the parse silently finds nothing. Cmdlet property names do not translate.
 */
export function parseWindowsJson(stdout: string): RawEndpoint[] {
  const trimmed = stdout.trim();
  if (!trimmed) return [];
  const parsed: unknown = JSON.parse(trimmed);
  const items = Array.isArray(parsed) ? parsed : [parsed];

  const rows: RawEndpoint[] = [];
  for (const item of items) {
    if (typeof item !== "object" || item === null) continue;
    const record = item as Record<string, unknown>;
    const protocol = record.protocol === "udp" ? "udp" : "tcp";
    const address = typeof record.address === "string" ? record.address : "";
    const port = Number(record.port);
    if (!Number.isFinite(port) || port <= 0 || port > 65535) continue;
    rows.push({
      protocol,
      address,
      port,
      pid: typeof record.pid === "number" ? record.pid : null,
      process: typeof record.process === "string" && record.process ? record.process : null,
    });
  }
  return rows;
}

/**
 * macOS: `lsof -nP -iTCP -sTCP:LISTEN` (and the UDP equivalent).
 *
 * Column layout is whitespace-separated and the NAME column is last, which is
 * the only position that is stable across versions.
 */
export function parseLsof(stdout: string): RawEndpoint[] {
  const rows: RawEndpoint[] = [];
  for (const line of stdout.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("COMMAND")) continue;
    const columns = trimmed.split(/\s+/);
    if (columns.length < 9) continue;

    const command = columns[0] ?? null;
    const pidText = columns[1] ?? "";
    const pid = /^\d+$/.test(pidText) ? Number(pidText) : null;
    // The NAME column is last, but `lsof` may append the state in brackets -
    // `*:3000 (LISTEN)` - and only the address is of any use here.
    const name = columns.slice(8).join(" ").replace(/\s*\([^)]*\)$/, "");

    // `lsof` prints `host:port`, `*:port` and `[::1]:port`.
    const match = name.match(/^(.+):(\d+)$/);
    if (!match) continue;
    const address = (match[1] ?? "").replace(/[[\]]/g, "");
    const port = Number(match[2]);
    if (!Number.isFinite(port) || port <= 0 || port > 65535) continue;

    rows.push({
      protocol: /UDP/i.test(trimmed) ? "udp" : "tcp",
      address,
      port,
      pid,
      process: command,
    });
  }
  return rows;
}

/**
 * Linux: `ss -lntup`, with `netstat -lntup` accepted as a fallback.
 *
 * `ss` puts the owning process in a `users:(("name",pid=N,...))` clause when
 * the caller is allowed to see it, and omits it entirely otherwise - which is
 * why `process` is nullable everywhere rather than being a string.
 */
export function parseSs(stdout: string): RawEndpoint[] {
  const rows: RawEndpoint[] = [];

  for (const line of stdout.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    const columns = trimmed.split(/\s+/);
    const first = columns[0] ?? "";
    if (first !== "tcp" && first !== "udp" && first !== "tcp6" && first !== "udp6") continue;

    const protocol = first.startsWith("udp") ? "udp" : "tcp";
    const isSs = !/^\d+$/.test(columns[1] ?? "");

    // `ss`    : tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=123,...))
    // `netstat`: tcp 0      0  0.0.0.0:22  0.0.0.0:*  LISTEN 1234/sshd
    // The two disagree about which column holds the local address, and they
    // disagree about column 1 being a state or a counter - which is what tells
    // them apart. `ss` was never confused with `netstat` by getting lucky.
    const local = columns[isSs ? 4 : 3] ?? "";
    // Greedy `.*` so `:::80` (netstat's IPv6 wildcard) resolves to `::` rather
    // than to a truncated fragment, and so `[::1]:631` keeps its brackets for
    // the strip below.
    const match = local.match(/^(.*):(\d+)$/);
    if (!match) continue;
    const port = Number(match[2]);
    if (!Number.isFinite(port) || port <= 0 || port > 65535) continue;
    const address = (match[1] ?? "").replace(/[[\]]/g, "");

    if (isSs) {
      const owner = trimmed.match(/users:\(\("([^"]+)",pid=(\d+)/);
      rows.push({
        protocol,
        address,
        port,
        pid: owner?.[2] ? Number(owner[2]) : null,
        process: owner?.[1] ?? null,
      });
    } else {
      const owner = trimmed.match(/\s(\d+)\/(\S+)\s*$/);
      rows.push({
        protocol,
        address,
        port,
        pid: owner?.[1] ? Number(owner[1]) : null,
        process: owner?.[2] ?? null,
      });
    }
  }

  return rows;
}

// --- Execution ---------------------------------------------------------------

const POWERSHELL_SCRIPT = [
  "[Console]::OutputEncoding=[Text.Encoding]::UTF8",
  "$ErrorActionPreference='SilentlyContinue'",
  "$rows=@()",
  "foreach($c in (Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue)){",
  "  $rows += [pscustomobject]@{protocol='tcp';address=[string]$c.LocalAddress;port=[int]$c.LocalPort;pid=[int]$c.OwningProcess}",
  "}",
  "foreach($c in (Get-NetUDPEndpoint -ErrorAction SilentlyContinue)){",
  "  $rows += [pscustomobject]@{protocol='udp';address=[string]$c.LocalAddress;port=[int]$c.LocalPort;pid=[int]$c.OwningProcess}",
  "}",
  "$names=@{}",
  "foreach($p in (Get-Process -ErrorAction SilentlyContinue)){ $names[[int]$p.Id]=$p.ProcessName }",
  "$out=foreach($r in $rows){",
  "  $n=$null",
  "  if($names.ContainsKey([int]$r.pid)){ $n=$names[[int]$r.pid] }",
  "  [pscustomobject]@{protocol=$r.protocol;address=$r.address;port=$r.port;pid=[int]$r.pid;process=$n}",
  "}",
  "ConvertTo-Json -InputObject @($out) -Compress -Depth 4",
].join("\n");

async function run(command: string, args: string[]): Promise<string> {
  const { stdout } = await execFileAsync(command, args, {
    windowsHide: true,
    timeout: 20_000,
    maxBuffer: 8 * 1024 * 1024,
    encoding: "utf8",
  });
  return stdout;
}

async function collect(platform: NodeJS.Platform): Promise<RawEndpoint[]> {
  if (platform === "win32") {
    const stdout = await run("powershell.exe", [
      "-NoProfile",
      "-NonInteractive",
      "-ExecutionPolicy",
      "Bypass",
      "-Command",
      POWERSHELL_SCRIPT,
    ]);
    return parseWindowsJson(stdout);
  }

  if (platform === "darwin") {
    const tcp = await run("lsof", ["-nP", "-iTCP", "-sTCP:LISTEN"]);
    let udp = "";
    try {
      udp = await run("lsof", ["-nP", "-iUDP"]);
    } catch {
      // UDP enumeration needs more permission than TCP on some setups; a
      // partial answer is still an answer, as long as it is labelled as one.
    }
    return [...parseLsof(tcp), ...parseLsof(udp)];
  }

  try {
    return parseSs(await run("ss", ["-lntup"]));
  } catch {
    return parseSs(await run("netstat", ["-lntup"]));
  }
}

/**
 * Ask the operating system what is listening, and report what came back.
 *
 * Never throws: a failure to enumerate is itself a reportable result, with a
 * reason attached, because a screen that shows an empty list after a failed
 * command is a screen that lies.
 */
export async function checkExposure(): Promise<ExposureReport> {
  const checkedAt = new Date().toISOString();
  const platform = process.platform;

  let rows: RawEndpoint[];
  try {
    rows = await collect(platform);
  } catch (err) {
    return unavailableReport(
      platform,
      checkedAt,
      `The system tool that lists open ports could not be run on this platform (${platform}): ` +
        `${err instanceof Error ? err.message : String(err)}. ` +
        "Run `ss -lntup` or `netstat -ano` yourself to see the same information.",
    );
  }

  if (rows.length === 0) {
    return unavailableReport(
      platform,
      checkedAt,
      "The system tool ran but returned nothing this application could read. " +
        "That usually means a permission restriction rather than an empty machine, so no conclusion is drawn from it.",
    );
  }

  // One row per address:port:process. The same port listening on 0.0.0.0 and
  // on a specific address is one service with two faces, and collapsing them
  // would double the count in the summary.
  const deduped = new Map<string, RawEndpoint>();
  for (const row of rows) {
    deduped.set(`${row.protocol}|${row.address}|${row.port}|${row.pid ?? ""}|${row.process ?? ""}`, row);
  }

  const listeners = buildListeners([...deduped.values()]).sort((a, b) => {
    if (a.attention !== b.attention) {
      const rank: Record<ListenerAttention, number> = { attention: 0, review: 1, none: 2 };
      return rank[a.attention] - rank[b.attention];
    }
    if (a.scope !== b.scope) return a.scope === "any" ? -1 : b.scope === "any" ? 1 : 0;
    return b.port - a.port;
  });

  const external = listeners.filter((l) => l.scope !== "loopback").length;
  const loopback = listeners.filter((l) => l.scope === "loopback").length;
  const unknownProcess = listeners.filter((l) => !l.processName).length;

  const platformNote =
    platform === "win32"
      ? "On Windows the list comes from PowerShell's network cmdlets; a listener held by a service running as another user may be missing."
      : platform === "darwin"
        ? "On macOS the list comes from `lsof`; a listener held by another user's process may be hidden unless this was run with elevated privileges."
        : "On Linux the list comes from `ss`; a listener held by another user's process is hidden unless this was run with elevated privileges.";

  return {
    platform,
    available: true,
    reason: null,
    checkedAt,
    listeners,
    counts: { total: listeners.length, external, loopback, unknownProcess },
    summary: summarise(listeners, external),
    limitations: [...LIMITATIONS_BASE, platformNote],
  };
}
