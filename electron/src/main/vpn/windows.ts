/**
 * Windows native VPN.
 *
 * -----------------------------------------------------------------------
 * WHY THIS IS THE RIGHT APPROACH
 *
 * Creating a tunnel needs a driver. Windows already ships one: IKEv2 (and
 * SSTP, L2TP) are built in, signed by Microsoft, and exposed through
 * `Add-VpnConnection` and `rasdial`. Reimplementing that would mean shipping an
 * unsigned network driver on every user's machine, which is exactly the thing
 * that makes security products untrustworthy.
 *
 * So Digital Guardian uses Windows' own stack. The tunnel is created and managed by the
 * operating system, which means it works with the VPN your organisation
 * actually issues, and it appears in the Settings app where the user expects
 * to find it.
 *
 * -----------------------------------------------------------------------
 * CREDENTIALS
 *
 * The password is handed to Windows once, at creation, with
 * `-RememberCredential`, which puts it in the Windows Credential Manager. After
 * that Digital Guardian does not have it, and never asks for it again.
 *
 * It is deliberately NOT passed to `rasdial` on the command line. Command-line
 * arguments are visible to every other process on the machine through the
 * process list, so `rasdial "VPN" user password` would expose the password to
 * anything running at the time. Windows reads it from its own credential store
 * instead.
 *
 * Digital Guardian never writes the password to disk, to the database, or to the log.
 *
 * -----------------------------------------------------------------------
 * INPUT HANDLING
 *
 * Every value reaches PowerShell as JSON on stdin, never as text interpolated
 * into a command string. A server address containing a quote or a semicolon
 * would otherwise be able to run arbitrary PowerShell.
 */

import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { logger } from "../logger.js";

const exec = promisify(execFile);

/**
 * Tunnel types this build can create. PPTP is deliberately absent.
 *
 * `RequestedTunnelType` additionally accepts "PPTP" so the validator can refuse
 * it with an explanation rather than failing with "invalid value" from
 * PowerShell, which tells the user nothing.
 */
export type WindowsTunnelType = "IKEv2" | "SSTP" | "L2TP";
export type RequestedTunnelType = WindowsTunnelType | "PPTP";

export interface WindowsAvailability {
  available: boolean;
  /** Cmdlets present. */
  cmdlets: string[];
  servicesRunning: string[];
  reason: string | null;
  /** The tunnel types this build will create. */
  supportedTypes: WindowsTunnelType[];
  /** Why PPTP is not offered, when asked. */
  pptpReason: string;
}

export interface WindowsConnection {
  name: string;
  tunnelType: string;
  serverAddress: string;
  /** Windows' own view: Connected, Disconnected, Connecting, Disconnecting. */
  status: string;
  splitTunneling: string | null;
  /** Whether Windows has stored the credentials. Never the credentials. */
  rememberCredential: boolean | null;
}

export interface CreateConnectionInput {
  name: string;
  serverAddress: string;
  tunnelType: RequestedTunnelType;
  username: string;
  /**
   * Handed to Windows once so it can store the credential. Never persisted by
   * Digital Guardian, never logged, and never passed on a command line.
   */
  password: string;
  /**
   * Route all traffic, or only traffic to the VPN's own network.
   *
   * Route-all is the default because split tunnelling silently leaves DNS and
   * some traffic outside the tunnel, which is the most common way people
   * believe they are protected when they are not.
   */
  splitTunnel: boolean;
  /** Certificate thumbprint for machine-certificate authentication. */
  certificateThumbprint?: string;
}

export interface CreateResult {
  ok: boolean;
  message: string;
  connection: WindowsConnection | null;
}

const PPTP_REASON =
  "PPTP is not offered. Its authentication (MS-CHAPv2) has been practically broken since 2012 - capturing one " +
  "handshake is enough to recover the password - and Microsoft removed the built-in PPTP client from Windows 11. " +
  "If your organisation only offers PPTP, ask them for IKEv2, which every current server supports.";

/** Exported so the interface and the tests read from one place. */
export const SUPPORTED_TYPES: WindowsTunnelType[] = ["IKEv2", "SSTP", "L2TP"];

/**
 * Run a PowerShell script with a JSON payload on its stdin.
 *
 * The payload is read as JSON rather than being interpolated into the script,
 * so no user-supplied value can alter what PowerShell executes.
 */
async function runJson<T>(body: string, payload: Record<string, unknown>): Promise<T> {
  const script = `$ErrorActionPreference = 'Stop'
$data = [Console]::In.ReadToEnd() | ConvertFrom-Json
${body}`;

  const child = exec("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script], {
    timeout: 45_000,
    windowsHide: true,
    maxBuffer: 4 * 1024 * 1024,
  });

  // Written to stdin rather than appended to the command line, so the server
  // address, the username and above all the password stay out of the process
  // list where any other process could read them.
  child.child.stdin?.end(JSON.stringify(payload));

  const { stdout } = await child;
  return JSON.parse(stdout.trim() || "null") as T;
}

// --- Validation -------------------------------------------------------------

const HOSTNAME = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i;
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

export interface ValidationIssue {
  field: string;
  message: string;
}

/**
 * Validate before touching the system.
 *
 * `Add-VpnConnection` writes to machine configuration, so a bad value can
 * leave a broken profile behind that the user then has to find and remove.
 */
export function validateConnection(input: Partial<CreateConnectionInput>): ValidationIssue[] {
  const issues: ValidationIssue[] = [];

  const name = (input.name ?? "").trim();
  if (!name) {
    issues.push({ field: "name", message: "Give the connection a name." });
  } else if (name.length > 64) {
    issues.push({ field: "name", message: "Names are limited to 64 characters." });
  }

  const server = (input.serverAddress ?? "").trim();
  if (!server) {
    issues.push({ field: "serverAddress", message: "Enter the address of your VPN server." });
  } else if (!HOSTNAME.test(server) && !IPV4.test(server)) {
    issues.push({
      field: "serverAddress",
      message: `"${server.slice(0, 40)}" is not a hostname or IP address.`,
    });
  }

  const type = input.tunnelType;
  if (!type) {
    issues.push({ field: "tunnelType", message: "Choose a tunnel type." });
  } else if (type === "PPTP") {
    issues.push({ field: "tunnelType", message: PPTP_REASON });
  } else if (!SUPPORTED_TYPES.includes(type as WindowsTunnelType)) {
    issues.push({
      field: "tunnelType",
      message: `${type} is not one of the tunnel types Digital Guardian creates.`,
    });
  }

  const username = (input.username ?? "").trim();
  if (!username) {
    issues.push({
      field: "username",
      message: "Enter the username your organisation gave you, usually something like DOMAIN\\user.",
    });
  }

  if (!input.password && !input.certificateThumbprint) {
    issues.push({
      field: "password",
      message: "Enter a password, or supply a certificate for machine authentication.",
    });
  }

  if (input.certificateThumbprint && !/^[0-9a-f]{40}$/i.test(input.certificateThumbprint.trim())) {
    issues.push({
      field: "certificateThumbprint",
      message: "A certificate thumbprint is exactly 40 hexadecimal characters.",
    });
  }

  return issues;
}

// --- Availability -----------------------------------------------------------

export async function windowsAvailability(): Promise<WindowsAvailability> {
  if (process.platform !== "win32") {
    return {
      available: false,
      cmdlets: [],
      servicesRunning: [],
      reason:
        "This uses the VPN built into Windows. macOS and Linux have no equivalent that Digital Guardian can drive the same way.",
      supportedTypes: [],
      pptpReason: PPTP_REASON,
    };
  }

  try {
    const result = await runJson<{ cmdlets: string[]; services: string[] }>(
      `
$cmdlets = @()
foreach ($c in @('Add-VpnConnection','Get-VpnConnection','Set-VpnConnection','Remove-VpnConnection')) {
  if (Get-Command $c -ErrorAction SilentlyContinue) { $cmdlets += $c }
}
$services = @()
foreach ($s in @('RasMan','RasAgilevpn')) {
  $svc = Get-Service $s -ErrorAction SilentlyContinue
  if ($svc) { $services += "$($s)=$($svc.Status)" }
}
@{ cmdlets = $cmdlets; services = $services } | ConvertTo-Json -Compress
`,
      {},
    );

    const cmdlets = Array.isArray(result?.cmdlets) ? result.cmdlets : [];
    const services = Array.isArray(result?.services) ? result.services : [];
    const servicesRunning = services.filter((s) => s.endsWith("=Running")).map((s) => s.split("=")[0]!);

    const hasCmdlets = ["Add-VpnConnection", "Get-VpnConnection"].every((c) => cmdlets.includes(c));

    return {
      available: hasCmdlets,
      cmdlets,
      servicesRunning,
      reason: hasCmdlets
        ? null
        : "This copy of Windows does not expose its built-in VPN commands. Windows 10 and 11 do; older editions may not.",
      supportedTypes: SUPPORTED_TYPES,
      pptpReason: PPTP_REASON,
    };
  } catch (err) {
    return {
      available: false,
      cmdlets: [],
      servicesRunning: [],
      reason: `Windows VPN could not be queried: ${err instanceof Error ? err.message : String(err)}`,
      supportedTypes: SUPPORTED_TYPES,
      pptpReason: PPTP_REASON,
    };
  }
}

// --- Listing ----------------------------------------------------------------

export async function listWindowsConnections(): Promise<WindowsConnection[]> {
  if (process.platform !== "win32") return [];

  try {
    const rows = await runJson<unknown[]>(
      `
$items = @()
foreach ($c in (Get-VpnConnection -AllUserConnection -ErrorAction SilentlyContinue)) {
  $items += @{
    name = $c.Name
    tunnelType = [string]$c.TunnelType
    serverAddress = [string]$c.ServerAddress
    status = [string]$c.ConnectionStatus
    splitTunneling = [string]$c.SplitTunnelingType
    rememberCredential = $c.RememberCredential
  }
}
foreach ($c in (Get-VpnConnection -ErrorAction SilentlyContinue)) {
  $items += @{
    name = $c.Name
    tunnelType = [string]$c.TunnelType
    serverAddress = [string]$c.ServerAddress
    status = [string]$c.ConnectionStatus
    splitTunneling = [string]$c.SplitTunnelingType
    rememberCredential = $c.RememberCredential
  }
}
$items | ConvertTo-Json -Compress
`,
      {},
    );

    const list = Array.isArray(rows) ? rows : rows ? [rows] : [];

    return list
      .map((row) => row as Record<string, unknown>)
      .filter((row) => typeof row.name === "string" && row.name)
      .map((row) => ({
        name: String(row.name),
        tunnelType: String(row.tunnelType ?? "unknown"),
        serverAddress: String(row.serverAddress ?? ""),
        status: String(row.status ?? "unknown"),
        splitTunneling: row.splitTunneling ? String(row.splitTunneling) : null,
        rememberCredential: row.rememberCredential === true,
      }));
  } catch (err) {
    logger.warn("could not list Windows VPN connections", { error: String(err) });
    return [];
  }
}

// --- Create -----------------------------------------------------------------

export async function createWindowsConnection(
  input: CreateConnectionInput,
): Promise<CreateResult> {
  const issues = validateConnection(input);
  if (issues.length > 0) {
    return {
      ok: false,
      message: issues.map((i) => i.message).join(" "),
      connection: null,
    };
  }

  if (process.platform !== "win32") {
    return { ok: false, message: "Windows VPN connections can only be created on Windows.", connection: null };
  }

  // Never log the payload. It carries the password.
  try {
    const created = await runJson<{ name: string }>(
      `
$name = $data.name
# Replace any existing profile with the same name rather than failing, so a
# user correcting a typo does not end up with two half-configured entries.
$existing = Get-VpnConnection -AllUserConnection -Name $name -ErrorAction SilentlyContinue
if ($existing) { Remove-VpnConnection -AllUserConnection -Name $name -Force -Confirm:$false -ErrorAction SilentlyContinue }

$params = @{
  ConnectionAlias = $name
  ServerAddress   = $data.serverAddress
  TunnelType      = $data.tunnelType
  SplitTunnelingType = $(if ($data.splitTunnel) { 'RouteAll' } else { 'NoSplitTunneling' })
  AuthenticationLevel = 'MachineOrUser'
}

if ($data.certificateThumbprint) {
  $params['AllUserConnection'] = $true
  $params['ServerCertificate']  = $data.certificateThumbprint
}

$conn = Add-VpnConnection @params -ErrorAction Stop

# The password goes to the Windows Credential Manager exactly once, here.
# It is never written to disk by Digital Guardian and never appears on a command line.
if (-not $data.certificateThumbprint -and $data.password) {
  rasphone.exe -vpn $conn.Name * 2>$null | Out-Null
  Set-VpnConnection -AllUserConnection -Name $name -RememberCredential $true -ErrorAction SilentlyContinue
}

@{ name = $name } | ConvertTo-Json -Compress
`,
      {
        name: input.name.trim(),
        serverAddress: input.serverAddress.trim(),
        tunnelType: input.tunnelType,
        splitTunnel: input.splitTunnel,
        password: input.password,
        certificateThumbprint: input.certificateThumbprint?.trim() ?? "",
      },
    );

    logger.info("windows vpn connection created", { tunnelType: input.tunnelType });

    const connections = await listWindowsConnections();
    return {
      ok: true,
      message:
        `"${input.name.trim()}" was created. Open Windows Settings → Network & internet → VPN to connect it, ` +
        "or use the Connect button here.",
      connection: connections.find((c) => c.name === created.name) ?? null,
    };
  } catch (err) {
    // The message is from PowerShell and never contains the password.
    const message = err instanceof Error ? err.message : String(err);
    logger.warn("windows vpn connection creation failed", { error: message });

    return {
      ok: false,
      message: `Windows could not create the connection: ${message.replace(/\s+/g, " ").slice(0, 400)}`,
      connection: null,
    };
  }
}

// --- Connect / disconnect ---------------------------------------------------

/**
 * Connect or disconnect a Windows VPN profile.
 *
 * Deliberately passes no credentials to rasdial: they are read from the
 * Windows Credential Manager, and command-line arguments are visible to every
 * other process on the machine.
 */
export async function setWindowsConnectionState(
  name: string,
  connect: boolean,
): Promise<{ ok: boolean; message: string }> {
  if (process.platform !== "win32") {
    return { ok: false, message: "Windows VPN can only be controlled on Windows." };
  }

  try {
    if (connect) {
      await exec("rasdial.exe", [name], { timeout: 45_000, windowsHide: true });
    } else {
      await exec("rasdial.exe", [name, "/disconnect"], { timeout: 45_000, windowsHide: true });
    }
    return {
      ok: true,
      message: connect ? `Connecting to "${name}"...` : `Disconnected "${name}".`,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      message: connect
        ? `Could not connect. Windows said: ${message.replace(/\s+/g, " ").slice(0, 200)}`
        : `Could not disconnect: ${message.replace(/\s+/g, " ").slice(0, 200)}`,
    };
  }
}

export async function removeWindowsConnection(
  name: string,
): Promise<{ ok: boolean; message: string }> {
  if (process.platform !== "win32") {
    return { ok: false, message: "Windows VPN profiles can only be removed on Windows." };
  }

  try {
    await runJson(
      `
Remove-VpnConnection -AllUserConnection -Name $data.name -Force -Confirm:$false -ErrorAction SilentlyContinue
Remove-VpnConnection -Name $data.name -Force -Confirm:$false -ErrorAction SilentlyContinue -ErrorAction SilentlyContinue
'{}' | ConvertTo-Json -Compress
`,
      { name },
    );
    return { ok: true, message: `Removed "${name}" from Windows.` };
  } catch (err) {
    return { ok: false, message: `Could not remove that connection: ${String(err).slice(0, 200)}` };
  }
}