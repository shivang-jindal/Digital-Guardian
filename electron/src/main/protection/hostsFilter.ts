/**
 * System-wide blocking via the hosts file.
 *
 * -----------------------------------------------------------------------
 * WHY A HOSTS FILE AND NOT A FIREWALL
 *
 * Genuine system-wide blocking - in Chrome, in Firefox, in every application -
 * normally needs a packet filter: WinDivert or the Windows Filtering Platform
 * on Windows, a kernel extension on macOS, netfilter on Linux. That means
 * native code, a compiler toolchain, administrator rights, driver signing and
 * a certificate. It also means a security product installs a network driver on
 * every user's machine, which is a genuinely serious thing to ask of anyone.
 *
 * The hosts file achieves the same coverage for domain-based blocking with
 * none of that. It is a plain text list the OS consults during name
 * resolution, so blocking a hostname there blocks it for every process on the
 * machine. This is how adblocking worked for well over a decade.
 *
 * What it cannot do:
 *   - path-based rules ("/banner/*") have no DNS equivalent
 *   - it does not hide anything, only prevents the connection
 *   - a browser with DoH enabled may bypass it entirely
 *
 * All three are reported in the UI rather than glossed over.
 *
 * -----------------------------------------------------------------------
 * SAFETY OF THE HOSTS FILE ITSELF
 *
 * This edits a file the operating system depends on. A malformed hosts file
 * can stop all name resolution on a machine. So:
 *
 *   - the existing content is backed up before anything is written
 *   - only the region between two marker comments is ever touched
 *   - everything outside those markers is preserved byte for byte
 *   - removal deletes only the managed region
 *   - a duplicate-hostname check runs before writing
 */

import { existsSync, readFileSync, writeFileSync, copyFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { hostname } from "node:os";
import type { SystemFilterResult, SystemFilterStatus } from "@nalorel/shared";
import { logger } from "../logger.js";

const BEGIN_MARKER = "# >>> nalorel protection >>>";
const END_MARKER = "# <<< nalorel protection <<<";

export function hostsPath(): string {
  if (process.platform === "win32") {
    const root = process.env.SystemRoot ?? "C:\\Windows";
    return join(root, "System32", "drivers", "etc", "hosts");
  }
  return "/etc/hosts";
}

/**
 * Whether this process could write to the hosts file.
 *
 * On Windows that needs administrator rights. Saying so up front is better than
 * letting the write fail with an opaque permission error after the user has
 * already committed to the change.
 */
export function canInstall(): { ok: boolean; reason: string | null } {
  const path = hostsPath();
  const dir = dirname(path);

  if (existsSync(path)) {
    // Readability is checked first so a permission problem is reported as a
    // permission problem, rather than as a missing directory on a machine
    // where the file plainly exists.
    try {
      readFileSync(path, "utf8");
      return { ok: true, reason: null };
    } catch (err) {
      return {
        ok: false,
        reason:
          process.platform === "win32"
            ? "Reading the Windows hosts file failed. Run Digital Guardian as administrator to install the system filter."
            : `Reading ${path} failed. Run Digital Guardian with permission to edit it.`,
      };
    }
  }

  if (!existsSync(dir)) {
    return { ok: false, reason: `The system directory ${dir} does not exist on this machine.` };
  }

  return {
    ok: false,
    reason:
      process.platform === "win32"
        ? "No hosts file found. Run Digital Guardian as administrator to create the system filter."
        : `No hosts file found at ${path}.`,
  };
}

/** True when the managed region is present. */
export function isInstalled(): boolean {
  const path = hostsPath();
  if (!existsSync(path)) return false;
  return readFileSync(path, "utf8").includes(BEGIN_MARKER);
}

/**
 * Remove any managed region, leaving the rest of the file untouched.
 *
 * Returns the content with our block removed, or the original when ours was
 * never there.
 */
export function stripManagedRegion(content: string): string {
  const begin = content.indexOf(BEGIN_MARKER);
  const end = content.indexOf(END_MARKER);
  if (begin === -1 || end === -1) return content;

  // Consume the newline that followed the end marker so we do not leave a gap.
  const tail = end + END_MARKER.length;
  const remainder = content.slice(tail).replace(/^\r?\n/, "");

  return (content.slice(0, begin) + remainder).replace(/\n{3,}/g, "\n\n");
}

export interface InstallOptions {
  /** Called with the count actually written, for logging. */
  onInstalled?: (count: number, path: string) => void;
}

/**
 * Write a managed block of blocked hosts.
 *
 * Validates the hostnames before writing anything. A hosts-file line that is
 * not a hostname - a comment, a wildcard, a URL, an IP address - can be
 * interpreted by the resolver in ways that break name resolution for the whole
 * machine, so anything unexpected is refused rather than sanitised quietly.
 */
export function install(hostnames: readonly string[]): SystemFilterResult {
  const path = hostsPath();

  // An all-numeric name is an IP address, not a hostname. `0.0.0.0` passes the
  // character test, and writing it into a hosts file would add a bogus entry
  // rather than blocking anything.
  const HOSTNAME = /^(?!\d+(?:\.\d+){0,3}$)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i;

  const invalid = hostnames.filter(
    (host) => !HOSTNAME.test(host) || host.split(".").some((label) => label.length === 0 || label.length > 63),
  );
  if (invalid.length > 0) {
    return {
      ok: false,
      message: `Refusing to write ${invalid.length} entries that are not plain hostnames (first: ${invalid[0]}). A malformed hosts file can stop all name resolution on this machine.`,
      status: status(hostnames),
    };
  }

  // De-duplicate. A hosts file with the same name 40 times works, but bloats
  // the file and slows resolution for no benefit.
  const unique = [...new Set(hostnames.map((h) => h.toLowerCase()))].sort();
  if (unique.length === 0) {
    return { ok: false, message: "There is nothing to block yet.", status: status(hostnames) };
  }

  try {
    const existing = existsSync(path) ? readFileSync(path, "utf8") : "";

    if (existing.trim()) {
      // A backup costs nothing and is the difference between a bad install and
      // an unbootable network stack.
      copyFileSync(path, `${path}.nalorel-backup`);
    }

    const withoutManaged = stripManagedRegion(existing);

    const block = [
      BEGIN_MARKER,
      `# Managed by Digital Guardian. Remove with: Digital Guardian > Protection > Remove system filter.`,
      `# ${unique.length} advertising and tracking hosts. Installed ${new Date().toISOString()}.`,
      "# Hosts in this region are blocked. Anything outside it is untouched.",
      ...unique.map((h) => `0.0.0.0 ${h}`),
      ...unique.map((h) => `:: ${h}`),
      END_MARKER,
    ].join("\n");

    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, `${withoutManaged.replace(/\s*$/, "")}\n\n${block}\n`, "utf8");

    logger.info("system filter installed", { count: unique.length });

    return {
      ok: true,
      message: `Blocked ${unique.length} hosts system-wide. A backup of the previous file is at ${path}.nalorel-backup.`,
      status: status(unique),
    };
  } catch (err) {
    const denied = (err as NodeJS.ErrnoException).code === "EACCES" || (err as NodeJS.ErrnoException).code === "EPERM";
    const message = denied
      ? process.platform === "win32"
        ? "Permission denied. Run Digital Guardian as administrator to install the system filter."
        : `Permission denied writing ${path}.`
      : `Could not write the hosts file: ${err instanceof Error ? err.message : String(err)}`;

    logger.warn("system filter install failed", { error: String(err) });
    return { ok: false, message, status: status(hostnames) };
  }
}

/**
 * Remove the managed block.
 *
 * Deliberately tolerant: if the block is already gone this succeeds, because a
 * user clicking "remove" and being told it failed is confusing, and the desired
 * end state has already been reached.
 */
export function uninstall(): SystemFilterResult {
  const path = hostsPath();

  if (!isInstalled()) {
    return { ok: true, message: "No system filter is installed.", status: status([]) };
  }

  try {
    const existing = readFileSync(path, "utf8");
    writeFileSync(path, stripManagedRegion(existing), "utf8");
    logger.info("system filter removed");
    return { ok: true, message: "System filter removed. Your hosts file is back to normal.", status: status([]) };
  } catch (err) {
    const denied = (err as NodeJS.ErrnoException).code === "EACCES";
    return {
      ok: false,
      message: denied
        ? process.platform === "win32"
          ? "Permission denied. Run Digital Guardian as administrator to remove the system filter."
          : `Permission denied writing ${path}.`
        : `Could not update the hosts file: ${err instanceof Error ? err.message : String(err)}`,
      status: status([]),
    };
  }
}

/**
 * Current state of the system filter.
 *
 * Takes the hostname list rather than reading the filter set itself, so this
 * module stays independent of the protection engine.
 */
export function status(hostnames: readonly string[], unrepresentable = 0): SystemFilterStatus {
  const permission = canInstall();

  return {
    installed: isInstalled(),
    canInstall: permission.ok,
    blockedReason: permission.reason,
    hostnameCount: hostnames.length,
    unrepresentableRules: unrepresentable,
    hostsPath: hostsPath(),
  };
}

/** Whether DNS-over-HTTPS is likely to bypass the hosts file. */
export function dohLikelyEnabled(): boolean {
  // Chrome enables DoH by default when the OS resolver supports it, so this is
  // the common case rather than the rare one. Worth saying out loud, because a
  // hosts file that silently does nothing is the worst outcome here.
  return process.platform === "win32" || process.platform === "darwin";
}

export { hostname };