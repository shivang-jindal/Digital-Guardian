/**
 * Protection types shared between the main process and the renderer.
 *
 * Kept in `shared` rather than in the engine so the renderer can describe what
 * it received without importing any main-process code.
 */

export type ProtectionCategory =
  | "advertising"
  | "analytics"
  | "social"
  | "fingerprinting"
  | "cryptomining"
  | "cookie-consent";

/** A single third-party subresource found in a document. */
export interface ResourceRequest {
  url: string;
  host: string;
  kind: "script" | "image" | "stylesheet" | "font" | "frame" | "xhr" | "other";
  blocked: boolean;
  category: ProtectionCategory | null;
  reason: string | null;
  thirdParty: boolean;
}

export interface ProtectionReport {
  pageUrl: string;
  pageHost: string;
  requests: ResourceRequest[];
  blockedCount: number;
  trackerCount: number;
  thirdParties: string[];
  /**
   * True when tracking hosts are present even if nothing was blocked.
   *
   * Separate from `blockedCount` on purpose: "0 blocked" reads like a clean
   * page, and often is not.
   */
  trackersPresent: boolean;
  /** Things this engine cannot do, stated plainly rather than hidden. */
  limitations: string[];
}

/** Result of fetching and cleaning a page. */
export interface CleanedPage {
  report: ProtectionReport;
  /** The readable text of the page after blocked subresources were removed. */
  text: string;
  /** The cleaned HTML, for a preview pane. */
  html: string;
}

/** State of the system-wide hosts filter. */
export interface SystemFilterStatus {
  /** Whether a hosts filter is currently installed. */
  installed: boolean;
  /** Whether this process can install one (needs administrator on Windows). */
  canInstall: boolean;
  /** Human-readable reason installation is unavailable, when it is. */
  blockedReason: string | null;
  /** Number of hostnames the current lists would block. */
  hostnameCount: number;
  /**
   * Rules that exist in the filter lists but cannot be expressed in DNS.
   *
   * Reported rather than hidden: otherwise the system-wide count would look
   * like a smaller version of the in-app count for no visible reason.
   */
  unrepresentableRules: number;
  /** Where the hosts file lives on this platform. */
  hostsPath: string;
}

export interface SystemFilterResult {
  ok: boolean;
  message: string;
  status: SystemFilterStatus;
}