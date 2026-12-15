/**
 * VPN types shared between the main process and the renderer.
 */

export type VpnProtocol = "wireguard" | "openvpn" | "outline" | "pptp";

export interface VpnValidationIssue {
  severity: "error" | "warning";
  message: string;
  remedy: string | null;
}

export interface ProtocolInfo {
  name: string;
  tagline: string;
  /** What the protocol is good for, and what it cannot do. */
  detail: string;
  /** What the user should paste or choose. */
  configHint: string;
  supported: boolean;
}

/**
 * Result of parsing a pasted or chosen configuration.
 *
 * `blocked` is set for protocols this build refuses outright, with the reason.
 */
export interface VpnParseResult {
  ok: boolean;
  /** Non-secret summary of what was understood. Never includes key material. */
  summary: string | null;
  server: string | null;
  protocol: VpnProtocol | null;
  issues: VpnValidationIssue[];
  blocked: { protocol: VpnProtocol; reason: string } | null;
}

/**
 * A stored profile, as the renderer sees it.
 *
 * Deliberately contains no key material. The interface shows enough to tell
 * profiles apart; the secret itself never crosses the bridge.
 */
export interface VpnProfileSummary {
  id: string;
  label: string;
  protocol: VpnProtocol;
  server: string | null;
  addedAt: number;
  lastUsedAt: number | null;
  /** Unused long enough that the provider may have rotated the key. */
  possiblyExpired: boolean;
}

// --- Commercial VPN providers -----------------------------------------------

export type ProviderProtocol = "ikev2" | "l2tp" | "openvpn" | "wireguard" | "shadowsocks";

export interface VpnProvider {
  id: string;
  name: string;
  note: string;
  protocols: ProviderProtocol[];
  /**
   * Where in the provider's own account the manual credentials live.
   *
   * Described rather than linked: providers rename these pages, and a dead
   * link reads as the app being broken.
   */
  credentialsPage: string;
  docsUrl: string;
  /**
   * The provider hands out per-device keys instead of a shared username and
   * password. There is nothing to type for such a provider.
   */
  perDeviceKeys: boolean;
  ikev2NeedsCertificate: boolean;
}

export interface ProviderProtocolInfo {
  protocol: ProviderProtocol;
  name: string;
  /** IANA default port. */
  defaultPort: number;
  /** Whether Windows can create this with no extra software. */
  windowsNative: boolean;
  requires: string;
  tradeOff: string;
  /** Whether Digital Guardian can configure this end to end on the current machine. */
  canConfigureHere: boolean;
}

// --- Windows native VPN -----------------------------------------------------

export type WindowsTunnelType = "IKEv2" | "SSTP" | "L2TP";

export interface WindowsVpnAvailability {
  available: boolean;
  cmdlets: string[];
  servicesRunning: string[];
  /** Why it is unavailable, in words the user can act on. */
  reason: string | null;
  supportedTypes: WindowsTunnelType[];
  /** Why PPTP is not created. */
  pptpReason: string;
}

export interface WindowsConnection {
  name: string;
  tunnelType: string;
  serverAddress: string;
  /** Windows' own view: Connected, Disconnected, Connecting. */
  status: string;
  splitTunneling: string | null;
  /** Whether Windows has stored the credentials. Never the credentials. */
  rememberCredential: boolean | null;
}

export interface TunnelStatus {
  /**
   * Whether a tunnel is present, measured from the machine. Never set from
   * something the user asked for.
   */
  connected: boolean;
  interfaces: string[];
  /**
   * Whether the default route uses a tunnel.
   *
   * False alongside `connected: true` is the dangerous combination: the tunnel
   * is up but traffic is not using it.
   */
  routingThroughTunnel: boolean;
  method: string;
  note: string | null;
  checkedAt: number;
}