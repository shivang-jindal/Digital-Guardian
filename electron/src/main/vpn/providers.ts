/**
 * Commercial VPN provider presets.
 *
 * -----------------------------------------------------------------------
 * WHY NO CREDENTIALS ARE IN HERE
 *
 * Commercial providers deliberately do not publish manual-setup usernames and
 * passwords. You sign in to your own account, open a page whose name varies
 * ("Manual setup", "Service credentials", "Advanced settings"), and the
 * credentials are there. They rotate periodically, which is the whole point:
 * credentials printed on a website would be harvested within days.
 *
 * So Digital Guardian cannot ship any, and does not try. What it does is the part that
 * is genuinely useful and that every provider's own guide makes you do by hand:
 * tell you which protocols your provider supports, tell you exactly where in
 * your account the credentials live, then take what you enter and configure
 * the connection.
 *
 * This is the same arrangement ChromeOS and Windows use for built-in VPN.
 *
 * -----------------------------------------------------------------------
 * HONESTY ABOUT THIS DATA
 *
 * Protocol support and IANA default ports are stable facts. The account-page
 * name is not - providers rename them, and this list will go stale.
 *
 * Every entry therefore carries `credentialsPage`, which is a description of
 * where to look rather than a URL that might 404, and the interface says
 * plainly that these are the user's own provider's details and may change. A
 * confident-looking but wrong server address produces a connection that
 * silently never comes up, which is worse than being told where to look.
 *
 * NO AFFILIATE. None of these companies pay for appearing here, and Digital Guardian
 * takes nothing from any connection made through this feature.
 */

export type ProviderProtocol = "ikev2" | "l2tp" | "openvpn" | "wireguard" | "shadowsocks";

export interface VpnProvider {
  id: string;
  name: string;
  /** One line on who this is, for someone deciding whether they have an account. */
  note: string;
  protocols: ProviderProtocol[];
  /**
   * Where in the provider's own account the manual credentials are kept.
   *
   * Described rather than linked, because these pages move and a dead link
   * reads as the app being broken.
   */
  credentialsPage: string;
  /** Documentation for manual setup, which providers keep stable. */
  docsUrl: string;
  /**
   * Whether the provider hands out per-device keys rather than a shared
   * username and password. Mullvad and IVPN work this way, and it changes the
   * whole flow: there is nothing to type, you download a config per device.
   */
  perDeviceKeys: boolean;
  /** True when the provider requires a downloaded certificate for IKEv2. */
  ikev2NeedsCertificate: boolean;
}

export const PROVIDERS: readonly VpnProvider[] = [
  {
    id: "nordvpn",
    name: "NordVPN",
    note: "Large provider, widely used, supports every common protocol.",
    protocols: ["openvpn", "wireguard", "ikev2", "l2tp"],
    credentialsPage:
      "Sign in on your provider's site, open Account, then Advanced settings → NordVPN manual setup. The username and password there are for manual connections only and differ from your account login.",
    docsUrl: "https://nordvpn.com/blog/how-to-set-up-a-vpn/",
    perDeviceKeys: false,
    ikev2NeedsCertificate: true,
  },
  {
    id: "surfshark",
    name: "Surfshark",
    note: "Supports WireGuard and IKEv2 as well as OpenVPN.",
    protocols: ["openvpn", "wireguard", "ikev2"],
    credentialsPage:
      "Sign in, then open the manual setup section from your account menu. You will need a separate username and password for manual connections.",
    docsUrl: "https://surfshark.com/blog/how-to-setup-a-vpn",
    perDeviceKeys: false,
    ikev2NeedsCertificate: true,
  },
  {
    id: "expressvpn",
    name: "ExpressVPN",
    note: "Long-established, with guides for routers and other devices.",
    protocols: ["openvpn", "ikev2", "l2tp"],
    credentialsPage:
      "Sign in, then look for Manual setup or VPN router configuration on your account page. Manual credentials are listed separately from your account login.",
    docsUrl: "https://www.expressvpn.com/support/",
    perDeviceKeys: false,
    ikev2NeedsCertificate: true,
  },
  {
    id: "protonvpn",
    name: "ProtonVPN",
    note: "Swiss provider, strong privacy record.",
    protocols: ["openvpn", "wireguard", "ikev2"],
    credentialsPage:
      "Sign in and open your account's Downloads or VPN configuration section, where each server has its own configuration file.",
    docsUrl: "https://protonvpn.com/support/vpn-servers",
    perDeviceKeys: false,
    ikev2NeedsCertificate: true,
  },
  {
    id: "mullvad",
    name: "Mullvad",
    note: "No username or password at all. Every device gets its own key.",
    protocols: ["wireguard", "openvpn"],
    credentialsPage:
      "Sign in, open Downloads, and get a WireGuard key or OpenVPN configuration for each device separately. There is no shared username and password to copy.",
    docsUrl: "https://mullvad.net/en/help/",
    perDeviceKeys: true,
    ikev2NeedsCertificate: false,
  },
  {
    id: "windscribe",
    name: "Windscribe",
    note: "Supports IKEv2, which avoids needing a config file.",
    protocols: ["openvpn", "wireguard", "ikev2"],
    credentialsPage:
      "Sign in and use the configuration generator on your account page to produce a config for your device.",
    docsUrl: "https://windscribe.com/knowledge-base/manual-setup",
    perDeviceKeys: false,
    ikev2NeedsCertificate: false,
  },
  {
    id: "pia",
    name: "Private Internet Access",
    note: "Long-running provider with OpenVPN and WireGuard.",
    protocols: ["openvpn", "wireguard"],
    credentialsPage:
      "Sign in and download the OpenVPN or WireGuard configuration for the server you want.",
    docsUrl: "https://helpdesk.privateinternetaccess.com/",
    perDeviceKeys: false,
    ikev2NeedsCertificate: false,
  },
  {
    id: "ivpn",
    name: "IVPN",
    note: "Per-device keys rather than a shared login.",
    protocols: ["wireguard", "openvpn"],
    credentialsPage:
      "Sign in and generate a WireGuard key or OpenVPN configuration per device from your account.",
    docsUrl: "https://www.ivpn.net/en/setup/",
    perDeviceKeys: true,
    ikev2NeedsCertificate: false,
  },
  {
    id: "cyberghost",
    name: "CyberGhost",
    note: "Supports IKEv2 for devices without a VPN app.",
    protocols: ["openvpn", "wireguard", "ikev2"],
    credentialsPage:
      "Sign in and open the manual connection settings on your account page for your device's credentials.",
    docsUrl: "https://support.cyberghost.com/",
    perDeviceKeys: false,
    ikev2NeedsCertificate: true,
  },
  {
    id: "vyprvpn",
    name: "VyprVPN",
    note: "Supports IKEv2 and L2TP for manual configuration.",
    protocols: ["openvpn", "ikev2", "l2tp"],
    credentialsPage:
      "Sign in and find your manual setup username and password under your account's connection details.",
    docsUrl: "https://www.vyprvpn.com/support/",
    perDeviceKeys: false,
    ikev2NeedsCertificate: true,
  },
];

export interface ProtocolInfo {
  protocol: ProviderProtocol;
  name: string;
  /** Default port, from the IANA registry where one exists. */
  defaultPort: number;
  /** Whether Windows can create this natively, with no extra software. */
  windowsNative: boolean;
  /** What the user must obtain to configure it. */
  requires: string;
  tradeOff: string;
}

export const PROTOCOLS: readonly ProtocolInfo[] = [
  {
    protocol: "ikev2",
    name: "IKEv2",
    defaultPort: 500,
    windowsNative: true,
    requires:
      "Your provider's manual username and password. Some providers also need a certificate file they give you for IKEv2 specifically.",
    tradeOff:
      "Built into Windows, so nothing extra is installed, and it reconnects quickly when you change network. Needs a certificate on some providers, which is the extra step.",
  },
  {
    protocol: "l2tp",
    name: "L2TP",
    defaultPort: 1701,
    windowsNative: true,
    requires: "Your provider's manual username and password.",
    tradeOff:
      "Built into Windows and simple, but slower than IKEv2 and offers no extra protection over the encryption IPsec already provides.",
  },
  {
    protocol: "openvpn",
    name: "OpenVPN",
    defaultPort: 1194,
    windowsNative: false,
    requires:
      "A .ovpn configuration file downloaded from your provider's account page, plus their OpenVPN client software.",
    tradeOff:
      "The most widely supported and the best choice on networks that block other protocols, but it needs software installed.",
  },
  {
    protocol: "wireguard",
    name: "WireGuard",
    defaultPort: 51820,
    windowsNative: false,
    requires: "A .conf file and a key pair from your provider's account page, plus the WireGuard client.",
    tradeOff:
      "The fastest and simplest of the modern protocols, with the smallest amount of code to audit. Needs the WireGuard client.",
  },
  {
    protocol: "shadowsocks",
    name: "Shadowsocks / access key",
    defaultPort: 8388,
    windowsNative: false,
    requires: "An access key starting with ss://, plus a compatible client.",
    tradeOff:
      "Used by Outline and similar services. Simple and quick, but not built into any operating system.",
  },
];

export function findProvider(id: string): VpnProvider | null {
  return PROVIDERS.find((p) => p.id === id) ?? null;
}

export function findProtocol(protocol: ProviderProtocol): ProtocolInfo | null {
  return PROTOCOLS.find((p) => p.protocol === protocol) ?? null;
}

/**
 * Whether Digital Guardian can configure this protocol end to end on this machine.
 *
 * "Windows native" means the operating system creates the connection, so
 * Digital Guardian can drive it. Everything else needs software the user must install
 * from their provider first.
 */
export function canConfigureHere(protocol: ProviderProtocol): boolean {
  return process.platform === "win32" && findProtocol(protocol)?.windowsNative === true;
}