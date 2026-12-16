/**
 * VPN: validate your own configurations.
 *
 * Two things this page deliberately does not do, because it cannot:
 *
 *   - **It does not create a tunnel.** That needs a driver or kernel module,
 *     and no amount of code here changes that. To connect, you use your
 *     provider's own client.
 *   - **It does not include a VPN.** No provider is bundled, no credentials
 *     are shipped, and nothing here contacts a VPN company.
 *
 * What it does instead is the part that is genuinely hard to get right without
 * help: checking that a configuration will actually work *before* you spend an
 * evening failing to connect with it, and telling you whether your traffic is
 * genuinely going through a tunnel right now.
 */

import { useCallback, useEffect, useState } from "react";
import { Button, Card, ErrorBanner, NoticeBanner, PageHeader, ScopeNotice, Spinner } from "../components/ui";
import { api } from "../lib/api";
import type {
  ProtocolInfo,
  ProviderProtocolInfo,
  TunnelStatus,
  VpnParseResult,
  VpnProfileSummary,
  VpnProvider,
  WindowsConnection,
  WindowsVpnAvailability,
} from "@nalorel/shared";

const PROTOCOL_ORDER: Record<string, number> = {
  WireGuard: 0,
  OpenVPN: 1,
  Outline: 2,
  PPTP: 3,
};

export function Vpn() {
  const [protocols, setProtocols] = useState<ProtocolInfo[]>([]);
  const [profiles, setProfiles] = useState<VpnProfileSummary[]>([]);
  const [status, setStatus] = useState<TunnelStatus | null>(null);

  const [source, setSource] = useState("");
  const [label, setLabel] = useState("");
  const [parsed, setParsed] = useState<VpnParseResult | null>(null);

  // --- Windows native -----------------------------------------------------
  const [providers, setProviders] = useState<VpnProvider[]>([]);
  const [protocolInfo, setProtocolInfo] = useState<ProviderProtocolInfo[]>([]);
  const [pickedProvider, setPickedProvider] = useState<VpnProvider | null>(null);
  const [pickedProtocol, setPickedProtocol] = useState<string>("");

  const [winAvailable, setWinAvailable] = useState<WindowsVpnAvailability | null>(null);
  const [winError, setWinError] = useState<string | null>(null);
  const [providersError, setProvidersError] = useState<string | null>(null);
  const [winConnections, setWinConnections] = useState<WindowsConnection[]>([]);
  const [showForm, setShowForm] = useState(false);
  const [form, setForm] = useState({
    name: "",
    serverAddress: "",
    tunnelType: "IKEv2",
    username: "",
    password: "",
    splitTunnel: false,
    /** Machine-certificate authentication, which needs no password. */
    certificateThumbprint: "",
  });

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [list, stored] = await Promise.all([api.vpnProtocols(), api.vpnListProfiles()]);
      setProtocols(list.sort((a, b) => (PROTOCOL_ORDER[a.name] ?? 9) - (PROTOCOL_ORDER[b.name] ?? 9)));
      setProfiles(stored);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not read the VPN status.");
    }
  }, []);

  const loadWindows = useCallback(async () => {
    try {
      const available = await api.vpnWindowsAvailability();
      setWinAvailable(available);
      setWinError(null);
      setWinConnections(available.available ? await api.vpnWindowsList() : []);
    } catch (err) {
      // Absence here is not fatal: the config-checking half still works. But it
      // must read as unavailable rather than as an endless "checking" state.
      setWinAvailable(null);
      setWinError(err instanceof Error ? err.message : "Windows VPN status could not be read.");
    }
  }, []);

  const loadProviders = useCallback(async () => {
    try {
      const result = await api.vpnProviders();
      setProviders(result.providers);
      setProtocolInfo(result.protocols);
      setProvidersError(null);
    } catch (err) {
      setProviders([]);
      setProtocolInfo([]);
      setProvidersError(err instanceof Error ? err.message : "The VPN provider catalogue could not be loaded.");
    }
  }, []);

  useEffect(() => {
    void load();
    void loadWindows();
    void loadProviders();
  }, [load, loadWindows, loadProviders]);

  async function createWindows() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const result = await api.vpnWindowsCreate(form);
      if (result.ok) {
        setNotice(result.message);
        // The password is cleared from component state immediately. After this
        // point it lives only in the Windows Credential Manager.
        setForm({ name: "", serverAddress: "", tunnelType: "IKEv2", username: "", password: "", splitTunnel: false, certificateThumbprint: "" });
        setShowForm(false);
        await loadWindows();
      } else {
        setError(result.message);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "That connection could not be created.");
    } finally {
      setBusy(false);
    }
  }

  async function checkTunnel() {
    setBusy(true);
    try {
      setStatus(await api.vpnTunnelStatus());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not read the network state.");
    } finally {
      setBusy(false);
    }
  }

  async function validate() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      setParsed(await api.vpnValidateText(source));
    } catch (err) {
      setError(err instanceof Error ? err.message : "That configuration could not be checked.");
    } finally {
      setBusy(false);
    }
  }

  async function chooseFile() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const result = await api.vpnValidateFile();
      // A cancelled dialog returns an empty result, which is not a failure.
      if (result.protocol === null && result.issues.length === 0 && !result.blocked) return;
      setParsed(result);
    } catch (err) {
      setError(err instanceof Error ? err.message : "That file could not be read.");
    } finally {
      setBusy(false);
    }
  }

  async function save() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const result = await api.vpnAddProfile(label, source);
      if (result.ok) {
        setNotice(`${result.message} It is encrypted using this computer's credential store.`);
        setSource("");
        setLabel("");
        setParsed(null);
        await load();
      } else {
        setError(result.message);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "That profile could not be saved.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <PageHeader
        title="VPN"
        description="Check that a configuration will work, and see whether your traffic is actually going through a tunnel."
      />

      <div className="max-w-2xl space-y-5">
        {error && <ErrorBanner message={error} onRetry={load} />}
        {notice && <NoticeBanner>{notice}</NoticeBanner>}

        {/* --- The honest opening ------------------------------------------ */}
        <Card>
          <h2 className="dg-card-title">What this does, and does not do</h2>
          <ul className="mt-4 space-y-2.5 text-[13.5px] leading-relaxed text-ink-3">
            <li>
              <strong className="text-ink-2">It uses the tunnel already in Windows.</strong>{" "}
              Windows ships a signed VPN implementation. Digital Guardian drives that rather than installing an unsigned driver
              on your machine.
            </li>
            <li>
              <strong className="text-ink-2">It checks your configuration files.</strong> Your
              own file, from a provider you chose. Errors explained in plain English.
            </li>
            <li>
              <strong className="text-ink-2">It includes no VPN.</strong> Nothing is bundled,
              no credentials are shipped, and Digital Guardian never contacts a VPN company.
            </li>
          </ul>
        </Card>

        {/* --- Provider picker --------------------------------------------- */}
        <Card>
          <h2 className="dg-card-title">Set up your VPN provider</h2>
          <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
            Pick the provider you already pay for. You will need the manual-setup credentials from your own account —
            Digital Guardian has no relationship with any of these companies, takes nothing from any connection, and holds none
            of your credentials.
          </p>

          {!providers.length ? (
            providersError ? (
              <p className="dg-callout-warn mt-4">{providersError}</p>
            ) : (
              <Spinner label="Loading providers" />
            )
          ) : (
            <>
              <ul className="mt-4 divide-y divide-line">
                {providers.map((provider) => (
                  <li key={provider.id} className="py-3.5">
                    <button
                      type="button"
                      className="-mx-2 w-[calc(100%+1rem)] px-2 py-1 text-left transition-colors hover:bg-sunk/60"
                      onClick={() => {
                        setPickedProvider(provider);
                        // Default to the strongest protocol the provider offers.
                        const preferred =
                          provider.protocols.find((p) => p === "ikev2") ??
                          provider.protocols.find((p) => p === "wireguard") ??
                          provider.protocols[0] ??
                          "";
                        setPickedProtocol(preferred);
                        setForm({
                          name: provider.name,
                          serverAddress: "",
                          tunnelType: preferred === "l2tp" ? "L2TP" : "IKEv2",
                          username: "",
                          password: "",
                          splitTunnel: false,
                          certificateThumbprint: "",
                        });
                      }}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-[14px] font-medium">{provider.name}</span>
                        <span className="flex flex-wrap gap-1.5">
                          {provider.protocols.map((protocol) => (
                            <span
                              key={protocol}
                              className="dg-badge dg-badge-neutral"
                            >
                              {protocol}
                            </span>
                          ))}
                        </span>
                      </div>
                      <p className="mt-1 text-[12px] leading-relaxed text-ink-4">
                        {provider.note}
                      </p>
                    </button>
                  </li>
                ))}
              </ul>

              {pickedProvider && (
                <div className="mt-4 border border-line p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[13.5px] font-semibold">{pickedProvider.name}</span>
                    <Button
                      variant="ghost"
                      onClick={() => {
                        setPickedProvider(null);
                        setForm((f) => ({ ...f, password: "" }));
                      }}
                    >
                      Change provider
                    </Button>
                  </div>

                  <div className="mt-4 border-l-2 border-brand pl-3.5">
                    <div className="text-[13px] font-medium">Where to get your credentials</div>
                    <p className="mt-1 text-[12.5px] leading-relaxed text-ink-3">
                      {pickedProvider.credentialsPage}
                    </p>
                    <a
                      href={pickedProvider.docsUrl}
                      onClick={(e) => {
                        e.preventDefault();
                        void api.openExternal(pickedProvider.docsUrl);
                      }}
                      className="mt-1.5 inline-block text-[12.5px] text-brand underline"
                    >
                      Open their setup guide
                    </a>
                  </div>

                  {pickedProvider.perDeviceKeys ? (
                    <p className="dg-callout-warn mt-4">
                      {pickedProvider.name} does not use a shared username and password. Download the configuration file
                      for each device from your account, then use &quot;Check a configuration&quot; below to validate it
                      before installing.
                    </p>
                  ) : (
                    <>
                      <div className="mt-4">
                        <label htmlFor="pick-protocol" className="dg-label">
                          Protocol
                        </label>
                        <select
                          id="pick-protocol"
                          className="dg-input"
                          value={pickedProtocol}
                          onChange={(e) => {
                            setPickedProtocol(e.target.value);
                            setForm({
                              ...form,
                              tunnelType: e.target.value === "l2tp" ? "L2TP" : "IKEv2",
                            });
                          }}
                        >
                          {pickedProvider.protocols.map((protocol) => {
                            const info = protocolInfo.find((p) => p.protocol === protocol);
                            return (
                              <option key={protocol} value={protocol}>
                                {info?.name ?? protocol}
                                {info && !info.canConfigureHere ? " (needs extra software)" : ""}
                              </option>
                            );
                          })}
                        </select>
                      </div>

                      {(() => {
                        const info = protocolInfo.find((p) => p.protocol === pickedProtocol);
                        if (!info) return null;
                        return (
                          <div className="mt-3 space-y-2 text-[12.5px] leading-relaxed text-ink-4">
                            <p>
                              <span className="font-medium text-ink-2">You will need: </span>
                              {info.requires}
                            </p>
                            <p>
                              <span className="font-medium text-ink-2">Trade-off: </span>
                              {info.tradeOff}
                            </p>
                            {!info.canConfigureHere && (
                              <p className="border-l-2 border-warn bg-warn-tint px-3 py-2 text-warn-tint-ink">
                                Digital Guardian cannot create this one for you — it needs the provider&apos;s own client
                                installed first. Download the configuration file from your account, install their client,
                                then use &quot;Check a configuration&quot; below to make sure the file is right.
                              </p>
                            )}
                          </div>
                        );
                      })()}
                    </>
                  )}
                </div>
              )}
            </>
          )}
        </Card>

        {/* --- Windows native VPN ------------------------------------------- */}
        <Card>
          <h2 className="dg-card-title">Your connections on this computer</h2>
          <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
            Uses the tunnel built into Windows, so the connection also appears in Settings → Network &amp; internet → VPN.
          </p>

          {winAvailable === null ? (
            winError ? (
              <p className="dg-callout-warn mt-4">
                {winError} The configuration checks below still work.
              </p>
            ) : (
              <Spinner label="Checking Windows VPN" />
            )
          ) : !winAvailable.available ? (
            <p className="dg-callout-warn mt-4">
              {winAvailable.reason}
            </p>
          ) : (
            <>
              <p className="mt-3 text-[11.5px] text-ink-4">
                Windows VPN available · services: {winAvailable.servicesRunning.join(", ") || "on demand"}
              </p>

              {winConnections.length === 0 ? (
                <p className="dg-hint mt-4">No VPN connections on this computer yet.</p>
              ) : (
                <ul className="mt-4 divide-y divide-line">
                  {winConnections.map((connection) => {
                    const connected = connection.status.toLowerCase() === "connected";
                    return (
                      <li key={connection.name} className="flex flex-wrap items-center justify-between gap-3 py-3.5">
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-[13.5px] font-medium">{connection.name}</span>
                            <span
                              className={`dg-badge ${
                                connected ? "dg-badge-success" : "dg-badge-neutral"
                              }`}
                            >
                              {connection.status}
                            </span>
                          </div>
                          <div className="mt-0.5 text-[11.5px] break-all text-ink-4">
                            {connection.tunnelType} · {connection.serverAddress}
                            {connection.rememberCredential && " · credentials stored by Windows"}
                          </div>
                        </div>
                        <div className="flex shrink-0 gap-1.5">
                          <Button
                            variant="secondary"
                            onClick={async () => {
                              const result = await (
                                connected
                                  ? api.vpnWindowsDisconnect(connection.name)
                                  : api.vpnWindowsConnect(connection.name)
                              );
                              if (result.ok) setNotice(result.message);
                              else setError(result.message);
                              await loadWindows();
                            }}
                          >
                            {connected ? "Disconnect" : "Connect"}
                          </Button>
                          <Button
                            variant="danger"
                            onClick={async () => {
                              if (!window.confirm(`Remove the VPN connection "${connection.name}" from Windows?`)) return;
                              const result = await api.vpnWindowsRemove(connection.name);
                              if (result.ok) setNotice(result.message);
                              else setError(result.message);
                              await loadWindows();
                            }}
                          >
                            Remove
                          </Button>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}

              {!showForm ? (
                <Button className="mt-4" onClick={() => setShowForm(true)}>
                  Add a connection
                </Button>
              ) : (
                <div className="mt-4 border-t border-line pt-4">
                  <div className="space-y-3">
                    <div>
                      <label htmlFor="win-name" className="dg-label">
                        Connection name
                      </label>
                      <input
                        id="win-name"
                        className="dg-input"
                        placeholder="Work VPN"
                        value={form.name}
                        onChange={(e) => setForm({ ...form, name: e.target.value })}
                      />
                    </div>

                    <div>
                      <label htmlFor="win-server" className="dg-label">
                        Server address
                      </label>
                      <input
                        id="win-server"
                        className="dg-input"
                        placeholder="vpn.example.com"
                        value={form.serverAddress}
                        onChange={(e) => setForm({ ...form, serverAddress: e.target.value })}
                        spellCheck={false}
                      />
                    </div>

                    <div>
                      <label htmlFor="win-type" className="dg-label">
                        Type
                      </label>
                      <select
                        id="win-type"
                        className="dg-input"
                        value={form.tunnelType}
                        onChange={(e) => setForm({ ...form, tunnelType: e.target.value })}
                      >
                        {winAvailable.supportedTypes.map((type) => (
                          <option key={type} value={type}>
                            {type}
                          </option>
                        ))}
                      </select>
                    </div>

                    <div>
                      <label htmlFor="win-user" className="dg-label">
                        Username
                      </label>
                      <input
                        id="win-user"
                        className="dg-input"
                        placeholder={'EXAMPLE\\jsmith'}
                        value={form.username}
                        onChange={(e) => setForm({ ...form, username: e.target.value })}
                        autoComplete="off"
                      />
                    </div>

                    <div>
                      <label htmlFor="win-pass" className="dg-label">
                        Password
                      </label>
                      <input
                        id="win-pass"
                        type="password"
                        className="dg-input"
                        placeholder={form.certificateThumbprint ? "Not needed with a certificate" : ""}
                        value={form.password}
                        disabled={Boolean(form.certificateThumbprint)}
                        onChange={(e) => setForm({ ...form, password: e.target.value })}
                        autoComplete="off"
                      />
                    </div>

                    <details className="text-[12.5px]">
                      <summary className="cursor-pointer text-ink-3">
                        Use a certificate instead of a password
                      </summary>
                      <div className="mt-2.5">
                        <label htmlFor="win-thumb" className="dg-label">
                          Certificate thumbprint
                        </label>
                        <input
                          id="win-thumb"
                          className="dg-input font-mono text-[11.5px]"
                          placeholder="40 hex characters"
                          value={form.certificateThumbprint}
                          onChange={(e) => setForm({ ...form, certificateThumbprint: e.target.value })}
                          spellCheck={false}
                        />
                        <p className="dg-hint">
                          Installed certificates can be found in certmgr.msc under Personal → Certificates. 40
                          hexadecimal characters.
                        </p>
                      </div>
                    </details>

                    <div className="flex items-start gap-3">
                      <input
                        id="win-split"
                        type="checkbox"
                        checked={!form.splitTunnel}
                        onChange={(e) => setForm({ ...form, splitTunnel: !e.target.checked })}
                        className="mt-1 h-4 w-4 accent-brand"
                      />
                      <div>
                        <label htmlFor="win-split" className="text-[13.5px] font-medium">
                          Send all traffic through the VPN
                        </label>
                        <p className="mt-1 text-[12px] leading-relaxed text-ink-4">
                          On by default, and worth leaving on. Split tunnelling silently leaves DNS and some traffic
                          outside the tunnel, which is the most common way people believe they are protected and are not.
                        </p>
                      </div>
                    </div>
                  </div>

                  <div className="mt-4 flex flex-wrap gap-2">
                    <Button
                      loading={busy}
                      disabled={
                        !form.name.trim() ||
                        !form.serverAddress.trim() ||
                        !form.username.trim() ||
                        (!form.password && !form.certificateThumbprint)
                      }
                      onClick={createWindows}
                    >
                      Create it
                    </Button>
                    <Button
                      variant="ghost"
                      onClick={() => {
                        setShowForm(false);
                        // The password is dropped from state, not just hidden.
                        setForm({ ...form, password: "" });
                      }}
                    >
                      Cancel
                    </Button>
                  </div>
                </div>
              )}

              <ScopeNotice>
                Your password is handed to Windows once, when the connection is created, and Windows keeps it in its own
                Credential Manager. Digital Guardian does not store it, does not write it to the database, and does not put it in
                the log.
                <br />
                <br />
                It is also never passed on a command line. Anything you type into a command such as{" "}
                <code className="font-mono">rasdial &quot;My VPN&quot; user password</code> is visible to every other
                process on the machine through the process list, so Digital Guardian lets Windows read the credential instead.
              </ScopeNotice>
            </>
          )}
        </Card>

        {/* --- Tunnel status ----------------------------------------------- */}
        <Card>
          <h2 className="dg-card-title">Is your traffic going through a VPN right now?</h2>
          <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
            Measured from this computer, not from what you asked for.
          </p>

          <Button className="mt-4" variant="secondary" loading={busy} onClick={checkTunnel}>
            Check now
          </Button>

          {status && (
            <div
              className={`mt-4 border-l-2 pl-3.5 ${
                status.connected && status.routingThroughTunnel
                  ? "border-brand bg-brand-tint"
                  : status.connected
                    ? "border-warn bg-warn-tint"
                    : "border-line bg-sunk"
              }`}
            >
              <div className="px-3.5 py-3">
                <div className="text-[13.5px] font-semibold">
                  {status.connected && status.routingThroughTunnel
                    ? "Yes — traffic is routed through a tunnel"
                    : status.connected
                      ? "A tunnel is open, but traffic is not using it"
                      : "No VPN tunnel detected"}
                </div>

                {status.interfaces.length > 0 && (
                  <p className="mt-1.5 font-mono text-[11.5px] break-all text-ink-4">
                    {status.interfaces.join(", ")}
                  </p>
                )}

                {status.note && (
                  <p className="mt-1.5 text-[12.5px] leading-relaxed text-ink-3">
                    {status.note}
                  </p>
                )}

                <p className="mt-1.5 text-[11.5px] text-ink-4">Checked via {status.method}</p>
              </div>
            </div>
          )}
        </Card>

        {/* --- Protocols --------------------------------------------------- */}
        <Card>
          <h2 className="dg-card-title">Supported protocols</h2>

          {!protocols.length ? (
            error ? (
              <p className="mt-3 text-[13px] text-ink-4">The protocol list is unavailable right now.</p>
            ) : (
              <Spinner label="Loading protocols" />
            )
          ) : (
            <ul className="mt-4 divide-y divide-line">
              {protocols.map((protocol) => (
                <li key={protocol.name} className="py-4 first:pt-0 last:pb-0">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[14px] font-medium">{protocol.name}</span>
                    <span
                      className={`dg-badge ${
                        protocol.supported ? "dg-badge-success" : "dg-badge-neutral"
                      }`}
                    >
                      {protocol.tagline}
                    </span>
                  </div>
                  <p className="mt-1.5 text-[12.5px] leading-relaxed text-ink-3">
                    {protocol.detail}
                  </p>
                  <p className="mt-1.5 text-[11.5px] text-ink-4">
                    Expects: {protocol.configHint}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </Card>

        {/* --- Add a configuration ------------------------------------------ */}
        <Card>
          <h2 className="dg-card-title">Check a configuration</h2>
          <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
            Paste a WireGuard <code className="font-mono">.conf</code>, an OpenVPN <code className="font-mono">.ovpn</code>,
            or an Outline access key. Digital Guardian recognises which it is.
          </p>

          <div className="mt-3">
            <label htmlFor="vpn-source" className="dg-label">
              Configuration
            </label>
            <textarea
              id="vpn-source"
              className="dg-input h-40 w-full resize-y font-mono text-[11.5px]"
              placeholder={
                "[Interface]\nPrivateKey = ...\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = ...\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0"
              }
              value={source}
              onChange={(e) => setSource(e.target.value)}
              spellCheck={false}
            />
          </div>

          <div className="mt-3 flex flex-wrap gap-2">
            <Button loading={busy} disabled={source.trim().length < 10} onClick={validate}>
              Check it
            </Button>
            <Button variant="secondary" loading={busy} onClick={chooseFile}>
              Choose a file instead
            </Button>
          </div>

          {parsed && (
            <div className="mt-4 space-y-3">
              {parsed.blocked && (
                <div className="border-l-2 border-danger bg-danger-tint px-3.5 py-3">
                  <div className="text-[13.5px] font-semibold text-danger-tint-ink">
                    {parsed.blocked.protocol === "pptp" ? "PPTP is not offered" : "Not supported"}
                  </div>
                  <p className="mt-1.5 text-[12.5px] leading-relaxed text-danger-tint-ink">
                    {parsed.blocked.reason}
                  </p>
                </div>
              )}

              {parsed.ok && (
                <div className="border-l-2 border-brand bg-brand-tint px-3.5 py-3">
                  <div className="text-[13.5px] font-semibold text-brand-tint-ink">This configuration will work</div>
                  <p className="mt-1.5 text-[12.5px] leading-relaxed text-brand-tint-ink">{parsed.summary}</p>
                  {parsed.server && (
                    <p className="mt-1 font-mono text-[11.5px] break-all text-brand">{parsed.server}</p>
                  )}
                </div>
              )}

              {!parsed.ok && !parsed.blocked && (
                <div className="border-l-2 border-danger bg-danger-tint px-3.5 py-3">
                  <div className="text-[13.5px] font-semibold text-danger-tint-ink">This will not connect as-is</div>
                </div>
              )}

              {parsed.issues.map((issue, index) => (
                <div
                  key={`${issue.message}-${index}`}
                  className={`border-l-2 pl-3.5 ${
                    issue.severity === "error" ? "border-danger" : "border-warn"
                  }`}
                >
                  <div className="text-[13px] font-medium">{issue.message}</div>
                  {issue.remedy && (
                    <p className="mt-1 text-[12.5px] leading-relaxed text-ink-4">
                      {issue.remedy}
                    </p>
                  )}
                </div>
              ))}

              {parsed.ok && (
                <div className="border-t border-line pt-4">
                  <label htmlFor="vpn-label" className="dg-label">
                    Give it a name
                  </label>
                  <div className="flex flex-wrap items-end gap-2">
                    <div className="min-w-48 flex-1">
                      <input
                        id="vpn-label"
                        className="dg-input"
                        placeholder="Work VPN"
                        value={label}
                        onChange={(e) => setLabel(e.target.value)}
                      />
                    </div>
                    <Button loading={busy} disabled={!label.trim()} onClick={save}>
                      Save it
                    </Button>
                  </div>
                </div>
              )}
            </div>
          )}
        </Card>

        {/* --- Stored profiles ---------------------------------------------- */}
        <Card>
          <h2 className="dg-card-title">Saved configurations</h2>
          <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-3">
            Encrypted with this computer&apos;s credential store, alongside your API keys.
          </p>

          {profiles.length === 0 ? (
            <p className="dg-hint mt-3">Nothing saved yet.</p>
          ) : (
            <ul className="mt-4 divide-y divide-line">
              {profiles.map((profile) => (
                <li key={profile.id} className="flex flex-wrap items-center justify-between gap-2 py-3">
                  <div className="min-w-0">
                    <div className="text-[13.5px] font-medium">{profile.label}</div>
                    <div className="mt-0.5 text-[11.5px] text-ink-4">
                      {profile.protocol}
                      {profile.server ? ` · ${profile.server}` : ""}
                      {profile.possiblyExpired && " · possibly expired"}
                    </div>
                  </div>
                  <Button
                    variant="danger"
                    onClick={async () => {
                      if (!window.confirm(`Remove "${profile.label}" and delete its stored key?`)) return;
                      const result = await api.vpnRemoveProfile(profile.id);
                      setNotice(result.message);
                      await load();
                    }}
                  >
                    Remove
                  </Button>
                </li>
              ))}
            </ul>
          )}

          <ScopeNotice>
            A WireGuard private key or an Outline access key is the secret that proves this device is yours. Digital Guardian
            encrypts it with the operating system&apos;s credential store, keeps it out of the database, and never writes
            it to the log — a key in a log file ends up in every support ticket that log is ever pasted into.
            <br />
            <br />
            A saved profile here does not connect anything. Use your provider&apos;s client to bring the tunnel up, then
            use the check above to confirm your traffic is actually going through it.
          </ScopeNotice>
        </Card>
      </div>
    </>
  );
}