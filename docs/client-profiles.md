# Client profiles

Create a profile for each device you want to connect. The profile includes that device's credentials and the address it should use. The later sections cover advanced proxy and VPN clients.

In the local panel, open Clients and add or export a device. In Termux, use the commands below. Choose the transport the client can reach and move the exported file through a private channel.

```sh
cloudy stop
cloudy client add laptop --service https
cloudy client export laptop --out laptop.json --transport private
cloudy start
```

Use `cloudy-podroid` for the equivalent commands inside Podroid. Build the client helper from `./client` when you need a WebSocket or UDP-over-TCP helper.

## Create and export a client

For scripted provisioning, build `cloudy-provision` from `./tools/client`. Stop the controller (its real OS lock must be available), then run `cloudy-provision --dir PRIVATE_STATE --id laptop --service socks --endpoint PHONE_IP`. IDs are 1..13 characters. The tool generates unique protected client material, adds only a typed user/peer and leaves service enablement unchanged. It writes secrets before configuration; an interruption can leave unused secret material but cannot grant access through absent configuration. No secret is printed. Export through the freshly authenticated owner API, and store that deliberate export privately.

WireGuard provisioning generates an X25519 client identity and unused10.73.0.x/32 address. It creates a dedicated server private key only when none exists. OpenVPN in the phone-only flow: `cloudy configure` (answer yes to OpenVPN over UDP or TCP, which also creates the first client) or `cloudy client add NAME --service openvpn-udp|openvpn-tcp` generates, once and shared by both OpenVPN services, an ECDSA P-256 issuing CA (3 years) as `ovpn-client-ca` with its key `ovpn-client-ca-key`, and a server certificate (1 year) as `ovpn-server-cert` and `ovpn-server-key`, on the phone; later runs reuse them. `cloudy-provision` itself never invents a CA: it requires an ECDSA PKCS8 issuing CA key under `<client-ca-ref>-key`, the matching CA certificate and a server certificate signed by that CA. A CA certificate stored without its key (the Windows `privatesetup` model) is never replaced or completed; that is BLOCKED. See `docs/SECURITY.md` for the key-custody trade-off. Client certificates are unique P256/clientAuth identities with at most 90 days validity. No server/CA private key is exported. The server-side user password additionally enforces per-client revocation. Other PKI shapes need separate qualified support.

## Exporting a profile per transport

Services are defined once; a client belongs to a service, not to a transport. Several transports can offer the same service, so the endpoint inside a profile is chosen when you export it:

```sh
cloudy client export NAME --out FILE [--transport private|public-wss|direct]
```

The local API does the same with `POST /api/v1/clients/NAME/export?transport=NAME`. Without `--transport` the profile is written for the only enabled transport that offers the client's service; if several do, the export is refused (CLI: lists them; API: 409 `transport-required`). Naming a transport that is not enabled or does not offer the service is refused (API: 422 `transport-unavailable`). The credentials and certificates are identical across transports; only the endpoint changes:

| Transport | Endpoint written into the profile | Services |
|---|---|---|
| `private` | the private virtual IP (default `172.30.255.254`) and the service's own port; the client must run Cloudflare One/WARP | all enabled services |
| `public-wss` | the public hostname, port 443, path `/ws`, `server_name` = hostname, marked `gost-wss-mandatory-inner-https` (needs the GOST helper, see below); in the plain inner mode marked `gost-ws-plain-http-INSECURE` with a ready `gost-command` | https only, or http only in the plain inner mode |
| `direct` | the advertised host or IP and the **public port** (the service's port unless you chose another) | the services offered on direct (default https, OpenVPN UDP/TCP, WireGuard) |

For HTTPS the profile's server name follows the endpoint host, and the stored certificate covers every transport name; if you change the virtual IP, hostname or advertised host, `cloudy configure` regenerates the CA and certificate and HTTPS clients must export again. WireGuard profiles carry `endpoint` as `HOST:PORT`; OpenVPN `.ovpn` profiles take their `remote` line and `peer-fingerprint` from the exported endpoint. A direct profile reaches the phone without Cloudflare, so it works from any network that can reach the router or VPS and needs no WARP client. `http` and `socks` clients are offered on direct only after the separate cleartext acknowledgement (`docs/SECURITY.md`).

## Proxy and SOCKS UDP

HTTP, CONNECT and SOCKS TCP can use a Cloudflare One/WARP-connected application's native proxy settings against the phone's private virtual address. TLS-to-proxy is separate: use the TLS listener, the exported public CA and expected server name; certificate/name verification is mandatory.

On Android or iOS, connect Cloudflare One first, then enter the exported address, port and credentials in an app that supports your proxy type. For HTTPS to the proxy, that app must also support the exported CA. Check your public IP in the app and compare it with the phone's. Other apps continue to use their normal networking settings. Android permits one active VPN per user or work profile. On iOS, simultaneous use of two personal packet-tunnel apps depends on system configuration. Use the application proxy on mobile when you need WARP to stay connected. [Android VPN developer guide](https://developer.android.com/develop/connectivity/vpn) · [Apple packet tunnel provider](https://developer.apple.com/documentation/networkextension/netunnelprovider)

For UDP, prepare a protected JSON file with the client's username/password (mode0600), then:

```sh
cloudy-client --mode socks-uot --transport cloudflare-private --phone 172.30.255.254 \
  --credential-file ./private/client-credentials.json --output ./private/helper.json
cloudy-net run -c ./private/helper.json
```

The local SOCKS server binds127.0.0.1:21080. It carries datagrams using UoT v2 over the phone's fixed SOCKS TCP port11080. Remote UDP ASSOCIATE with an ephemeral loopback relay is not supported directly. Datagrams are streamed in this profile; test latency, MTU and head-of-line behavior separately. Use remote hostname resolution (`socks5h` where supported). No automatic DIRECT fallback is configured.

## Whole-device VPN over private WARP

In the panel, open **Clients → Export**, choose the private transport and **Import into VPN client (WARP)**, then re-enter the owner password. From the command line, use the matching extension:

```sh
cloudy client export laptop --transport private --format warp-native --out laptop.conf
cloudy client export laptop-ovpn --transport private --format warp-native --out laptop.ovpn
```

Cloudy uses the WARP route to reach the phone. The VPN then uses the phone for public IPv4 traffic and for DNS. The VPN profile also directs public IPv6 into a tunnel without public IPv6 egress. Leave Cloudflare One connected while using the VPN. Use **Traffic only** mode and include the phone endpoint in Split Tunnels. WireGuard excludes the phone address from its own routes so WARP can refresh the endpoint route when the VPN starts. OpenVPN uses two IPv4 half-default routes and needs a more specific WARP route to the phone. If your organization requires Traffic & DNS or includes competing public routes, ask its administrator to review the device profile. [Cloudflare guidance for third-party VPNs](https://developers.cloudflare.com/cloudflare-one/team-and-resources/devices/cloudflare-one-client/deployment/vpn/)

On Windows or Linux, use the repository's Python 3.11+ client tool to check the file and WARP route. In an administrator terminal on Windows or a root terminal on Linux, run `connect` to start the native client. Press Enter to disconnect. The tool uses signed WireGuard or OpenVPN 2.7 on Windows and the installed WireGuard tools or OpenVPN 2.7 on Linux. It checks for another active VPN and monitors the connection and its routes while it runs. The check rejects competing public IPv6 routes. WARP keeps the routes to its reserved IPv6 range and its tunnel server. [Cloudflare-managed routes](https://developers.cloudflare.com/cloudflare-one/team-and-resources/devices/cloudflare-one-client/configure/route-traffic/split-tunnels/#automatically-managed-ranges) · [WARP ingress addresses](https://developers.cloudflare.com/cloudflare-one/team-and-resources/devices/cloudflare-one-client/deployment/firewall/#cloudflare-one-client-ingress-ip)

The tool temporarily selects Cloudy for system DNS. It uses a session-specific Windows DNS policy or the systemd-resolved stub on Linux. Competing DNS policies or routing domains result in `BLOCKED`. When importing directly into a VPN app, check IPv6 and DNS on that device before relying on the connection.

If Windows interrupts cleanup, run `python -m tools.warp_client recover-dns` in an administrator terminal. It removes the interrupted Cloudy session's DNS rule, stops its native VPN client if still running, and deletes its temporary profile. The next managed connection also runs this recovery.

On Windows, wait for WARP to finish applying **Traffic only** before running `check`. The check reports if WARP's local DNS proxy is still configured. After disconnecting, the tool compares DNS on active adapters. A disconnected OpenVPN TAP adapter can retain the last DHCP DNS lease until Windows releases it.

```sh
python -m tools.warp_client check laptop.conf
python -m tools.warp_client connect laptop.conf
```

On macOS, connect Cloudflare One in the corresponding traffic-only mode and run `route -n get CLOUDY_PRIVATE_IP`. Verify that the route uses WARP before and after activation. Compare it with the interface for a public IPv4 destination, check resolver selection with `scutil --dns`, and verify that public IPv6 is unreachable during the session. Disconnect and confirm the routes and DNS have returned. Physical Mac validation is **DEFERRED**. [Cloudflare One Client on macOS](https://developers.cloudflare.com/cloudflare-one/team-and-resources/devices/cloudflare-one-client/deployment/mdm-deployment/macos-network-extension/)

## Isolated WireGuard/OpenVPN on Linux

Keep the host's own VPN/WARP client and the fixed-destination helper in the original namespace. `linux-vpn.sh create ID` creates only Cloudy-owned veth/namespace resources on198.18.250.0/30, without an Internet default, host forwarding or NAT. It requires client-side administrator privileges; the phone remains an ordinary app. Existing resources cause failure. If the proposed address range conflicts, stop and review a different subnet rather than modify another task's routes.

Generate a helper bound only to198.18.250.1. Select WG UDP51821, OpenVPN UDP11194 or TCP11195 separately:

```sh
cloudy-client --mode fixed-forward --transport cloudflare-private --phone 172.30.255.254 --listen 198.18.250.1 \
  --port 51821 --remote-port 51821 --network udp --output ./private/wg-helper.json
cloudy-net run -c ./private/wg-helper.json
```

Run the standard VPN client **inside** the namespace, using198.18.250.1 as endpoint. Install only the VPN default and tunneled DNS inside that namespace; start selected applications using `linux-vpn.sh exec ID COMMAND...`. Linux DNS tools may need namespace-specific `/etc/netns/cloudy-ID/resolv.conf`; create that separately and narrowly, using only the exported tunneled resolver. Never use host DNS as a fallback. This initial profile blocks IPv6 in its owned namespace until dual-stack acceptance.

Explicitly verify that VPN removal leaves no Internet/DNS path. The connected helper network is a transport exception only; it does not provide routed Internet access. Stop apps/client/helper before `linux-vpn.sh remove ID`; cleanup refuses active namespace processes. This is an implementation mechanism awaiting real standard-client traffic tests, not a claimed tested kill switch. Whole-host Windows/macOS and dual Android VpnService combinations remain unqualified.

## Public Cloudflare GOST/WSS option

The named Tunnel hostname carries an opaque fixed WebSocket stream to the phone's TLS-to-HTTP-proxy listener. Generate a GOST3.3.3 client configuration using `cloudy-client --mode gost-wss --hostname YOUR_EXISTING_HOSTNAME --server-name INNER_CERTIFICATE_NAME --ca-file TRUSTED_CA_FILE --credential-file PRIVATE_CLIENT_JSON --output PRIVATE_GOST_JSON`. The credentials and CA must already be provisioned privately; hostname/paths are not credentials.

Run the pinned GOST with that file. Local HTTP127.0.0.1:28080 and SOCKS TCP127.0.0.1:21080 use a mandatory TLS HTTP CONNECT chain through the raw WSS carrier127.0.0.1:19001. Both outer WSS and inner TLS enforce `secure:true` and independent expected server names. The inner CA is explicit, so Cloudflare's outer TLS termination does not decrypt the inner proxy session. GOST's fixed raw stream targets the phone's configured HTTPS proxy, with a WebSocket carrier on the configured origin port. Both WS ends use `/ws`. Discard raw process stdout/stderr; never use configuration-dump commands on real credential files.

This public profile is TCP only; it does not establish public UDP/WireGuard support or permit unrestricted streaming. Applicable Cloudflare public-route restrictions still apply. Cloudflare One private routing is a separate supported transport selection with an enrolled One Client and a narrow private route; One/WARP alone does not make the phone the Internet exit. See [device compatibility](install.md#compatibility) for the native public WebSocket test and the open Podroid test.

### Plain HTTP proxy over public WSS (NOT secure)

`cloudy configure` (inner protection 2) and the panel's public WSS form can put the plain HTTP proxy behind the carrier instead of the TLS proxy, after a typed `yes`. Public WSS then carries the `http` service only. Export an http client with `--transport public-wss`; the private file holds a ready command with the client's credentials:

```sh
gost -L http://127.0.0.1:1083 -F "wss://USER:PASS@HOST:443?path=/ws"
```

Applications then use `127.0.0.1:1083` as an HTTP proxy. Port 443 with `wss://` keeps the Internet leg inside Cloudflare's TLS. `ws://USER:PASS@HOST:80?path=/ws` also works when the hostname accepts plain HTTP, but then everything is plaintext end to end.

**This mode is not secure.** Cloudflare terminates the outer TLS, so it can read the proxy username and password, every CONNECT target and any proxied traffic that is not itself TLS. On port 80 anyone on the path can read the same. The public hostname is reachable by anyone, so keep the generated long random password and revoke clients you no longer use. Use the default TLS mode whenever the client can run the GOST helper above. See [SECURITY.md](SECURITY.md#public-wss-plain-http-inner-mode).

For the private One Client profile, helper generation explicitly selects `--transport cloudflare-private --phone 172.30.255.254`. It accepts an exact RFC1918 IPv4 endpoint only; untyped private endpoints, public/loopback/link-local/unspecified addresses and IPv6 are rejected. `--transport` has no default and `cloudflare-private` is the only accepted value; the removed `tailscale` value is rejected. This selection applies to SOCKS/UoT and fixed WireGuard/OpenVPN forwarding; it does not enroll the One Client or change split-tunnel routes.

## Windows clients

Import the WireGuard profile with the official WireGuard client. Cloudy can export OpenVPN directly as an inline .ovpn profile. Export a fresh profile when the endpoint or certificate changes.

The exported profiles include private credentials. Transfer them through a trusted channel and remove temporary copies. For the Cloudflare private path, connect the host's WARP client first so it can reach the Cloudy virtual IP. See [device compatibility](install.md#compatibility).
