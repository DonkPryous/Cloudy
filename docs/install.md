# Install Cloudy

Choose **Termux** for native Android performance or **Podroid** for a separate Linux container. Use the signed ARM64 files and `SHA256SUMS` from the same release. Get them from [GitHub Releases](https://github.com/DonkPryous/Cloudy/releases) when a release is listed, or use signed release files you already obtained from a trusted source.

## Termux

In the Termux app, put the Android bundle, `install-termux.sh`, `cloudy-release` and `public.key` in one private directory. Check the file hashes against the trusted release manifest. Replace `VERIFIER_SHA256` with the listed hash for `cloudy-release`.

```sh
sh install-termux.sh BUNDLE.tar.gz --key public.key --release-tool-sha256 VERIFIER_SHA256
cloudy setup
cloudy configure
cloudy start
```

Set an owner password of at least 16 characters. Choose **quick** for the usual settings or **full** to set ports and services yourself. Open [the local panel](http://127.0.0.1:18888) after starting. Reloading the page asks you to sign in again.

## Podroid

Use an ARM64 guest on the **UML** backend with Podman, curl and sha256sum. Run the installer from the guest's administrator terminal.

Serve the verified `install-podroid.sh`, `cloudy-release-linux-arm64`, `public.key` and the Podroid bundle at a trusted address the guest can reach. The [runbook](runbook.md) describes a local USB transfer. Check the installer against the trusted release manifest before running it.

```sh
sh install-podroid.sh --base-url URL
cloudy-podroid status
```

**Stop native Termux before running the Podroid installer if they share a Cloudflare tunnel.** The installer starts the container. Stop the container before starting Termux again.

On UML with the CPU affinity controller available, Cloudy runs on up to two of the guest's available CPUs. This lets the connector keep reading packets under load and reduces stalled VPN transfers.

The standalone browser panel is off by default. To use it, run `cloudy-podroid panel enable` and follow its instructions. The Podroid app's port forward exposes the HTTPS login page on your LAN. Verify the certificate fingerprint before signing in. If you use the optional Termux bridge, `cloudy podroid pair` prints the command to run in the guest. Then run `cloudy mode podroid` and `cloudy start` in Termux.

## Choose a connection path

- **Private Cloudflare.** Use an existing tunnel and connector token. Each client needs Cloudflare One/WARP and access to the private route.
- **Public Cloudflare.** Use a separate tunnel for a public hostname. In Cloudflare, check the origin service for that hostname and enter its port in Cloudy. If you use Cloudy 0.4.0 with an origin port other than `18081`, choose full setup to enter it. Clients use the HTTPS proxy through a WebSocket helper. Full setup also asks for the inner protection: **1 TLS with private CA** (recommended, the quick setup's choice) or **2 plain HTTP proxy**, which works with one GOST command but is **not secure** and needs a typed `yes`. [Plain mode details](client-profiles.md#plain-http-proxy-over-public-wss-not-secure)
- **Direct.** LAN mode needs a specific phone address and runs in Termux. For access from outside your LAN, use your router's port forwards or your own VPS relay. `cloudy direct snippet` prints the necessary settings. A real VPS relay remains unverified. [Exposure details](SECURITY.md#direct-transport-exposure)

Enter Cloudflare tokens through the hidden prompt or a private file. Manage tunnel resources and WARP enrollment in Cloudflare. See [client profiles](client-profiles.md) for export and connection instructions.

## Update or remove

| Action | Termux | Podroid |
| --- | --- | --- |
| Check status | `cloudy status` | `cloudy-podroid status` |
| Stop | `cloudy stop` | `cloudy-podroid stop` |
| Update | `cloudy update --restart BUNDLE.tar.gz` | Rerun the installer with the newer release files. |
| Remove and keep settings | `cloudy uninstall` | `cloudy-podroid uninstall` |
| Remove everything | `cloudy uninstall --purge-state` | `cloudy-podroid uninstall --purge` |

Stop Cloudy before uninstalling. Purging removes local passwords, certificates, tokens and client credentials. Remove any dedicated Podroid panel forward separately.

To roll back Termux, stop Cloudy, run `cloudy rollback` and start it again. Rollback changes the installed binaries and keeps your settings. To opt into autostart, run `cloudy enable-boot`. For startup problems, see the [runbook](runbook.md).

## Compatibility

| Connection path | Native Termux | Podroid UML |
| --- | --- | --- |
| Private HTTP, HTTPS and SOCKS | Verified | Verified |
| Private WireGuard and OpenVPN TCP/UDP | Verified | Verified with the Cloudy 0.6.0 launcher |
| HTTPS over public WebSocket | Verified | Verified on Cloudy 0.4.0. |
| Plain HTTP over public WebSocket (not secure) | Verified | Not tested |
| Direct LAN | Verified | Native Termux only. |

The Podroid WebSocket check covered TLS certificate validation, DNS, a 5 MiB download, a 3 MiB upload, invalid credentials and attempts to reach the management listeners.

The private VPN tests covered the same transfer sizes, plus phone egress, IPv6 confinement, and route and DNS restoration after disconnect. The Windows clients used WARP directly. The Linux clients ran in Docker through a relay on the Windows WARP host. On Cloudy 0.6.0, native Termux also passed the WireGuard and OpenVPN TCP and UDP profiles exported with `--format warp-native` through the managed Windows client, with the same transfer sizes, VPN adapter byte counts, refused management listeners and route and DNS restoration.

The VPS relay and browser-based Cloudflare login remain outside the verified paths. A fully unrooted device and lifecycle and soak testing are still pending.
