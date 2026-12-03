# Cloudy

Cloudy turns an Android phone into a proxy and VPN server for your own devices. Set up services and users once, then choose how each client reaches the phone. This keeps the setup manageable as you add devices or connection paths. Use your LAN, an existing Cloudflare tunnel or your own VPS.

## 🚀 Get started

**Termux on ARM64:** once this repository is public and a signed release is available, run this in Termux with `curl` installed:

```sh
curl -fsSL https://github.com/DonkPryous/Cloudy/releases/latest/download/install.sh | sh
```

The installer verifies the signed release and guides you through setup. Choose **quick** in the configuration menu. After starting Cloudy, open [the local panel](http://127.0.0.1:18888).

📖 [Full setup, including manual installation from signed files](docs/install.md) · 🔑 [Connect another device](docs/client-profiles.md)

## 🌐 How it works

![Cloudy architecture. Client traffic reaches the networking engine on Android through private Cloudflare with WARP, public Cloudflare with WebSocket, or direct LAN or VPS. The engine sends traffic to the internet via the phone. The owner panel manages the engine on a separate local path.](docs/cloudy-architecture.svg)

| Connection path | What it carries |
| --- | --- |
| 🔒 **Private Cloudflare** | An enrolled WARP client can use the enabled HTTP, HTTPS and SOCKS5 proxies, WireGuard or OpenVPN over UDP or TCP. |
| ☁️ **Public Cloudflare** | A WebSocket helper carries HTTPS proxy traffic over TCP. The connection to the proxy has its own TLS encryption. |
| ↔️ **Direct** | HTTPS, WireGuard and OpenVPN are offered by default. LAN mode listens on a specific phone address. VPS mode uses an outbound WireGuard tunnel from the phone to your VPS. |

Use HTTP, HTTPS or SOCKS5 when you want individual apps to connect through the phone. Use WireGuard or OpenVPN with a standard VPN client to carry traffic from multiple apps.

## ⚡ Termux or Podroid?

**Termux** runs Cloudy as native Android processes. There is no guest OS or virtual networking layer. Choose it when you want the simplest setup and the most direct network path.

**Podroid** runs Cloudy in a container inside an Alpine Linux guest. The guest backend determines how code runs and how much overhead it adds.

| Podroid backend | What it means |
| --- | --- |
| **AVF (pKVM)** | Hardware-assisted virtualization. Guest CPU workloads can run at near-native speeds. Availability depends on the device and its Android build, including support for Podroid's custom guest and networking. |
| **UML (User-Mode Linux)** | An experimental option added in Podroid 1.3.0. The guest kernel runs as an Android process. It avoids CPU emulation and still uses the guest network. It must be selected manually and pass Podroid's compatibility check. |
| **QEMU (TCG)** | Software CPU emulation. It works without hardware virtualization and adds the most CPU overhead. Podroid's Auto mode falls back to it when AVF is unavailable. |

Podroid's own benchmarks show that UML can speed up CPU-heavy work compared with QEMU. Proxy and VPN throughput also depend on guest networking and the connection itself. Cloudy's [Podroid setup guide](docs/install.md#podroid) uses UML. [Podroid backends](https://extv.github.io/Podroid/guide/backends.html) · [Podroid 1.3.0 release notes](https://github.com/ExTV/Podroid/releases/tag/v1.3.0)

[Compatibility](docs/install.md#compatibility) · [Architecture notes](docs/ARCHITECTURE.md) · [Engine patches](engine-patches/README.md) · [Security](docs/SECURITY.md)

[License](LICENSE) · [Third-party notices](THIRD_PARTY.md)
