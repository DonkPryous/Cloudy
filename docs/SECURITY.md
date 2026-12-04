# Cloudy dependency security framework

## Local build

Use Python 3.11 or later, Git and a local Docker engine. Use the same commands on Windows and Linux.

```sh
python tools/check.py --supply-chain
python tools/release/build_release.py --version VERSION --engine-deps-patch --gost-deps-patch
```

The release command builds into an isolated staging directory, verifies the packages and writes the result to dist/release-VERSION. It uses an existing protected signing key and expects a clean worktree. Live VirusTotal scanning and Windows provider credentials use the current user's Windows Credential Manager. Windows VPN checks also require the official signed clients and the expected host route.


Owner framework of 1 December 2026, implemented by `tools/supplychain/` and enforced by
`tools/release/build_release.py` (and, optionally, `python tools/check.py --supply-chain`). Desktop and
Docker only: nothing here touches the phone, Cloudflare or GitHub.

## The four rules

1. **sha256 of every external artifact.** Each Go module zip, upstream source archive, container
   image layer and toolchain archive has its sha256 recorded (Go modules also their `go.sum` h1,
   re-derived from the zip bytes). A recorded identity never changes silently: re-running the
   inventory refuses to write a lock in which the same artifact id maps to different bytes.
2. **Lock files for everything.**
   * `supply-chain/artifacts.lock.json` (committed): every artifact with kind, name, version,
     source URL, sha256, first-seen date, publish date, cooldown status and VirusTotal verdict, plus
     the fingerprint of each build profile's inputs (commit, patch hashes, `go.mod`/`go.sum` hashes)
     and the `go.mod` file hashes of every module graph (`go_mod_files`).
   * `go.sum` (controller), the pinned upstream commits and patch hashes (engine, GOST),
     `tools/engine/toolchain.env` (Go tarball sha256, image digests, govulncheck) and the pinned apt
     versions of the test-only `tools/vpnlab/Containerfile`.
3. **Stay on the current major; wait one week.** Adopting any new minor/patch version requires the
   release to be at least 7 days old, except a critical security fix recorded in
   `supply-chain/exceptions.json`. A major-version change versus the lock is refused unless the
   exceptions file contains an owner-approved `major` entry for that module family.
4. **VirusTotal before use.** Every public artifact is looked up by sha256 before any build step may
   load it. If VirusTotal has never seen the hash, the bytes are staged in quarantine, re-hashed in
   a container started with `--network none` (read-only root, no capabilities, one read-only bind
   mount, nothing from the package is executed or unpacked), uploaded by the scanner process and
   the analysis is awaited. Policy: `malicious > 0` or `suspicious > 0` blocks; `pending` or
   `unscanned` blocks. An engine false positive can only be cleared by an owner `vt` exception
   keyed to the sha256.

## Privacy rule (mandatory)

Only **public third-party artifacts** are ever uploaded to VirusTotal (uploads become available to
its subscribers):

* Go module zips exactly as served by `proxy.golang.org` (their h1 is checked against `go.sum`),
* the upstream source archives of sing-box and GOST (`git archive` of the pinned commit),
* the public base-image layer blobs of the `golang` and `alpine` images pinned by digest,
* upstream release archives (the Go toolchain tarball pinned in `toolchain.env`).

**Never uploaded:** Cloudy-built binaries (`cloudy`, `cloudy-net`, `cloudy-gost`, tools), the OCI
archive, release bundles, configs, state, keys, or anything else from this repository. They are
looked up by sha256 only and recorded as `not-submitted-private`. The owner-installed Windows
clients used by the VPN lab (WireGuard, OpenVPN) and the test-only vpnlab base image and `.deb`
files are lookup-only too (`not-submitted-installed` when VirusTotal does not know them). The
scanner enforces this in code (`submit` field of every artifact, `scan.go`), not by convention,
and a unit test asserts that private artifacts are never uploaded.

## VirusTotal key custody

The API key lives in Windows Credential Manager (generic credential target
`Transproxy:VirusTotal`, user `api-key`). The scanner reads it in-process with `CredReadW` (the
approach as the Windows adapter for the provider tools) and sends it only as the `x-apikey` HTTP header from
the same process. It never goes into argv, environment, files, logs, the lock, the state file or
reports; PowerShell never sees it. `supplychain check-key` prints only length and format. Free-tier
limits are respected: 4 requests/minute (one request every 16 s), a configurable daily budget
(default 480 of 500 per UTC day, persisted across restarts), retries with exponential backoff on
`429`/5xx, and resumable state (`.cache/supplychain/vt-state.json`) holding in-flight analysis
ids, so an interrupted run continues without re-uploading.

## Running it

```powershell
# refresh the inventory (online: pinned container lists the modules each profile loads; nothing is compiled)
python tools/supplychain/supplychain.py inventory
# VirusTotal: lookups first, sandbox + upload only for unknown public artifacts; resumable, rate limited
python tools/supplychain/supplychain.py vtscan [-profiles controller,engine,gost,...] [-budget 480]
python tools/supplychain/supplychain.py status          # counts per kind and verdict, requests used today
python tools/supplychain/supplychain.py verify          # the offline gate (add -sbom dist/.../sbom.json)
python tools/supplychain/supplychain.py fetch           # gate, then populate .cache/gomod-locked from the lock only
python tools/check.py --supply-chain [--vuln]              # tests + gate + vet/test/build/govulncheck from the locked cache
```

`inventory` sections: `modules,images,toolchain,installed,private,apt` (`-sections` limits a run).
Run `inventory` again after any change to `go.mod`, `toolchain.env`, a pin in `build.sh` /
`build-gost.sh` or an engine patch, then `vtscan`, review the diff of the lock and commit it.

### The release gate

`build_release.py` refuses to start a build unless, for the profiles `controller, engine, gost,
toolchain, image-golang, image-alpine`:

* the lock fingerprints still match the checkout (`go.mod`/`go.sum`, upstream commit, patch hashes,
  `toolchain.env` image digests and Go tarball sha256, and the `git archive` of the upstream clones
  equals the archive that was scanned),
* every locked artifact is VirusTotal-`clean` (or carries an owner exception), has a sha256 and is at
  least 7 days old or covered by an exception,
* the lock was inventoried for the **dependency-security-patched** engine and GOST builds, so
  `-EngineDepsPatch -GostDepsPatch` are mandatory (owner-approved).

It then populates `.cache/gomod-locked` with **only** the locked zips (sha256 and h1 verified before
anything is written) and every compile step runs `GOFLAGS=-mod=readonly GOPROXY=off GOSUMDB=off`
against that cache, the engine/GOST/controller builds additionally in a `--network none` container.
A module that is not in the lock simply cannot be loaded. After the SBOM is generated the gate
runs again with `-sbom`: every module linked into every binary must be in the lock, with the same
h1 and a clean verdict.

**Bounded exception: the first containers run before the gate.** The gate tool itself (`supplychain.exe`), its tests and esbuild are compiled in the pinned Go image, so that image runs before the gate has checked anything. It is referenced by digest (the Python toolchain loader refuses any other form and Docker resolves a digest reference only to content whose manifest digest matches), those containers never receive a secret (the VirusTotal key is read by the Windows tool, the signing key only by `cloudy-release`), and they use `GOPROXY=off` with no third-party module (esbuild runs with `--network=none`). The gate then checks that the pinned image is the locked one, whose layers carry clean VirusTotal verdicts, before any release artifact is built. A host-side digest check before the first `docker run` would only repeat what Docker's digest resolution already does, so none is added.

## Cooldown and exceptions

`published` comes from `proxy.golang.org/<module>/@v/<version>.info` (`Time`; for the Go toolchain archive the `golang.org/toolchain` module version), Docker Hub
`tag_last_pushed` (falling back to the image config `created`) and the GitHub release `published_at` (falling back to the commit time). Known
limitation: the proxy time is the *commit* time of a tagged revision, so a version tagged long after its commit can look older than it is; the lock's
`first_seen` date and review of the lock diff compensate.

An exception lives in `supply-chain/exceptions.json` and needs: a unique `id`, `approver: "owner"`,
a `reason`, an `approved` date and, for cooldowns, at least one `CVE-`/`GO-`/`GHSA-` advisory id.
It may carry an `expires` date. Kinds: `cooldown` (artifact ids, trailing `*` = prefix),
`major` (`family`, `to_major`), `vt` (a reviewed VirusTotal false positive, see below). Only the owner approves them; an agent proposes the
entry and the owner commits or confirms it. Current exceptions:

| id | kind | covers | why |
|----|------|--------|-----|
| EXC-2026-001 | cooldown | the pinned `golang:1.27.4-bookworm` image layers (pushed 2026-11-24) | Go 1.27.4 fixes GO-2026-6859 (net/http server race reachable from the local API); lapses by itself on 2026-12-01 19:23Z when the image is 7 days old; expires 2026-12-15 |
| EXC-2026-002 | vt | Go 1.27.4 toolchain tarball, sha256 `7226736c...4840` | VirusTotal false positive: one engine (CTX, `gz.unknown.generic`, 1/54), same hit on go1.27.3, 0/50 on go1.27.2, sha256 equals go.dev; owner decision 2026-12-01 |
| EXC-2026-003 | vt | sing-box v1.14.4 source archive, sha256 `b17af994...472b` | one engine (Elastic, `Windows.Rootkit.WinDivert`, 1/52) flags the upstream signed WinDivert 2.2.2 driver (`common/windivert/assets/WinDivert64.sys`) inside the tarball; it is go:embed-ed for windows only; owner decision 2026-12-01. The release gate additionally runs `supplychain forbid -pattern WinDivert` on the shipped android/linux engine and GOST binaries |

### VirusTotal false-positive exceptions (`kind: vt`)

A detection never passes by default (`malicious>0` or `suspicious>0` blocks). The owner may accept a *reviewed* false positive, narrowly:
the entry names one `sha256`, the one `engine` and the one detection `result` it covers, and at most one detection (`max_malicious`, 0 or 1 = one).
The gate accepts the artifact only if its recorded verdict has exactly that engine/result as its only malicious result and no suspicious result.
A second engine flagging the file, a different detection name, any suspicious result or any other hash blocks again, and the gate prints a
warning for every accepted exception so it stays visible. The record must state the evidence (engine, detection, comparison with neighbouring
versions, source checksum).

sing-box 1.14.5 / 1.14.6 (27/28 Nov 2026) are younger than a week and stay excluded: the lock pins
v1.14.4 (commit `c005f353`). GOST stays on v3.3.3 (`3d514c57`).

## Web panel build

The owner panel is TypeScript and Tailwind CSS in `web/src`. Only the built files `web/app.js`, `web/style.css` and the static `web/index.html` are committed and embedded (no `node_modules`, no CDN, nothing downloaded at run time). The build tools follow the four rules above; every one of them has an entry in the lock, a pinned identity in `tools/engine/toolchain.env` and a completed clean VirusTotal verdict before it is executed:

| profile | artifact | pinned by |
|---------|----------|-----------|
| `esbuild` | Go module `github.com/evanw/esbuild` (and `golang.org/x/sys`), compiled from source in the pinned Go image | `ESBUILD_VERSION`, module zip sha256 and go.sum h1 |
| `web-tools` | `typescript` npm tarball (type checking only, no dependencies) and the Tailwind CSS standalone binary (linux x64 musl) | `TYPESCRIPT_TGZ_SHA256`, `TAILWIND_LINUX_X64_MUSL_SHA256` |
| `image-node` | the layers of the Node 24 LTS Alpine image | `NODE_IMAGE` by digest |

`supplychain inventory` checks the tarball against the registry's sha512 integrity value and the binary against the digest GitHub reports, refuses an npm package that has dependencies, and records the publish dates (npm `time`, GitHub `published_at`) for the one-week rule.

```powershell
python tools/web/build.py          # fetch (gate first), build esbuild, type check, bundle, CSS, tests; rewrite web/app.js and web/style.css
python tools/web/build.py --check   # the same into a temporary .cache/web-out directory; fails if the committed assets differ (tools/check.py and build_release.py run this)
# after changing a pin in toolchain.env:
python tools/supplychain/supplychain.py inventory -sections modules,images,web -profiles esbuild,image-node,web-tools
python tools/supplychain/supplychain.py vtscan -profiles esbuild,image-node,web-tools
```

`build.py` runs `supplychain fetch -profiles esbuild,web-tools,image-node` first (the gate, then only the locked files are written to `.cache/web-tools` and `.cache/gomod-locked`), compiles esbuild with `GOPROXY=file://` in a `--network none` Go container, and runs the type check, bundle, Tailwind and the tests in the digest-pinned Node image with `--network=none`, a read-only root, no capabilities and one writable mount. The container checks `SHA256SUMS` of the tool files once more before it runs anything. The public tarball and binary are the only npm/GitHub artifacts; they are uploaded to VirusTotal only when unknown to it and only after the same network-less sandbox check as every other public artifact.

## SBOM and licences

`tools/release/sbom` writes `sbom.json` from the Go build information embedded in every shipped
binary; `tools/release/licenses` derives `licenses/` and `THIRD_PARTY.md` from it. The supply-chain
lock answers a different question (was each byte scanned and old enough?) and the gate ties the two
together by requiring SBOM modules to be a subset of the lock with identical h1.

## GPL source offer

Cloudy is GPL-3.0-or-later and the engine (sing-box and the SagerNet modules) is GPL-3.0 with a
no-name-use clause. The release carries `cloudy-source-<version>.tar.gz` (Cloudy tree at the release
commit, sing-box and GOST at the pinned commits, patches and build scripts) and `THIRD_PARTY.md`
contains the written offer: the owner provides the complete corresponding source on request for at
least three years after a recipient receives a release (owner-approved). The module sources of the
permissively licensed Go dependencies are obtained from the checksum-verified proxy at the locked
versions; the exact archives are in the lock by sha256.

## Key custody (release signing)

The production Ed25519 release-signing key is in `release-signing/` (gitignored, along with
`*.key`), ACL restricted to the owner. `cloudy-release pack` refuses a key whose owner or DACL
involves anyone other than the current user, SYSTEM or Administrators. Its public key sha256 is
pinned in the installers. Agents never read or print `private.key`; `build_release.py` hands the
key *path* to `cloudy-release`. The VirusTotal key is separate (Credential Manager, see above), and
the Cloudflare token is covered by `docs/CLOUDFLARE_TOKEN.md`. None of these ever enters Git, logs,
arguments or environment variables.

## Downgrade protection

A signed older release is still validly signed, so the signature alone cannot stop an old bundle (or an old `install.sh`) from replacing a newer install. `cloudy-release install` (and so `install-termux.sh` and `cloudy update`) refuses a release older than the installed `CURRENT` unless `--allow-downgrade` is passed. Releases are ordered by their version (`MAJOR.MINOR.PATCH[-prerelease]`; the commit suffix does not order them, a prerelease precedes its release); one that cannot be compared is refused too. `install.sh` and `install-podroid.sh` ask the freshly downloaded, digest-checked verifier (`cloudy-release check-upgrade`) before they download the bundle or stop anything, so they do not depend on the installed verifier being new; the Podroid installer compares with the release it recorded in `/var/lib/cloudy-podroid/release` (an install from before that record is upgraded as before). `cloudy rollback` is not an install and keeps working. A manual `cloudy-podroid upgrade` of a transfer directory is not guarded.

## What is and is not covered

* Covered: the web build tools (esbuild module, typescript tarball, Tailwind binary, Node image layers), the controller module graph (build/test/vet on linux/amd64, linux/arm64, android/arm64,
  windows/amd64), the engine (android/arm64, linux/arm64 builds, the linux/amd64 v2rayapi test) with
  `private-stats-unix.patch` and `deps-security-bump.patch`, GOST with `gost-deps-security-bump.patch`,
  `govulncheck` v1.9.0, the Go 1.27.4 toolchain archive, `golang:1.27.4-bookworm` (linux/amd64) and
  `alpine:3.24.4` (linux/amd64 and linux/arm64) layers, the sing-box and GOST source archives.
* Lookup only: Cloudy-built binaries (`private-builds`), the Windows WireGuard/OpenVPN clients, the
  vpnlab base image and its apt packages (pinned in `tools/vpnlab/Containerfile`; transitive library
  dependencies are resolved by apt and not pinned: that image is test-only and never shipped).
* Not covered: `go.mod` files are text metadata (hash-locked via `go_mod_files`, not scanned); the
  Docker engine, buildx, Windows and the host tools themselves; the Alpine package contents beyond
  the base-image layer (the layer hash covers them); a VirusTotal "clean" verdict is evidence, not
  proof, and does not replace the license and advisory checks in the release process.

## OpenVPN client CA location

In the phone-only flow (`cloudy setup`, then `cloudy configure` or `cloudy client add NAME --service
openvpn-udp|openvpn-tcp`) Cloudy generates the OpenVPN client-issuing CA, the server certificate and each
client certificate on the phone. The CA private key (`ovpn-client-ca-key`) is stored in the phone's
private secret store, exactly as the other private material is; the engine never references it, and it
is never exported, logged, printed or placed in arguments or environment. The trade-off is explicit:
`cloudy client add` can issue clients without a Windows step, but whoever can read the phone's secret
store can also mint client certificates. That holder already has the server key and every stored client
password, and the engine is configured with a per-client username and password in addition to the
certificate, so a forged certificate alone should not be accepted (not separately qualified). The Windows `privatesetup` path keeps the CA key
off the phone: the phone then holds only the CA certificate, and Cloudy refuses to generate or replace
anything for such a CA (it reports BLOCKED), so a phone compromise cannot create new certificates, but
every new client must be issued where the key lives. Choose one path per installation; switching replaces
the CA and invalidates every client issued from the old one.

## Direct transport exposure

Every service is defined once on phone loopback; transports are entry paths (`docs/ARCHITECTURE.md`). `private` and `public-wss` sit behind Cloudflare; `direct` publishes services outside Cloudflare, from the owner's router (`lan`) or own VPS (`vps-relay`), so anyone who can reach that address can try the credentials. Use strong generated credentials and consider the router/VPS firewall part of the security boundary.

* **Typed acknowledgement.** Enabling direct needs a typed full-word `yes` to an exposure statement (`exposure_accepted`); without it the configuration is rejected with `direct-exposure-unacknowledged`.
* **Services offered.** By default direct offers only https, OpenVPN (UDP/TCP) and WireGuard, which encrypt the client credentials. `http` and `socks` send their proxy username and password unencrypted, so offering them needs a second, separate typed `yes` (`cleartext_accepted`, `direct-cleartext-unacknowledged`); declining drops them from direct.
* **Never reachable through any transport:** the management panel (18888), the bridge (18889) and the engine API (18890). Every transport inbound is limited to the loopback listeners of the services it offers and ends in a reject rule.
* **Same egress policy.** Traffic arriving over direct passes the same resolve-then-filter destination policy as the other transports (private, reserved, mapped, current-host and management addresses rejected, IPv4 only), and the same per-service counters and credentials apply.
* **`lan` listens on one specific address**, never `0.0.0.0`: a unicast IPv4 address (an IPv4-mapped spelling is read as IPv4; IPv6, the wildcard, loopback, multicast and broadcast are refused), and the engine accepts connections only on that address and forwards them to the loopback service. The engine fails its whole start when an inbound cannot bind, which would take the other transports down when the phone leaves the home Wi-Fi or its DHCP lease changes, so the direct inbounds are rendered only while the phone currently owns the listen address. Otherwise the panel reports `direct-lan-address-absent` for direct, the other transports keep running, and the host-address guard re-renders when the address returns. WireGuard's UDP port is the exception the engine cannot avoid: it binds every phone interface in any case, which is the existing WireGuard acknowledgement (`wireguard-wildcard-udp-bind-unacknowledged`).
* **Podroid** cannot use `lan` (the container publishes no service ports); `vps-relay` only makes outbound connections. The only port a Podroid container can publish is the opt-in HTTPS owner panel (`cloudy-podroid panel enable`, typed `yes`, TLS 1.3 with a private CA, login backoff per source address, Host/Origin checks); Podroid forwards bind every phone interface, so that panel is LAN-visible by design. Under that NAT every LAN client may reach the controller from one source address, so they all share one backoff: a LAN attacker can keep the owner waiting (never get in).
* Status: `direct/lan` was exercised on the home LAN with official OpenVPN and WireGuard clients on 1 December 2026; `vps-relay` has not been verified on a real VPS. Neither has had a separate external-attacker or Internet-exposure test.

## Public WSS plain HTTP inner mode

By default the public-wss carrier forwards to the TLS proxy with Cloudy's private CA, so Cloudflare's outer TLS termination sees only encrypted bytes. The opt-in plain mode (`inner: "http"`) forwards the same fixed WebSocket carrier to the plain HTTP proxy instead, for clients that need a single `gost -L http://127.0.0.1:1083 -F "wss://USER:PASS@HOST:443?path=/ws"` command. Public WSS then offers `http` only, and https is no longer reachable through it.

* **What it exposes.** Cloudflare terminates the outer TLS and can read the proxy username and password, every CONNECT target and any proxied traffic that is not itself TLS. A client using `ws://` on port 80 sends all of that as plaintext across the Internet.
* **Who can try it.** The public hostname is reachable by anyone, so the proxy credentials are the only gate: keep the generated long random passwords and revoke unused clients. Cloudflare Access must not intercept `/ws`.
* **Typed acknowledgement.** Selecting it needs a typed full-word `yes` to that statement (`insecure_accepted`); without it the configuration is rejected with `public-wss-insecure-unacknowledged`. An unknown `inner` value is refused.
* **Unchanged limits.** The carrier still has one fixed loopback target: the panel (18888), bridge (18889) and engine API (18890) stay unreachable, and the same egress policy applies.
* Status: rendering, validation and export are covered by tests. PASSED end to end on 4 December 2026 with Cloudy 0.6.0-rc2 in native Termux through a real Cloudflare hostname, using the exported one-line GOST command: an exact 5 MiB download and 3 MiB upload, remote name resolution, refused management listeners and a rejected wrong password (CONNECT 503).

## Owner panel sessions and password checks

* **The cookie alone is not enough.** Cookies are not isolated by port, so another app on `127.0.0.1` can read the panel's session cookie. Login therefore also returns a per-session secret (`csrf_token`) exactly once, and every API call, reads included, must carry it in `X-CSRF-Token`; the controller stores only its SHA-256, no endpoint returns it again, and a request with only the cookie neither reads, writes, signs out nor slides the session. The panel keeps the secret in browser memory only (no web storage). Trade-off: reloading the page loses it, so the panel shows the login screen again; the server-side session (7 days idle, 30 at most, kept across controller restarts) still serves the page that signed in.
* **No lockout by forgotten sessions.** Sixteen sessions are kept per panel; a new login evicts the least recently used one instead of being refused. Idempotency records (answers to retried changes) belong to their session, expire after an hour and are capped at 128 per session, so neither a busy session nor a stale one can block later changes.
* **One password gate.** Login and the fresh authentication of a client export or revocation share the same limits: a source in backoff (TLS panel) waits, at most ten attempts a minute, one key derivation at a time, and a wrong password extends the per-source backoff. Revocation always needs the owner password (`POST /clients/{id}/revoke`); there is no password-less revoke.
* **Secret store.** Every read-modify-write of the secret store in the controller (both panels, one store) runs under one process-wide lock and loads inside it; a refused change reverts only its own keys, never a revocation recorded meanwhile.

## Relay key handling (vps-relay)

The relay is an outbound userspace WireGuard client inside the engine. Its X25519 private key is generated by Cloudy on the phone (`direct-relay-key`) and stays in the phone's secret store: it is not exported, printed, logged, put in arguments or environment, or included in client profiles, and `cloudy direct snippet` derives and shows only the **public** key for the VPS `[Peer]` block. Only the VPS's public key and endpoint are entered by the owner; the VPS's own private key never reaches the phone. Rendering the engine configuration is the only place the key is read, and that file is private engine input. The VPS peer is accepted for the tunnel subnet only and masquerades public traffic, so the phone sees tunnel addresses rather than client addresses. `cloudy configure` reuses the stored key and only generates one when none exists; there is no key-rotation command yet.
