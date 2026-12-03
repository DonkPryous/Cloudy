# Networking engine patches

Cloudy builds `cloudy-net` from sing-box **1.14.4** and the optional WebSocket carrier from GOST **3.3.3**. The build scripts pin both upstream commits and apply patches to a separate working copy.

| Patch | Purpose |
| --- | --- |
| [Private statistics](private-stats-unix.patch) | Moves the sing-box statistics listener to a private Unix socket. The directory and socket require restrictive permissions. Cloudy uses it to read traffic counters. |
| [Cloudflare UDP destination](cloudflared-udp-destination.patch) | Preserves the session destination on UDP packets arriving through a private Cloudflare tunnel. This fixes routing for WireGuard and OpenVPN UDP. |
| [sing-box dependency updates](deps-security-bump.patch) | Updates the pinned Go modules used by the engine to versions with security fixes. |
| [GOST dependency updates](gost-deps-security-bump.patch) | Applies the equivalent dependency updates to the WebSocket carrier. |

[The sing-box build](../tools/engine/build.sh) always applies the first two patches. The low-level build reports `1.14.4+cloudy.3` by default and `1.14.4+cloudy.4` with the dependency updates. [The release build](../tools/release/build_release.py) requires both dependency patches through `--engine-deps-patch` and `--gost-deps-patch`.

The [engine](../tools/engine/build.sh) and [GOST](../tools/engine/build-gost.sh) scripts record the upstream refs, patch digests and binary hashes in `dist/`. See [supply-chain and signing](../docs/SECURITY.md) and [third-party notices](../THIRD_PARTY.md).
