#!/bin/sh
# Hermetic cloudy-net (patched sing-box) build. Local only: no registry,
# enrollment, tunnel provisioning or cloud writes. Normally run inside the image
# pinned in tools/engine/toolchain.env (tools/release/build_release.py does so);
# it refuses any other Go toolchain.
#
# usage: build.sh [GOOS/GOARCH ...]        default: android/arm64 linux/arm64
# output: dist/cloudy-net-<os>-<arch>, dist/engine-checksums.txt
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
. "$root/tools/engine/toolchain.env"

# Pinned upstream. Bump only with a patch rebase and the 14-day age check;
# v1.14.5/v1.14.6 (2026-11-27/28) were under 14 days old on 2026-11-30.
tag=v1.14.4
commit=c005f35300ce76427dc285481ec5695f5b179cd2
engine_version=${CLOUDY_ENGINE_VERSION:-1.14.4+cloudy.3}
if [ "${CLOUDY_ENGINE_DEPS_PATCH:-0}" = 1 ] && [ -z "${CLOUDY_ENGINE_VERSION:-}" ]; then engine_version=1.14.4+cloudy.4; fi
# No with_tailscale: Tailscale support was removed from Cloudy.
tags=with_gvisor,with_quic,with_wireguard,with_openvpn,with_cloudflared,with_v2ray_api,badlinkname,tfogo_checklinkname0

export GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOPROXY=${GOPROXY:-https://proxy.golang.org} GOSUMDB=${GOSUMDB:-sum.golang.org} CGO_ENABLED=0
export GOMODCACHE=${GOMODCACHE:-"$root/.cache/gomod"} GOCACHE=${GOCACHE:-"$root/.cache/gobuild"}

[ "$(go env GOVERSION)" = "$GO_VERSION" ] || { echo "Go toolchain must be $GO_VERSION (got $(go env GOVERSION)); run via the pinned image" >&2; exit 1; }

targets=${*:-android/arm64 linux/arm64}
for t in $targets; do
  case "$t" in android/arm64|linux/arm64|linux/amd64|windows/amd64) ;; *) echo "unsupported target $t" >&2; exit 1;; esac
done

# Pristine upstream clone, never patched in place.
cache="$root/.cache/engine-src"
src="$cache/sing-box"
if [ ! -d "$src/.git" ]; then
  mkdir -p "$cache"
  git clone --quiet --depth 1 --branch "$tag" https://github.com/SagerNet/sing-box.git "$src"
fi
[ "$(git -C "$src" rev-parse HEAD)" = "$commit" ] || { echo 'Upstream commit mismatch' >&2; exit 1; }
[ "$(git -C "$src" rev-parse "$tag^{commit}")" = "$commit" ] || { echo 'Upstream tag does not resolve to the pinned commit' >&2; exit 1; }
[ -z "$(git -C "$src" status --porcelain)" ] || { echo 'Upstream cache has local modifications; delete .cache/engine-src' >&2; exit 1; }

# Fresh working copy: exact tree at the pinned commit plus the Cloudy patch.
# It is its own repository so git apply never reaches the Cloudy checkout.
work="$root/.cache/engine-build"
rm -rf "$work"
mkdir -p "$work"
git -C "$src" archive "$commit" | tar -x -C "$work"
git -C "$work" init --quiet
# Patches, in order. The dependency-security patch is opt-in
# (CLOUDY_ENGINE_DEPS_PATCH=1): it bumps go.mod/go.sum of the engine to fixed
# module versions and goes beyond the narrow private-stats contract.
patches="private-stats-unix.patch cloudflared-udp-destination.patch"
if [ "${CLOUDY_ENGINE_DEPS_PATCH:-0}" = 1 ]; then patches="$patches deps-security-bump.patch"; fi
patch_record=""
for p in $patches; do
  git -C "$work" apply --check "$root/engine-patches/$p"
  git -C "$work" apply "$root/engine-patches/$p"
  patch_record="$patch_record $p:$(sha256sum "$root/engine-patches/$p" | cut -d' ' -f1)"
done

mkdir -p "$root/dist"
cd "$work"
go test -trimpath -tags with_v2ray_api ./experimental/v2rayapi -run TestPrivateListener -count=1

ldflags="-checklinkname=0 -X github.com/sagernet/sing-box/constant.Version=$engine_version"
{
  echo "# cloudy-net build record (sha256sum format; # lines are metadata)"
  echo "# upstream: https://github.com/SagerNet/sing-box"
  echo "# tag: $tag"
  echo "# commit: $commit"
  echo "# patches (name:sha256):$patch_record"
  echo "# version: $engine_version"
  echo "# go: $GO_VERSION"
  echo "# tags: $tags"
  echo "# flags: -trimpath -buildvcs=false CGO_ENABLED=0 -ldflags '$ldflags'"
} > "$root/dist/engine-checksums.txt.tmp"

for t in $targets; do
  os=${t%/*}; arch=${t#*/}
  out="$root/dist/cloudy-net-$os-$arch"
  [ "$os" = windows ] && out="$out.exe"
  rm -f "$out"
  GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false -tags "$tags" -ldflags "$ldflags" -o "$out" ./cmd/sing-box
  # A Go package archive (ar, "!<arch>") once shipped instead of an executable.
  magic=$(head -c 4 "$out" | od -An -tx1 | tr -d ' \n')
  case "$os:$magic" in
    windows:4d5a*) ;;
    windows:*) echo "$out is not a PE executable" >&2; exit 1;;
    *:7f454c46) ;;
    *) echo "$out is not an ELF executable" >&2; exit 1;;
  esac
  go version -m "$out" > "$out.buildinfo.tmp"
  if grep -q 'with_tailscale' "$out.buildinfo.tmp"; then echo 'with_tailscale present in build tags' >&2; exit 1; fi
  # -ldflags are not recorded in buildinfo; check the embedded string instead.
  grep -aqF "$engine_version" "$out" || { echo "engine version string missing from binary" >&2; exit 1; }
  rm -f "$out.buildinfo.tmp"
  (cd "$root/dist" && sha256sum "$(basename "$out")") >> "$root/dist/engine-checksums.txt.tmp"
done
mv "$root/dist/engine-checksums.txt.tmp" "$root/dist/engine-checksums.txt"
cat "$root/dist/engine-checksums.txt"
