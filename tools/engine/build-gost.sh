#!/bin/sh
# Hermetic build of GOST from source at the pinned upstream tag commit.
# Local only. Normally run inside the image pinned in tools/engine/toolchain.env.
#
# usage: build-gost.sh [GOOS/GOARCH ...]    default: android/arm64 linux/arm64
# output: dist/cloudy-gost-<os>-<arch>, dist/gost-checksums.txt
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
. "$root/tools/engine/toolchain.env"

# Keep in sync with tools/engine/gost-manifest.json (build_release.py checks it).
tag=v3.3.3
commit=3d514c57230bfa524aa89087da5580b314f1cd36
gost_version=3.3.3

export GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOPROXY=${GOPROXY:-https://proxy.golang.org} GOSUMDB=${GOSUMDB:-sum.golang.org} CGO_ENABLED=0
export GOMODCACHE=${GOMODCACHE:-"$root/.cache/gomod"} GOCACHE=${GOCACHE:-"$root/.cache/gobuild"}

[ "$(go env GOVERSION)" = "$GO_VERSION" ] || { echo "Go toolchain must be $GO_VERSION (got $(go env GOVERSION)); run via the pinned image" >&2; exit 1; }

targets=${*:-android/arm64 linux/arm64}
for t in $targets; do
  case "$t" in android/arm64|linux/arm64|linux/amd64|windows/amd64) ;; *) echo "unsupported target $t" >&2; exit 1;; esac
done

cache="$root/.cache/engine-src"
src="$cache/gost"
if [ ! -d "$src/.git" ]; then
  mkdir -p "$cache"
  git clone --quiet --depth 1 --branch "$tag" https://github.com/go-gost/gost.git "$src"
fi
[ "$(git -C "$src" rev-parse HEAD)" = "$commit" ] || { echo 'GOST commit mismatch' >&2; exit 1; }
[ "$(git -C "$src" rev-parse "$tag^{commit}")" = "$commit" ] || { echo 'GOST tag does not resolve to the pinned commit' >&2; exit 1; }
[ -z "$(git -C "$src" status --porcelain)" ] || { echo 'GOST cache has local modifications; delete .cache/engine-src/gost' >&2; exit 1; }

mkdir -p "$root/dist"
{
  echo "# cloudy-gost build record (sha256sum format; # lines are metadata)"
  echo "# upstream: https://github.com/go-gost/gost"
  echo "# tag: $tag"
  echo "# commit: $commit"
  echo "# version: $gost_version"
  echo "# go: $GO_VERSION"
  echo "# flags: -trimpath CGO_ENABLED=0 -ldflags '-s -w -X main.version=$gost_version'"
} > "$root/dist/gost-checksums.txt.tmp"

# Optional dependency-security patch (CLOUDY_GOST_DEPS_PATCH=1): built from a patched
# copy without VCS stamping; otherwise built in the pristine clone (stamped).
build_dir=$src
vcsflag=""
gost_patch=""
if [ "${CLOUDY_GOST_DEPS_PATCH:-0}" = 1 ]; then
  gost_patch=gost-deps-security-bump.patch
  work="$root/.cache/gost-build"
  rm -rf "$work"; mkdir -p "$work"
  git -C "$src" archive "$commit" | tar -x -C "$work"
  git -C "$work" init --quiet
  git -C "$work" apply --check "$root/engine-patches/$gost_patch"
  git -C "$work" apply "$root/engine-patches/$gost_patch"
  build_dir=$work
  vcsflag=-buildvcs=false
  echo "# patch: $gost_patch sha256 $(sha256sum "$root/engine-patches/$gost_patch" | cut -d" " -f1)" >> "$root/dist/gost-checksums.txt.tmp"
fi
cd "$build_dir"
for t in $targets; do
  os=${t%/*}; arch=${t#*/}
  out="$root/dist/cloudy-gost-$os-$arch"
  [ "$os" = windows ] && out="$out.exe"
  rm -f "$out"
  # Unpatched: built in the pristine clone so Go stamps the real revision (modified=false).
  GOOS=$os GOARCH=$arch go build -trimpath $vcsflag -ldflags "-s -w -X main.version=$gost_version" -o "$out" ./cmd/gost
  magic=$(head -c 4 "$out" | od -An -tx1 | tr -d ' \n')
  case "$os:$magic" in
    windows:4d5a*) ;;
    windows:*) echo "$out is not a PE executable" >&2; exit 1;;
    *:7f454c46) ;;
    *) echo "$out is not an ELF executable" >&2; exit 1;;
  esac
  if [ -z "$gost_patch" ]; then
    go version -m "$out" | grep -q "vcs.revision=$commit" || { echo "binary does not embed the pinned revision" >&2; exit 1; }
    go version -m "$out" | grep -q "vcs.modified=false" || { echo "binary was built from a modified tree" >&2; exit 1; }
  fi
  (cd "$root/dist" && sha256sum "$(basename "$out")") >> "$root/dist/gost-checksums.txt.tmp"
done
mv "$root/dist/gost-checksums.txt.tmp" "$root/dist/gost-checksums.txt"
cat "$root/dist/gost-checksums.txt"
