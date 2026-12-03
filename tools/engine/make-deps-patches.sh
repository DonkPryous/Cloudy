#!/bin/sh
# Regenerates the optional dependency-security patches in engine-patches/.
# Developer tool: needs network and a writable go.mod, so it deliberately uses
# -mod=mod (the release builds themselves are -mod=readonly). Run inside the
# pinned image. Every version listed was published at least 14 days before
# 2026-11-30 (checked against proxy.golang.org .info Time).
#   sing-box: x/net 0.62.0 (2026-10-27)  x/crypto 0.59.0 (11-11)  grpc 1.84.0 (09-17; 1.85.0 breaks the real-engine sampler test)
#             go-jose/v4 4.1.9 (11-05)   brotli 1.2.8 (11-04)     klauspost/compress 1.20.4 (11-09)
#   GOST:     x/net, x/crypto, brotli, klauspost/compress as above; otel/trace 1.47.0 (10-02);
#             gorilla/websocket d67f41855da4 (the fix commit named by GO-2026-6278)
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
. "$root/tools/engine/toolchain.env"
export GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org CGO_ENABLED=0
export GOMODCACHE=${GOMODCACHE:-"$root/.cache/gomod"} GOCACHE=${GOCACHE:-"$root/.cache/gobuild"}
[ "$(go env GOVERSION)" = "$GO_VERSION" ] || { echo "run via the pinned image" >&2; exit 1; }

make_patch() { # name srcdir commit outfile modules...
  name=$1; srcdir=$2; commit=$3; out=$4; shift 4
  w="$root/.cache/deps-patch-work/$name"
  rm -rf "$w"; mkdir -p "$w"
  git -C "$srcdir" archive "$commit" | tar -x -C "$w"
  (
    cd "$w"
    git init -q; git config user.email cloudy@localhost; git config user.name cloudy
    git add -A; git commit -qm base
    GOFLAGS=-mod=mod go get "$@"
    GOFLAGS=-mod=mod go mod tidy
    git diff -- go.mod go.sum > "$out"
  )
  echo "wrote $out ($(wc -l < "$out") lines)"
}

make_patch sing-box "$root/.cache/engine-src/sing-box" c005f35300ce76427dc285481ec5695f5b179cd2 \
  "$root/engine-patches/deps-security-bump.patch" \
  golang.org/x/net@v0.62.0 golang.org/x/crypto@v0.59.0 google.golang.org/grpc@v1.84.0 \
  github.com/go-jose/go-jose/v4@v4.1.9 github.com/andybalholm/brotli@v1.2.8 github.com/klauspost/compress@v1.20.4
make_patch gost "$root/.cache/engine-src/gost" 3d514c57230bfa524aa89087da5580b314f1cd36 \
  "$root/engine-patches/gost-deps-security-bump.patch" \
  golang.org/x/net@v0.62.0 golang.org/x/crypto@v0.59.0 github.com/andybalholm/brotli@v1.2.8 \
  github.com/klauspost/compress@v1.20.4 go.opentelemetry.io/otel/trace@v1.47.0 \
  github.com/gorilla/websocket@v1.5.4-0.20240701034025-d67f41855da4
