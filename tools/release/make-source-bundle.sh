#!/bin/sh
# GPL corresponding-source bundle for a release. Runs inside the pinned image
# (tools/release/build_release.py). Local only; needs the pristine upstream
# clones that tools/engine/build.sh and build-gost.sh created in .cache/engine-src.
#
# usage: make-source-bundle.sh VERSION OUTPUT.tar.gz
# contents of cloudy-source-VERSION/:
#   cloudy/            git archive of this repository at HEAD (includes
#                      engine-patches/, tools/engine/, tools/release/, Containerfile)
#   sing-box-<tag>/    git archive of SagerNet/sing-box at the pinned commit (unpatched;
#                      apply cloudy/engine-patches/*.patch as tools/engine/build.sh does)
#   gost-<tag>/        git archive of go-gost/gost at the pinned commit
#   SOURCE-README.txt  pins and rebuild instructions
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
. "$root/tools/engine/toolchain.env"
version=${1:?version}
out=${2:?output path}
case "$version" in ''|*[!A-Za-z0-9._+-]*) echo 'unsafe version' >&2; exit 1;; esac
[ ! -e "$out" ] || { echo "$out exists" >&2; exit 1; }

sb_tag=$(sed -n 's/^tag=//p' "$root/tools/engine/build.sh" | head -n 1)
sb_commit=$(sed -n 's/^commit=//p' "$root/tools/engine/build.sh" | head -n 1)
g_tag=$(sed -n 's/^tag=//p' "$root/tools/engine/build-gost.sh" | head -n 1)
g_commit=$(sed -n 's/^commit=//p' "$root/tools/engine/build-gost.sh" | head -n 1)
sbsrc="$root/.cache/engine-src/sing-box"
gsrc="$root/.cache/engine-src/gost"
[ "$(git -C "$sbsrc" rev-parse HEAD)" = "$sb_commit" ] || { echo 'sing-box cache is not at the pinned commit' >&2; exit 1; }
[ "$(git -C "$gsrc" rev-parse HEAD)" = "$g_commit" ] || { echo 'GOST cache is not at the pinned commit' >&2; exit 1; }
[ -z "$(git -C "$root" status --porcelain)" ] || { echo 'working tree is dirty; the source bundle must match a commit' >&2; exit 1; }

epoch=$(git -C "$root" log -1 --format=%ct HEAD)
head=$(git -C "$root" rev-parse HEAD)
stage="$root/.cache/source-stage"
top="cloudy-source-$version"
rm -rf "$stage"
mkdir -p "$stage/$top/cloudy" "$stage/$top/sing-box-$sb_tag" "$stage/$top/gost-$g_tag"
git -C "$root" archive "$head" | tar -x -C "$stage/$top/cloudy"
git -C "$sbsrc" archive "$sb_commit" | tar -x -C "$stage/$top/sing-box-$sb_tag"
git -C "$gsrc" archive "$g_commit" | tar -x -C "$stage/$top/gost-$g_tag"
cat > "$stage/$top/SOURCE-README.txt" <<EOF
Corresponding source for Cloudy release $version

cloudy        commit $head
sing-box      tag $sb_tag, commit $sb_commit (unpatched upstream tree)
              patch: cloudy/engine-patches/ (applied by cloudy/tools/engine/build.sh)
GOST          tag $g_tag, commit $g_commit
Go toolchain  $GO_VERSION, image $GO_IMAGE
Alpine base   $ALPINE_BASE

Rebuild: with Docker, run python tools/release/build_release.py from the cloudy/
directory (or run tools/engine/build.sh and tools/engine/build-gost.sh inside the
pinned Go image with GOTOOLCHAIN=local GOFLAGS=-mod=readonly). Go module
dependencies are fetched from proxy.golang.org and verified by go.sum / sum.golang.org;
their module paths and versions are listed in sbom.json and THIRD_PARTY.md.
See cloudy/THIRD_PARTY.md for the written offer covering GPL-licensed components.
EOF
tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner -C "$stage" -cf - "$top" | gzip -n -9 > "$out"
rm -rf "$stage"
sha256sum "$out"
