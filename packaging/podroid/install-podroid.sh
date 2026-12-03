#!/bin/sh
# One-line Podroid installer, published as a release asset. It needs no Termux:
#
#   curl -fsSL https://github.com/DonkPryous/Cloudy/releases/latest/download/install-podroid.sh | sh
#
# Run it as root in the Podroid terminal (Alpine guest, aarch64, podman present).
# tools/release/build_release.py bakes the release it belongs to into the values
# below: the tag, the name and sha256 of the signed linux/arm64 bundle and of the
# cloudy-release verifier, and the image config digest. The key fingerprint is
# pinned here (the build refuses a different signing key). Nothing is taken from
# "latest" again: every file comes from that same tagged release, over https, into
# a private directory on the guest disk, and must match its sha256 (the key: the
# pinned fingerprint) before anything is executed. cloudy-release then checks the
# Ed25519 signature and every file digest of the bundle, which carries the OCI
# archive, cloudy-podroid, run.sh, IMAGE and SHA256SUMS. The install itself is
# `cloudy-podroid install` (first time) or `cloudy-podroid upgrade` (the guest
# already has Cloudy, state kept), so the owner password, the guided
# configuration and the container are exactly those of a Termux-paired install.
# Questions read the terminal (/dev/tty), so the pipe into sh works. Rerunning it
# is the update path; the same release downloads nothing.
#
#   sh install-podroid.sh [--base-url URL] [--allow-downgrade]   (URL replaces https://github.com/.../releases/download/TAG)
#
# The release this installer installed is recorded in $base/release; an older release than the
# recorded one is refused before the bundle is downloaded unless --allow-downgrade is given.
set -eu
umask 077

PINNED_KEY_SHA256=372748f73f30aac26c3c6fa26f62ed155e30b479f8ebe712687bd0af5a04f22d
RELEASE_TAG=@RELEASE_TAG@
RELEASE=@RELEASE@
BUNDLE=@BUNDLE@
SHA_BUNDLE=@SHA_BUNDLE@
SHA_TOOL=@SHA_TOOL@
IMAGE_CONFIG=@IMAGE_CONFIG@
TOOL=cloudy-release-linux-arm64
REPO=DonkPryous/Cloudy
base=/var/lib/cloudy-podroid

die() { echo "install-podroid: $*" >&2; exit 1; }
say() { echo "install-podroid: $*"; }

main() {
  case $RELEASE_TAG in @*) die "this is the unbuilt template; use install-podroid.sh from a published release" ;; esac
  url=https://github.com/$REPO/releases/download/$RELEASE_TAG
  proto="--proto =https --proto-redir =https --tlsv1.2"
  allow=
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --base-url) [ "$#" -ge 2 ] || die "--base-url needs a URL"; url=${2%/}; proto=; shift 2 ;;
      --allow-downgrade) allow=--allow-downgrade; shift ;;
      *) die "unknown option $1" ;;
    esac
  done

  [ "$(id -u)" = 0 ] || die "run as root in the Podroid terminal"
  case $(uname -m) in aarch64|arm64) ;; *) die "this release is for 64-bit ARM (aarch64); this machine reports $(uname -m)" ;; esac
  command -v podman >/dev/null 2>&1 || die "podman is missing in this guest. Cloudy runs as a container; install it yourself first (apk add podman) or use a Podroid guest that has it"
  command -v curl >/dev/null 2>&1 || die "curl is missing. You may run: apk add curl"
  command -v sha256sum >/dev/null 2>&1 || die "sha256sum is missing (busybox or coreutils)"

  # An existing install is upgraded; a fresh one asks questions on the terminal.
  tty=${CLOUDY_INSTALL_TTY:-/dev/tty}
  existing=0
  if [ -f "$base/image-id" ] && [ -f "$base/state/secrets.json" ]; then
    existing=1
    IFS= read -r have < "$base/image-id" || have=
    if [ "$have" = "$IMAGE_CONFIG" ] && podman container exists cloudy-app; then
      say "release $RELEASE is already installed; see: cloudy-podroid status"
      return 0
    fi
  fi
  if [ "$existing" = 0 ] && ! ( : < "$tty" ) 2>/dev/null; then
    die "no terminal for the questions (owner password, configuration); run this in the Podroid terminal or over ssh -t"
  fi

  mkdir -p "$base"
  tmp=$(mktemp -d "$base/.install.XXXXXX") || die "cannot create a private temporary directory under $base"
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 1' HUP INT TERM
  say "release $RELEASE (tag $RELEASE_TAG)"

  fetch public.key "$PINNED_KEY_SHA256" "the pinned release key"
  fetch "$TOOL" "$SHA_TOOL"
  chmod 700 "$tmp/$TOOL"
  # An install from before the release was recorded cannot be compared and is upgraded as before.
  if [ -f "$base/release" ]; then
    IFS= read -r have < "$base/release" || have=
    "$tmp/$TOOL" check-upgrade --installed "$have" --version "$RELEASE" $allow </dev/null || die "nothing was changed; use --allow-downgrade to install an older release on purpose"
  fi
  fetch "$BUNDLE" "$SHA_BUNDLE"
  "$tmp/$TOOL" install --root "$tmp/root" --archive "$tmp/$BUNDLE" --key-file "$tmp/public.key" </dev/null || die "the bundle signature or a file digest is wrong; nothing was installed"
  rm -f "$tmp/$BUNDLE"
  dir=$tmp/root/releases/$RELEASE
  [ -f "$dir/cloudy-podroid" ] || die "the verified bundle does not contain cloudy-podroid"

  if [ "$existing" = 1 ]; then
    sh "$dir/cloudy-podroid" upgrade "$dir" </dev/null || die "upgrade failed; the previous image stays in use"
  else
    sh "$dir/cloudy-podroid" install < "$tty" || die "installation failed; see the message above (rerun this installer to retry)"
  fi
  echo "$RELEASE" > "$base/release"
}

# fetch NAME SHA256 [WHAT]: download NAME from the tagged release and require the digest.
fetch() {
  say "downloading $1"
  curl -fsSL $proto -o "$tmp/$1" "$url/$1" </dev/null || die "download of $1 failed ($url/$1)"
  got=$(sha256sum "$tmp/$1" | cut -d' ' -f1)
  [ "$got" = "$2" ] || die "$1 does not match ${3:-the digest this installer was built for} (expected $2, got $got); it is not the release it claims to be. Nothing was installed"
}

main "$@"
