#!/data/data/com.termux/files/usr/bin/sh
# Install or update Cloudy in plain Termux from a signed release bundle.
#
#   sh install-termux.sh BUNDLE.tar.gz [--key public.key] [--root DIR] [--bin-dir DIR]
#                        [--release-tool PATH] [--release-tool-sha256 HEX] [--allow-downgrade]
#
# It checks that the public key is the pinned production key, verifies the bundle
# with cloudy-release (Ed25519 signature and every file digest), switches the
# CURRENT pointer atomically and installs the `cloudy` command. No package is
# installed, no service or boot hook is created (use `cloudy enable-boot`).
# Rerunning it with a newer bundle is the update path; an older release than the installed
# one is refused unless --allow-downgrade is given (cloudy rollback is the way back).
# install.sh (the one-line installer) downloads the release and runs this script.
#
# The verifier cloudy-release is EXECUTED before anything is verified, so it must
# come from a trusted source:
#   - an update uses the verifier installed earlier under ROOT/tools (it was put there
#     by a verified install and is never replaced by an unverified file);
#   - a first install needs --release-tool PATH (a copy you obtained and checked
#     yourself), or --release-tool-sha256 HEX naming the sha256 of the copy that ships
#     next to the bundle, or a copy whose sha256 is in PINNED_RELEASE_TOOL_SHA256.
set -eu
umask 077

PINNED_KEY_SHA256=372748f73f30aac26c3c6fa26f62ed155e30b479f8ebe712687bd0af5a04f22d
# Space-separated sha256 digests of known cloudy-release builds that may be taken
# from the directory of this script or of the bundle. Empty means: none is trusted
# without --release-tool or --release-tool-sha256.
PINNED_RELEASE_TOOL_SHA256=""

die() { echo "install-termux: $*" >&2; exit 1; }
say() { echo "install-termux: $*"; }

# plain_path NAME VALUE: values that are later written into scripts must not
# contain quotes or line breaks.
plain_path() {
  cr=$(printf '\r')
  case "$2" in
    *\'*|*\"*|*'
'*|*"$cr"*) die "$1 must not contain quotes or line breaks" ;;
  esac
}

bundle=
key=
tool=
toolsha=
allow=
root=${CLOUDY_INSTALL_ROOT:-"${HOME:-}/.local/share/cloudy"}
bindir=${PREFIX:+"$PREFIX/bin"}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --key) [ "$#" -ge 2 ] || die "--key needs a file"; key=$2; shift 2 ;;
    --release-tool) [ "$#" -ge 2 ] || die "--release-tool needs a file"; tool=$2; shift 2 ;;
    --release-tool-sha256) [ "$#" -ge 2 ] || die "--release-tool-sha256 needs a hex digest"; toolsha=$2; shift 2 ;;
    --allow-downgrade) allow=--allow-downgrade; shift ;;
    --root) [ "$#" -ge 2 ] || die "--root needs a directory"; root=$2; shift 2 ;;
    --bin-dir) [ "$#" -ge 2 ] || die "--bin-dir needs a directory"; bindir=$2; shift 2 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    -*) die "unknown option $1" ;;
    *) [ -z "$bundle" ] || die "only one bundle can be installed"; bundle=$1; shift ;;
  esac
done

[ -n "$bundle" ] || die "usage: sh install-termux.sh BUNDLE.tar.gz [--key public.key]"
[ -f "$bundle" ] || die "bundle not found: $bundle"
[ -n "${HOME:-}" ] || die "HOME is not set; run this inside Termux"
[ -n "$bindir" ] || die "PREFIX is not set (not Termux?); pass --bin-dir DIR"
case "$root" in /*) ;; *) die "--root must be an absolute path" ;; esac
plain_path "the install root" "$root"
plain_path "HOME" "$HOME"
plain_path "the command directory" "$bindir"
case "$toolsha" in
  '') ;;
  *[!0-9a-f]*) die "--release-tool-sha256 must be 64 lowercase hex digits" ;;
  *) [ "${#toolsha}" = 64 ] || die "--release-tool-sha256 must be 64 lowercase hex digits" ;;
esac
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is missing (it is part of Termux coreutils)"

here=$(cd "$(dirname "$0")" && pwd)
bdir=$(cd "$(dirname "$bundle")" && pwd)

# 1. The verification key must be the pinned production key.
if [ -z "$key" ]; then
  for d in "$bdir" "$here" "$PWD"; do
    if [ -f "$d/public.key" ]; then key=$d/public.key; break; fi
  done
fi
[ -n "$key" ] && [ -f "$key" ] && [ ! -L "$key" ] || die "public key not found; pass --key public.key"
[ "$(wc -c < "$key" | tr -d ' ')" = 32 ] || die "public key must be exactly 32 raw bytes"
got=$(sha256sum "$key" | cut -d' ' -f1)
if [ "$got" != "$PINNED_KEY_SHA256" ]; then
  die "public key fingerprint $got does not match the pinned production key; refusing to install"
fi
say "release key fingerprint matches the pinned production key"

# 2. Locate the verifier. It is executed, so take it from a trusted channel only.
trusted=$root/tools/cloudy-release
if [ -f "$trusted" ] && [ ! -L "$trusted" ]; then
  if [ -n "$tool" ] && [ "$tool" != "$trusted" ]; then
    say "using the explicit --release-tool for this run; the installed trusted verifier is not replaced by it"
  else
    tool=$trusted
  fi
elif [ -z "$tool" ]; then
  # First install without an explicit tool: accept a neighbouring copy only when
  # its digest was pinned (in this script) or supplied by you.
  for c in "$here/cloudy-release" "$bdir/cloudy-release"; do
    [ -f "$c" ] && [ ! -L "$c" ] || continue
    sum=$(sha256sum "$c" | cut -d' ' -f1)
    for p in $PINNED_RELEASE_TOOL_SHA256 $toolsha; do
      if [ "$sum" = "$p" ]; then tool=$c; break 2; fi
    done
  done
  [ -n "$tool" ] || die "no trusted cloudy-release verifier. Pass --release-tool PATH (a copy you obtained and checked yourself), or --release-tool-sha256 HEX with the digest of the cloudy-release next to the bundle"
  say "using $tool (digest matches the pinned or supplied sha256)"
fi
[ -f "$tool" ] || die "cloudy-release not found: $tool"
if [ -n "$toolsha" ] && [ "$tool" != "$trusted" ]; then
  sum=$(sha256sum "$tool" | cut -d' ' -f1)
  [ "$sum" = "$toolsha" ] || die "$tool does not match --release-tool-sha256"
fi
if [ ! -x "$tool" ]; then chmod u+x "$tool" 2>/dev/null || true; fi
[ -x "$tool" ] || die "$tool is not executable"

# 3. Verify and install the bundle (cloudy-release refuses while Cloudy runs).
mkdir -p "$(dirname "$root")"
say "installing into $root"
"$tool" install --root "$root" --archive "$bundle" --key-file "$key" $allow || die "bundle verification or installation failed; nothing was activated (stop a running cloudy first: cloudy stop)"

IFS= read -r version < "$root/CURRENT" || die "installation did not produce a CURRENT pointer"
case "$version" in ''|.|..|*[!a-zA-Z0-9._+-]*) die "unsafe release pointer" ;; esac
release=$root/releases/$version
[ -d "$release" ] && [ ! -L "$release" ] || die "release directory missing"

# 4. Keep the verifier and the pinned key for `cloudy update/rollback/uninstall`.
# The verifier kept is the copy contained in the bundle that was just verified. An
# unverified file never replaces an installed one; on a first install the tool the
# owner authorised in step 2 is kept when the bundle carries none.
mkdir -p "$root/tools"
chmod 700 "$root/tools"
if [ -f "$release/cloudy-release" ]; then
  cp "$release/cloudy-release" "$root/tools/cloudy-release.new"
elif [ ! -f "$trusted" ]; then
  cp "$tool" "$root/tools/cloudy-release.new"
fi
if [ -f "$root/tools/cloudy-release.new" ]; then
  chmod 700 "$root/tools/cloudy-release.new"
  mv -f "$root/tools/cloudy-release.new" "$trusted"
fi
cp "$key" "$root/tools/release.pub.new"
chmod 600 "$root/tools/release.pub.new"
mv -f "$root/tools/release.pub.new" "$root/tools/release.pub"

# 5. Install the `cloudy` command (idempotent; replaced atomically). The command
# is rendered by the release's own wrapper (the same function `cloudy update` uses),
# which records a non-default install root in it.
wrapper=$release/cloudy-wrapper
[ -f "$wrapper" ] || die "release $version does not contain cloudy-wrapper"
mkdir -p "$bindir"
if [ -e "$bindir/cloudy" ] && ! grep -q "cloudy-wrapper" "$bindir/cloudy" 2>/dev/null; then
  die "$bindir/cloudy exists and is not Cloudy's command; not overwriting it"
fi
CLOUDY_INSTALL_ROOT=$root PREFIX=${PREFIX:-} sh "$wrapper" __render-wrapper "$wrapper" "$bindir/cloudy.new" "$root" || die "could not render the cloudy command from the release wrapper"
mv -f "$bindir/cloudy.new" "$bindir/cloudy"

say "installed Cloudy $version and the command $bindir/cloudy"
if [ -f "$root/state/secrets.json" ]; then
  say "existing state kept. Restart it with: cloudy start"
else
  say "next steps:  cloudy setup   then   cloudy configure   then   cloudy start"
fi
