#!/data/data/com.termux/files/usr/bin/sh
# One-line Termux installer, published as a release asset:
#
#   curl -fsSL https://github.com/DonkPryous/Cloudy/releases/latest/download/install.sh | sh
#
# tools/release/build_release.py bakes the release it belongs to into the values
# below: the tag, the signed bundle's name and the sha256 of the bundle, of the
# cloudy-release verifier, of install-termux.sh and of the public key. Nothing is
# taken from "latest" again: every file comes from that same tagged release and
# must match its baked sha256 before anything is executed. The verification itself
# is install-termux.sh (pinned key fingerprint) and cloudy-release (Ed25519
# signature and every file digest), the same code as the manual install.
#
# Needs Termux on a 64-bit ARM phone with curl and sha256sum; it installs no package.
# Prompts and the guided steps read the terminal (/dev/tty), so it also works piped.
# Rerunning it updates an existing install and keeps the owner password.
#
#   sh install.sh [--base-url URL] [--allow-downgrade]   (URL replaces https://github.com/.../releases/download/TAG)
#
# Installing an older release than the installed one is refused (the verifier of this release
# compares them before anything is downloaded or stopped) unless --allow-downgrade is given.
set -eu
umask 077

RELEASE_TAG=@RELEASE_TAG@
RELEASE=@RELEASE@
BUNDLE=@BUNDLE@
SHA_BUNDLE=@SHA_BUNDLE@
SHA_TOOL=@SHA_TOOL@
SHA_INSTALLER=@SHA_INSTALLER@
SHA_KEY=@SHA_KEY@
REPO=DonkPryous/Cloudy

die() { echo "cloudy-install: $*" >&2; exit 1; }
say() { echo "cloudy-install: $*"; }

main() {
  case $RELEASE_TAG in @*) die "this is the unbuilt template; use install.sh from a published release" ;; esac
  base=https://github.com/$REPO/releases/download/$RELEASE_TAG
  proto="--proto =https --proto-redir =https --tlsv1.2"
  allow=
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --base-url) [ "$#" -ge 2 ] || die "--base-url needs a URL"; base=${2%/}; proto=; shift 2 ;;
      --allow-downgrade) allow=--allow-downgrade; shift ;;
      *) die "unknown option $1" ;;
    esac
  done

  case ${PREFIX:-} in */com.termux/*) ;; *) die "this installer is for the Termux app on Android (PREFIX is not a Termux prefix); Podroid has its own procedure, see docs/install.md" ;; esac
  case $(uname -m) in aarch64|arm64) ;; *) die "this release is for 64-bit ARM phones (arm64); this device reports $(uname -m)" ;; esac
  command -v curl >/dev/null 2>&1 || die "curl is missing. You may run: pkg install curl"
  command -v sha256sum >/dev/null 2>&1 || die "sha256sum is missing. You may run: pkg install coreutils"
  [ -n "${HOME:-}" ] || die "HOME is not set"

  root=${CLOUDY_INSTALL_ROOT:-"$HOME/.local/share/cloudy"}
  cloudy=$PREFIX/bin/cloudy
  # Answers come from the terminal, never from the piped script. Descriptor 3 is
  # opened once so the guided steps and the questions here share it.
  tty=${CLOUDY_INSTALL_TTY:-/dev/tty}
  have_tty=0
  if ( : < "$tty" ) 2>/dev/null; then exec 3< "$tty"; have_tty=1; fi

  existing=0
  if [ -x "$cloudy" ] && [ -f "$root/CURRENT" ]; then
    existing=1
    IFS= read -r have < "$root/CURRENT" || have=
    if [ "$have" = "$RELEASE" ]; then
      say "release $RELEASE is already installed"
      finish
      return
    fi
  fi

  tmp=$(mktemp -d "$HOME/.cloudy-install.XXXXXX") || die "cannot create a private temporary directory under $HOME"
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 1' HUP INT TERM
  say "release $RELEASE (tag $RELEASE_TAG)"

  fetch cloudy-release "$SHA_TOOL"
  chmod 700 "$tmp/cloudy-release"
  if [ "$existing" = 1 ]; then
    # This release's own verifier compares the releases, whatever the installed command checks.
    "$tmp/cloudy-release" check-upgrade --installed "$have" --version "$RELEASE" $allow </dev/null 3<&- || die "nothing was changed; use --allow-downgrade to install an older release on purpose"
  fi
  fetch "$BUNDLE" "$SHA_BUNDLE"
  if [ "$existing" = 1 ]; then
    # The installed verifier and pinned key check the signature and every file.
    "$cloudy" update --restart $allow "$tmp/$BUNDLE" </dev/null 3<&- || die "update failed; run cloudy status to check the installed release"
  else
    fetch install-termux.sh "$SHA_INSTALLER"
    fetch public.key "$SHA_KEY"
    sh "$tmp/install-termux.sh" "$tmp/$BUNDLE" --key "$tmp/public.key" --release-tool-sha256 "$SHA_TOOL" </dev/null 3<&- || die "installation failed; nothing was activated"
  fi
  rm -rf "$tmp"
  finish
}

# fetch NAME SHA256: download NAME from the tagged release and require the baked digest.
fetch() {
  say "downloading $1"
  curl -fsSL $proto -o "$tmp/$1" "$base/$1" || die "download of $1 failed ($base/$1)"
  got=$(sha256sum "$tmp/$1" | cut -d' ' -f1)
  [ "$got" = "$2" ] || die "$1 does not match the digest this installer was built for (expected $2, got $got); it is not the release it claims to be. Nothing was installed"
}

# ask PROMPT DEFAULT(y|n): a yes/no question on the terminal.
ask() {
  case $2 in y) hint=Y/n ;; *) hint=y/N ;; esac
  printf '%s [%s]: ' "$1" "$hint"
  IFS= read -r a <&3 || a=
  case $a in [yY]*) return 0 ;; [nN]*) return 1 ;; esac
  [ "$2" = y ]
}

# finish: owner password (first install only), guided configuration, then autostart and start.
finish() {
  if [ "$have_tty" = 0 ]; then
    say "installed. No terminal is available for questions; run: cloudy setup, cloudy configure, cloudy start"
    return 0
  fi
  if [ -f "$root/state/secrets.json" ]; then
    say "the owner password already exists; setup is skipped. To change the configuration: cloudy stop, cloudy configure, cloudy start"
    return 0
  fi
  "$cloudy" setup <&3 || die "setup did not finish; run cloudy setup again"
  if ! ask "Run the guided configuration now (quick setup or full guided)?" y; then
    say "run cloudy configure when you are ready, then cloudy start"
    return 0
  fi
  "$cloudy" configure <&3 || { say "the configuration was not saved; run cloudy configure again"; return 0; }
  if ask "Enable autostart (Termux:Boot / termux-services; cloudy enable-boot)?" n; then
    "$cloudy" enable-boot </dev/null 3<&- || say "autostart was not enabled; see cloudy enable-boot"
  fi
  if ask "Start Cloudy now?" y; then "$cloudy" start </dev/null 3<&-; else say "start it later with: cloudy start"; fi
}

main "$@"
