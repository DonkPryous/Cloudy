#!/bin/sh
# Exercises install-termux.sh, install.sh (the one-line installer, with a stub curl
# serving local files) and the cloudy command script against a fake cloudy-release.
# Run as root in a throw-away Alpine container (it creates /data/data/com.termux), never on a phone:
#   docker run --rm -v "$PWD:/src:ro" alpine@sha256:... sh /src/packaging/termux/test-termux.sh
set -eu
src=$(cd "$(dirname "$0")" && pwd)
w=/tmp/termux-test
rm -rf "$w"; mkdir -p "$w/bundle" "$w/prefix/bin" "$w/home" "$w/stub"
fail() { echo "FAIL: $*" >&2; exit 1; }

# A throw-away "production" key and copies of the scripts that pin it.
head -c 32 /dev/urandom > "$w/bundle/public.key"
pin=$(sha256sum "$w/bundle/public.key" | cut -d' ' -f1)
sed "s/^PINNED_KEY_SHA256=.*/PINNED_KEY_SHA256=$pin/" "$src/install-termux.sh" > "$w/install-termux.sh"
sed "s/^PINNED_KEY_SHA256=.*/PINNED_KEY_SHA256=$pin/" "$src/cloudy" > "$w/cloudy-wrapper"

# Fake verifier: "installs" a release named by the bundle's content.
cat > "$w/bundle/cloudy-release" <<'EOF'
#!/bin/sh
# TAG=bundle-neighbour
if [ "$1" = check-upgrade ]; then # the real comparison is tested in tools/release; releases are v1, v2 ... here
  shift
  while [ "$#" -gt 0 ]; do case "$1" in --installed) I=$2 ;; --version) V=$2 ;; --allow-downgrade) ALLOW=1 ;; esac; shift; done
  [ "${V#v}" -ge "${I#v}" ] || [ -n "${ALLOW:-}" ] || { echo "cloudy-release: refusing to install $V over the newer $I" >&2; exit 1; }
  exit 0
fi
[ "$1" = install ] || exit 0
shift
while [ "$#" -gt 0 ]; do case "$1" in --root) R=$2 ;; --archive) A=$2 ;; --allow-downgrade) echo allow >> "$LOG" ;; esac; shift; done
v=$(cat "$A")
[ "$v" != rejected ] || exit 42
mkdir -p "$R/releases/$v"
cp "$WRAPPER" "$R/releases/$v/cloudy-wrapper"
cat > "$R/releases/$v/cloudy" <<'IN'
#!/bin/sh
echo cloudy-binary "$@"
case "$1" in
  setup) read -r l; echo "setup read: $l" >> "$LOG2"; mkdir -p "$3"; : > "$3/secrets.json" ;;
  configure) read -r l; echo "configure read: $l" >> "$LOG2" ;;
esac
IN
chmod 755 "$R/releases/$v/cloudy"
if [ -n "${CARRY_TOOL:-}" ]; then cp "$0" "$R/releases/$v/cloudy-release"; echo "# TAG=from-verified-bundle" >> "$R/releases/$v/cloudy-release"; fi
echo "$v" > "$R/CURRENT"
echo "$(grep -m1 '^# TAG=' "$0")" >> "$LOG"
EOF
chmod 755 "$w/bundle/cloudy-release"
printf 'v1\n' > "$w/bundle/cloudy-1.tar.gz"
printf 'v2\n' > "$w/bundle/cloudy-2.tar.gz"
export HOME="$w/home" PREFIX="$w/prefix" WRAPPER="$w/cloudy-wrapper" LOG="$w/log"
: > "$LOG"
root=$w/home/custom-root
inst() { sh "$w/install-termux.sh" "$@" --key "$w/bundle/public.key" --root "$root"; }

# 1. A first install never executes an unpinned neighbouring verifier.
if inst "$w/bundle/cloudy-1.tar.gz" > "$w/o1" 2>&1; then cat "$w/o1"; fail "unpinned neighbouring cloudy-release was executed"; fi
grep -q "no trusted cloudy-release" "$w/o1" || { cat "$w/o1"; fail "no explanation"; }
[ ! -s "$LOG" ] || fail "verifier ran"
# a wrong digest is refused too
if inst "$w/bundle/cloudy-1.tar.gz" --release-tool-sha256 "$(printf 'a%.0s' $(seq 1 64))" > "$w/o1b" 2>&1; then fail "wrong digest accepted"; fi
[ ! -s "$LOG" ] || fail "verifier ran with a wrong digest"
echo "ok first install refuses an unverified verifier"

# 2. With the owner-supplied digest it installs; the command records the non-default root.
toolsum=$(sha256sum "$w/bundle/cloudy-release" | cut -d' ' -f1)
inst "$w/bundle/cloudy-1.tar.gz" --release-tool-sha256 "$toolsum" > "$w/o2" 2>&1 || { cat "$w/o2"; fail "install with a pinned digest failed"; }
sed -n 2p "$PREFIX/bin/cloudy" | grep -q "CLOUDY_INSTALL_ROOT=\${CLOUDY_INSTALL_ROOT:-'$root'}" || fail "install root not recorded in the command"
[ "$(sh "$PREFIX/bin/cloudy" version)" = v1 ] || fail "installed command does not find its release"
cmp -s "$w/bundle/cloudy-release" "$root/tools/cloudy-release" || fail "first-install verifier was not kept"
echo "ok pinned first install"

# 3. Update: the installed trusted verifier is used; a hostile neighbour is never run or copied.
cp "$root/tools/cloudy-release" "$w/trusted.copy"
sed 's/TAG=bundle-neighbour/TAG=HOSTILE/' "$w/bundle/cloudy-release" > "$w/bundle/cloudy-release.new"; mv "$w/bundle/cloudy-release.new" "$w/bundle/cloudy-release"; chmod 755 "$w/bundle/cloudy-release"
: > "$LOG"
inst "$w/bundle/cloudy-2.tar.gz" > "$w/o3" 2>&1 || { cat "$w/o3"; fail "update failed"; }
grep -q HOSTILE "$LOG" && fail "the unverified neighbour verifier was executed on update"
grep -q bundle-neighbour "$LOG" || fail "the installed trusted verifier did not run"
cmp -s "$w/trusted.copy" "$root/tools/cloudy-release" || fail "the trusted verifier was overwritten by an unverified file"
# an explicit tool may verify this run but never replaces the trusted one
: > "$LOG"
inst "$w/bundle/cloudy-1.tar.gz" --release-tool "$w/bundle/cloudy-release" > "$w/o3b" 2>&1 || { cat "$w/o3b"; fail "explicit tool run failed"; }
cmp -s "$w/trusted.copy" "$root/tools/cloudy-release" || fail "explicit tool replaced the trusted verifier"
# a digest meant for the neighbouring copy does not block an update that uses the installed verifier
inst "$w/bundle/cloudy-2.tar.gz" --release-tool-sha256 "$(printf 'e%.0s' $(seq 1 64))" > "$w/o3c" 2>&1 || { cat "$w/o3c"; fail "update with a digest for the neighbouring verifier failed"; }
echo "ok update keeps the trusted verifier"

# 4. A verifier shipped inside a verified bundle does replace it.
CARRY_TOOL=1 inst "$w/bundle/cloudy-2.tar.gz" > "$w/o4" 2>&1 || { cat "$w/o4"; fail "carry-tool install failed"; }
grep -q "from-verified-bundle" "$root/tools/cloudy-release" || fail "verifier inside the verified bundle was not adopted"
echo "ok verifier from a verified bundle is adopted"

# 5. `cloudy update` re-renders the command and keeps the recorded root.
cp "$w/bundle/cloudy-release" "$root/tools/cloudy-release"; chmod 755 "$root/tools/cloudy-release"
cp "$w/bundle/public.key" "$root/tools/release.pub"
printf 'v3\n' > "$w/bundle/cloudy-3.tar.gz"
sh "$PREFIX/bin/cloudy" update "$w/bundle/cloudy-3.tar.gz" > "$w/o5" 2>&1 || { cat "$w/o5"; fail "cloudy update failed"; }
sed -n 2p "$PREFIX/bin/cloudy" | grep -q "'$root'" || { cat "$w/o5"; fail "update dropped the recorded install root"; }
[ "$(sh "$PREFIX/bin/cloudy" version)" = v3 ] || fail "command lost its installation after update"
# default root: nothing is injected
defroot=$w/home/.local/share/cloudy
sh "$w/install-termux.sh" "$w/bundle/cloudy-1.tar.gz" --key "$w/bundle/public.key" --root "$defroot" --release-tool "$w/bundle/cloudy-release" --bin-dir "$w/prefix/bin2" > "$w/o5b" 2>&1 || { cat "$w/o5b"; fail "default-root install failed"; }
sed -n 2p "$w/prefix/bin2/cloudy" | grep -q CLOUDY_INSTALL_ROOT && fail "default root was recorded"
echo "ok update preserves the recorded root"

# 5a. cloudy update passes --allow-downgrade to the verifier, and only then.
printf 'v1\n' > "$w/bundle/cloudy-1.tar.gz"
: > "$LOG"
sh "$PREFIX/bin/cloudy" update "$w/bundle/cloudy-1.tar.gz" > "$w/o5a" 2>&1 || { cat "$w/o5a"; fail "cloudy update failed"; }
if grep -q '^allow$' "$LOG"; then fail "the flag was passed without being asked for"; fi
sh "$PREFIX/bin/cloudy" update --allow-downgrade "$w/bundle/cloudy-1.tar.gz" > "$w/o5a" 2>&1 || { cat "$w/o5a"; fail "cloudy update --allow-downgrade failed"; }
grep -q '^allow$' "$LOG" || fail "cloudy update did not pass --allow-downgrade on"
echo "ok cloudy update --allow-downgrade"
# 5b. --debug is the user-facing name of the controller's presentation-only --debug-panel flag.
out=$(sh "$PREFIX/bin/cloudy" serve --debug) || fail "cloudy serve --debug failed"
case "$out" in *"serve --data-dir "*" --debug-panel") ;; *) fail "serve --debug was not passed on as --debug-panel: $out" ;; esac
out=$(sh "$PREFIX/bin/cloudy" serve) || fail "cloudy serve failed"
case "$out" in *debug*) fail "debug presentation without the flag: $out" ;; esac
if sh "$PREFIX/bin/cloudy" start --bogus > "$w/o5c" 2>&1; then fail "cloudy start accepted an unknown option"; fi
grep -q "usage: cloudy start \[--debug\]" "$w/o5c" || fail "start did not explain its usage"
echo "ok --debug reaches the controller as --debug-panel"

# A rejected update keeps the old release and restores only an active service.
mkdir -p "$PREFIX/var/service/cloudy"
: > "$PREFIX/var/service/cloudy/.cloudy-wrapper-owned"
export SERVICE_RUNNING="$w/service-running"
cat > "$w/stub/sv" <<'EOF'
#!/bin/sh
case "$1" in
  status) if [ -f "$SERVICE_RUNNING" ]; then echo 'run: cloudy'; else echo 'down: cloudy'; fi ;;
  -w) rm -f "$SERVICE_RUNNING" ;;
  up) : > "$SERVICE_RUNNING" ;;
esac
EOF
chmod 755 "$w/stub/sv"
printf 'rejected\n' > "$w/bundle/rejected.tar.gz"
: > "$SERVICE_RUNNING"
if PATH="$w/stub:$PATH" sh "$PREFIX/bin/cloudy" update --restart "$w/bundle/rejected.tar.gz" > "$w/o5d" 2>&1; then fail "rejected update succeeded"; fi
[ -f "$SERVICE_RUNNING" ] && [ "$(cat "$root/CURRENT")" = v1 ] && grep -q 'the previous release was restarted' "$w/o5d" || fail "active previous release was not restored"
rm -f "$SERVICE_RUNNING"
if PATH="$w/stub:$PATH" sh "$PREFIX/bin/cloudy" update --restart "$w/bundle/rejected.tar.gz" > "$w/o5e" 2>&1; then fail "rejected update succeeded"; fi
[ ! -e "$SERVICE_RUNNING" ] || fail "a stopped service was started on failure"
rm -f "$PREFIX/var/service/cloudy/.cloudy-wrapper-owned"
rmdir "$PREFIX/var/service/cloudy"
echo "ok failed updates preserve the previous service state"

# 6. Quotes and line breaks in paths are refused.
for bad in "$w/home/it's" "$w/home/a\"b" "$w/home/line
break"; do
  if sh "$w/install-termux.sh" "$w/bundle/cloudy-1.tar.gz" --key "$w/bundle/public.key" --root "$bad" --release-tool "$w/bundle/cloudy-release" > "$w/o6" 2>&1; then fail "path with quote/newline accepted"; fi
  grep -q "quotes or line breaks" "$w/o6" || { cat "$w/o6"; fail "no explanation for $bad"; }
done
if CLOUDY_INSTALL_ROOT="$w/home/it's" sh "$PREFIX/bin/cloudy" status > "$w/o6b" 2>&1; then fail "wrapper accepted a quoted root"; fi
grep -q "quotes or line breaks" "$w/o6b" || fail "wrapper gave no explanation"
echo "ok path validation"

# 7. enable-boot never takes over a foreign termux-services entry.
mkdir -p "$PREFIX/var/service"
cat > "$w/stub/sv" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod 755 "$w/stub/sv"
PATH="$w/stub:$PATH"; export PATH
mkdir -p "$PREFIX/var/service/cloudy"; echo "foreign" > "$PREFIX/var/service/cloudy/run"
if sh "$PREFIX/bin/cloudy" enable-boot > "$w/o7" 2>&1; then cat "$w/o7"; fail "foreign service overwritten"; fi
grep -q "not Cloudy's" "$w/o7" || fail "no explanation"
[ "$(cat "$PREFIX/var/service/cloudy/run")" = foreign ] || fail "foreign run script modified"
rm -rf "$PREFIX/var/service/cloudy"
sh "$PREFIX/bin/cloudy" enable-boot > "$w/o7b" 2>&1 || { cat "$w/o7b"; fail "enable-boot failed"; }
[ -f "$PREFIX/var/service/cloudy/.cloudy-wrapper-owned" ] || fail "ownership marker missing"
# disable-boot with runit's supervise/ directory left behind
mkdir -p "$PREFIX/var/service/cloudy/supervise"
sh "$PREFIX/bin/cloudy" disable-boot > "$w/o7c" 2>&1 || { cat "$w/o7c"; fail "disable-boot failed"; }
grep -q "supervise" "$w/o7c" && ! grep -q "not Cloudy's" "$w/o7c" || { cat "$w/o7c"; fail "supervise/ leftover not explained as normal"; }
echo "ok boot entries"

# 8. install.sh: this release's digests are baked in; every file comes from the tagged release.
export LOG2="$w/log2"
# The installed command runs through Termux' sh; give the throw-away container that path.
mkdir -p /data/data/com.termux/files/usr/bin && ln -sf /bin/sh /data/data/com.termux/files/usr/bin/sh
mkdir -p "$w/serve"
sed 's/TAG=HOSTILE/TAG=served-tool/' "$w/bundle/cloudy-release" > "$w/serve/cloudy-release"
cp "$w/install-termux.sh" "$w/bundle/public.key" "$w/serve/"
printf 'v9\n' > "$w/serve/cloudy-v9.tar.gz"
printf 'v10\n' > "$w/serve/cloudy-v10.tar.gz"
cat > "$w/stub/curl" <<'EOF'
#!/bin/sh
# Stub curl: serves the file of the same name from $SERVE and logs the URL.
while [ "$#" -gt 0 ]; do case "$1" in -o) out=$2; shift 2 ;; --proto|--proto-redir) shift 2 ;; -*) shift ;; *) url=$1; shift ;; esac; done
echo "$url" >> "$CURLLOG"
[ -f "$SERVE/${url##*/}" ] || exit 22
cp "$SERVE/${url##*/}" "$out"
EOF
cat > "$w/stub/uname" <<'EOF'
#!/bin/sh
[ "${1:-}" = -m ] && { echo "$FAKE_ARCH"; exit 0; }
exec /bin/uname "$@"
EOF
chmod 755 "$w/stub/curl" "$w/stub/uname"
shaof() { sha256sum "$1" | cut -d' ' -f1; }
x64() { printf "$1%.0s" $(seq 1 64); }
# mkinst TAG RELEASE BUNDLE_SHA TOOL_SHA INSTALLER_SHA KEY_SHA: what build_release.py does to install.sh.
mkinst() {
  sed -e "s/^RELEASE_TAG=.*/RELEASE_TAG=$1/" -e "s/^RELEASE=.*/RELEASE=$2/" -e "s/^BUNDLE=.*/BUNDLE=cloudy-$2.tar.gz/" \
    -e "s/^SHA_BUNDLE=.*/SHA_BUNDLE=$3/" -e "s/^SHA_TOOL=.*/SHA_TOOL=$4/" -e "s/^SHA_INSTALLER=.*/SHA_INSTALLER=$5/" -e "s/^SHA_KEY=.*/SHA_KEY=$6/" \
    "$src/install.sh" > "$w/install.sh"
}
# good TAG RELEASE: baked with the digests of the files being served.
good() { mkinst "$1" "$2" "$(shaof "$w/serve/cloudy-$2.tar.gz")" "$(shaof "$w/serve/cloudy-release")" "$(shaof "$w/serve/install-termux.sh")" "$(shaof "$w/serve/public.key")"; }
# iv HOMEDIR: run the installer PIPED into sh (stdin is the script); answers come from $TTYFILE.
iv() {
  home=$1; shift
  cat "$w/install.sh" | env HOME="$home" PREFIX="$home/data/data/com.termux/files/usr" FAKE_ARCH="${ARCH:-aarch64}" SERVE="$w/serve" CURLLOG="$w/curl.log" \
    CLOUDY_INSTALL_TTY="${TTYFILE:-$w/tty}" sh -s -- "$@"
}
leftover() { [ -n "$(ls -A "$1" | grep cloudy-install || true)" ]; }
printf 'pw-line\ny\ncfg-line\nn\nn\n' > "$w/tty"

if sh "$src/install.sh" > "$w/o8" 2>&1; then fail "the unbuilt template ran"; fi
grep -q "unbuilt template" "$w/o8" || { cat "$w/o8"; fail "template not refused"; }

# 8a. Fresh install, piped: tagged URLs only, prompts and guided steps read the terminal, temp dir gone.
h=$w/h1; mkdir -p "$h"; : > "$w/curl.log"; : > "$LOG2"; : > "$LOG"
good v0.0.9 v9
iv "$h" > "$w/o8a" 2>&1 || { cat "$w/o8a"; fail "piped install failed"; }
[ "$(cat "$h/.local/share/cloudy/CURRENT")" = v9 ] || fail "release not installed"
[ -x "$h/data/data/com.termux/files/usr/bin/cloudy" ] || fail "command not installed"
[ "$(wc -l < "$w/curl.log")" = 4 ] || { cat "$w/curl.log"; fail "expected four downloads"; }
if grep -qv "^https://github.com/DonkPryous/Cloudy/releases/download/v0.0.9/" "$w/curl.log"; then fail "a download left the tagged release"; fi
if grep -q latest "$w/curl.log"; then fail "latest was used again"; fi
{ grep -q "setup read: pw-line" "$LOG2" && grep -q "configure read: cfg-line" "$LOG2"; } || { cat "$LOG2" "$w/o8a"; fail "setup/configure did not read the terminal"; }
if leftover "$h"; then fail "temporary download directory left behind"; fi
echo "ok install.sh piped: tagged downloads, terminal answers, cleanup"

# 8b. Rerun of the same release: nothing downloaded, setup skipped.
: > "$w/curl.log"
iv "$h" > "$w/o8b" 2>&1 || { cat "$w/o8b"; fail "rerun failed"; }
[ ! -s "$w/curl.log" ] || fail "the same release was downloaded again"
{ grep -q "already installed" "$w/o8b" && grep -q "setup is skipped" "$w/o8b"; } || { cat "$w/o8b"; fail "rerun not recognised"; }
[ "$(grep -c "setup read" "$LOG2")" = 1 ] || fail "setup ran twice"
echo "ok rerun of the same release"

# 8c. A newer release: the update path (installed verifier, bundle only); the owner password is kept.
good v0.0.10 v10
: > "$w/curl.log"
iv "$h" > "$w/o8c" 2>&1 || { cat "$w/o8c"; fail "update failed"; }
[ "$(cat "$h/.local/share/cloudy/CURRENT")" = v10 ] || { cat "$w/o8c"; fail "not updated"; }
{ [ "$(wc -l < "$w/curl.log")" = 2 ] && grep -q "download/v0.0.10/cloudy-v10.tar.gz" "$w/curl.log" && grep -q "download/v0.0.10/cloudy-release" "$w/curl.log"; } || { cat "$w/curl.log"; fail "update must fetch only the verifier and the bundle"; }
[ "$(grep -c "setup read" "$LOG2")" = 1 ] || fail "update asked for the password again"
echo "ok update path"

# 8c2. An older release than the installed one (v10) is refused before the bundle is downloaded or Cloudy is stopped,
# unless --allow-downgrade is given; the verifier of the release being installed does the comparing.
good v0.0.9 v9
: > "$w/curl.log"; : > "$LOG"
if iv "$h" > "$w/o8c2" 2>&1; then cat "$w/o8c2"; fail "an older release was installed over a newer one"; fi
grep -q "refusing to install v9 over the newer v10" "$w/o8c2" || { cat "$w/o8c2"; fail "downgrade refusal not explained"; }
{ [ "$(cat "$h/.local/share/cloudy/CURRENT")" = v10 ] && [ ! -s "$LOG" ] && ! grep -q "cloudy-v9.tar.gz" "$w/curl.log"; } || { cat "$w/curl.log" "$LOG"; fail "a refused downgrade downloaded the bundle or changed something"; }
if leftover "$h"; then fail "temporary directory left after the refused downgrade"; fi
iv "$h" --allow-downgrade > "$w/o8c3" 2>&1 || { cat "$w/o8c3"; fail "--allow-downgrade failed"; }
{ [ "$(cat "$h/.local/share/cloudy/CURRENT")" = v9 ] && grep -q '^allow$' "$LOG"; } || { cat "$w/o8c3" "$LOG"; fail "--allow-downgrade did not reach the installed verifier"; }
echo "ok downgrade refused unless allowed"

# 8d. A digest mismatch aborts before anything is executed or installed (baked wrong, or file tampered).
cp "$w/serve/cloudy-release" "$w/tool.keep"
for bad in bundle tool installer; do
  h=$w/h-$bad; mkdir -p "$h"; : > "$LOG"
  case $bad in
    bundle) mkinst v0.0.9 v9 "$(x64 c)" "$(shaof "$w/serve/cloudy-release")" "$(shaof "$w/serve/install-termux.sh")" "$(shaof "$w/serve/public.key")" ;;
    tool) good v0.0.9 v9; echo "# tampered" >> "$w/serve/cloudy-release" ;;
    installer) mkinst v0.0.9 v9 "$(shaof "$w/serve/cloudy-v9.tar.gz")" "$(shaof "$w/serve/cloudy-release")" "$(x64 d)" "$(shaof "$w/serve/public.key")" ;;
  esac
  if iv "$h" > "$w/o8d" 2>&1; then cat "$w/o8d"; fail "$bad mismatch was accepted"; fi
  cp "$w/tool.keep" "$w/serve/cloudy-release"
  grep -q "does not match the digest" "$w/o8d" || { cat "$w/o8d"; fail "no explanation for $bad"; }
  { [ ! -s "$LOG" ] && [ ! -e "$h/.local/share/cloudy/CURRENT" ] && [ ! -e "$h/data/data/com.termux/files/usr/bin/cloudy" ]; } || fail "$bad mismatch: something ran or was installed"
  if leftover "$h"; then fail "temporary directory left after $bad mismatch"; fi
done
echo "ok digest mismatch aborts (bundle, verifier, installer)"

# 8e. A different public key (digest baked correctly for it) is stopped by the pinned fingerprint.
cp "$w/serve/public.key" "$w/key.keep"
head -c 32 /dev/urandom > "$w/serve/public.key"
good v0.0.9 v9
h=$w/h-key; mkdir -p "$h"; : > "$LOG"
if iv "$h" > "$w/o8e" 2>&1; then cat "$w/o8e"; fail "wrong key accepted"; fi
cp "$w/key.keep" "$w/serve/public.key"
grep -q "does not match the pinned production key" "$w/o8e" || { cat "$w/o8e"; fail "wrong key not explained"; }
{ [ ! -s "$LOG" ] && [ ! -e "$h/.local/share/cloudy/CURRENT" ]; } || fail "wrong key: verifier ran or release installed"
echo "ok wrong key aborts"

# 8f. Refused environments: not arm64, not Termux. Nothing is downloaded.
good v0.0.9 v9
: > "$w/curl.log"
h=$w/h-arch; mkdir -p "$h"
if ARCH=x86_64 iv "$h" > "$w/o8f" 2>&1; then fail "x86_64 accepted"; fi
grep -q "64-bit ARM" "$w/o8f" || { cat "$w/o8f"; fail "arch refusal not explained"; }
if cat "$w/install.sh" | env HOME="$h" PREFIX="$h/usr" FAKE_ARCH=aarch64 sh > "$w/o8g" 2>&1; then fail "non-Termux accepted"; fi
grep -q "Termux app" "$w/o8g" || { cat "$w/o8g"; fail "non-Termux refusal not explained"; }
[ ! -s "$w/curl.log" ] || fail "something was downloaded in a refused environment"
echo "ok non-arm64 and non-Termux are refused"

# 8g. No terminal: the install completes and says what to run; no question or setup is attempted.
h=$w/h-notty; mkdir -p "$h"; : > "$LOG2"
TTYFILE=$w/none iv "$h" > "$w/o8h" 2>&1 || { cat "$w/o8h"; fail "install without a terminal failed"; }
{ grep -q "No terminal" "$w/o8h" && [ ! -s "$LOG2" ]; } || { cat "$w/o8h"; fail "no-terminal handling"; }
echo "ok no terminal"

echo ALL-OK
