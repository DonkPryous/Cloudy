#!/bin/sh
# Exercises cloudy-podroid (upgrade, panel), run.sh and install-podroid.sh against a stub `podman`.
# Run as root in a throw-away Alpine container, never on a real guest:
#   docker run --rm -v "$PWD:/src:ro" alpine@sha256:... sh /src/packaging/podroid/test-guest.sh
# It writes under /var/lib/cloudy-podroid, /usr/local/bin, /etc/local.d and /tmp.
set -eu
[ "$(id -u)" = 0 ] || { echo "run as root in a disposable container" >&2; exit 2; }
src=$(cd "$(dirname "$0")" && pwd)
stub=/tmp/stub
mkdir -p "$stub/bin"
fail() { echo "FAIL: $*" >&2; exit 1; }

cat > "$stub/bin/podman" <<'EOF'
#!/bin/sh
# Stub: state in $STUB (container = file "container" holding the image, running = file "running").
S=${STUB:-/tmp/stub}
echo "$*" >> "$S/calls"
[ "$1 $2" != 'container inspect' ] || shift
case "$1" in
  load) exit 0 ;;
  image)
    case "$2" in
      exists) exit 0 ;;
      inspect) echo 0; exit 0 ;;
    esac ;;
  container) [ "$2" = exists ] && [ -f "$S/container" ]; exit $? ;;
  inspect)
    [ -f "$S/container" ] || exit 1
    case "$*" in
      *Labels*) printf '%064d %s %s\n' 1 "${STUB_OWNER:-cloudy}" "$(cat "$S/container")" ;;
      *State.Running*) cat "$S/running" ;;
      *) echo stub ;;
    esac
    exit 0 ;;
  stop) echo false > "$S/running"; exit 0 ;;
  rm) rm -f "$S/container" "$S/running"; exit 0 ;;
  start) echo true > "$S/running"; exit 0 ;;
  run)
    case " $* " in
      *" --rm "*) # one-shot controller tool; the panel commands change panel.json like the real ones
        case "$*" in
          *" panel enable "*) [ "${STUB_ONESHOT_RC:-0}" != 0 ] || : > /var/lib/cloudy-podroid/state/panel.json ;;
          *" panel disable "*) rm -f /var/lib/cloudy-podroid/state/panel.json ;;
        esac
        exit "${STUB_ONESHOT_RC:-0}" ;;
    esac
    for a; do case $a in sha256:*) img=$a ;; esac; done
    echo "$img" > "$S/container"
    # dies-IMAGE: that image never stays up; dies-panel: only a container started with the panel port dies.
    if [ -f "$S/dies-$img" ] || { [ -f "$S/dies-panel" ] && case "$*" in *--panel-listen*) true ;; *) false ;; esac; }; then echo false > "$S/running"; else echo true > "$S/running"; fi
    exit 0 ;;
esac
exit 0
EOF
chmod +x "$stub/bin/podman"
cat > "$stub/bin/awk" <<'EOF'
#!/bin/sh
if [ "${2:-}" = /proc/cpuinfo ]; then
  exec /usr/bin/awk "$1" "$STUB/cpuinfo" "$STUB/controllers" "$STUB/status"
fi
exec /usr/bin/awk "$@"
EOF
chmod +x "$stub/bin/awk"
echo 'vendor_id : Native CPU' > "$stub/cpuinfo"
echo 'cpuset cpu' > "$stub/controllers"
printf 'Cpus_allowed_list:\t0-3\n' > "$stub/status"
PATH="$stub/bin:$PATH"; export PATH
STUB=$stub; export STUB
CLOUDY_PODROID_SETTLE=0; export CLOUDY_PODROID_SETTLE

old=sha256:$(printf 'a%.0s' $(seq 1 64))
new=sha256:$(printf 'b%.0s' $(seq 1 64))
id=$(printf '%064d' 1)
base=/var/lib/cloudy-podroid
state=$base/state

reset() {
  rm -rf "$base" "$stub/container" "$stub/running" "$stub/calls" "$stub"/dies-* /root/transfer
  mkdir -p "$state/reverse"
  chmod 700 "$state"; chown 65532:65532 "$state"
  echo OLD-IDENTITY > "$state/reverse/ca.pem"; echo OLD > "$state/reverse/client.pem"; echo OLD > "$state/reverse/client-key.pem"
  echo "$old" > "$base/image-id"
  cp "$src/run.sh" "$base/run.sh"
  echo "$old" > "$stub/container"; echo true > "$stub/running"
  t=/root/transfer
  mkdir -p "$t/reverse"
  echo NEW-IDENTITY > "$t/reverse/ca.pem"; echo NEW > "$t/reverse/client.pem"; echo NEW > "$t/reverse/client-key.pem"
  cp "$src/run.sh" "$t/run.sh"; cp "$src/cloudy-podroid" "$t/cloudy-podroid"
  echo archive > "$t/cloudy.oci.tar"
  printf 'archive=cloudy.oci.tar\nconfig=%s\n' "$new" > "$t/IMAGE"
  echo SECRET-TOKEN > "$t/token"
  (cd "$t" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | sort | xargs sha256sum > SHA256SUMS)
}

# 1. successful upgrade
reset
sh "$src/cloudy-podroid" upgrade /root/transfer > /tmp/out1 2>&1 || { cat /tmp/out1; fail "successful upgrade returned an error"; }
[ "$(cat "$stub/container")" = "$new" ] || fail "new container missing"
[ "$(cat "$base/image-id")" = "$new" ] && [ "$(cat "$base/previous-image")" = "$old" ] || fail "image pointers not switched"
[ ! -e "$base/reverse.prev" ] || fail "identity backup left behind"
[ ! -e /root/transfer/token ] || fail "token left in the transfer"
echo "ok upgrade succeeds"

# 2. the new container is created but dies: removed, old restored, identity and pointers reverted
reset
touch "$stub/dies-$new"
if sh "$src/cloudy-podroid" upgrade /root/transfer > /tmp/out2 2>&1; then cat /tmp/out2; fail "a dead new container was accepted"; fi
[ "$(cat "$stub/container")" = "$old" ] && [ "$(cat "$stub/running")" = true ] || { cat /tmp/out2; fail "old container not restored and running"; }
[ "$(cat "$base/image-id")" = "$old" ] || fail "image pointer changed despite failure"
[ ! -e "$base/previous-image" ] || fail "previous-image recorded for a failed upgrade"
[ "$(cat "$state/reverse/ca.pem")" = OLD-IDENTITY ] || fail "bridge identity not reverted"
grep -q "^rm -f $id" "$stub/calls" || fail "the failed new container was not removed before restoring"
grep -q "no new container" /tmp/out2 && fail "unexpected text"
[ ! -e /root/transfer/token ] || fail "token left in the transfer after a failure"
echo "ok failed upgrade restores the old container and identity"

# 3. a foreign container named cloudy-app (no Cloudy label) is never removed
reset
touch "$stub/dies-$new"
if STUB_OWNER=other sh "$src/cloudy-podroid" upgrade /root/transfer > /tmp/out3 2>&1; then fail "accepted"; fi
grep -q 'does not match the recorded Cloudy image' /tmp/out3 || { cat /tmp/out3; fail "foreign container not protected"; }
echo "ok foreign container left alone"

# 4. run.sh composes the serve command: the Termux bridge only with its identity, the panel port only with panel.json.
runsh() { rm -f "$stub/container" "$stub/running"; : > "$stub/calls"; sh "$src/run.sh" "$new" "$state" > /tmp/outr 2>&1 || { cat /tmp/outr; fail "run.sh failed"; }; grep '^run ' "$stub/calls"; }
reset
line=$(runsh)
case "$line" in *"--reverse-address 10.0.2.2:18889"*) ;; *) fail "bridge address missing with an identity: $line" ;; esac
case "$line" in *" -p "*|*--panel-listen*) fail "a port was published without panel.json" ;; esac
rm -rf "$state/reverse"
line=$(runsh)
case "$line" in *--reverse-address*|*" -p "*|*--panel-listen*) fail "bridge or port without their files: $line" ;; esac
case "$line" in *"$new serve --data-dir /var/lib/cloudy/state --engine /usr/local/bin/cloudy-net --engine-start-timeout 240s") ;; *) fail "serve command: $line" ;; esac
: > "$state/panel.json"
line=$(runsh)
[ "$(printf '%s\n' "$line" | grep -o ' -p ' | wc -l)" = 1 ] || fail "not exactly one published port: $line"
case "$line" in *" -p 18893:18893/tcp "*"--panel-listen 0.0.0.0:18893") ;; *) fail "panel port and flag: $line" ;; esac
case "$line" in *--privileged*|*--network*|*--cap-add*|*--publish-all*|*" -P "*) fail "hardening weakened: $line" ;; esac
echo "ok run.sh publishes only the panel port, and only when enabled"

case "$line" in *" --cpus=2 "*) ;; *) fail "non-UML guest lost its CPU quota";; esac
echo 'vendor_id : User Mode Linux' > "$stub/cpuinfo"
for pair in '0-3 0,1' '2,5-8 2,5' '7 7'; do
  printf 'Cpus_allowed_list:\t%s\n' "${pair% *}" > "$stub/status"
  line=$(runsh)
  case "$line" in
    *" --cpus="*) fail "UML still has a periodic CPU quota" ;;
    *" --cpuset-cpus ${pair#* } "*) ;;
    *) fail "UML must use up to two available CPUs" ;;
  esac
done
echo 'cpu memory pids' > "$stub/controllers"
line=$(runsh)
case "$line" in *" --cpus=2 "*) ;; *) fail "missing cpuset controller changed the CPU quota";; esac
echo 'vendor_id : Native CPU' > "$stub/cpuinfo"
echo "ok run.sh uses CPU affinity on UML when the controller is available"

# 5. panel enable: stop, confirm in the controller tool, recreate with the port. Declining changes nothing.
paneltool() { printf '%s' "$1" | sh "$src/cloudy-podroid" panel "$2"; }
callno() { grep -n "$1" "$stub/calls" | head -1 | cut -d: -f1; }
reset
paneltool 'yes
18900
127.0.0.1
' enable > /tmp/outp 2>&1 || { cat /tmp/outp; fail "panel enable failed"; }
[ -f "$state/panel.json" ] && [ "$(cat "$stub/container")" = "$old" ] && [ "$(cat "$stub/running")" = true ] || fail "panel enable did not recreate a running container"
[ "$(callno "^stop -t 60 $id")" -lt "$(callno ' panel enable ')" ] && [ "$(callno ' panel enable ')" -lt "$(callno '^run -d')" ] || { cat "$stub/calls"; fail "enable order is not stop, confirm, recreate"; }
grep '^run -d' "$stub/calls" | grep -q -- '-p 18893:18893/tcp .*--panel-listen 0.0.0.0:18893' || fail "recreated container lacks the panel port"
grep -q "YOU add the Podroid port forward" /tmp/outp || fail "the owner is not told to add the forward"
[ "$(cat "$state/reverse/ca.pem")" = OLD-IDENTITY ] || fail "bridge identity touched"
sh "$src/cloudy-podroid" status 2>&1 | grep -q "panel    : enabled" || fail "status does not show the panel"
echo "ok panel enable"

reset
if STUB_ONESHOT_RC=1 paneltool 'no
' enable > /tmp/outp2 2>&1; then fail "a declined enable reported success"; fi
[ ! -e "$state/panel.json" ] && [ "$(cat "$stub/running")" = true ] && grep -q "^start $id" "$stub/calls" && ! grep -q '^run -d' "$stub/calls" || { cat "$stub/calls"; fail "a declined enable changed or left the container stopped"; }
sh "$src/cloudy-podroid" status 2>&1 | grep -q "panel    : off" || fail "status does not show the panel off"
echo "ok declined enable changes nothing"

# 6. a container that dies with the panel port is rolled back to no panel; a foreign container is never replaced.
reset
touch "$stub/dies-panel"
if paneltool 'yes


' enable > /tmp/outp3 2>&1; then cat /tmp/outp3; fail "a dead panel container was accepted"; fi
grep -q "switching the panel off again" /tmp/outp3 || fail "no rollback message"
[ ! -e "$state/panel.json" ] && [ "$(cat "$stub/running")" = true ] || fail "rollback did not leave a running container without the panel"
if grep '^run -d' "$stub/calls" | tail -1 | grep -q -- '--panel-listen'; then fail "the rollback container still has the panel"; fi
echo "ok failed panel start rolls back"

reset
: > "$state/panel.json"
sh "$src/cloudy-podroid" panel disable > /tmp/outp4 2>&1 || { cat /tmp/outp4; fail "panel disable failed"; }
[ ! -e "$state/panel.json" ] && [ "$(cat "$stub/running")" = true ] && [ "$(cat "$state/reverse/ca.pem")" = OLD-IDENTITY ] || fail "disable did not leave a clean running container"
if grep '^run -d' "$stub/calls" | grep -q -- ' -p '; then fail "disable still publishes the port"; fi
echo "ok panel disable"

reset
: > "$state/panel.json"
for command in 'panel disable' 'upgrade /root/transfer' uninstall; do
  if STUB_OWNER=other sh "$src/cloudy-podroid" $command > /tmp/outp5 2>&1; then fail "foreign container accepted"; fi
  grep -q 'does not match the recorded Cloudy image' /tmp/outp5 && ! grep -Eq '^(stop|rm) ' "$stub/calls" || { cat /tmp/outp5; fail "foreign container not protected"; }
done
echo "$new" > "$stub/container"
if sh "$src/cloudy-podroid" uninstall > /tmp/outp5 2>&1; then fail "unrecorded image accepted"; fi
! grep -Eq '^(stop|rm) ' "$stub/calls" || fail "container with unrecorded image was modified"
reset
if sh "$src/cloudy-podroid" panel bogus > /tmp/outp6 2>&1; then fail "unknown panel command accepted"; fi
grep -q "usage: cloudy-podroid panel" /tmp/outp6 || fail "no usage for a bad panel command"
sh "$src/cloudy-podroid" panel status > /tmp/outp7 2>&1 || { cat /tmp/outp7; fail "panel status failed"; }
grep -q ' panel status ' "$stub/calls" && ! grep -q '^stop ' "$stub/calls" || fail "status must be read-only and leave the container running"
echo "ok panel guards"

# uninstall switches the LAN panel off but keeps the state
reset
: > "$state/panel.json"
sh "$src/cloudy-podroid" uninstall > /tmp/outu 2>&1 || { cat /tmp/outu; fail "uninstall failed"; }
[ ! -e "$state/panel.json" ] && [ -d "$state/reverse" ] || fail "uninstall left the panel setting or removed the state"
echo "ok uninstall switches the panel off"

# 7. install-podroid.sh: one verified release from the tagged URLs, then cloudy-podroid install or upgrade.
w=/tmp/inst
rm -rf "$w"; mkdir -p "$w/serve" "$w/bundle" "$w/stub"
sha() { sha256sum "$1" | cut -d' ' -f1; }
head -c 32 /dev/urandom > "$w/serve/public.key"
pin=$(sha "$w/serve/public.key")
cfg1=sha256:$(printf '1%.0s' $(seq 1 64)); cfg2=sha256:$(printf '2%.0s' $(seq 1 64))
# A fake verifier (cloudy-release itself is tested in tools/release): refuses a bundle holding BADSIG, else unpacks it like `install`.
cat > "$w/serve/cloudy-release-linux-arm64" <<'EOF'
#!/bin/sh
echo ran >> "$VLOG"
if [ "$1" = check-upgrade ]; then # the real comparison is tested in tools/release; releases are v1, v2 ... here
  shift
  while [ "$#" -gt 0 ]; do case "$1" in --installed) I=$2 ;; --version) V=$2 ;; --allow-downgrade) ALLOW=1 ;; esac; shift; done
  [ "${V#v}" -ge "${I#v}" ] || [ -n "${ALLOW:-}" ] || { echo "cloudy-release: refusing to install $V over the newer $I" >&2; exit 1; }
  exit 0
fi
[ "$1" = install ] || exit 2
shift
while [ "$#" -gt 0 ]; do case "$1" in --root) R=$2 ;; --archive) A=$2 ;; --key-file) K=$2 ;; esac; shift; done
[ -f "$K" ] || exit 1
tar -xOf "$A" ./BADSIG > /dev/null 2>&1 && exit 1
v=$(tar -xOf "$A" ./VERSION)
mkdir -p "$R/releases/$v"; tar -xf "$A" -C "$R/releases/$v"
echo "$v" > "$R/CURRENT"
EOF
# A fake cloudy-podroid inside each bundle: records what the installer asked for and what it read.
mkbundle() { # RELEASE [bad]
  d=$w/bundle/$1; rm -rf "$d"; mkdir -p "$d"
  echo "$1" > "$d/VERSION"
  [ -z "${2:-}" ] || echo x > "$d/BADSIG"
  cat > "$d/cloudy-podroid" <<'EOS'
#!/bin/sh
here=$(cd "$(dirname "$0")" && pwd)
set -- "$1" "$here" "$here"/../../../cloudy-*.tar.gz
[ ! -e "$3" ] || echo "bundle still on disk" >> "$PLOG"
case "$1" in
  install) IFS= read -r l || l=; echo "install $2 read: $l" >> "$PLOG"; mkdir -p /var/lib/cloudy-podroid/state; : > /var/lib/cloudy-podroid/state/secrets.json ;;
  upgrade) echo "upgrade $2 stdin-tty: $([ -t 0 ] && echo yes || echo no)" >> "$PLOG" ;;
esac
echo "$IMGCFG" > /var/lib/cloudy-podroid/image-id
echo "$IMGCFG" > /tmp/stub/container; echo true > /tmp/stub/running
EOS
  tar -cf "$w/serve/cloudy-podroid-$1-linux-arm64.tar.gz" -C "$d" .
}
cat > "$w/stub/curl" <<'EOF'
#!/bin/sh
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
chmod 755 "$w/stub/curl" "$w/stub/uname" "$w/serve/cloudy-release-linux-arm64"
# bake RELEASE CONFIG: what build_release.py does to the template.
bake() {
  sed -e "s/^PINNED_KEY_SHA256=.*/PINNED_KEY_SHA256=$pin/" -e "s/^RELEASE_TAG=.*/RELEASE_TAG=tag-$1/" -e "s/^RELEASE=.*/RELEASE=$1/" \
    -e "s/^BUNDLE=.*/BUNDLE=cloudy-podroid-$1-linux-arm64.tar.gz/" -e "s/^SHA_BUNDLE=.*/SHA_BUNDLE=$(sha "$w/serve/cloudy-podroid-$1-linux-arm64.tar.gz")/" \
    -e "s/^SHA_TOOL=.*/SHA_TOOL=$(sha "$w/serve/cloudy-release-linux-arm64")/" -e "s/^IMAGE_CONFIG=.*/IMAGE_CONFIG=$2/" "$src/install-podroid.sh" > "$w/install.sh"
}
# ip: run the installer PIPED into sh (stdin is the script); answers come from $TTYFILE.
ip() {
  cat "$w/install.sh" | env PATH="$w/stub:$PATH" FAKE_ARCH="${ARCH:-aarch64}" SERVE="$w/serve" CURLLOG="$w/curl.log" PLOG="$w/p.log" VLOG="$w/v.log" IMGCFG="${IMGCFG:-$cfg1}" \
    CLOUDY_INSTALL_TTY="${TTYFILE:-$w/tty}" sh -s -- "$@"
}
fresh() { rm -rf "$base" "$stub/container" "$stub/running"; : > "$w/curl.log"; : > "$w/p.log"; : > "$w/v.log"; }
leftover() { [ -n "$(ls -A "$base" 2>/dev/null | grep '\.install\.' || true)" ]; }
printf 'owner-answer\n' > "$w/tty"
mkbundle v1; mkbundle v2; mkbundle v3bad bad
bake v1 "$cfg1"

if sh "$src/install-podroid.sh" > "$w/o0" 2>&1; then fail "the unbuilt template ran"; fi
grep -q "unbuilt template" "$w/o0" || fail "template not refused"

fresh
if ARCH=x86_64 ip > "$w/o1" 2>&1; then fail "non-aarch64 accepted"; fi
grep -q "aarch64" "$w/o1" && [ ! -s "$w/curl.log" ] || { cat "$w/o1"; fail "non-aarch64 not refused before downloading"; }
mv "$stub/bin/podman" "$stub/podman.away"
if ip > "$w/o2" 2>&1; then fail "a missing podman was accepted"; fi
mv "$stub/podman.away" "$stub/bin/podman"
grep -q "podman is missing" "$w/o2" && [ ! -s "$w/curl.log" ] || { cat "$w/o2"; fail "missing podman not refused before downloading"; }
if TTYFILE=/nonexistent ip > "$w/o3" 2>&1; then fail "a fresh install without a terminal was accepted"; fi
grep -q "no terminal" "$w/o3" && [ ! -s "$w/curl.log" ] || { cat "$w/o3"; fail "no-terminal not refused before downloading"; }
echo "ok refusals before any download (arch, podman, terminal)"

# a wrong key aborts before the verifier runs
mv "$w/serve/public.key" "$w/key.good"; head -c 32 /dev/urandom > "$w/serve/public.key"
fresh
if ip > "$w/o4" 2>&1; then fail "a key that is not the pinned one was accepted"; fi
grep -q "pinned release key" "$w/o4" && [ ! -s "$w/v.log" ] && [ ! -s "$w/p.log" ] && ! leftover || { cat "$w/o4"; fail "wrong key: not refused cleanly"; }
mv "$w/key.good" "$w/serve/public.key"
# a changed verifier or bundle aborts before anything runs
cp "$w/serve/cloudy-release-linux-arm64" "$w/tool.good"; echo '# changed' >> "$w/serve/cloudy-release-linux-arm64"
fresh
if ip > "$w/o5" 2>&1; then fail "a verifier with the wrong digest was accepted"; fi
grep -q "cloudy-release-linux-arm64 does not match" "$w/o5" && [ ! -s "$w/v.log" ] && ! leftover || { cat "$w/o5"; fail "tampered verifier not refused cleanly"; }
cp "$w/tool.good" "$w/serve/cloudy-release-linux-arm64"
cp "$w/serve/cloudy-podroid-v1-linux-arm64.tar.gz" "$w/bundle.good"; echo tampered >> "$w/serve/cloudy-podroid-v1-linux-arm64.tar.gz"
fresh
if ip > "$w/o6" 2>&1; then fail "a bundle with the wrong digest was accepted"; fi
grep -q "does not match" "$w/o6" && [ ! -s "$w/v.log" ] && [ ! -s "$w/p.log" ] && ! leftover || { cat "$w/o6"; fail "tampered bundle not refused cleanly"; }
cp "$w/bundle.good" "$w/serve/cloudy-podroid-v1-linux-arm64.tar.gz"
# a bundle the verifier rejects installs nothing
bake v3bad "$cfg2"; fresh
if IMGCFG=$cfg2 ip > "$w/o7" 2>&1; then fail "a bundle the verifier rejected was installed"; fi
grep -q "signature or a file digest is wrong" "$w/o7" && [ -s "$w/v.log" ] && [ ! -s "$w/p.log" ] && ! leftover || { cat "$w/o7"; fail "bad signature not refused cleanly"; }
echo "ok wrong key, changed verifier or bundle, bad signature: nothing installed"

# a fresh install: three tagged downloads, answers from the terminal, the bundle gone before the install runs
bake v1 "$cfg1"; fresh
ip > "$w/o8" 2>&1 || { cat "$w/o8"; fail "fresh install failed"; }
[ "$(wc -l < "$w/curl.log")" = 3 ] || { cat "$w/curl.log"; fail "expected three downloads"; }
if grep -qv '^https://github.com/DonkPryous/Cloudy/releases/download/tag-v1/' "$w/curl.log"; then cat "$w/curl.log"; fail "a download left the tagged release"; fi
if grep -q latest "$w/curl.log"; then fail "latest was used again"; fi
grep -q "^install .*/root/releases/v1 read: owner-answer" "$w/p.log" || { cat "$w/p.log" "$w/o8"; fail "cloudy-podroid install did not run on the verified release reading the terminal"; }
if grep -q "bundle still on disk" "$w/p.log"; then fail "the large bundle was kept next to the extracted release"; fi
if leftover; then fail "temporary directory left behind"; fi
echo "ok fresh install"

# the same release again: nothing is downloaded
: > "$w/curl.log"; : > "$w/p.log"
ip > "$w/o9" 2>&1 || { cat "$w/o9"; fail "rerun failed"; }
[ ! -s "$w/curl.log" ] && [ ! -s "$w/p.log" ] && grep -q "already installed" "$w/o9" || { cat "$w/o9"; fail "the same release was processed again"; }

# a newer release: upgrade, not install, and no terminal is needed
bake v2 "$cfg2"; : > "$w/curl.log"
IMGCFG=$cfg2 TTYFILE=/nonexistent ip > "$w/o10" 2>&1 || { cat "$w/o10"; fail "upgrade failed"; }
grep -q "^upgrade .*/root/releases/v2 stdin-tty: no" "$w/p.log" && ! grep -q '^install ' "$w/p.log" || { cat "$w/p.log" "$w/o10"; fail "a newer release did not run cloudy-podroid upgrade"; }
[ "$(wc -l < "$w/curl.log")" = 3 ] && ! leftover || fail "upgrade downloads or cleanup"
echo "ok rerun is a no-op, a newer release upgrades"

# an older release than the recorded one (v2) is refused before its bundle is downloaded; --allow-downgrade installs it
[ "$(cat "$base/release")" = v2 ] || fail "the installed release was not recorded"
bake v1 "$cfg1"; : > "$w/curl.log"; : > "$w/p.log"
if IMGCFG=$cfg1 TTYFILE=/nonexistent ip > "$w/o11" 2>&1; then cat "$w/o11"; fail "an older release was installed over a newer one"; fi
{ grep -q "refusing to install v1 over the newer v2" "$w/o11" && [ ! -s "$w/p.log" ] && [ "$(cat "$base/release")" = v2 ] && ! grep -q "podroid-v1" "$w/curl.log" && ! leftover; } || { cat "$w/o11" "$w/p.log" "$w/curl.log"; fail "downgrade not refused cleanly"; }
IMGCFG=$cfg1 TTYFILE=/nonexistent ip --allow-downgrade > "$w/o12" 2>&1 || { cat "$w/o12"; fail "--allow-downgrade failed"; }
{ grep -q "^upgrade .*/root/releases/v1" "$w/p.log" && [ "$(cat "$base/release")" = v1 ]; } || { cat "$w/p.log" "$w/o12"; fail "--allow-downgrade did not install the older release"; }
echo "ok downgrade refused unless allowed"
# an interrupted first install (image recorded, no owner password yet) is installed again, not upgraded
bake v1 "$cfg1"; rm -f "$state/secrets.json" "$stub/container" "$stub/running"; : > "$w/p.log"
ip > "$w/o11" 2>&1 || { cat "$w/o11"; fail "retry after an interrupted install failed"; }
grep -q '^install ' "$w/p.log" && ! grep -q '^upgrade ' "$w/p.log" || { cat "$w/p.log"; fail "an interrupted install was treated as an upgrade"; }
echo "ok interrupted install is retried as an install"
echo ALL-OK
