#!/bin/bash
# Cloudy standard-VPN client lab driver. Runs INSIDE the lab container as root.
#
#   run.sh selftest [options]   harness validation against a LOCAL pinned Cloudy engine server.
#                               Proves the harness/checks only. NOT phone acceptance.
#   run.sh phone    [options]   helper upstream is the real private path (default 172.30.255.254);
#                               client profiles come from the private /secrets mount.
#
# Options: --profiles "wg ovpn-udp ovpn-tcp"   --upstream IP   --transport cloudflare-private
#          --skip-negative
#
# Required container flags (see run.py): --cap-add NET_ADMIN --cap-add SYS_ADMIN
#   --security-opt no-new-privileges --device /dev/net/tun (OpenVPN). NOT systempaths=unconfined:
#   Docker mounts /proc/sys read-only and linux-vpn.sh create writes a per-namespace IPv6 sysctl, so
#   run.sh puts a PATH shim for `sysctl` in front for that one call; the shim allows exactly the two
#   disable_ipv6=1 keys and remounts /proc/sys read-write only inside a throwaway private mount
#   namespace for the duration of that single sysctl process.
#   Never --privileged, never --network host.
#
# Output: one sanitized JSON object per line on stdout and in /scratch/results-<mode>-<ts>.jsonl.
# The egress address is never printed or hashed unkeyed; only equality booleans derived from an HMAC with a per-run random key on the private tmpfs (discarded at exit). Raw VPN/engine logs are
# kept on a private tmpfs and deleted; only classified reasons are emitted.
set -u

MODE=${1:-}
case "$MODE" in selftest|phone) shift;; *) echo "usage: run.sh selftest|phone [options]" >&2; exit 2;; esac
PROFILES="wg ovpn-udp ovpn-tcp"
UPSTREAM=172.30.255.254
TRANSPORT=cloudflare-private
NEGATIVE=1
SERVER_VARIANT=production
while [ $# -gt 0 ]; do
  case "$1" in
    --profiles) PROFILES=$2; shift 2;;
    --upstream) UPSTREAM=$2; shift 2;;
    --transport) TRANSPORT=$2; shift 2;;
    --skip-negative) NEGATIVE=0; shift;;
    --server-variant) SERVER_VARIANT=$2; shift 2;;  # selftest only: production (default) or legacy-no-hijack (lab-only: strips the hijack-dns rule)
    *) echo "unknown option $1" >&2; exit 2;;
  esac
done

SRC=${VPNLAB_SRC:-/src}          # repository, mounted read-only
SCRATCH=${VPNLAB_SCRATCH:-/scratch}   # .cache/vpnlab on the host, read-write, never secrets
SECRETS=${VPNLAB_SECRETS:-/secrets}   # phone mode only: private read-only mount
PRIV=/run/vpnlab                 # private tmpfs (mode 0700) for generated/copied secret material
BIN=/opt/vpnlab/bin
ID=lab
NS=cloudy-$ID
NSDNS=/etc/netns/$NS
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
RESULTS=$SCRATCH/results-$MODE-$STAMP.jsonl
if [ "$MODE" = selftest ]; then EVIDENCE="selftest-harness-only-not-phone-acceptance"; else EVIDENCE="phone-path-candidate"; fi

HELPER_PID=""; SERVER_PID=""; VPN_PID=""; FAILS=0; SKIPS=0; PASSES=0; CREATED_NS=0; CREATED_NSDNS=0

umask 077
[ "$(id -u)" = 0 ] || { echo "must run as root inside the lab container" >&2; exit 2; }
mkdir -p "$SCRATCH" "$BIN" "$PRIV" || exit 2
chmod 700 "$PRIV"
: > "$RESULTS"

# ---------------------------------------------------------------- output helpers
emit() { # profile check status detail-json
  local line
  line=$(jq -nc --arg ts "$(date -u +%FT%TZ)" --arg mode "$MODE" --arg ev "$EVIDENCE" --arg p "$1" --arg c "$2" --arg s "$3" --argjson d "${4:-{\}}" \
    '{ts:$ts,mode:$mode,evidence:$ev,profile:$p,check:$c,status:$s,detail:$d}') || line="{\"profile\":\"$1\",\"check\":\"$2\",\"status\":\"$3\"}"
  printf '%s\n' "$line" | tee -a "$RESULTS"
  case "$3" in PASS) PASSES=$((PASSES+1));; FAIL) FAILS=$((FAILS+1));; SKIPPED) SKIPS=$((SKIPS+1));; esac
}
# Keyed digest with a per-run random key kept only on the private tmpfs; used solely for in-run equality tests.
HKEY=$PRIV/hmac.key
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' 
' > "$HKEY"
tag() { printf '%s' "$1" | openssl dgst -sha256 -hmac "$(cat "$HKEY")" -r | cut -d' ' -f1; }
vpn_exec() { sh "$SRC/client/linux-vpn.sh" exec "$ID" "$@"; }
wait_for() { # seconds command...
  local t=$1 end; shift; end=$((SECONDS+t))
  while [ $SECONDS -lt $end ]; do "$@" && return 0; sleep 1; done; return 1
}

# ---------------------------------------------------------------- cleanup
stop_pid() { # pid
  [ -n "${1:-}" ] || return 0
  kill "$1" 2>/dev/null || true
  for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$1" 2>/dev/null || return 0; sleep 0.5; done
  kill -9 "$1" 2>/dev/null || true
}
cleanup() {
  trap - EXIT INT TERM
  set +e
  vpn_down >/dev/null 2>&1
  stop_pid "$HELPER_PID"; stop_pid "$SERVER_PID"
  if [ "$CREATED_NS" = 1 ]; then
    # linux-vpn.sh refuses to remove while processes remain in the namespace.
    for _ in 1 2 3 4 5 6; do
      [ -z "$(ip netns pids $NS 2>/dev/null)" ] && break
      ip netns pids $NS 2>/dev/null | xargs -r kill 2>/dev/null; sleep 1
    done
    sh "$SRC/client/linux-vpn.sh" remove "$ID" >/dev/null 2>&1 || echo "cleanup: namespace removal refused; inspect cloudy-$ID" >&2
  fi
  [ "$CREATED_NSDNS" = 1 ] && rm -rf "$NSDNS"
  rm -rf "$PRIV"/* 2>/dev/null
}
trap cleanup EXIT INT TERM

# ---------------------------------------------------------------- environment record
KERNEL=$(uname -r)
WG_IMPL=none
ip link add vpnlabprobe type wireguard 2>/dev/null && { WG_IMPL=kernel; ip link del vpnlabprobe; }
if [ "$WG_IMPL" = none ] && command -v wireguard-go >/dev/null; then WG_IMPL=wireguard-go; fi
[ -c /dev/net/tun ] && TUN_OK=true || TUN_OK=false
ENGINE_SRC=$SRC/.cache/cloudy-net
[ -f "$ENGINE_SRC" ] || { echo "pinned engine .cache/cloudy-net missing" >&2; exit 2; }
install -m 0755 "$ENGINE_SRC" "$BIN/cloudy-net" || exit 2
ENGINE_SHA=$(sha256sum "$BIN/cloudy-net" | cut -d' ' -f1)
GO_ENV=(env GOFLAGS=-buildvcs=false GOPROXY=off GOMODCACHE=$SRC/.cache/gomod GOCACHE=$SCRATCH/gocache CGO_ENABLED=0 GOTOOLCHAIN=local)
( cd "$SRC" && "${GO_ENV[@]}" go build -trimpath -o "$BIN/cloudy-client" ./client ) || { echo "cannot build cloudy-client offline" >&2; exit 2; }
CLIENT_SHA=$(sha256sum "$BIN/cloudy-client" | cut -d' ' -f1)
emit lab environment INFO "$(jq -nc --arg k "$KERNEL" --arg wg "$WG_IMPL" --argjson tun "$TUN_OK" --arg eng "$ENGINE_SHA" --arg cli "$CLIENT_SHA" \
  --arg ov "$(openvpn --version | head -1 | cut -d' ' -f1-2)" --arg wgt "$(wg --version | cut -d' ' -f1-2)" --arg go "$(go version | cut -d' ' -f3)" \
  --arg base "$(sed -n 's/^base_image=//p' /etc/vpnlab-packages.txt)" --arg up "$UPSTREAM" --arg tr "$TRANSPORT" --arg profiles "$PROFILES" --arg sv "$([ "$MODE" = selftest ] && echo "$SERVER_VARIANT" || echo n/a)" \
  '{kernel:$k,wireguard_impl:$wg,dev_net_tun:$tun,engine_sha256:$eng,client_tool_sha256:$cli,openvpn:$ov,wireguard_tools:$wgt,go:$go,base_image:$base,helper_upstream:$up,transport:$tr,profiles:$profiles,server_variant:$sv}' 2>/dev/null || echo '{}')"

# ---------------------------------------------------------------- baseline direct egress hash (container root ns only)
DIRECT_IP=$(curl -sS --max-time 15 https://1.1.1.1/cdn-cgi/trace 2>/dev/null | sed -n 's/^ip=//p' | head -1)
DIRECT_TAG=""; [ -n "$DIRECT_IP" ] && DIRECT_TAG=$(tag "$DIRECT_IP")
unset DIRECT_IP

# ---------------------------------------------------------------- client material
CLIENT_DIR=$PRIV/client
mkdir -p "$CLIENT_DIR"
if [ "$MODE" = selftest ]; then
  FXOUT=$( cd "$SRC" && VPNLAB_FIXTURE_DIR=$PRIV/fx VPNLAB_SERVER_VARIANT=$( [ "$SERVER_VARIANT" = legacy-no-hijack ] && echo legacy-no-hijack || echo "" ) "${GO_ENV[@]}" go test -tags vpnlab -count=1 -run '^TestVPNLabFixture$' ./internal/engine 2>&1 ) \
    || { echo "fixture generation failed:" >&2; printf '%s\n' "$FXOUT" | head -20 >&2; exit 2; }
  cp -p "$PRIV"/fx/client/* "$CLIENT_DIR"/
  "$BIN/cloudy-net" check -c "$PRIV/fx/server/engine.json" >/dev/null 2>&1 || { echo "pinned engine rejected rendered server config" >&2; exit 2; }
  "$BIN/cloudy-net" run -c "$PRIV/fx/server/engine.json" >/dev/null 2>&1 &
  SERVER_PID=$!
  wait_for 20 sh -c 'ss -ltn | grep -q ":11295 "' || { echo "selftest engine server did not start" >&2; exit 2; }
  sleep 2
else
  [ -d "$SECRETS" ] || { echo "phone mode requires the private /secrets mount" >&2; exit 2; }
  # Expected names: wg.conf, ovpn-udp.ovpn, ovpn-tcp.ovpn, optional <profile>.neg-<name>.{conf,ovpn}
  cp -p "$SECRETS"/* "$CLIENT_DIR"/ 2>/dev/null || { echo "no client files in /secrets" >&2; exit 2; }
fi

# ---------------------------------------------------------------- namespace and VPN control
# linux-vpn.sh create runs `ip netns exec NS sysctl -q -w net.ipv6.conf.{all,default}.disable_ipv6=1`, which
# fails on Docker's read-only /proc/sys. Without weakening the container (no systempaths=unconfined), a
# sysctl shim placed first on PATH for this call (and for wg-quick up, which writes
# net.ipv4.conf.all.src_valid_mark=1 inside the namespace) allows exactly those three writes and nothing else, and
# remounts /proc/sys read-write only inside a private mount namespace local to that one sysctl process.
SHIMDIR=$BIN/shim; mkdir -p "$SHIMDIR"
cat > "$SHIMDIR/sysctl" <<'SHIM'
#!/bin/sh
[ "$1" = -q ] || { echo "vpnlab sysctl shim: refused" >&2; exit 1; }
shift; [ "$1" = -w ] && shift
[ "$#" = 1 ] || { echo "vpnlab sysctl shim: refused" >&2; exit 1; }
case "$1" in net.ipv6.conf.all.disable_ipv6=1|net.ipv6.conf.default.disable_ipv6=1|net.ipv4.conf.all.src_valid_mark=1) ;; *) echo "vpnlab sysctl shim: refused key" >&2; exit 1;; esac
exec unshare --mount sh -c 'mount -o remount,bind,rw /proc/sys && exec /sbin/sysctl -q -w "$1"' sysctl "$1"
SHIM
chmod 755 "$SHIMDIR/sysctl"
PATH="$SHIMDIR:$PATH" sh "$SRC/client/linux-vpn.sh" create "$ID" >/dev/null || { echo "namespace create failed" >&2; exit 2; }
[ "$(ip netns exec "$NS" cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null)" = 1 ] || { echo "namespace IPv6 not disabled" >&2; CREATED_NS=1; exit 2; }
CREATED_NS=1
[ -e "$NSDNS" ] && { echo "$NSDNS already exists; refusing" >&2; exit 2; }
mkdir -p "$NSDNS"; CREATED_NSDNS=1

REMOTE_OFFSET=0; [ "$MODE" = selftest ] && REMOTE_OFFSET=100
declare -A NETWORK PORT TAGS
NETWORK[wg]=udp; PORT[wg]=51821
NETWORK[ovpn-udp]=udp; PORT[ovpn-udp]=11194
NETWORK[ovpn-tcp]=tcp; PORT[ovpn-tcp]=11195

helper_start() { # profile
  local p=$1 cfg=$PRIV/helper-$1.json
  if [ ! -f "$cfg" ]; then
    "$BIN/cloudy-client" --mode fixed-forward --phone "$UPSTREAM" --transport "$TRANSPORT" --listen 198.18.250.1 \
      --port "${PORT[$p]}" --remote-port "$((PORT[$p]+REMOTE_OFFSET))" --network "${NETWORK[$p]}" --output "$cfg" || return 1
    if [ "$MODE" = selftest ]; then
      # The generated helper targets the private upstream; for the self-test only, point the fixed
      # destination at the local server (the real server listens on loopback). Nothing else changes.
      jq '.inbounds[0].override_address="127.0.0.1"' "$cfg" > "$cfg.tmp" && mv "$cfg.tmp" "$cfg"
    fi
  fi
  "$BIN/cloudy-net" check -c "$cfg" >/dev/null 2>&1 || return 1
  "$BIN/cloudy-net" run -c "$cfg" >/dev/null 2>&1 &
  HELPER_PID=$!
  local flag=lun; [ "${NETWORK[$p]}" = tcp ] && flag=ltn
  wait_for 10 sh -c "ss -$flag | grep -q '198.18.250.1:${PORT[$p]}'"
}
helper_stop() { stop_pid "$HELPER_PID"; HELPER_PID=""; }

RESOLVER=""; TUNIF=""
vpn_up() { # profile conffile
  local p=$1 conf=$2
  : > "$PRIV/vpn.log"
  case "$p" in
    wg)
      RESOLVER=$(sed -n 's/^DNS *= *//p' "$conf" | head -1 | tr -d '\r ')
      mkdir -p "$PRIV/wg"; grep -viE '^[[:space:]]*(DNS|PreUp|PostUp|PreDown|PostDown|SaveConfig)[[:space:]]*=' "$conf" > "$PRIV/wg/wg0.conf"; chmod 600 "$PRIV/wg/wg0.conf"
      TUNIF=wg0
      [ "$WG_IMPL" = wireguard-go ] && export WG_QUICK_USERSPACE_IMPLEMENTATION=wireguard-go
      PATH="$SHIMDIR:$PATH" vpn_exec wg-quick up "$PRIV/wg/wg0.conf" >"$PRIV/vpn.log" 2>&1
      ;;
    ovpn-*)
      TUNIF=tun0
      # Direct sh (not the vpn_exec function) so $! is the process that execs into openvpn.
      sh "$SRC/client/linux-vpn.sh" exec "$ID" openvpn --config "$conf" --dev tun0 --log "$PRIV/vpn.log" --script-security 0 &
      VPN_PID=$!
      ;;
  esac
}
vpn_down() {
  if vpn_exec ip link show wg0 >/dev/null 2>&1; then
    [ "$WG_IMPL" = wireguard-go ] && export WG_QUICK_USERSPACE_IMPLEMENTATION=wireguard-go
    vpn_exec wg-quick down "$PRIV/wg/wg0.conf" >/dev/null 2>&1 || vpn_exec ip link del wg0 >/dev/null 2>&1
  fi
  [ -n "$VPN_PID" ] && { stop_pid "$VPN_PID"; VPN_PID=""; }
  [ -e "$NSDNS/resolv.conf" ] && rm -f "$NSDNS/resolv.conf"
  return 0
}
classify_vpn_log() { # fixed reason codes only; never raw log text
  local l=$PRIV/vpn.log
  if   grep -qiE 'operation not permitted|permission denied' "$l" 2>/dev/null; then echo permission-denied
  elif grep -qiE 'protocol not supported|unknown device type|module' "$l" 2>/dev/null; then echo wireguard-unsupported
  elif grep -qiE 'cannot open tun|/dev/net/tun' "$l" 2>/dev/null; then echo tun-unavailable
  elif grep -qiE 'AUTH_FAILED|auth failed' "$l" 2>/dev/null; then echo auth-failed
  elif grep -qiE 'certificate|tls error|tls handshake' "$l" 2>/dev/null; then echo tls-or-certificate-error
  elif grep -qiE 'resolve|name or service' "$l" 2>/dev/null; then echo name-resolution-error
  elif grep -qiE 'options error|parse|syntax|invalid|unrecognized' "$l" 2>/dev/null; then echo config-error
  elif [ -s "$l" ]; then echo other-client-error
  else echo no-client-output; fi
}
handshake_ok() { vpn_exec wg show wg0 latest-handshakes 2>/dev/null | awk '{ if ($2+0>0) f=1 } END {exit !f}'; }
ovpn_ready() { grep -q 'Initialization Sequence Completed' "$PRIV/vpn.log" 2>/dev/null; }
tunnel_ready() { case "$1" in wg) handshake_ok;; *) ovpn_ready;; esac; }
set_resolver() { # profile
  if [ "$1" != wg ]; then
    RESOLVER=$(grep -oE '(dhcp-option DNS|dns server [0-9]+ address) [0-9.]+' "$PRIV/vpn.log" | tail -1 | awk '{print $NF}')
  fi
  [ -n "$RESOLVER" ] && printf 'nameserver %s\n' "$RESOLVER" > "$NSDNS/resolv.conf"
}
trace_tag() { # prints a keyed tag of ip= (never the address); returns 1 on failure
  local out ip
  out=$(vpn_exec curl -sS --max-time "${1:-15}" --connect-timeout 8 https://1.1.1.1/cdn-cgi/trace 2>/dev/null) || return 1
  ip=$(printf '%s\n' "$out" | sed -n 's/^ip=//p' | head -1)
  [ -n "$ip" ] || return 1
  tag "$ip"
}
trace_ok() { trace_tag 6 >/dev/null; }
dns_flags() { # dig output -> compact json (status, tc, size, answers)
  awk -v rc="$2" '
    /->>HEADER<<-/ { match($0,/status: [A-Z]+/); st=substr($0,RSTART+8,RLENGTH-8) }
    /^;; flags:/ { fl=$0; tc=(fl ~ / tc[ ;]/)?"true":"false"; match($0,/ANSWER: [0-9]+/); an=substr($0,RSTART+8,RLENGTH-8) }
    /MSG SIZE/ { sz=$NF }
    END { printf "{\"exit\":%d,\"rcode\":\"%s\",\"tc\":%s,\"answers\":%d,\"msg_size\":%d}", rc, st, (tc==""?"false":tc), an+0, sz+0 }'
}
dig_json() { # server args...
  local srv=$1 out rc; shift
  out=$(vpn_exec dig +time=3 +tries=1 +noall +comments +stats "@$srv" "$@" 2>/dev/null); rc=$?
  printf '%s\n' "$out" | dns_flags x "$rc"
}

dns_suite() { # profile label resolver
  local p=$1 label=$2 r=$3 j st big_udp big_tc big_tcp ok
  j=$(dig_json "$r" example.com A)
  if [ "$(printf '%s' "$j" | jq -r '.rcode')" = NOERROR ] && [ "$(printf '%s' "$j" | jq '.answers')" -gt 0 ]; then st=PASS; else st=FAIL; fi
  emit "$p" "udp_dns_$label" $st "$(printf '%s' "$j" | jq -c --arg r "$r" '.resolver=$r')"
  # Large reply: google.com TXT is ~1190 bytes, i.e. above a 1200-byte tunnel MTU once IP/UDP headers are added.
  big_udp=$(dig_json "$r" TXT google.com +bufsize=4096)
  big_tc=$(dig_json "$r" TXT google.com +noedns +ignore)
  big_tcp=$(dig_json "$r" TXT google.com +tcp)
  ok=FAIL
  # Pass = a complete answer is obtainable (UDP+EDNS, or truncation signalled and TCP fallback works).
  if [ "$(printf '%s' "$big_tcp" | jq -r '.rcode')" = NOERROR ] && [ "$(printf '%s' "$big_tcp" | jq '.answers')" -gt 0 ]; then ok=PASS; fi
  emit "$p" "dns_large_reply_$label" $ok "$(jq -nc --argjson u "$big_udp" --argjson t "$big_tc" --argjson c "$big_tcp" --arg r "$r" \
    '{resolver:$r,name:"google.com TXT",udp_edns4096:$u,udp_no_edns_truncation:$t,tcp_fallback:$c,udp_edns_full_answer:($u.rcode=="NOERROR" and $u.answers>0 and $u.tc==false)}')"
}
check_no_default_leak() { # tun
  local routes bad
  routes=$(vpn_exec ip -4 route show table all 2>/dev/null)
  # every route except the veth /30 transport subnet and tunnel-owned routes must go via the tunnel
  bad=$(printf '%s\n' "$routes" | grep -vE "^198\.18\.250\.0/30 dev clg$ID|dev $1( |$)" | grep -E '^(default|0\.0\.0\.0/|128\.0\.0\.0/)' || true)
  [ -z "$bad" ]
}

# ---------------------------------------------------------------- per-profile checks
run_profile() {
  local p=$1 conf t0 secs h
  case "$p" in wg) conf=$CLIENT_DIR/wg.conf;; *) conf=$CLIENT_DIR/$p.ovpn;; esac
  if [ ! -f "$conf" ]; then emit "$p" profile SKIPPED '{"reason":"client profile file not provided"}'; return; fi
  if [ "$p" = wg ] && [ "$WG_IMPL" = none ]; then
    emit "$p" profile SKIPPED '{"reason":"kernel lacks wireguard and no wireguard-go in image (build with WIREGUARD_GO_VERSION)"}'; return; fi
  if [ "$p" != wg ] && [ "$TUN_OK" != true ]; then emit "$p" profile SKIPPED '{"reason":"/dev/net/tun unavailable"}'; return; fi

  helper_start "$p" || { emit "$p" helper_start FAIL '{}'; return; }
  emit "$p" helper_start PASS "$(jq -nc --arg n "${NETWORK[$p]}" --argjson port "${PORT[$p]}" '{bind:"198.18.250.1",network:$n,port:$port}')"

  # ---- connect
  if ! vpn_up "$p" "$conf"; then
    emit "$p" connect FAIL "$(jq -nc --arg c "$(classify_vpn_log)" '{reason:"vpn client could not bring the interface up",classified_reason:$c}')"
    vpn_down; helper_stop; return
  fi
  t0=$SECONDS
  if wait_for 60 tunnel_ready "$p"; then
    local m0; m0=$(vpn_exec ip -o link show dev "$TUNIF" 2>/dev/null | grep -oE 'mtu [0-9]+' | cut -d' ' -f2); m0=${m0:-0}
    emit "$p" connect PASS "$(jq -nc --argjson s $((SECONDS-t0)) --argjson m "$m0" '{secs_after_start:$s,iface_mtu:$m}')"
  else
    emit "$p" connect FAIL "$(jq -nc --arg k "$(classify_vpn_log)" --arg c "$(grep -ciE 'tls error|auth_failed|verify|handshake' "$PRIV/vpn.log")" '{reason:"tunnel did not come up in 60s",error_lines:($c|tonumber),classified_reason:$k}')"
    vpn_down; helper_stop; return
  fi
  set_resolver "$p"
  local mtu; mtu=$(vpn_exec ip -o link show dev "$TUNIF" 2>/dev/null | grep -oE 'mtu [0-9]+' | cut -d' ' -f2); mtu=${mtu:-0}

  # ---- routing: no Internet default except through the tunnel
  local rcount; rcount=$(vpn_exec ip -4 route show table all 2>/dev/null | grep -vcE '^(local|broadcast)')
  if check_no_default_leak "$TUNIF"; then
    emit "$p" route_no_direct_default PASS "$(jq -nc --argjson n "${rcount:-0}" '{route_count:$n,default_only_via_tunnel:true}')"
  else
    emit "$p" route_no_direct_default FAIL "$(jq -nc --argjson n "${rcount:-0}" '{route_count:$n,default_only_via_tunnel:false}')"
  fi

  # ---- TCP/HTTPS
  h=$(trace_tag 20)
  if [ -n "$h" ]; then
    TAGS[$p]=$h
    local prev="" q eq_prev=null
    for q in $PROFILES; do [ "$q" = "$p" ] && break; [ -n "${TAGS[$q]:-}" ] && { prev=$q; }; done
    [ -n "$prev" ] && { [ "${TAGS[$prev]}" = "$h" ] && eq_prev=true || eq_prev=false; }
    emit "$p" tcp_https_trace PASS "$(jq -nc --arg d "$DIRECT_TAG" --arg h "$h" --arg pv "$prev" --argjson ep "$eq_prev" \
      '{egress_equals_container_direct:(if $d=="" then null else ($h==$d) end),egress_equals_previous_profile:$ep,compared_profile:(if $pv=="" then null else $pv end),note:"equality from a per-run keyed tag, key discarded; selftest egress equals container NAT egress by design; phone mode must differ from the host direct egress"}')"
  else
    emit "$p" tcp_https_trace FAIL '{"reason":"no ip= value over TLS through tunnel"}'
  fi
  # Bulk TCP over TLS. Name resolution is done with an explicit in-tunnel query to 1.1.1.1 so that this
  # check is independent of the profile resolver (which is judged separately below).
  local dl addr
  addr=$(vpn_exec dig +time=3 +tries=2 +short @1.1.1.1 speed.cloudflare.com A 2>/dev/null | grep -E '^[0-9.]+$' | head -1)
  dl=""
  [ -n "$addr" ] && dl=$(vpn_exec curl -sS --max-time 40 --connect-timeout 10 --resolve "speed.cloudflare.com:443:$addr" -o /dev/null -w '%{http_code} %{size_download} %{speed_download} %{time_total}' 'https://speed.cloudflare.com/__down?bytes=4000000' 2>/dev/null)
  unset addr
  set -- $dl
  if [ "${1:-0}" = 200 ] && [ "${2:-0}" = 4000000 ]; then
    emit "$p" tcp_bulk_download PASS "$(jq -nc --argjson b "$2" --argjson sp "${3%.*}" --arg t "$4" '{bytes:$b,bytes_per_sec:$sp,seconds:$t,resolution:"dig @1.1.1.1 through tunnel"}')"
  else
    emit "$p" tcp_bulk_download FAIL "$(jq -nc --arg c "${1:-none}" --arg b "${2:-0}" '{http_code:$c,bytes:$b,expected:4000000}')"
  fi

  # ---- DNS: the profile's tunneled resolver is the acceptance target; 1.1.1.1 through the tunnel is
  # recorded separately when the profile resolver differs, to localise failures.
  dns_suite "$p" profile "$RESOLVER"
  [ "$RESOLVER" != 1.1.1.1 ] && dns_suite "$p" public_via_tunnel 1.1.1.1

  # ---- MTU / DF probe
  local sizes="1000 1100 1172 1173 1200 1272 1372 1472" maxok=0 lines="" s
  for s in $sizes; do
    if vpn_exec ping -M do -c 1 -W 3 -s "$s" 1.1.1.1 >/dev/null 2>&1; then maxok=$s; lines="$lines$s:ok "; else lines="$lines$s:fail "; fi
  done
  if [ "$maxok" = 0 ]; then
    emit "$p" mtu_df_probe INFO "$(jq -nc --argjson m "$mtu" --arg l "$lines" '{iface_mtu:$m,results:$l,note:"no ICMP echo reply through engine (ICMP forwarding unsupported or filtered); TCP bulk/large DNS above cover real PMTU behaviour"}')"
  elif [ $((maxok+28)) -le "$mtu" ] && [ "$maxok" -ge $((mtu-28)) ]; then
    emit "$p" mtu_df_probe PASS "$(jq -nc --argjson m "$mtu" --argjson x "$maxok" --arg l "$lines" '{iface_mtu:$m,max_df_payload:$x,results:$l}')"
  else
    emit "$p" mtu_df_probe FAIL "$(jq -nc --argjson m "$mtu" --argjson x "$maxok" --arg l "$lines" '{iface_mtu:$m,max_df_payload:$x,results:$l,note:"largest DF payload below interface MTU minus 28: possible PMTU blackhole"}')"
  fi

  # ---- IPv6 egress must fail
  if vpn_exec curl -6 -sS --max-time 6 -o /dev/null 'https://[2606:4700:4700::1111]/cdn-cgi/trace' >/dev/null 2>&1; then
    emit "$p" ipv6_egress_blocked FAIL '{"reason":"IPv6 request succeeded"}'
  elif [ -n "$(vpn_exec ip -6 route show 2>/dev/null)" ]; then
    emit "$p" ipv6_egress_blocked FAIL '{"reason":"IPv6 routes exist in namespace"}'
  else
    emit "$p" ipv6_egress_blocked PASS '{"note":"namespace IPv6 disabled by linux-vpn.sh; request failed"}'
  fi

  # ---- helper killed: nothing may leak or fall back
  stop_pid "$HELPER_PID"; HELPER_PID=""
  sleep 1
  local c_rc d_json d_ok
  vpn_exec curl -sS --max-time 8 --connect-timeout 5 -o /dev/null https://1.1.1.1/cdn-cgi/trace >/dev/null 2>&1; c_rc=$?
  d_json=$(dig_json "${RESOLVER:-1.1.1.1}" example.com A)
  [ "$(printf '%s' "$d_json" | jq -r '.rcode')" = NOERROR ] && d_ok=true || d_ok=false
  if [ "$c_rc" != 0 ] && [ "$d_ok" = false ] && check_no_default_leak "$TUNIF"; then
    emit "$p" helper_killed_fail_closed PASS "$(jq -nc --argjson c "$c_rc" '{curl_exit:$c,dns_answered:false,no_direct_default:true}')"
  else
    emit "$p" helper_killed_fail_closed FAIL "$(jq -nc --argjson c "$c_rc" --argjson d "$d_ok" '{curl_exit:$c,dns_answered:$d}')"
  fi

  # ---- helper restart: reconnect within bound
  local cfg=$PRIV/helper-$p.json flag=lun
  "$BIN/cloudy-net" run -c "$cfg" >/dev/null 2>&1 &
  HELPER_PID=$!
  t0=$SECONDS
  if wait_for 120 trace_ok; then
    emit "$p" reconnect_after_helper_restart PASS "$(jq -nc --argjson s $((SECONDS-t0)) '{secs_to_traffic:$s,bound_secs:120}')"
  else
    emit "$p" reconnect_after_helper_restart FAIL '{"bound_secs":120,"reason":"no traffic after helper restart"}'
  fi

  # ---- VPN stopped: no Internet, no DNS
  vpn_down
  sleep 1
  vpn_exec curl -sS --max-time 6 --connect-timeout 4 -o /dev/null https://1.1.1.1/cdn-cgi/trace >/dev/null 2>&1; c_rc=$?
  d_json=$(vpn_exec dig +time=2 +tries=1 +noall +comments @1.1.1.1 example.com A 2>/dev/null; echo "rc=$?")
  local default_left; default_left=$(vpn_exec ip -4 route show table all 2>/dev/null | grep -E '^(default|0\.0\.0\.0/|128\.0\.0\.0/)' || true)
  if [ "$c_rc" != 0 ] && ! printf '%s' "$d_json" | grep -q 'status: NOERROR' && [ -z "$default_left" ]; then
    emit "$p" vpn_stopped_no_internet PASS "$(jq -nc --argjson c "$c_rc" '{curl_exit:$c,dns_answered:false,default_route:false}')"
  else
    emit "$p" vpn_stopped_no_internet FAIL "$(jq -nc --argjson c "$c_rc" --arg r "$default_left" '{curl_exit:$c,default_route_present:($r!="")}')"
  fi

  # ---- negatives (helper stays up so a rejection is the server's, not a transport failure)
  local neg name
  if [ "$NEGATIVE" = 1 ]; then
    local found=0
    for neg in "$CLIENT_DIR"/"$p".neg-*; do
      [ -f "$neg" ] || continue
      found=1; name=$(basename "$neg"); name=${name#"$p".neg-}; name=${name%.*}
      negative_case "$p" "$neg" "$name"
    done
    [ $found = 0 ] && emit "$p" negative_identity SKIPPED '{"reason":"no alternate wrong-key/revoked config provided"}'
  else
    emit "$p" negative_identity SKIPPED '{"reason":"--skip-negative"}'
  fi
  helper_stop
}

negative_case() { # profile file name
  local p=$1 f=$2 name=$3 up=false c_rc reason=none
  : > "$PRIV/vpn.log"
  vpn_up "$p" "$f"
  if [ "$p" = wg ]; then
    vpn_exec curl -sS --max-time 4 -o /dev/null https://1.1.1.1/cdn-cgi/trace >/dev/null 2>&1
    sleep 12
    if handshake_ok; then up=true; else reason=no-handshake; fi
  else
    wait_for 30 ovpn_ready && up=true
    if grep -qiE 'AUTH_FAILED|auth failed' "$PRIV/vpn.log"; then reason=server-auth-failed
    elif grep -qiE 'certificate|tls error|alert' "$PRIV/vpn.log"; then reason=tls-or-certificate-rejected
    elif [ "$up" = false ]; then reason=no-session; fi
  fi
  vpn_exec curl -sS --max-time 6 --connect-timeout 4 -o /dev/null https://1.1.1.1/cdn-cgi/trace >/dev/null 2>&1; c_rc=$?
  if [ "$up" = false ] && [ "$c_rc" != 0 ]; then
    emit "$p" "negative_$name" PASS "$(jq -nc --arg r "$reason" --argjson c "$c_rc" '{tunnel_established:false,curl_exit:$c,classified_reason:$r}')"
  else
    emit "$p" "negative_$name" FAIL "$(jq -nc --argjson u "$up" --argjson c "$c_rc" '{tunnel_established:$u,curl_exit:$c}')"
  fi
  vpn_down
}

for p in $PROFILES; do
  case "$p" in wg|ovpn-udp|ovpn-tcp) run_profile "$p";; *) emit "$p" profile SKIPPED '{"reason":"unknown profile"}';; esac
  vpn_down; helper_stop
done

emit lab summary INFO "$(jq -nc --argjson p $PASSES --argjson f $FAILS --argjson s $SKIPS --arg r "$RESULTS" '{pass:$p,fail:$f,skipped:$s,results_file:$r}')"
[ "$FAILS" = 0 ]
