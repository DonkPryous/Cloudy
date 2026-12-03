#!/bin/sh
# Client-only privileged namespace setup. The Android phone stays unprivileged.
set -eu
action=${1:?usage: linux-vpn.sh create|exec|remove ID [COMMAND ARGS...]}
id=${2:?short lowercase resource ID required}
case "$id" in ''|*[!a-z0-9]*) echo 'ID must be 1..8 lowercase letters/digits' >&2; exit 1;; esac
test "${#id}" -le 8 || exit 1
test "$(id -u)" = 0 || { echo 'client namespace setup requires local administrator privileges' >&2; exit 1; }
ns="cloudy-$id"; host="clh$id"; guest="clg$id"
ownership="/run/cloudy/$ns.owner"
case "$action" in
  create)
    test "$#" = 2 || exit 1
    # Abort on any existing use of the dedicated benchmark-address prefix.
    if ip -4 address show | grep -q '198\.18\.250\.'; then echo 'client subnet already in use' >&2; exit 1; fi
    if ip -4 route show table all | grep -Eq '(^| )(198\.18\.|198\.19\.)'; then echo 'overlapping benchmark route; select a separately reviewed subnet' >&2; exit 1; fi
    if ip netns list | grep -q "^$ns\( \|$\)"; then echo 'namespace already exists; inspect it' >&2; exit 1; fi
    if ip link show "$host" >/dev/null 2>&1 || ip link show "$guest" >/dev/null 2>&1; then echo 'interface already exists' >&2; exit 1; fi
    test ! -e "$ownership" || { echo 'ownership receipt exists; inspect it' >&2; exit 1; }
    mkdir -p /run/cloudy
    chmod 700 /run/cloudy
    umask 077
    ip netns add "$ns"
    # Receipt precedes subsequent changes so an interrupted create is auditable.
    printf '%s\n' "$host" > "$ownership"
    ip link add "$host" type veth peer name "$guest"
    ip link set "$guest" netns "$ns"
    ip address add 198.18.250.1/30 dev "$host"
    ip link set "$host" up
    ip -n "$ns" link set lo up
    ip -n "$ns" address add 198.18.250.2/30 dev "$guest"
    ip -n "$ns" link set "$guest" up
    # Disable IPv6 only in this newly owned namespace, never on the host.
    ip netns exec "$ns" sysctl -q -w net.ipv6.conf.all.disable_ipv6=1
    ip netns exec "$ns" sysctl -q -w net.ipv6.conf.default.disable_ipv6=1
    # Intentionally no default route, forwarding, NAT or host firewall changes.
    echo "Created $ns; host helper binds 198.18.250.1 only. No Internet default exists."
    ;;
  exec)
    test -f "$ownership" && test ! -L "$ownership" || { echo 'missing ownership receipt' >&2; exit 1; }
    shift 2
    test "$#" -gt 0 || exit 1
    exec ip netns exec "$ns" "$@"
    ;;
  remove)
    test "$#" = 2 || exit 1
    test -f "$ownership" && test ! -L "$ownership" || { echo 'missing ownership receipt' >&2; exit 1; }
    test "$(cat "$ownership")" = "$host" || exit 1
    if [ -n "$(ip netns pids "$ns")" ]; then echo 'stop owned VPN/apps before removing namespace' >&2; exit 1; fi
    ip netns delete "$ns"
    # Deleting the owned namespace also deletes its veth peer. No broad cleanup.
    rm "$ownership"
    ;;
  *) exit 1;;
esac
