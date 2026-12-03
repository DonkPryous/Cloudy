"""Run the standard WireGuard or OpenVPN qualification on Windows."""

import argparse
import base64
from contextlib import contextmanager
import ctypes as ct
from datetime import datetime, timezone
import http.client
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
import re
import secrets
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path
from uuid import uuid4

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.engine.pinned import ROOT, cli
from tools.qualification import windows_network as windows
from tools.qualification.proxy_cells import protected_result
from tools.qualification.socks import dns_request
from tools.qualification.wss import profile, protected_temp, quiet
from tools.windows_security import dpapi, require_windows

DEFAULTS = {
    "wireguard": ("10.73.0.", "10.73.0.1", 51821),
    "openvpn-udp": ("10.74.0.", "1.1.1.1", 11194),
    "openvpn-tcp": ("10.75.0.", "1.1.1.1", 11195),
}
NEGATIVE = ("192.168.0.1", "10.255.255.254")
RFC1918 = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def material_for(value, service, target):
    if value.get("service") != service:
        raise ValueError("Profile service does not match the selected client.")
    material = value["material"]
    public = material["public-profile"]
    _, _, port = DEFAULTS[service]
    if service == "wireguard":
        remote, _, actual_port = public["endpoint"].rpartition(":")
        if actual_port != str(port) or IPv4Address(remote) != target:
            raise ValueError("WireGuard endpoint does not match.")
        for key in (material["private-key"], public["server_public_key"]):
            if len(base64.b64decode(key, validate=True)) != 32:
                raise ValueError("Invalid WireGuard key length.")
        local = IPv4Interface(public["address"])
        if local.network.prefixlen != 32 or not str(local.ip).startswith(DEFAULTS[service][0]):
            raise ValueError("Unexpected WireGuard client address.")
        mtu = int(public["mtu"])
        if not 576 <= mtu <= 1500:
            raise ValueError("WireGuard MTU out of range.")
    else:
        if IPv4Address(public["endpoint"]) != target or int(public["port"]) != port:
            raise ValueError("OpenVPN endpoint does not match.")
        if not re.fullmatch(r"[0-9A-Fa-f]{64}", public["server_fingerprint_sha256"]):
            raise ValueError("OpenVPN server fingerprint is invalid.")
        for key in ("username", "password"):
            if not re.fullmatch(r"[^\s<>]{1,256}", material[key]):
                raise ValueError("Invalid inline OpenVPN credential.")
        for name, pem_type in (("ca", "CERTIFICATE"), ("certificate", "CERTIFICATE"), ("private-key", "PRIVATE KEY")):
            pem = material[name].strip()
            if not re.fullmatch(rf"-----BEGIN {pem_type}-----\r?\n[A-Za-z0-9+/=\r\n]+\r?\n-----END {pem_type}-----", pem):
                raise ValueError("Invalid inline OpenVPN PEM material.")
    return material


def render(service, material, endpoint, destinations, *, bad=False, settings=None):
    subnet, _, port = DEFAULTS[service]
    end = str(endpoint)
    if end in destinations:
        raise ValueError("The underlay endpoint cannot be routed into its own tunnel.")
    public = material["public-profile"]
    if service == "wireguard":
        key = base64.b64encode(secrets.token_bytes(32)).decode() if bad else material["private-key"]
        allowed = ", ".join(str(IPv4Address(ip)) + "/32" for ip in destinations)
        return (f"[Interface]\nPrivateKey = {key}\nAddress = {public['address']}\nMTU = {public['mtu']}\n\n"
                f"[Peer]\nPublicKey = {public['server_public_key']}\nEndpoint = {end}:{port}\n"
                f"AllowedIPs = {allowed}\nPersistentKeepalive = 5\n")
    proto = "tcp-client" if service.endswith("tcp") else "udp"
    gateway = subnet + "1"
    fingerprint = ":".join(re.findall("..", public["server_fingerprint_sha256"].upper()))
    password = secrets.token_hex(24) if bad else material["password"]
    mgmt_port, pwfile, logfile, mss = settings
    rows = [
        "client", "dev tun", "windows-driver wintun", "disable-dco", f"proto {proto}", f"remote {end} {port}",
        "nobind", "resolv-retry 0", "connect-retry 2 5", "connect-retry-max 3", "persist-key", "remote-cert-tls server",
        f"peer-fingerprint {fingerprint}", "tls-version-min 1.2",
        "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305",
        "auth-nocache", "auth-retry none", "tun-mtu 1200", f"mssfix {mss}", "ping 5", "ping-restart 20",
        "verb 3", "script-security 0", "route-nopull", 'pull-filter ignore "redirect-gateway"',
        'pull-filter ignore "dhcp-option"', 'pull-filter ignore "route"', 'pull-filter ignore "ifconfig-ipv6"',
        'pull-filter ignore "route-ipv6"', f"route-gateway {gateway}",
        *(f"route {IPv4Address(ip)} 255.255.255.255 {gateway}" for ip in destinations if ip != gateway),
        f'management 127.0.0.1 {mgmt_port} "{pwfile.as_posix()}"', f'log "{logfile.as_posix()}"',
    ]
    if proto == "udp":
        rows.append("explicit-exit-notify 1")
    rows.extend((f"<ca>\n{material['ca'].strip()}\n</ca>",
                 f"<cert>\n{material['certificate'].strip()}\n</cert>",
                 f"<key>\n{material['private-key'].strip()}\n</key>",
                 f"<auth-user-pass>\n{material['username']}\n{password}\n</auth-user-pass>"))
    return "\n".join(rows) + "\n"


def service_present(name):
    result = quiet(["sc.exe", "query", "WireGuardTunnel$" + name], check=False)
    if result.returncode not in (0, 1060, 36):
        raise ValueError("Could not safely query the Windows tunnel service.")
    return result.returncode == 0


def sync_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextmanager
def client(args, material, endpoint, destinations, *, bad=False):
    name = "cldy" + uuid4().hex[:8]
    wg = args.vpn_profile == "wireguard"
    with protected_temp() as directory:
        settings = None
        if not wg:
            mgmt, password = sync_port(), secrets.token_hex(18)
            pwfile, logfile = directory / "management.pw", directory / "client.log"
            pwfile.write_text(password + "\n", encoding="ascii")
            settings = mgmt, pwfile, logfile, args.ovpn_mssfix
        cfg = directory / (name + (".conf" if wg else ".ovpn"))
        cfg.write_text(render(args.vpn_profile, material, endpoint, destinations, bad=bad, settings=settings),
                       encoding="utf-8", newline="\n")
        process, owned_service = None, False
        try:
            if wg:
                if service_present(name):
                    raise ValueError("The generated WireGuard service name is occupied.")
                quiet(["icacls", directory, "/grant", "*S-1-5-18:(OI)(CI)R"])
                owned_service = True
                quiet([args.wireguard_exe, "/installtunnelservice", cfg])
            else:
                process = subprocess.Popen([args.openvpn_exe, "--config", cfg], stdin=subprocess.DEVNULL,
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                           creationflags=subprocess.CREATE_NO_WINDOW)
            yield name, process, settings
        finally:
            if owned_service and service_present(name):
                quiet([args.wireguard_exe, "/uninstalltunnelservice", name])
                for _ in range(30):
                    if not service_present(name):
                        break
                    time.sleep(1)
                else:
                    raise ValueError("The owned WireGuard service did not stop.")
            if process is not None and process.poll() is None:
                try:
                    with socket.create_connection(("127.0.0.1", mgmt), 2) as sock:
                        sock.recv(512)
                        sock.sendall((password + "\n").encode())
                        sock.recv(512)
                        sock.sendall(b"signal SIGTERM\n")
                    process.wait(timeout=15)
                except (OSError, subprocess.TimeoutExpired):
                    process.kill()
                    process.wait(timeout=5)


def tunnel_address(service, name):
    prefix = DEFAULTS[service][0]
    found = [(addr, item["index"]) for item in windows.adapters()
             if service != "wireguard" or item["name"] == name
             for addr in item["addresses"] if addr.startswith(prefix) and addr != prefix + "1"]
    return found[0] if len(found) == 1 else None


def wait_connected(args, name, process, settings, timeout):
    target = None
    for _ in range(timeout):
        target = tunnel_address(args.vpn_profile, name)
        if target:
            if args.vpn_profile == "wireguard":
                raw = quiet([args.wg_exe, "show", name, "latest-handshakes"], check=False).stdout
                if any(row.split()[-1].isdigit() and int(row.split()[-1]) > 0 for row in raw.splitlines() if row.split()):
                    return target
            elif settings[2].exists() and b"Initialization Sequence Completed" in settings[2].read_bytes()[-65536:]:
                return target
        if process is not None and process.poll() is not None:
            break
        time.sleep(1)
    return None


class PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, remote, local):
        super().__init__(host, timeout=35, context=ssl.create_default_context(), source_address=(local, 0))
        self.remote = remote

    def connect(self):
        with_socket = socket.create_connection((self.remote, self.port), self.timeout, self.source_address)
        try:
            self.sock = self._context.wrap_socket(with_socket, server_hostname=self.host)
        except Exception:
            with_socket.close()
            raise


def http_count(host, remote, local, path, limit):
    connection = PinnedHTTPS(host, remote, local)
    try:
        connection.request("GET", path)
        reply = connection.getresponse()
        remaining = limit + 1
        while remaining:
            chunk = reply.read(min(remaining, 65536))
            if not chunk:
                break
            remaining -= len(chunk)
        return reply.status, limit + 1 - remaining
    finally:
        connection.close()


def dns_ok(local, resolver):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as query_socket:
        query_socket.bind((local, 0))
        query_socket.connect((resolver, 53))
        query_socket.settimeout(5)
        query = dns_request("speed.cloudflare.com")
        query_socket.send(query)
        reply = query_socket.recv(4096)
        return (len(reply) >= 12 and reply[:2] == query[:2] and reply[3] & 15 == 0
                and int.from_bytes(reply[6:8], "big") > 0)


def refused(local, host, port):
    try:
        with socket.create_connection((host, port), timeout=4, source_address=(local, 0)):
            return False
    except (TimeoutError, ConnectionRefusedError, ConnectionResetError):
        return True
    except OSError as exc:
        return getattr(exc, "winerror", None) in (10051, 10065)


def preflight(args):
    endpoint = IPv4Address(args.endpoint)
    if not any(endpoint in network for network in RFC1918):
        raise ValueError("Expected the Cloudy private VIP or explicit private LAN address.")
    if not args.direct_lan and str(endpoint) != "172.30.255.254":
        raise ValueError("WARP must target the pinned Cloudy VIP.")
    if not args.profile_file:
        raise ValueError("A protected client profile is required.")
    material = material_for(profile(args.profile_file.resolve()), args.vpn_profile, endpoint)
    executables = (args.wireguard_exe, args.wg_exe) if args.vpn_profile == "wireguard" else (args.openvpn_exe,)
    publisher = "WireGuard LLC" if args.vpn_profile == "wireguard" else "OpenVPN Inc"
    if not all(windows.signature(path, publisher) for path in executables):
        raise ValueError("Installed VPN client signature or publisher did not match.")
    interfaces = list(windows.adapters())
    prefix = DEFAULTS[args.vpn_profile][0]
    if any(ip.startswith(prefix) for dev in interfaces for ip in dev["addresses"]):
        raise ValueError("The intended VPN subnet overlaps an existing adapter.")
    best = windows.best_interface(endpoint)
    device = next((item for item in interfaces if item["index"] == best), {})
    warp = bool(re.search(r"warp|cloudflare", device.get("description", "") + " " + device.get("name", ""), re.I))
    if args.direct_lan and (not device.get("up") or warp):
        raise ValueError("The private LAN endpoint does not use an active non-WARP adapter.")
    if not args.direct_lan and (not device.get("up") or not warp):
        raise ValueError("The Cloudy VIP does not use the owner's WARP adapter.")
    return material, endpoint, best


def self_check():
    fixed = b"\x0b" * 32
    key = base64.b64encode(fixed).decode()
    endpoint = IPv4Address("172.30.255.254")
    wireguard = {"service": "wireguard", "material": {"private-key": key, "public-profile": {
        "endpoint": f"{endpoint}:51821", "server_public_key": key, "address": "10.73.0.7/32", "mtu": 1200,
    }}}
    checks = [
        dpapi(dpapi(fixed, protect=True)) == fixed,
        "AllowedIPs = 1.1.1.1/32" in render("wireguard", material_for(wireguard, "wireguard", endpoint),
                                             endpoint, ["1.1.1.1"]),
        bool(list(windows.adapters())),
        bool(windows.routes()),
        not windows.signature(Path(sys.executable), "WireGuard LLC"),
    ]
    if not all(checks):
        raise SystemExit(4)
    print(f"Self-check passed ({len(checks)} checks).")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", dest="vpn_profile", choices=tuple(DEFAULTS))
    parser.add_argument("--profile-file", type=Path)
    parser.add_argument("--proof-path", type=Path)
    parser.add_argument("--endpoint", default="172.30.255.254")
    parser.add_argument("--direct-lan", action="store_true")
    parser.add_argument("--wireguard-exe", type=Path, default=Path("C:/Program Files/WireGuard/wireguard.exe"))
    parser.add_argument("--wg-exe", type=Path, default=Path("C:/Program Files/WireGuard/wg.exe"))
    parser.add_argument("--openvpn-exe", type=Path, default=Path("C:/Program Files/OpenVPN/bin/openvpn.exe"))
    parser.add_argument("--ovpn-mssfix", type=int, default=1160)
    parser.add_argument("--self-check", action="store_true")
    parser.add_argument("--preflight-only", action="store_true")
    args = parser.parse_args()
    require_windows()
    if args.self_check:
        self_check()
        return
    if not args.vpn_profile or not 500 <= args.ovpn_mssfix <= 1400:
        parser.error("A VPN profile and valid OpenVPN MSS are required.")
    try:
        material, endpoint, underlay = preflight(args)
    except (KeyError, ValueError, OSError) as exc:
        if isinstance(exc, ValueError) and type(exc) is ValueError:
            print(f"BLOCKED: {exc}", file=sys.stderr)
        else:
            print("BLOCKED: the protected profile or required Windows client is unavailable.", file=sys.stderr)
        raise SystemExit(3) from None
    elevated = bool(ct.WinDLL("Shell32").IsUserAnAdmin())
    if not elevated:
        print("WAITING_OWNER: the official VPN client tests require an elevated terminal.")
        raise SystemExit(2)
    if args.preflight_only:
        print("Windows VPN prerequisites passed.")
        return
    before = windows.routes()
    _, resolver, _ = DEFAULTS[args.vpn_profile]
    edge = sorted({row[4][0] for row in socket.getaddrinfo("speed.cloudflare.com", 443, socket.AF_INET, socket.SOCK_STREAM)})[:4]
    destinations = list(dict.fromkeys(["1.1.1.1", resolver, *edge, *NEGATIVE, DEFAULTS[args.vpn_profile][0] + "1"]))
    checks = {}
    with client(args, material, endpoint, destinations) as (name, process, settings):
        local = wait_connected(args, name, process, settings, 45)
        checks["tunnel_connected"] = local is not None
        if local:
            address, index = local
            checks["private_underlay_unchanged"] = windows.best_interface(endpoint) == underlay
            checks["test_routes_use_tunnel"] = all(windows.best_interface(host) == index for host in destinations)
            checks["default_route_unchanged"] = tuple(row for row in windows.routes() if row[0] == "0.0.0.0") == tuple(
                row for row in before if row[0] == "0.0.0.0"
            )
            if all(checks.values()):
                code, count = http_count("speed.cloudflare.com", edge[0], address, "/__down?bytes=5000000", 5_000_000)
                checks["download_exact"] = code == 200 and count == 5_000_000
                checks["dns_works"] = dns_ok(address, resolver)
                checks["management_blocked"] = all(refused(address, DEFAULTS[args.vpn_profile][0] + "1", port)
                                                   for port in (18888, 18889, 18890))
                checks["private_destinations_blocked"] = all(refused(address, host, 80) for host in NEGATIVE)
    checks["route_table_restored"] = windows.routes() == before
    if all(checks.values()):
        with client(args, material, endpoint, destinations, bad=True) as (name, process, settings):
            checks["wrong_credentials_refused"] = wait_connected(args, name, process, settings, 23) is None
        checks["cleanup_after_wrong_credentials"] = windows.routes() == before
    passed = all(checks.values())
    protected_result({"status": "PASSED" if passed else "BLOCKED", "profile": args.vpn_profile,
                      "checks": checks, "recorded_utc": datetime.now(timezone.utc).isoformat()},
                     args.proof_path or ROOT / ".local/vpn-windows" / f"proof-{args.vpn_profile}.json")
    if not passed:
        raise SystemExit(1)


if __name__ == "__main__":
    cli(main)
