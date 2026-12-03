"""Check and run a Cloudy private WARP profile on Windows or Linux."""

import argparse
from contextlib import contextmanager
from ipaddress import IPv4Address, IPv4Network
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from tools.windows_security import private_directory


MARKER = "# Cloudy private WARP profile"
PRIVATE = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
WARP = re.compile(r"warp|cloudflare", re.I)
WINDOWS_WARP_DNS = {"127.0.2.2", "127.0.2.3", "::ffff:7f00:202"}
ROUTE_PROBES = ("1.1.1.1", "208.67.222.222", "2606:4700:4700::1111", "3000::1")
WG_FORMAT = re.compile(
    rf"{MARKER}\n\[Interface\]\nPrivateKey = [\w+/]{{43}}=\n"
    r"Address = 10\.73\.0\.\d{1,3}/32, fd43:6c6f:7564:2::2/128\n"
    r"DNS = 10\.73\.0\.1\nMTU = (\d{4})\n\n\[Peer\]\n"
    r"PublicKey = [\w+/]{43}=\nEndpoint = ([\d.]+):(\d{1,5})\n"
    r"AllowedIPs = ([0-9a-f./,: ]+)\nPersistentKeepalive = 5\n?"
)
OVPN_DIRECTIVES = {
    "client", "dev", "setenv", "disable-dco", "proto", "remote", "nobind",
    "resolv-retry", "connect-retry", "connect-retry-max", "persist-key", "persist-tun",
    "remote-cert-tls", "peer-fingerprint", "tls-version-min", "data-ciphers", "auth-nocache",
    "auth-retry", "tun-mtu", "mssfix", "ping", "ping-restart", "verb", "script-security",
    "explicit-exit-notify", "pull-filter", "redirect-gateway", "ifconfig-ipv6", "block-ipv6",
}


def profile(text, extension):
    if len(text) > 65536 or not text.isascii() or any(ord(c) < 32 and c != "\n" for c in text):
        raise ValueError("Invalid Cloudy profile.")
    if extension == ".conf":
        match = WG_FORMAT.fullmatch(text)
        if not match:
            raise ValueError("Expected an unchanged Cloudy WARP WireGuard export.")
        mtu, host, port, allowed = match.groups()
        if not 1280 <= int(mtu) <= 1500:
            raise ValueError("The Cloudy WARP WireGuard profile needs a valid IPv6 interface MTU.")
        resolver = "10.73.0.1"
    elif extension == ".ovpn":
        directives, separator, inline = text.partition("\n<ca>\n")
        match = re.fullmatch(
            r"[-A-Za-z0-9+/= \n]+\n</ca>\n<cert>\n[-A-Za-z0-9+/= \n]+\n</cert>\n"
            r"<key>\n[-A-Za-z0-9+/= \n]+\n</key>\n<auth-user-pass>\n[A-Za-z0-9_-]+\n"
            r"[^\n<>]+\n</auth-user-pass>\n?", inline,
        )
        if not match or not separator or not directives.startswith(MARKER + "\n"):
            raise ValueError("Expected an unchanged Cloudy WARP OpenVPN export.")
        options = {}
        filters = set()
        for line in directives.splitlines():
            if line.startswith("#"):
                continue
            name, _, value = line.partition(" ")
            if name == "pull-filter":
                if value in filters:
                    raise ValueError("Duplicate filter in Cloudy WARP OpenVPN export.")
                filters.add(value)
                continue
            if name not in OVPN_DIRECTIVES or name in options or "\\" in value or value.endswith(" "):
                raise ValueError("Unrecognized option in Cloudy WARP OpenVPN export.")
            options[name] = value
        required = {
            "client": "", "dev": "tun", "setenv": "opt windows-driver wintun",
            "redirect-gateway": "def1 local ipv6", "tun-mtu": "1280",
            "ifconfig-ipv6": "fd43:6c6f:7564:1::2/64 fd43:6c6f:7564:1::1",
            "block-ipv6": "", "script-security": "1", "remote-cert-tls": "server",
        }
        remote = re.fullmatch(r"([\d.]+) (\d{1,5})", options.get("remote", ""))
        if (filters != {'ignore "redirect-gateway"', 'ignore "tun-mtu"'}
                or not remote or not all(options.get(k) == v for k, v in required.items())
                or options.get("proto") not in ("udp", "tcp-client")
                or not re.fullmatch(r"(?:[0-9A-F]{2}:){31}[0-9A-F]{2}", options.get("peer-fingerprint", ""))):
            raise ValueError("OpenVPN profile is missing Cloudy WARP routing or TLS controls.")
        host, port = remote.groups()
        resolver = "1.1.1.1"
    else:
        raise ValueError("Expected a .conf or .ovpn file.")
    try:
        endpoint = IPv4Address(host)
    except ValueError:
        raise ValueError("Invalid private Cloudy endpoint.") from None
    if not any(endpoint in network for network in PRIVATE) or not 1 <= int(port) <= 65535:
        raise ValueError("Expected an RFC1918 Cloudy endpoint and a valid port.")
    if extension == ".conf":
        networks = IPv4Network("0.0.0.0/0").address_exclude(IPv4Network((endpoint, 32)))
        expected = ", ".join([*(str(network) for network in networks), "::/1", "8000::/1"])
        if allowed != expected:
            raise ValueError("Expected a WireGuard route for every IPv4 address except the WARP endpoint.")
    return str(endpoint), resolver


def command(*args):
    return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, encoding="utf-8", errors="replace", timeout=20)


def output(*args):
    result = command(*args)
    if result.returncode:
        raise ValueError(f"Network or client check failed ({Path(args[0]).name}).")
    return result.stdout


def route(address):
    if sys.platform == "win32":
        from tools.qualification.windows_network import best_interface
        return best_interface(address)
    result = command("ip", "-j", "route", "get", address)
    if result.returncode:
        return None
    row, = json.loads(result.stdout)
    return row.get("dev")


def covers_endpoint(destination, endpoint):
    if destination in ("", "default"):
        return False
    network = IPv4Network(destination, strict=False)
    return network.prefixlen > 1 and IPv4Address(endpoint) in network


def baseline(endpoint):
    if not re.search(r"\bStatus update:\s*Connected\s*$", output("warp-cli", "status"), re.M | re.I) or not re.search(
        r"\bMode:\s*TunnelOnly\s*$", output("warp-cli", "settings"), re.M | re.I,
    ):
        raise ValueError("WARP must be connected in Traffic only mode. Traffic & DNS can intercept Cloudy DNS.")
    via = route(endpoint)
    if sys.platform == "win32":
        from tools.qualification import windows_network as windows
        interfaces = list(windows.adapters())
        adapter = next((d for d in interfaces if d["index"] == via and d["up"]), {})
        if not WARP.search(adapter.get("name", "") + " " + adapter.get("description", "")):
            raise ValueError("The Cloudy endpoint does not route through the WARP adapter.")
        if not any(source in adapter["addresses"] and covers_endpoint(f"{host}/{mask}", endpoint)
                   for host, mask, _, source, _ in windows.routes()):
            raise ValueError("WARP has no endpoint route more specific than the VPN default.")
    elif not via or not WARP.search(via) or not any(
        row.get("dev") == via and covers_endpoint(row.get("dst", ""), endpoint)
        for row in json.loads(output("ip", "-j", "-4", "route", "show", "table", "all"))
    ):
        raise ValueError("WARP has no endpoint route more specific than the VPN default.")
    routes = tuple(route(target) for target in ROUTE_PROBES)
    conflict = re.compile(r"wireguard|wintun|(^|\W)(?:wg\d*|tun\d*|tap\d*)(\W|$)|openvpn", re.I)
    if sys.platform == "win32":
        if any(conflict.search(d["name"] + " " + d["description"]) and d["up"] and d["addresses"]
               for d in interfaces if d["index"] != via):
            raise ValueError("Another VPN adapter is active.")
        dns = windows.effective_dns(windows.adapters(include_ipv6=True))
        if any(WINDOWS_WARP_DNS.intersection(servers) for _, servers, _ in dns):
            raise ValueError("The WARP DNS proxy is still configured on an active adapter. Wait for Traffic only to finish applying.")
    else:
        links = json.loads(output("ip", "-j", "-d", "link", "show", "up"))
        if any(link["ifname"] != via and
               (link.get("linkinfo", {}).get("info_kind") in ("tun", "wireguard") or conflict.search(link["ifname"]))
               for link in links):
            raise ValueError("Another VPN interface is active.")
        dns = output("resolvectl", "dns")
    return via, routes, dns


def native(executable, publisher=None):
    if publisher:
        from tools.qualification.windows_network import signature
        if not signature(Path(executable), publisher):
            raise ValueError("The installed VPN client signature or publisher did not match.")
    return executable


@contextmanager
def connection(path, name):
    if path.suffix == ".conf":
        if sys.platform == "win32":
            binary = native("C:/Program Files/WireGuard/wireguard.exe", "WireGuard LLC")
            # The tunnel service runs as Local System and needs only this profile.
            output("icacls.exe", path.parent, "/grant", "*S-1-5-18:(RX)")
            output("icacls.exe", path, "/grant", "*S-1-5-18:(R)")
            up, down = (binary, "/installtunnelservice", path), (binary, "/uninstalltunnelservice", name)
        else:
            up, down = ("wg-quick", "up", path), ("wg-quick", "down", path)
        started = False
        try:
            output(*up)
            started = True
            yield
        finally:
            result = command(*down)
            if started and result.returncode:
                raise ValueError("Could not remove the owned WireGuard connection.")
        return

    windows = sys.platform == "win32"
    executable = native("C:/Program Files/OpenVPN/bin/openvpn.exe", "OpenVPN Inc") if windows else "openvpn"
    version = output(executable, "--version")
    if not re.search(r"^OpenVPN 2\.(?:[7-9]|\d{2,})\.", version, re.M):
        raise ValueError("The OpenVPN 2.7 or later community client is required.")
    device = [] if windows else ["--dev", name, "--dev-type", "tun"]
    process = subprocess.Popen([executable, "--config", path, *device], stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if windows else 0)
    try:
        yield
        if process.poll() is not None:
            raise ValueError("OpenVPN exited before the profile was disconnected.")
    finally:
        if process.poll() is None:
            process.send_signal(signal.CTRL_BREAK_EVENT if windows else signal.SIGTERM)
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
                raise ValueError("OpenVPN did not complete graceful shutdown.") from None


def verify(endpoint, resolver, via, before, *, wait_for_warp=False):
    if route(endpoint) != via:
        if wait_for_warp:
            return False
        raise ValueError("The VPN intercepted its own WARP endpoint.")
    v4_left, v4_right, v6_left, v6_right = (route(target) for target in ROUTE_PROBES)
    if v4_left is None or v4_left != v4_right or v4_left in (via, before[0], before[1]):
        return False
    if any(dev not in (None, v4_left) for dev in (v6_left, v6_right)):
        raise ValueError("Public IPv6 can bypass Cloudy.")
    if route(resolver) != v4_left:
        raise ValueError("The Cloudy DNS resolver does not route through the VPN.")
    if sys.platform == "win32":
        from tools.qualification.windows_network import adapters
        return any(d["index"] == v4_left and d["up"] and resolver in d["dns"] for d in adapters())
    dns = output("resolvectl", "dns", v4_left)
    return bool(re.search(rf"(?<![\d.]){re.escape(resolver)}(?![\d.])", dns))


def run(path, activate):
    with path.open(encoding="ascii") as stream:
        text = stream.read(65537)
    endpoint, resolver = profile(text, path.suffix)
    before = baseline(endpoint)
    via, routes, _ = before
    if not activate:
        print("READY — endpoint uses WARP in Traffic only mode. No VPN was activated.")
        return
    name = "cy" + secrets.token_hex(5)
    windows_wireguard = sys.platform == "win32" and path.suffix == ".conf"
    with TemporaryDirectory(prefix="cloudy-warp-") as folder:
        prepared = private_directory(Path(folder)) / (name + path.suffix)
        descriptor = os.open(prepared, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, "w", encoding="ascii", newline="\n") as stream:
            stream.write(text)
        try:
            with connection(prepared, name):
                ready_checks = 0
                for attempt in range(30):
                    if verify(endpoint, resolver, via, routes, wait_for_warp=windows_wireguard and attempt < 10):
                        ready_checks += 1
                    else:
                        ready_checks = 0
                    if ready_checks >= (3 if windows_wireguard else 1):
                        break
                    time.sleep(1)
                else:
                    raise ValueError("VPN routing and the expected DNS resolver did not both become ready.")
                try:
                    socket.getaddrinfo("example.com", 443, socket.AF_INET, socket.SOCK_STREAM)
                except socket.gaierror:
                    raise ValueError("The system resolver failed over the Cloudy connection.") from None
                input("Cloudy VPN active. Press Enter to disconnect.\n")
        finally:
            for _ in range(20 if windows_wireguard else 5):
                try:
                    if baseline(endpoint) == before:
                        break
                except ValueError:
                    pass
                time.sleep(1)
            else:
                raise ValueError("The previous routes or DNS did not return after disconnect.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "connect"))
    parser.add_argument("profile", type=Path)
    args = parser.parse_args()
    try:
        if sys.platform not in ("win32", "linux"):
            raise ValueError("The client tool supports Windows and Linux.")
        run(args.profile, args.action == "connect")
    except KeyboardInterrupt:
        return 130
    except (OSError, subprocess.SubprocessError, ValueError, EOFError) as exc:
        detail = str(exc) if type(exc) is ValueError else "A protected profile or required system tool could not be used."
        print(f"BLOCKED — {detail}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
