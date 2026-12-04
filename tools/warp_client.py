"""Check and run a Cloudy private WARP profile on Windows or Linux."""

import argparse
from contextlib import contextmanager
from ipaddress import IPv4Address, IPv4Network, IPv6Network
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
import time

from tools.qualification.socks import dns_request
from tools.windows_security import private_directory


MARKER = "# Cloudy private WARP profile"
PRIVATE = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
WARP = re.compile(r"warp|cloudflare", re.I)
WINDOWS_WARP_DNS = {"127.0.2.2", "127.0.2.3", "::ffff:7f00:202"}
ROUTE_PROBES = ("1.1.1.1", "208.67.222.222", "2606:4700:4700::1111", "3000::1")
GLOBAL_IPV6 = IPv6Network("2000::/3")
WARP_IPV6 = IPv6Network("2606:4700:cf1::/48")
WARP_INGRESS_IPV6 = tuple(map(IPv6Network, ("2606:4700:100::/48", "2606:4700:102::/48", "2606:4700:105::/48")))
VPN_IPV4 = tuple(map(IPv4Network, ("10.73.0.0/24", "10.74.0.0/24", "10.75.0.0/24")))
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


def powershell(script):
    return output("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                  "$ErrorActionPreference = 'Stop'; " + script)


def windows_dns_policy():
    return json.loads(powershell(
        "$rows = @(Get-DnsClientNrptPolicy -Effective | Sort-Object Namespace | ForEach-Object { "
        "[pscustomobject]@{Namespace=@($_.Namespace | ForEach-Object { [string]$_ }); "
        "NameServers=@($_.NameServers | ForEach-Object { [string]$_ }); "
        "DirectAccessEnabled=[bool]$_.DirectAccessEnabled; "
        "DirectAccessDnsServers=[bool]$_.DirectAccessDnsServers} }); "
        "ConvertTo-Json -InputObject $rows -Compress"
    ))


def linux_dns_settings():
    return tuple(output("resolvectl", mode) for mode in ("dns", "domain", "default-route"))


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
        servers = windows.effective_dns(windows.adapters(include_ipv6=True))
        if any(WINDOWS_WARP_DNS.intersection(addresses) for _, addresses, _ in servers):
            raise ValueError("The WARP DNS proxy is still configured on an active adapter. Wait for Traffic only to finish applying.")
        dns = servers, windows_dns_policy()
    else:
        links = json.loads(output("ip", "-j", "-d", "link", "show", "up"))
        if any(link["ifname"] != via and
               (link.get("linkinfo", {}).get("info_kind") in ("tun", "wireguard") or conflict.search(link["ifname"]))
               for link in links):
            raise ValueError("Another VPN interface is active.")
        dns = linux_dns_settings()
    return via, routes, dns


def native(executable, publisher=None):
    if publisher:
        from tools.qualification.windows_network import signature
        if not signature(Path(executable), publisher):
            raise ValueError("The installed VPN client signature or publisher did not match.")
    return executable


def recent_handshake(executable, name):
    result = command(executable, "show", name, "latest-handshakes")
    if result.returncode:
        return False
    fields = result.stdout.split()
    return len(fields) == 2 and fields[1].isdigit() and 0 <= time.time() - int(fields[1]) <= 180


@contextmanager
def connection(path, name):
    if path.suffix == ".conf":
        if sys.platform == "win32":
            binary = native("C:/Program Files/WireGuard/wireguard.exe", "WireGuard LLC")
            wg = native("C:/Program Files/WireGuard/wg.exe", "WireGuard LLC")
            # The tunnel service runs as Local System and needs only this profile.
            output("icacls.exe", path.parent, "/grant", "*S-1-5-18:(RX)")
            output("icacls.exe", path, "/grant", "*S-1-5-18:(R)")
            up, down = (binary, "/installtunnelservice", path), (binary, "/uninstalltunnelservice", name)
        else:
            up, down = ("wg-quick", "up", path), ("wg-quick", "down", path)
            wg = "wg"
        started = False
        try:
            output(*up)
            started = True
            yield lambda: recent_handshake(wg, name)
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
    device = (["--service", f"Global\\Cloudy-Warp-{name}", "0"] if windows
              else ["--dev", name, "--dev-type", "tun"])
    process = subprocess.Popen([executable, "--config", path, *device], stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if windows else 0)
    try:
        if windows:
            started = process_start_time(process.pid)
            if not started:
                raise ValueError("OpenVPN exited before its Windows ownership could be recorded.")
            with (path.parent / "openvpn-process.json").open("x", encoding="ascii") as record:
                json.dump({"pid": process.pid, "started": started}, record)
                record.flush()
                os.fsync(record.fileno())
        yield lambda: process.poll() is None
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


def verify(endpoint, resolver, via, before, *, wait_for_warp=False, check_adapter_dns=True):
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
    if not check_adapter_dns:
        return True
    if sys.platform == "win32":
        from tools.qualification.windows_network import adapters
        return any(d["index"] == v4_left and d["up"] and resolver in d["dns"] for d in adapters())
    dns = output("resolvectl", "dns", v4_left)
    return bool(re.search(rf"(?<![\d.]){re.escape(resolver)}(?![\d.])", dns))


def verify_ipv6(vpn, warp, wireguard):
    if sys.platform == "win32":
        raw = powershell(
            "$local = @(Get-NetIPAddress -AddressFamily IPv6 | ForEach-Object { $_.IPAddress + '/128' }); "
            "$rows = @(Get-NetRoute -AddressFamily IPv6 -PolicyStore ActiveStore | "
            "Where-Object { $_.DestinationPrefix -notin $local } | Select-Object DestinationPrefix,InterfaceIndex); "
            "ConvertTo-Json -InputObject $rows -Compress"
        )
        prefixes = ((row["DestinationPrefix"], row["InterfaceIndex"]) for row in json.loads(raw))
    else:
        rules = json.loads(output("ip", "-j", "-6", "rule", "show"))
        for rule in rules:
            fields = {"priority", "src", "table", "protocol"}
            if (set(rule) - fields or rule.get("src", "all") != "all"
                    or (rule.get("priority"), rule.get("table")) not in (
                        (0, "local"), (32766, "main"), (32767, "default"))):
                raise ValueError("The Linux IPv6 routing policy cannot be verified for Cloudy.")
        rows = json.loads(output("ip", "-j", "-6", "route", "show", "table", "all"))
        prefixes = ((row.get("dst", "default"), row.get("dev")) for row in rows
                    if row.get("type", "unicast") == "unicast")
    for address, interface in prefixes:
        prefix = IPv6Network("::/0" if address == "default" else address)
        # WARP keeps its own service space and a host route to its ingress.
        if interface == warp and (prefix.subnet_of(WARP_IPV6) or (
            prefix.prefixlen == 128 and any(prefix.subnet_of(ingress) for ingress in WARP_INGRESS_IPV6)
        )):
            continue
        if (interface != vpn and prefix.prefixlen >= (1 if wireguard else 4)
                and prefix.overlaps(GLOBAL_IPV6)):
            raise ValueError("An active public IPv6 route can bypass the Cloudy VPN.")


def linux_resolver_owns_queries(link, resolver):
    servers = output("resolvectl", "dns", link).partition(":")[2].split()
    domains = output("resolvectl", "domain")
    vpn_domains = None
    for line in domains.splitlines():
        label, _, value = line.partition(":")
        if label.endswith(f"({link})"):
            vpn_domains = value.split()
        elif value.strip():
            raise ValueError("Another Linux link or global DNS config has a competing DNS domain.")
    if servers != [resolver] or vpn_domains != ["~."]:
        raise ValueError("The Cloudy link no longer owns the system DNS routing domain.")


def check_windows_resolver(resolver):
    policy = windows_dns_policy()
    if len(policy) == 1:
        rule = policy[0]
        names = rule["Namespace"]
        servers = rule["NameServers"]
        if (names in (".", ["."]) and servers in (resolver, [resolver])
                and not rule.get("DirectAccessEnabled") and not rule.get("DirectAccessDnsServers")):
            return
    raise ValueError("The effective Windows DNS policy does not exclusively select Cloudy.")


def remove_dns_rule(label):
    return (f"Get-DnsClientNrptRule | Where-Object {{ $_.DisplayName -ceq '{label}' "
            "-and @($_.Namespace) -contains '.' } | "
            "ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }")


def dns_session_file():
    directory = Path(os.environ["LOCALAPPDATA"]) / "Cloudy" / "WarpClient"
    return private_directory(directory, existing=directory.exists()) / "dns-session.json"


def process_start_time(pid):
    return powershell(
        f"try {{ $p = [Diagnostics.Process]::GetProcessById({pid}) }} "
        "catch [ArgumentException] { exit 0 }; $p.StartTime.ToUniversalTime().Ticks; exit 0"
    ).strip()


def windows_tunnel_service(name):
    return bool(powershell(
        f"if (Get-Service -Name 'WireGuardTunnel${name}' -ErrorAction SilentlyContinue) {{ 'active' }}"
    ).strip())


def stop_owned_openvpn(directory, name):
    record = str(directory / "openvpn-process.json").replace("'", "''")
    signal_exit = (
        "try { "
        f"$event = [Threading.EventWaitHandle]::OpenExisting('Global\\Cloudy-Warp-{name}'); "
        "try { $null = $event.Set() } finally { $event.Dispose() } "
        "} catch [Threading.WaitHandleCannotBeOpenedException] {} "
    )
    return (
        f"if (Test-Path -LiteralPath '{record}') {{ "
        f"$identity = Get-Content -Raw -LiteralPath '{record}' | ConvertFrom-Json; "
        "$child = $null; "
        "try { $child = [Diagnostics.Process]::GetProcessById([int]$identity.pid) } "
        "catch [ArgumentException] {} "
        "if ($child) { "
        "try { "
        "$null = $child.Handle; "
        "if (!$child.HasExited -and $child.StartTime.ToUniversalTime().Ticks -eq [long]$identity.started "
        "-and $child.MainModule.FileName -ieq 'C:\\Program Files\\OpenVPN\\bin\\openvpn.exe') { " + signal_exit +
        "if (!$child.WaitForExit(8000)) { $child.Kill(); $child.WaitForExit() } "
        "} } finally { $child.Dispose() } "
        "} } else { " + signal_exit + " }"
    )


def remove_windows_session(marker, name, suffix):
    if suffix == ".conf" and windows_tunnel_service(name):
        wg = native("C:/Program Files/WireGuard/wireguard.exe", "WireGuard LLC")
        output(wg, "/uninstalltunnelservice", name)
        for _ in range(10):
            if not windows_tunnel_service(name):
                break
            time.sleep(1)
        else:
            raise ValueError("The interrupted Cloudy WireGuard service is still registered.")
    powershell(remove_dns_rule(f"Cloudy WARP {name}"))
    directory = marker.parent / name
    if directory.exists():
        if (not directory.is_dir() or directory.is_symlink()
                or getattr(directory.lstat(), "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise ValueError("The owned Cloudy profile directory is not a real directory.")
        if suffix == ".ovpn":
            powershell(stop_owned_openvpn(directory, name) + "; exit 0")
        (directory / (name + suffix)).unlink(missing_ok=True)
        (directory / "stop-dns").unlink(missing_ok=True)
        (directory / "openvpn-process.json").unlink(missing_ok=True)
        directory.rmdir()
    marker.unlink()


def recover_windows_dns():
    marker = dns_session_file()
    if not marker.exists():
        return
    if marker.is_symlink() or not marker.is_file() or marker.stat().st_size > 256:
        raise ValueError("The Cloudy DNS recovery record could not be verified.")
    record = json.loads(marker.read_text(encoding="ascii"))
    if not isinstance(record, dict):
        raise ValueError("The Cloudy DNS recovery record could not be verified.")
    pid, name, started, suffix = (record.get(key) for key in ("pid", "name", "started", "suffix"))
    if (type(pid) is not int or not 0 < pid < 2**31 or not re.fullmatch(r"cy[0-9a-f]{10}", str(name))
            or not re.fullmatch(r"[0-9]{1,20}", str(started)) or suffix not in (".conf", ".ovpn")):
        raise ValueError("The Cloudy DNS recovery record could not be verified.")
    if process_start_time(pid) == started:
        raise ValueError("A running Cloudy session still owns the Windows VPN state.")
    remove_windows_session(marker, name, suffix)


@contextmanager
def private_profile(name, suffix):
    if sys.platform != "win32":
        with TemporaryDirectory(prefix="cloudy-warp-") as folder:
            yield private_directory(Path(folder)) / (name + suffix)
        return
    marker = dns_session_file()
    pid = os.getpid()
    started = process_start_time(pid)
    if not re.fullmatch("[0-9]{1,20}", started):
        raise ValueError("The current Windows process identity could not be verified.")
    if suffix == ".conf" and windows_tunnel_service(name):
        raise ValueError("A WireGuard service already uses the requested Cloudy session name.")
    with marker.open("x", encoding="ascii") as record:
        json.dump({"pid": pid, "started": started, "name": name, "suffix": suffix}, record)
        record.flush()
        os.fsync(record.fileno())
    try:
        directory = private_directory(marker.parent / name)
        yield directory / (name + suffix)
    finally:
        remove_windows_session(marker, name, suffix)


@contextmanager
def scoped_dns(link, profile_path, resolver):
    if sys.platform != "win32":
        config = Path("/etc/resolv.conf").read_text(encoding="utf-8")
        if re.findall(r"(?m)^\s*nameserver\s+(\S+)", config) != ["127.0.0.53"]:
            raise ValueError("Linux must use the local systemd-resolved stub for Cloudy DNS.")
        output("resolvectl", "dns", link, resolver)
        output("resolvectl", "domain", link, "~.")
        yield lambda: linux_resolver_owns_queries(link, resolver)
        return
    if windows_dns_policy():
        raise ValueError("An existing Windows DNS policy conflicts with exclusive Cloudy DNS.")
    name = profile_path.stem
    label = f"Cloudy WARP {name}"
    pid = os.getpid()
    stop = profile_path.parent / "stop-dns"
    stop_arg = str(stop).replace("'", "''")
    cleanup = remove_dns_rule(label)
    # A detached process owns both creation and removal, including after the console closes.
    # The protected recovery record also covers interrupted setup or a reboot.
    recover_client = f"if ($owner.HasExited) {{ {stop_owned_openvpn(profile_path.parent, name)} }}; "
    if profile_path.suffix == ".conf":
        recover_client = (
            f"if ($owner.HasExited -and (Get-Service -Name 'WireGuardTunnel${name}' "
            "-ErrorAction SilentlyContinue)) { & 'C:/Program Files/WireGuard/wireguard.exe' "
            f"/uninstalltunnelservice '{name}' | Out-Null }}; "
        )
    script = (
        "$ErrorActionPreference = 'Stop'; "
        f"$owner = [System.Diagnostics.Process]::GetProcessById({pid}); "
        "try { "
        f"Add-DnsClientNrptRule -DisplayName '{label}' -Namespace '.' -NameServers '{resolver}'; "
        f"while (!$owner.HasExited -and !(Test-Path -LiteralPath '{stop_arg}')) "
        "{ Start-Sleep -Milliseconds 250 } "
        "} finally { " + cleanup + "; " + recover_client + " }; exit 0"
    )
    guardian = subprocess.Popen(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    try:
        for _ in range(8):
            if guardian.poll() is not None:
                break
            try:
                check_windows_resolver(resolver)
                break
            except ValueError:
                time.sleep(1)
        check_windows_resolver(resolver)
        yield lambda: check_windows_resolver(resolver)
    finally:
        stop.touch()
        try:
            if guardian.wait(timeout=20):
                powershell(cleanup)
        finally:
            guardian.stderr.close()


def tunnel_source(link):
    if sys.platform == "win32":
        from tools.qualification.windows_network import adapters
        addresses = [address for adapter in adapters() if adapter["index"] == link and adapter["up"]
                     for address in adapter["addresses"]]
    else:
        links = json.loads(output("ip", "-j", "-4", "addr", "show", "dev", link))
        addresses = [info["local"] for device in links for info in device.get("addr_info", [])]
    candidates = [address for address in addresses if any(IPv4Address(address) in net for net in VPN_IPV4)]
    if len(candidates) != 1:
        raise ValueError("The active interface lacks a unique Cloudy IPv4 address.")
    return candidates[0]


def probe_resolver(resolver, source):
    for _ in range(2):
        query = dns_request("speed.cloudflare.com")
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(5)
                sock.bind((source, 0))
                sock.connect((resolver, 53))
                sock.sendall(query)
                reply = sock.recv(4096)
        except OSError:
            continue
        if (len(reply) >= 12 and reply[:2] == query[:2] and reply[2] & 0x80
                and not reply[3] & 0x0F and reply[6:8] != b"\x00\x00"):
            return
    raise ValueError("The Cloudy resolver did not answer through the VPN.")


def wait_for_disconnect(health):
    stopped = Event()

    def read_console():
        try:
            while True:
                data = os.read(sys.stdin.fileno(), 256)
                if not data or b"\n" in data or b"\r" in data:
                    break
        except OSError:
            pass
        finally:
            stopped.set()

    print("Cloudy VPN active. Press Enter to disconnect.", flush=True)
    Thread(target=read_console, daemon=True).start()
    while not stopped.wait(3):
        health()


def run(path, activate):
    with path.open(encoding="ascii") as stream:
        text = stream.read(65537)
    endpoint, resolver = profile(text, path.suffix)
    if sys.platform == "win32" and activate:
        recover_windows_dns()
    before = baseline(endpoint)
    via, routes, _ = before
    if not activate:
        print("READY — endpoint uses WARP in Traffic only mode. No VPN was activated.")
        return
    name = "cy" + secrets.token_hex(5)
    wireguard = path.suffix == ".conf"
    windows = sys.platform == "win32"
    with private_profile(name, path.suffix) as prepared:
        descriptor = os.open(prepared, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, "w", encoding="ascii", newline="\n") as stream:
            stream.write(text)
        try:
            with connection(prepared, name) as client_alive:
                ready_checks = 0
                for _ in range(30):
                    if not wireguard and not client_alive():
                        raise ValueError("OpenVPN exited before the connection became ready.")
                    if verify(endpoint, resolver, via, routes, wait_for_warp=windows,
                              check_adapter_dns=windows):
                        ready_checks += 1
                    else:
                        ready_checks = 0
                    if ready_checks >= (3 if windows else 1) and client_alive():
                        break
                    time.sleep(1)
                else:
                    raise ValueError("VPN routing and the expected DNS resolver did not both become ready.")
                vpn = route(resolver)
                if vpn is None or (sys.platform == "linux" and vpn != name):
                    raise ValueError("The Cloudy VPN does not own the resolver route.")
                with scoped_dns(vpn, prepared, resolver) as dns_healthy:
                    # Windows can refresh the WARP route again when NRPT changes.
                    if windows:
                        for _ in range(10):
                            if route(endpoint) == via:
                                break
                            time.sleep(1)

                    def health():
                        if not client_alive():
                            raise ValueError("The native client lost the active Cloudy connection.")
                        if not verify(endpoint, resolver, via, routes) or route(resolver) != vpn:
                            raise ValueError("The active Cloudy VPN lost its routing or DNS configuration.")
                        verify_ipv6(vpn, via, wireguard)
                        dns_healthy()

                    health()
                    probe_resolver(resolver, tunnel_source(vpn))
                    wait_for_disconnect(health)
        finally:
            for _ in range(50 if windows else 5):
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
    parser.add_argument("action", choices=("check", "connect", "recover-dns"))
    parser.add_argument("profile", nargs="?", type=Path)
    args = parser.parse_args()
    try:
        if sys.platform not in ("win32", "linux"):
            raise ValueError("The client tool supports Windows and Linux.")
        if args.action == "recover-dns":
            if args.profile is not None or sys.platform != "win32":
                raise ValueError("DNS recovery is a Windows command and takes no profile.")
            recover_windows_dns()
            print("The Windows Cloudy DNS recovery check completed.")
        elif args.profile is None:
            parser.error("check and connect require a profile")
        elif sys.platform == "linux" and args.action == "connect":
            def interrupt(*_):
                raise KeyboardInterrupt

            registered = (signal.SIGHUP, signal.SIGTERM)
            previous = {sig: signal.signal(sig, interrupt) for sig in registered}
            try:
                run(args.profile, True)
            finally:
                for sig, handler in previous.items():
                    signal.signal(sig, handler)
        else:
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
