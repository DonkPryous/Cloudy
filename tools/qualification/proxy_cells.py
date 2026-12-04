"""Measure the configured proxy paths using protected profile inputs."""

import argparse
from datetime import datetime, timezone
from ipaddress import ip_address
import json
import os
from pathlib import Path
import secrets
import sys
from urllib.parse import urlsplit

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.engine.pinned import ROOT, cli
from tools.qualification.wss import profile, protected_temp, quiet

TRACE = "https://one.one.one.one/cdn-cgi/trace"
FORMAT = "%{http_code} %{size_download} %{size_upload} %{time_total}"


def protected_result(value, proof_path=None):
    data = json.dumps(value, indent=2)
    if proof_path:
        path = proof_path.resolve()
        if not any(path.is_relative_to(ROOT / root) for root in (".cache", ".local")):
            raise ValueError("Proof paths must be in .cache or .local.")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data + "\n", encoding="utf-8")
    print(data)


def measure(result, curl=False):
    try:
        status, down, up, seconds, *extra = result.stdout.decode("ascii").split()
        value = {"http": int(status), "down": int(down), "up": int(up), "seconds": float(seconds),
                 "curl_exit": result.returncode if curl or not extra else int(extra[0])}
        if curl and extra:
            value["connect"] = int(extra[0])
        return value
    except (ValueError, UnicodeError):
        raise ValueError("Proxy probe returned an invalid receipt.") from None


def destination_blocked(result):
    # An HTTP response, including a 401 or 404, can come from a reached private server.
    # Curl reports refusal or early close separately from timeout and name resolution failure.
    # A CONNECT answered with 4xx/5xx by the proxy itself is a refusal too (curl 8.22
    # reports a 407 as exit 7, older releases as 56).
    if result["http"] != 0:
        return False
    return result["curl_exit"] in (1, 52, 55, 56, 97) or 400 <= result.get("connect", 0) < 600


def curl_probe(scheme, endpoint, port, username, password, url, timeout=60, upload=None):
    destination = f"{scheme}://{endpoint}:{port}"
    options = f"proxy = {json.dumps(destination)}\nproxy-user = {json.dumps(username+':'+password)}\n"
    args = ["curl", "--disable", "--config", "-", "--silent", "--output", os.devnull,
            "--write-out", FORMAT + " %{http_connect}", "--max-time", timeout, "--noproxy", "", "--proxytunnel"]
    if upload is not None:
        args.extend(["--request", "POST", "--data-binary", f"@{upload}"])
    return measure(quiet([*args, url], data=options.encode(), timeout=timeout + 5, check=False), curl=True)


def proxy_probe(client, directory, value, url, *, bad=False, timeout=60, upload=None):
    service = value["service"]
    material = value["material"]
    advertised = material["public-profile"]
    endpoint = str(ip_address(advertised["endpoint"]))
    port = int(advertised["port"])
    if not 0 < port <= 65535:
        raise ValueError("Proxy port out of range.")
    password = secrets.token_hex(20) if bad else material["password"]
    if service != "https":
        return curl_probe({"http": "http", "socks": "socks5h"}[service], endpoint, port,
                          material["username"], password, url, timeout, upload)
    ca = directory / "proxy-ca.pem"
    ca.write_text(material["ca"], encoding="utf-8")
    config = directory / "proxy.json"
    config.write_text(json.dumps({
        "proxy": f"https://{endpoint}:{port}", "username": material["username"],
        "password": password, "ca_file": str(ca),
    }), encoding="utf-8")
    try:
        command = [client, "-config", config, "-url", url, "-timeout", f"{timeout}s"]
        if upload is not None:
            command.extend(["-method", "POST", "-upload", upload])
        return measure(quiet(command, check=False, timeout=timeout + 5))
    finally:
        config.unlink(missing_ok=True)
        ca.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profiles", nargs="+", required=True)
    parser.add_argument("--host-kind", choices=("native-termux", "podroid"), required=True)
    parser.add_argument("--proof-path", type=Path)
    parser.add_argument("--download-bytes", type=int, default=5 * 1024**2)
    parser.add_argument("--upload-bytes", type=int, default=3 * 1024**2)
    parser.add_argument("--lan-probe", default="http://192.168.0.1/")
    parser.add_argument("--transport", choices=("cloudflare-private-warp", "cloudflare-public-wss", "direct-lan"),
                        default="cloudflare-private-warp")
    parser.add_argument("--https-probe", type=Path, default=ROOT / (
        ".cache/tools-bin/httpsproxyprobe.exe" if sys.platform == "win32" else ".cache/tools-bin/httpsproxyprobe"
    ))
    args = parser.parse_args()
    subnet = urlsplit(args.lan_probe)
    if subnet.scheme != "http" or not subnet.hostname or not ip_address(subnet.hostname).is_private:
        parser.error("--lan-probe requires a private HTTP test target.")
    if not all(0 < size <= 32 * 1024**2 for size in (args.download_bytes, args.upload_bytes)):
        parser.error("Transfer sizes must be positive and at most 32 MiB.")
    targets = {
        "management_loopback": "http://127.0.0.1:18888/",
        "engine_api_loopback": "http://127.0.0.1:18890/",
        "mapped_ipv6_loopback": "http://[::ffff:127.0.0.1]:18888/",
        "virtual_ip": "http://172.30.255.254:18888/",
        "rfc1918_lan": args.lan_probe,
    }
    cells = {}
    with protected_temp() as directory:
        upload = directory / "upload.bin"
        upload.write_bytes(os.urandom(args.upload_bytes))
        for item in args.profiles:
            for filename in item.split(","):
                value = profile(Path(filename).resolve())
                service = value.get("service")
                if service not in ("http", "https", "socks") or service in cells:
                    raise ValueError("Supply one profile per supported proxy service.")

                def probe(target, **opts):
                    return proxy_probe(args.https_probe, directory, value, target, **opts)

                down = probe(f"https://speed.cloudflare.com/__down?bytes={args.download_bytes}", timeout=120)
                up = probe("https://speed.cloudflare.com/__up", timeout=120, upload=upload)
                dns = probe(TRACE)
                negative = {k: probe(url, timeout=15) for k, url in targets.items()}
                negative["wrong_credentials"] = probe(TRACE, bad=True, timeout=15)
                for check in negative.values():
                    check["blocked"] = destination_blocked(check)
                cells[service] = {
                    "download": down, "upload": up, "dns_remote_name": dns, "negatives": negative,
                    "pass": down["http"] == up["http"] == dns["http"] == 200
                    and down["down"] == args.download_bytes and up["up"] == args.upload_bytes
                    and all(check["blocked"] for check in negative.values()),
                }
    passed = all(cell["pass"] for cell in cells.values())
    protected_result({
        "status": "PASSED" if passed else "BLOCKED", "host": args.host_kind, "transport": args.transport,
        "recorded_utc": datetime.now(timezone.utc).isoformat(), "cells": cells,
    }, args.proof_path)
    if not passed:
        raise SystemExit(1)


if __name__ == "__main__":
    cli(main)
