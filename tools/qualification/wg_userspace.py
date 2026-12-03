"""Exercise Cloudy's private WireGuard path with the pinned userspace engine."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import selectors
import socket
import sys
import threading
import time
from uuid import uuid4

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.engine.pinned import cli, mount, toolchain
from tools.qualification.proxy_cells import TRACE, FORMAT, destination_blocked, measure, protected_result
from tools.qualification.wss import profile, protected_temp, quiet


@contextmanager
def relay(endpoint, port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
        client.bind(("127.0.0.1", 0))
        upstream.connect((endpoint, port))
        stop = threading.Event()
        counters = [0, 0]

        def forward():
            peer = None
            with selectors.DefaultSelector() as selector:
                selector.register(client, selectors.EVENT_READ)
                selector.register(upstream, selectors.EVENT_READ)
                while not stop.is_set():
                    for key, _ in selector.select(0.2):
                        try:
                            data, source = key.fileobj.recvfrom(65_535)
                            if key.fileobj is client:
                                if peer is None:
                                    peer = source
                                if source == peer:
                                    upstream.send(data)
                                    counters[0] += 1
                            elif peer:
                                client.sendto(data, peer)
                                counters[1] += 1
                        except OSError:
                            if stop.is_set():
                                return

        worker = threading.Thread(target=forward, daemon=True)
        worker.start()
        try:
            yield client.getsockname()[1], counters
        finally:
            stop.set()
            worker.join()


def configuration(material, host, port):
    public = material["public-profile"]
    return {
        "log": {"disabled": True},
        "dns": {"servers": [{"type": "udp", "tag": "wg-dns", "server": "10.73.0.1", "detour": "wg-out"}],
                "strategy": "ipv4_only"},
        "endpoints": [{"type": "wireguard", "tag": "wg-out", "system": False, "mtu": int(public["mtu"]),
                       "address": [public["address"]], "private_key": material["private-key"],
                       "peers": [{"address": host, "port": port, "public_key": public["server_public_key"],
                                  "allowed_ips": ["0.0.0.0/0"], "persistent_keepalive_interval": 5}]}],
        "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": 1080}],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"rules": [{"inbound": ["in"], "action": "route", "outbound": "wg-out"}],
                  "final": "wg-out", "default_domain_resolver": "wg-dns"},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile-file", type=Path, required=True)
    parser.add_argument("--engine-binary", type=Path, required=True)
    parser.add_argument("--proof-path", type=Path)
    parser.add_argument("--host-kind", choices=("native-termux", "podroid"), default="native-termux")
    parser.add_argument("--endpoint", default="172.30.255.254")
    parser.add_argument("--download-bytes", type=int, default=5 * 1024**2)
    parser.add_argument("--upload-bytes", type=int, default=3 * 1024**2)
    parser.add_argument("--image")
    args = parser.parse_args()
    endpoint = IPv4Address(args.endpoint)
    if not endpoint.is_private or endpoint.is_loopback:
        parser.error("Expected a private WireGuard endpoint.")
    if not all(0 < size <= 32 * 1024**2 for size in (args.download_bytes, args.upload_bytes)):
        parser.error("Transfer sizes must be positive and at most 32 MiB.")
    value = profile(args.profile_file.resolve())
    if value.get("service") != "wireguard":
        raise ValueError("A WireGuard profile is required.")
    material = value["material"]
    remote, separator, port = material["public-profile"]["endpoint"].rpartition(":")
    if not separator or IPv4Address(remote) != endpoint or not 0 < int(port) <= 65535:
        raise ValueError("WireGuard profile endpoint does not match the requested route.")
    image = args.image or toolchain()["GO_IMAGE"]
    if not re.fullmatch(r"[^\s]+@sha256:[0-9a-f]{64}", image):
        parser.error("--image must use an immutable digest.")
    host = str(IPv4Address(quiet(["docker", "run", "--rm", image, "getent", "ahostsv4",
                                  "host.docker.internal"]).stdout.split()[0].decode()))
    name = "cloudy-wg-userspace-" + uuid4().hex
    with protected_temp() as directory, relay(str(endpoint), int(port)) as (relay_port, counters):
        cfg = directory / "config.json"
        cfg.write_text(json.dumps(configuration(material, host, relay_port)), encoding="utf-8")
        quiet(["docker", "run", "-d", "--name", name, *mount(directory, "/w", read_only=True),
               *mount(args.engine_binary.resolve(strict=True), "/usr/local/bin/cloudy-net", read_only=True),
               image, "sh", "-c", "exec cloudy-net run -c /w/config.json >/dev/null 2>&1"])
        try:
            time.sleep(3)
            if quiet(["docker", "inspect", "--format", "{{.State.Running}}", name]).stdout.strip() != b"true":
                raise ValueError("The owned WireGuard client stopped.")
            cfg.unlink()

            def probe(url, payload=None, timeout=90):
                cmd = ["docker", "exec", "-i", name, "curl", "--disable", "-s", "-o", "/dev/null", "-w", FORMAT,
                       "--max-time", timeout, "--noproxy", "", "--socks5-hostname", "127.0.0.1:1080"]
                if payload is not None:
                    cmd.extend(["-X", "POST", "--data-binary", "@-"])
                return measure(quiet([*cmd, url], data=payload, check=False, timeout=timeout + 5))

            down = probe(f"https://speed.cloudflare.com/__down?bytes={args.download_bytes}")
            up = probe("https://speed.cloudflare.com/__up", os.urandom(args.upload_bytes))
            dns = probe(TRACE)
            negatives = {label: probe(target, timeout=15) for label, target in {
                "management": "http://10.73.0.1:18888/", "engine": "http://10.73.0.1:18890/",
                "rfc1918": "http://192.168.0.1/", "virtual_ip": f"http://{endpoint}:18888/",
            }.items()}
        finally:
            quiet(["docker", "rm", "-f", name], check=False)
    passed = (down["http"] == up["http"] == dns["http"] == 200
              and down["down"] == args.download_bytes and up["up"] == args.upload_bytes
              and all(destination_blocked(cell) for cell in negatives.values()))
    protected_result({"status": "PASSED" if passed else "BLOCKED",
                      "recorded_utc": datetime.now(timezone.utc).isoformat(), "host": args.host_kind,
                      "relay_packets_to_server": counters[0], "relay_packets_to_client": counters[1],
                      "cells": {"download": down, "upload": up, "dns": dns, "negatives": negatives}}, args.proof_path)
    if not passed:
        raise SystemExit(1)


if __name__ == "__main__":
    cli(main)
