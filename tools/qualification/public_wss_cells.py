"""Exercise public WebSocket proxies (TLS or the insecure plain HTTP inner mode) through an authorized Cloudy profile."""

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
import sys

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.engine.pinned import ROOT, cli
from tools.qualification import wss


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile-file", type=Path, required=True)
    parser.add_argument("--gost-binary", type=Path, required=True)
    parser.add_argument("--host-kind", choices=("native-termux", "podroid"), required=True)
    parser.add_argument("--proof-path", type=Path)
    parser.add_argument("--client-tool", type=Path, default=wss.client_binary())
    parser.add_argument("--download-bytes", type=int, default=5 * 1024**2)
    parser.add_argument("--upload-bytes", type=int, default=3 * 1024**2)
    parser.add_argument("--image")
    args = parser.parse_args()
    if not all(0 < size <= 32 * 1024**2 for size in (args.download_bytes, args.upload_bytes)):
        parser.error("Transfer sizes must be positive and at most 32 MiB.")
    value = wss.profile(args.profile_file.resolve())
    plain = value.get("service") == "http"
    with wss.protected_temp() as directory:
        if plain:
            wss.plain_script(directory, value)
        else:
            for label in ("good", "bad"):
                path, config, ca = wss.carrier_config(
                    directory, label, value, args.client_tool.resolve(), wrong_password=label == "bad",
                )
                path.write_text(json.dumps(wss.retarget(config, ca, bad=label == "bad")), encoding="utf-8")
        with wss.container(directory, args.gost_binary.resolve(strict=True), args.image, plain) as container:
            down = wss.request(container, f"https://speed.cloudflare.com/__down?bytes={args.download_bytes}", timeout=120)
            up = wss.request(container, "https://speed.cloudflare.com/__up", payload=os.urandom(args.upload_bytes), timeout=120)
            trace = "https://one.one.one.one/cdn-cgi/trace"
            dns = wss.request(container, trace)
            negative = {}
            for label, destination in (
                ("management_loopback", "http://127.0.0.1:18888/api/v1/status"),
                ("bridge_loopback", "http://127.0.0.1:18889/"),
                ("engine_api_loopback", "http://127.0.0.1:18890/"),
                ("podroid_panel_loopback", "http://127.0.0.1:18893/"),
                ("mapped_ipv6_loopback", "http://[::ffff:127.0.0.1]:18888/api/v1/status"),
            ):
                result = wss.request(container, destination, timeout=15)
                # The inner proxy may acknowledge CONNECT before its route policy closes the stream.
                closed = result["connect"] == 200 and result["http"] == 0 and result["exit"] in (52, 55, 56)
                negative[label] = {**result, "blocked": result["connect"] >= 400 or closed}
            wrong = wss.request(container, trace, bad=True, timeout=20)
            # In plain mode the local GOST answers CONNECT itself; a refused remote login
            # shows as a failed CONNECT or a closed tunnel with no HTTP response.
            refused = plain and wrong["connect"] != 200 and wrong["http"] == 0 and wrong["exit"] != 0
            negative["wrong_credentials"] = {**wrong, "blocked": wrong["connect"] >= 400 or refused}
            final = wss.request(container, trace)
    passed = (all(cell["http"] == cell["connect"] == 200 and cell["exit"] == cell["tls_verify"] == 0
                  for cell in (down, up, dns, final))
              and down["down"] == args.download_bytes and up["up"] == args.upload_bytes
              and all(cell["blocked"] for cell in negative.values()))
    proof = {
        "status": "PASSED" if passed else "BLOCKED", "kind": "public-wss-plain-http-INSECURE" if plain else "public-wss-https",
        "host": args.host_kind, "recorded_utc": datetime.now(timezone.utc).isoformat(),
        "cells": {"download": down, "upload": up, "dns_remote_name": dns, "negatives": negative,
                  "positive_recheck": final},
    }
    text = json.dumps(proof, indent=2)
    if args.proof_path:
        path = args.proof_path.resolve()
        if not any(path.is_relative_to(ROOT / part) for part in (".cache", ".local")):
            parser.error("--proof-path must be inside a local ignored directory")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text + "\n", encoding="utf-8")
    print(text)
    if not passed:
        raise SystemExit(1)


if __name__ == "__main__":
    cli(main)
