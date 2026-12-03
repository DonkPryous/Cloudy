"""Check the pinned private Cloudy SOCKS path over the owner's WARP route."""

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import json
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.cloudflare.common import STATE
from tools.engine.pinned import cli, sha256
from tools.qualification.proxy_cells import TRACE, curl_probe, protected_result
from tools.qualification.socks import dns_answer, dns_request, refused
from tools.qualification.wss import client_binary, protected_temp, quiet
from tools.windows_security import dpapi


def owned_helper(stack, executable, config, port):
    process = stack.enter_context(subprocess.Popen(
        [executable, "run", "-c", config], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ))

    def stop():
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

    stack.callback(stop)
    for _ in range(40):
        if process.poll() is not None:
            raise ValueError("The owned SOCKS helper exited before readiness.")
        try:
            with socket.create_connection(("127.0.0.1", port), 0.25):
                return
        except OSError:
            time.sleep(0.125)
    raise ValueError("The owned SOCKS helper did not become ready.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, default=STATE / "private-client.bundle.dpapi")
    parser.add_argument("--helper", type=Path, required=True)
    parser.add_argument("--helper-sha256", required=True)
    parser.add_argument("--client-tool", type=Path, default=client_binary())
    parser.add_argument("--client-tool-sha256", required=True)
    parser.add_argument("--proof-path", type=Path, default=STATE / "private-client-proof.json")
    args = parser.parse_args()
    for path, expected in ((args.helper, args.helper_sha256), (args.client_tool, args.client_tool_sha256)):
        if sha256(path) != expected.lower():
            raise ValueError("Pinned private client binary digest did not match.")
    bundle = json.loads(dpapi(args.bundle.read_bytes()))
    if (bundle["transport"], bundle["endpoint"]) != ("cloudflare-private", "172.30.255.254"):
        raise ValueError("Private client bundle does not match the pinned Cloudy route.")
    socks = bundle["profiles"]["socks"]
    good, bad = 21080, 21081
    for kind, port in ((socket.SOCK_STREAM, good), (socket.SOCK_STREAM, bad), (socket.SOCK_DGRAM, good)):
        with socket.socket(socket.AF_INET, kind) as test:
            test.bind(("127.0.0.1", port))
    with protected_temp() as directory, ExitStack() as stack:
        for port, password in ((good, socks["password"]), (bad, secrets.token_hex(24))):
            creds = directory / f"{port}-credentials.json"
            config = directory / f"{port}.json"
            creds.write_text(json.dumps({"username": socks["username"], "password": password}), encoding="utf-8")
            try:
                quiet([args.client_tool.resolve(), "--transport", "cloudflare-private", "--mode", "socks-uot",
                       "--phone", bundle["endpoint"], "--remote-port", socks["port"], "--port", port,
                       "--credential-file", creds, "--output", config])
            finally:
                creds.unlink(missing_ok=True)
            owned_helper(stack, args.helper.resolve(), config, port)
            config.unlink(missing_ok=True)
        positive = curl_probe("socks5h", "127.0.0.1", good, "", "", TRACE)["http"] == 200
        wrong = curl_probe("socks5h", "127.0.0.1", bad, "", "", TRACE)["http"] != 200
        try:
            response = dns_answer(good, dns_request("cloudflare.com"))
            dns = len(response) >= 12 and response[3] & 15 == 0 and int.from_bytes(response[6:8], "big") > 0
        except (OSError, ValueError):
            dns = False
        targets = {
            "management": ("127.0.0.1", 18888), "engine": ("127.0.0.1", 18890),
            "rfc1918": ("10.0.0.1", 80), "private_vip": ("172.30.255.254", 11080),
            "mapped_management": ("::ffff:127.0.0.1", 18888),
            "mapped_engine": ("::ffff:127.0.0.1", 18890),
            "dns_localhost_management": ("localhost", 18888), "dns_localhost_engine": ("localhost", 18890),
            "dns_loopback_management": ("127.0.0.1.nip.io", 18888),
            "dns_loopback_engine": ("127.0.0.1.nip.io", 18890),
            "dns_private": ("10.0.0.1.nip.io", 80),
        }
        outcomes = {}
        for label, target in targets.items():
            try:
                outcomes[label] = refused(good, *target)
            except (ValueError, OSError, EOFError):
                outcomes[label] = "error"
    passed = positive and wrong and dns and all(value == "closed" or value.startswith("reply:")
                                               for value in outcomes.values())
    protected_result({
        "status": "PASSED" if passed else "BLOCKED", "recorded_utc": datetime.now(timezone.utc).isoformat(),
        "socks_tcp_https_trace": positive, "udp_dns_a_over_uot": dns, "wrong_password_refused": positive and wrong,
        "negative_outcomes": outcomes, "helper_sha256": args.helper_sha256.lower(),
        "client_tool_sha256": args.client_tool_sha256.lower(),
    }, args.proof_path)
    if not passed:
        raise SystemExit(1)


if __name__ == "__main__":
    cli(main)
