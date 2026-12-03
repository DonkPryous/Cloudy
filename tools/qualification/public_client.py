"""Check the existing public Cloudy path using the protected owner profile."""

import argparse
from datetime import datetime, timezone
from http.client import HTTPSConnection
from ipaddress import ip_address
import json
from pathlib import Path
import socket
import subprocess
import sys
import time
from ssl import create_default_context

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.cloudflare.common import STATE, store_json
from tools.engine.pinned import ROOT, cli, host_target
from tools.qualification.wss import carrier_config, client_binary, protected_temp
from tools.windows_security import dpapi


def main():
    system, arch = host_target()
    ext = ".exe" if system == "windows" else ""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, default=STATE / "public-client.bundle.dpapi")
    parser.add_argument("--gost", type=Path, default=ROOT / f".cache/gost-{system}-{arch}/gost{ext}")
    parser.add_argument("--client-tool", type=Path, default=client_binary())
    args = parser.parse_args()
    raw = json.loads(dpapi(args.bundle.read_bytes()))
    if (raw.get("hostname"), raw.get("transport")) != ("cloudy.aventus2.pl", "gost-wss-mandatory-inner-https"):
        raise ValueError("Client bundle does not target the pinned public Cloudy tunnel.")
    value = {"service": "https", "material": {
        "public-profile": {"endpoint": raw["hostname"], "server_name": raw["server_name"]},
        "username": raw["username"], "password": raw["password"], "ca": raw["ca_pem"],
    }}
    for port in (19001, 28080, 21080):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", port))
    with protected_temp() as directory:
        path, _, _ = carrier_config(directory, "client", value, args.client_tool.resolve())
        with subprocess.Popen([args.gost.resolve(), "-C", path], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as process:
            try:
                for _ in range(4):
                    if process.poll() is not None:
                        raise ValueError("Owned public WebSocket client stopped.")
                    try:
                        connection = HTTPSConnection("127.0.0.1", 28080, timeout=20, context=create_default_context())
                        try:
                            connection.set_tunnel("1.1.1.1", 443)
                            connection.request("GET", "/cdn-cgi/trace")
                            response = connection.getresponse()
                            body = response.read(16385).decode("ascii")
                            if response.status != 200 or len(body) > 16384:
                                raise ValueError
                        finally:
                            connection.close()
                        observed = next(line[3:] for line in body.splitlines() if line.startswith("ip="))
                        ip_address(observed)
                        break
                    except (OSError, ValueError, StopIteration):
                        time.sleep(2)
                else:
                    raise ValueError("Public WebSocket end-to-end request did not succeed.")
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
    proof = {"status": "PASSED", "https_connect": True, "outer_and_inner_tls_verification": True,
             "egress_observed": True, "observed_at": datetime.now(timezone.utc).isoformat()}
    store_json("public-client-proof.json", proof)
    print(json.dumps(proof))


if __name__ == "__main__":
    cli(main)
