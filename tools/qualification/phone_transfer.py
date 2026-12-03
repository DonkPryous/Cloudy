"""Import protected Cloudy data into a dedicated Termux test installation."""

import argparse
import json
from pathlib import Path
import re
import sys

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.cloudflare.common import STATE
from tools.engine.pinned import cli
from tools.qualification.adb import Adb
from tools.windows_security import dpapi


def load(source, name):
    data = dpapi((source / name).read_bytes())
    if not data.startswith(b"{") or len(data) > 1_048_576:
        raise ValueError("Protected import is not a bounded JSON object.")
    return data


def verify_transport(config, profile):
    mode = "public-wss" if profile == "public" else "private"
    if config.get("version", 1) == 1:
        transport = config.get("cloudflare") or {}
        match = transport.get("mode") == mode
    elif config.get("version") == 2:
        transport = (config.get("transports") or {}).get(mode.replace("-", "_")) or {}
        match = True
    else:
        raise ValueError("Unknown Cloudy configuration version.")
    if not match or transport.get("enabled") is not True:
        raise ValueError("Protected data belongs to the wrong transport.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("public", "private"), required=True)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--remote-dir", required=True)
    parser.add_argument("--adb")
    parser.add_argument("--source-dir", type=Path, default=STATE)
    parser.add_argument("--what-if", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"files/home/\.local/share/cloudy-act-\d{8}-[0-9a-f]{8}/state", args.remote_dir):
        parser.error("--remote-dir must be a dedicated Cloudy test state directory")
    state = f"/data/user/0/com.termux/{args.remote_dir}"
    importer = state.removesuffix("/state") + "/importer"
    names = {"secrets.json": "secrets", "config.json": "config", "state.json": "state"}
    files = {name: f"{args.profile}-phone-{suffix}.dpapi" for name, suffix in names.items()}
    payloads = {name: load(args.source_dir, file) for name, file in files.items()}
    config = json.loads(payloads["config.json"])
    verify_transport(config, args.profile)
    body = {key.lower(): value for key, value in json.loads(payloads["state.json"]).items()}
    if body.get("desired_running") is not False or body.get("desired", False) is not False:
        raise ValueError("Imported desired state must be stopped.")
    if body.get("config") != config:
        raise ValueError("Canonical state does not match the protected configuration.")
    if args.what_if:
        for name, item in payloads.items():
            print(f"Would import {name} ({len(item)} bytes).")
        return
    adb = Adb(args.serial, args.adb)
    adb.ready()
    prefix = ("shell", "-T", "run-as", "com.termux")

    def probe(test, path):
        result = adb.command(*prefix, "test", test, path)
        if result.returncode not in (0, 1) or result.stderr:
            raise ValueError("Cannot check private Termux paths.")
        return result.returncode == 0

    if not probe("-x", importer) or any(probe("-e", f"{state}/{name}") for name in names):
        raise ValueError("The importer is missing or the target is already populated.")
    completed = []
    try:
        for name, value in payloads.items():
            reply = adb.require(*prefix, importer, "--dir", state, "--name", name, data=value)
            result = json.loads(reply)
            if result.get("imported") is not True or result.get("name") != name or result.get("bytes") != len(value):
                raise ValueError("The importer returned an unexpected receipt.")
            completed.append(name)
            print(f"Imported {name} ({len(value)} bytes).")
    except (Exception, KeyboardInterrupt):
        for name in completed:
            adb.require(*prefix, "rm", "-f", f"{state}/{name}")
        raise


if __name__ == "__main__":
    cli(main)
