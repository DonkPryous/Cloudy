"""Receive bounded Podroid profiles and store them with Windows DPAPI."""

import argparse
import json
from pathlib import Path
import re
import secrets
import sys

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.engine.pinned import ROOT, cli
from tools.qualification.transfer import minutes, port, serve
from tools.windows_security import dpapi, private_directory, require_windows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--names", nargs="+", required=True)
    parser.add_argument("--port", type=port, default=48182)
    parser.add_argument("--minutes", type=minutes, default=15)
    parser.add_argument("--instructions-file", type=Path, required=True)
    args = parser.parse_args()
    names = [name for item in args.names for name in item.split(",")]
    if any(not re.fullmatch(r"[a-z][a-z0-9-]{0,12}", name) for name in names) or len(set(names)) != len(names):
        parser.error("Profile names must be unique, lowercase identifiers.")
    require_windows()
    out = private_directory(ROOT / ".local/clients")
    instructions = args.instructions_file.resolve()
    if not instructions.is_relative_to(ROOT / ".local"):
        parser.error("--instructions-file must be inside .local")
    private_directory(instructions.parent)

    def receive(name):
        def callback(handler):
            raw = handler.bounded_body(65_536)
            profile = json.loads(raw)
            if not isinstance(profile, dict) or profile.get("id") != name or not profile.get("material"):
                raise ValueError("Profile does not match the expected client.")
            with (out / f"{name}.profile.dpapi").open("xb") as stream:
                stream.write(dpapi(raw, protect=True))
            print(f"Received profile {name} ({len(raw)} bytes).")
            return b""
        return callback

    routes = {"/" + secrets.token_hex(16): name for name in names}
    with instructions.open("x", encoding="utf-8") as stream:
        json.dump({name: f"http://10.0.2.2:{args.port}{route}" for route, name in routes.items()}, stream)
    try:
        serve(args.port, args.minutes, {("POST", route): receive(name) for route, name in routes.items()})
    finally:
        instructions.unlink(missing_ok=True)


if __name__ == "__main__":
    cli(main)
