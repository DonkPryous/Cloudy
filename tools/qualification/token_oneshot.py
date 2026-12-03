"""Deliver one Cloudflare token over the protected loopback transfer path."""

import argparse
from pathlib import Path
import secrets
import sys

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.cloudflare.common import STATE, TUNNELS, validate_token
from tools.engine.pinned import ROOT, cli
from tools.qualification.transfer import minutes, port, serve
from tools.windows_security import dpapi, private_directory, require_windows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=tuple(TUNNELS), required=True)
    parser.add_argument("--port", type=port, default=48181)
    parser.add_argument("--minutes", type=minutes, default=10)
    parser.add_argument("--instructions-file", type=Path, required=True)
    args = parser.parse_args()
    require_windows()
    tunnel = TUNNELS[args.profile]
    artifact = STATE / f"{tunnel}.dpapi"
    instructions = args.instructions_file.resolve()
    if not instructions.is_relative_to(ROOT / ".local"):
        parser.error("--instructions-file must be inside .local")
    private_directory(instructions.parent)
    salt = "/" + secrets.token_hex(20)
    with instructions.open("x", encoding="utf-8") as stream:
        stream.write(f"http://127.0.0.1:{args.port}{salt}\n")

    def deliver(_):
        value = dpapi(artifact.read_bytes())
        validate_token(tunnel, value.decode())
        return value

    try:
        serve(args.port, args.minutes, {("GET", salt): deliver})
    finally:
        instructions.unlink(missing_ok=True)
    print("Connector token delivered once.")


if __name__ == "__main__":
    cli(main)
