"""Run the isolated Cloudy VPN lab in the local Docker engine."""

import argparse
from datetime import datetime, timezone
import re
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.engine.pinned import ROOT, cli, mount, run

LAB = ROOT / "tools/vpnlab"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("selftest", "phone"), default="selftest")
    parser.add_argument("--secrets-dir", type=Path)
    parser.add_argument("--profiles", default="wg ovpn-udp ovpn-tcp")
    parser.add_argument("--upstream", default="172.30.255.254")
    parser.add_argument("--transport", choices=("cloudflare-private",), default="cloudflare-private")
    parser.add_argument("--skip-negative", action="store_true")
    parser.add_argument("--server-variant", choices=("production", "legacy-no-hijack"), default="production")
    parser.add_argument("--no-build", action="store_true")
    parser.add_argument("--wireguard-go-version")
    parser.add_argument("--image", default="cloudy-vpnlab:dev")
    args = parser.parse_args()
    if not re.fullmatch(r"(wg|ovpn-udp|ovpn-tcp)( (wg|ovpn-udp|ovpn-tcp))*", args.profiles):
        parser.error("Profiles must be a space-separated subset of wg, ovpn-udp and ovpn-tcp.")
    from ipaddress import IPv4Address
    IPv4Address(args.upstream)
    if args.mode == "phone":
        if not args.secrets_dir or not args.secrets_dir.is_dir():
            parser.error("Phone mode requires an existing private --secrets-dir.")
    elif args.secrets_dir:
        parser.error("Self-test uses throwaway material.")
    # Optional userspace fallback requires an exact, already-approved artifact version.
    if args.wireguard_go_version and not re.fullmatch(r"v0\.0\.0-\d{14}-[a-f0-9]{12}", args.wireguard_go_version):
        parser.error("Expected a pinned wireguard-go pseudo-version.")
    out = ROOT / ".cache/vpnlab/out"
    out.mkdir(parents=True, exist_ok=True)
    if not args.no_build:
        build = ["docker", "build", "-t", args.image, "-f", LAB / "Containerfile"]
        if args.wireguard_go_version:
            build.extend(["--build-arg", f"WIREGUARD_GO_VERSION={args.wireguard_go_version}"])
        run([*build, LAB])
    mounts = [*mount(ROOT, "/src", read_only=True), *mount(out, "/scratch")]
    if args.mode == "phone":
        mounts.extend(mount(args.secrets_dir.resolve(), "/secrets", read_only=True))
    for name in (".local", "release-signing"):
        if (ROOT / name).is_dir():
            mounts.extend(["--tmpfs", f"/src/{name}:ro,size=1k"])
    flags = ["--skip-negative"] if args.skip_negative else []
    if args.mode == "selftest":
        flags.extend(["--server-variant", args.server_variant])
    name = "cloudy-vpnlab-" + datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S%f")
    run([
        "docker", "run", "--rm", "--name", name, "--cap-add", "NET_ADMIN", "--cap-add", "SYS_ADMIN",
        "--security-opt", "no-new-privileges", "--device", "/dev/net/tun", "--tmpfs", "/run/vpnlab:rw,mode=0700,size=256m",
        *mounts, args.image, "bash", "/src/tools/vpnlab/run.sh", args.mode, "--profiles", args.profiles,
        "--upstream", args.upstream, "--transport", args.transport, *flags,
    ])
    print(f"Lab results: {out}")


if __name__ == "__main__":
    cli(main)
