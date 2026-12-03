"""Build and invoke the existing supply-chain scanner for this host."""

import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.engine.pinned import ROOT, cli, host_target, pinned, run


def build(*, tests=False):
    system, arch = host_target()
    name = f"supplychain-{system}-{arch}" + (".exe" if system == "windows" else "")
    output = ROOT / ".cache/tools-bin" / name
    output.parent.mkdir(parents=True, exist_ok=True)
    env = {"GOPROXY": "off", "GOSUMDB": "off"}
    if tests:
        pinned(["go", "test", "-C", "tools/supplychain", "-trimpath", "-count=1", "./..."],
               env=env, network="none")
    pinned(
        ["go", "build", "-C", "tools/supplychain", "-trimpath", "-buildvcs=false",
         "-o", f"/src/.cache/tools-bin/{name}", "."],
        env={**env, "GOOS": system, "GOARCH": arch}, network="none",
    )
    return output


def invoke(executable, *args):
    run([executable, *args, "-repo", ROOT])


def main():
    args = sys.argv[1:]
    if not args or args[0] in ("-h", "--help"):
        print("Usage: python tools/supplychain/supplychain.py COMMAND [FLAGS]")
        print("Commands: inventory, vtscan, verify, fetch, status, check-key")
        return
    if args[0] in ("vtscan", "check-key") and sys.platform != "win32":
        raise ValueError("This command requires the Cloudy credential in Windows Credential Manager.")
    invoke(build(), *args)


if __name__ == "__main__":
    cli(main)
