"""Run Cloudy's pinned checks and cross-builds."""

import argparse
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.engine.pinned import LOCKED, cli, pinned, toolchain
from tools.supplychain import supplychain
from tools.web import build as web


def go_checks(*, tc, env, tests=True):
    pinned(
        ["sh", "-ec", 'test "$(go env GOVERSION)" = "$EXPECTED_GO_VERSION"; go version; go mod verify'],
        tc=tc, env=env,
    )
    if tests:
        pinned(["go", "vet", "-trimpath", "./..."], tc=tc, env=env)
        pinned(["go", "test", "-trimpath", "-p", "1", "-count=1", "./..."], tc=tc, env=env)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--supply-chain", action="store_true")
    parser.add_argument("--vuln", action="store_true")
    parser.add_argument("--image", help="Override with an immutable image digest.")
    args = parser.parse_args()
    tc = toolchain()
    if args.image:
        import re

        if not re.fullmatch(r"[^\s]+@sha256:[0-9a-f]{64}", args.image):
            parser.error("--image must include a SHA-256 digest")
        tc["GO_IMAGE"] = args.image
    env = {}
    if args.supply_chain:
        executable = supplychain.build(tests=True)
        supplychain.invoke(executable, "fetch", "-profiles", "controller,govulncheck")
        supplychain.invoke(executable, "verify", "-skip-sources")
        env = LOCKED
    go_checks(tc=tc, env=env)
    for system, arch in (("linux", "arm64"), ("android", "arm64"), ("windows", "amd64")):
        suffix = ".exe" if system == "windows" else ""
        pinned(
            ["go", "build", "-trimpath", "-o", f"dist/cloudy-{system}-{arch}{suffix}", "./cmd/cloudy"],
            tc=tc, env={**env, "GOOS": system, "GOARCH": arch},
        )
    if args.vuln:
        vuln_env = {**env, "GOPROXY": "file:///src/.cache/gomod-locked/cache/download"} if env else {}
        pinned(
            ["sh", "-ec", 'go install golang.org/x/vuln/cmd/govulncheck@"$GOVULNCHECK_VERSION"; "$GOBIN"/govulncheck ./...'],
            tc=tc, env=vuln_env,
        )
    web.build(check=True)


if __name__ == "__main__":
    cli(main)
