"""Run the existing Go build and test commands in the pinned image."""

import hashlib
import platform
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOCKED = {
    "GOPROXY": "off",
    "GOSUMDB": "off",
    "GOMODCACHE": "/src/.cache/gomod-locked",
}


def run(args, *, capture=False, **kwargs):
    return subprocess.run(
        [str(arg) for arg in args],
        cwd=ROOT,
        check=True,
        capture_output=capture,
        **kwargs,
    )


def command_text(args):
    return run(args, capture=True, text=True, encoding="utf-8").stdout.strip()


def toolchain():
    values = {}
    for line in (ROOT / "tools/engine/toolchain.env").read_text().splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            name, value = line.split("=", 1)
            values[name.strip()] = value.strip()
    for name in ("GO_IMAGE", "ALPINE_BASE", "NODE_IMAGE"):
        if not re.fullmatch(r"[^\s]+@sha256:[0-9a-f]{64}", values.get(name, "")):
            raise ValueError(f"{name} must be pinned by digest")
    for name in ("GO_VERSION", "GOVULNCHECK_VERSION", "ESBUILD_VERSION"):
        if not values.get(name):
            raise ValueError(f"Missing toolchain setting {name}")
    return values


def host_target():
    system = {"win32": "windows", "linux": "linux", "darwin": "darwin"}.get(sys.platform)
    arch = {
        "amd64": "amd64", "x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64",
    }.get(platform.machine().lower())
    if system is None or arch is None:
        raise ValueError("Unsupported build host")
    return system, arch


def mount(source, target, *, read_only=False):
    suffix = ",readonly" if read_only else ""
    return ["--mount", f"type=bind,source={source},target={target}{suffix}"]


def pinned(args, *, tc=None, env=None, network="bridge", capture=False):
    tc = toolchain() if tc is None else tc
    variables = {
        "GOTOOLCHAIN": "local", "GOFLAGS": "-mod=readonly",
        "GOPROXY": "https://proxy.golang.org", "GOSUMDB": "sum.golang.org",
        "GOMODCACHE": "/src/.cache/gomod", "GOCACHE": "/src/.cache/gobuild",
        "GOBIN": "/src/.cache/gobin", "CGO_ENABLED": "0",
        "GOVULNCHECK_VERSION": tc["GOVULNCHECK_VERSION"],
        "EXPECTED_GO_VERSION": tc["GO_VERSION"],
        "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory",
        "GIT_CONFIG_VALUE_0": "/src",
    }
    variables.update(env or {})
    command = ["docker", "run", "--rm", f"--network={network}", *mount(ROOT, "/src"), "-w", "/src"]
    for protected in (".local", "release-signing"):
        if (ROOT / protected).is_dir():
            command.extend(["--tmpfs", f"/src/{protected}:ro,size=1k"])
    for key, value in variables.items():
        command.extend(["-e", f"{key}={value}"])
    return run([*command, tc["GO_IMAGE"], *args], capture=capture)


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def cli(main):
    try:
        main()
    except subprocess.CalledProcessError as exc:
        print(f"Cloudy tool exited with status {exc.returncode}.", file=sys.stderr)
        raise SystemExit(exc.returncode if exc.returncode > 0 else 1) from None
    except (OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(1) from None
