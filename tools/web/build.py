"""Rebuild the embedded panel using the locked toolchain."""

import argparse
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.engine.pinned import LOCKED, ROOT, cli, mount, pinned, run, sha256, toolchain
from tools.supplychain import supplychain


def build(*, check=False):
    tc = toolchain()
    tools_dir = ROOT / ".cache/web-tools"
    supplychain.invoke(supplychain.build(), "fetch", "-profiles", "esbuild,web-tools,image-node")
    image = tc["NODE_IMAGE"]
    present = subprocess.run(
        ["docker", "image", "inspect", image], stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, check=False,
    )
    if present.returncode:
        run(["docker", "pull", image])
    pinned(
        ["go", "install", "-trimpath", f"github.com/evanw/esbuild/cmd/esbuild@{tc['ESBUILD_VERSION']}"],
        tc=tc, network="none",
        env={**LOCKED, "GOPROXY": "file:///src/.cache/gomod-locked/cache/download",
             "GOBIN": "/src/.cache/web-tools/bin"},
    )
    with TemporaryDirectory(prefix="web-out-", dir=ROOT / ".cache") as temporary:
        out = Path(temporary)
        run([
            "docker", "run", "--rm", "--network=none", "--read-only", "--tmpfs", "/tmp:exec",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            *mount(ROOT / "web", "/web", read_only=True),
            *mount(tools_dir, "/tools", read_only=True),
            *mount(ROOT / "tools/web/build.sh", "/build.sh", read_only=True),
            *mount(out, "/out"), image, "sh", "/build.sh",
        ])
        for name in ("app.js", "style.css"):
            current = ROOT / "web" / name
            if check:
                if not current.is_file() or sha256(out / name) != sha256(current):
                    raise ValueError(f"web/{name} differs; rebuild with python tools/web/build.py")
            else:
                shutil.copyfile(out / name, current)
    print("Web assets match a fresh build." if check else "Web assets rebuilt.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    build(check=parser.parse_args().check)


if __name__ == "__main__":
    cli(main)
