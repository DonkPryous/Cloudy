"""Build signed Cloudy artifacts with the pinned local toolchain."""

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tarfile
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.check import go_checks
from tools.engine.pinned import LOCKED, ROOT, cli, command_text, host_target, mount, pinned, run, sha256, toolchain
from tools.supplychain import supplychain
from tools.web import build as web

PROFILES = "controller,engine,gost,toolchain,image-golang,image-alpine"
OCI = "cloudy-linux-arm64.oci.tar"
MANUAL_LICENSES = {"GPL-3.0.txt", "cloudy-net-upstream.txt", "gost.txt"}
PACKAGING = ROOT / "packaging"
BUILD_TARGETS = {
    "cloudy": ("./cmd/cloudy", "android-arm64 linux-arm64"),
    "cloudy-release": ("./tools/release", "android-arm64 linux-amd64 linux-arm64 windows-amd64"),
    "cloudy-guestxfer": ("./tools/release/guestxfer", "android-arm64"),
    "cloudy-client": ("./client", "windows-amd64 linux-amd64"),
    "cloudy-provision": ("./tools/client", "android-arm64 windows-amd64 linux-amd64 linux-arm64"),
}


def cpath(path):
    return "/src/" + path.relative_to(ROOT).as_posix()


def copy_files(source, destination, names):
    for name in names:
        shutil.copy2(source / name, destination / name)


def write_text(path, contents):
    path.write_text(contents, encoding="utf-8", newline="\n")


def distribution(args):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,40}", args.version):
        raise ValueError("Expected a version of 1 to 41 safe characters")
    if not args.engine_deps_patch or not args.gost_deps_patch:
        raise ValueError("The release lock requires --engine-deps-patch and --gost-deps-patch")
    if command_text(["git", "status", "--porcelain", "--untracked-files=all"]):
        raise ValueError("Release builds require a clean Git tree")
    tc = toolchain()
    head = command_text(["git", "rev-parse", "HEAD"])
    epoch = command_text(["git", "log", "-1", "--format=%ct"])
    rel = args.version + "-" + head[:7]
    key_root = ROOT / args.key_dir
    private, public = key_root / "private.key", key_root / "public.key"
    for path, size in ((private, 64), (public, 32)):
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_size != size
                or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise ValueError(f"Expected a regular {size}-byte {path.name}")
    pub_hash = sha256(public)
    for installer in (PACKAGING / "termux/install-termux.sh", PACKAGING / "podroid/install-podroid.sh"):
        if f"PINNED_KEY_SHA256={pub_hash}" not in installer.read_text().splitlines():
            raise ValueError(f"{installer.name} pins a different signing key")
    if f"ARG BASE_IMAGE={tc['ALPINE_BASE']}" not in (ROOT / "Containerfile").read_text().splitlines():
        raise ValueError("Containerfile base does not match toolchain.env")
    final = ROOT / "dist" / f"release-{args.version}"
    if final.exists() and not args.refresh_licenses:
        raise ValueError(f"{final.name} already exists")
    stage = ROOT / "dist" / f".build-{args.version}"
    if stage.is_symlink() or (stage.exists() and stage.resolve().parent != final.parent.resolve()):
        raise ValueError("Build staging must be inside dist")
    stage.mkdir(parents=True)
    return tc, head, epoch, rel, private, public, pub_hash, final, stage


def build_binaries(tc, stage, reproducible):
    system, arch = host_target()
    commands = []
    signer_target = f"{system}-{arch}"
    signer_extension = ".exe" if system == "windows" else ""
    for name, (package, targets) in BUILD_TARGETS.items():
        requested = targets.split()
        if name == "cloudy-release" and signer_target not in requested:
            requested.append(signer_target)
        for target in requested:
            goos, goarch = target.split("-")
            if name == "cloudy-release" and target not in targets.split():
                output = cpath(ROOT / ".cache/tools-bin" / f"host-release-{target}{signer_extension}")
            else:
                ext = ".exe" if goos == "windows" else ""
                output = f"{cpath(stage)}/{name}-{target}{ext}"
            commands.append(f"GOOS={goos} GOARCH={goarch} go build -trimpath -o {output} {package}")
    for name in ("sbom", "licenses", "verifybundle"):
        commands.append(f"go build -trimpath -buildvcs=false -o .cache/tools-bin/cloudy-{name} ./tools/release/{name}")
    pinned(["sh", "-ec", "\n".join(commands)], tc=tc, env=LOCKED, network="none")
    signer = stage / f"cloudy-release-{signer_target}{'.exe' if system == 'windows' else ''}"
    if not signer.exists():
        signer = ROOT / ".cache/tools-bin" / f"host-release-{signer_target}{signer_extension}"
    if reproducible:
        expected = sha256(stage / "cloudy-android-arm64")
        for n in (1, 2):
            path = stage / f"repro-{n}"
            pinned(
                ["go", "build", "-trimpath", "-o", cpath(path), "./cmd/cloudy"],
                tc=tc, env={**LOCKED, "GOOS": "android", "GOARCH": "arm64", "GOCACHE": f"/tmp/gc{n}"},
                network="none",
            )
            if sha256(path) != expected:
                raise ValueError("Controller build is not reproducible")
            path.unlink()
    return signer


def build_engines(tc, stage, executable, no_smoke):
    for script, flag in (("build.sh", "CLOUDY_ENGINE_DEPS_PATCH"),
                         ("build-gost.sh", "CLOUDY_GOST_DEPS_PATCH")):
        pinned(["sh", f"tools/engine/{script}"], tc=tc, env={**LOCKED, flag: "1"}, network="none")
    names = [f"cloudy-{binary}-{target}" for binary in ("net", "gost") for target in ("android-arm64", "linux-arm64")]
    for name in (*names, "engine-checksums.txt", "gost-checksums.txt"):
        (ROOT / "dist" / name).replace(stage / name)
    for name in names:
        with (stage / name).open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                raise ValueError(f"{name} is not an ELF executable")
    supplychain.invoke(executable, "forbid", "-pattern", "WinDivert", *(stage / name for name in names))
    if no_smoke:
        return "not-run"
    run([
        "docker", "run", "--rm", "--platform", "linux/arm64", *mount(stage, "/d", read_only=True),
        tc["ALPINE_BASE"], "sh", "-ec", "/d/cloudy-net-linux-arm64 version; /d/cloudy-gost-linux-arm64 -V",
    ])
    return "passed"


def sbom_and_licenses(tc, stage, executable, head, args):
    sbom = stage / "sbom.json"
    binaries = sorted(stage.glob("cloudy-*"))
    flags = []
    for binary in binaries:
        license_id = "GPL-3.0-or-later"
        if binary.name.startswith("cloudy-net-"):
            license_id += " WITH SagerNet-naming-condition"
        elif binary.name.startswith("cloudy-gost-"):
            license_id = "MIT"
        flags.extend(["-main-license", f"{binary.name}={license_id}"])
    pinned(
        ["/src/.cache/tools-bin/cloudy-sbom", "-out", cpath(sbom), "-modcache", LOCKED["GOMODCACHE"],
         *flags, *(f"{binary.name}={cpath(binary)}" for binary in binaries)], tc=tc,
    )
    for binary in json.loads(sbom.read_text())["binaries"]:
        settings = binary["build_settings"] or {}
        if binary["go_version"] != tc["GO_VERSION"] or settings.get("vcs.modified") == "true":
            raise ValueError(f"Unexpected build provenance for {binary['name']}")
        if binary["main_module"]["path"] == "github.com/DonkPryous/Cloudy":
            if settings.get("vcs.revision") != head or settings.get("vcs.modified") != "false":
                raise ValueError(f"{binary['name']} does not embed clean revision {head}")
    supplychain.invoke(executable, "verify", "-profiles", PROFILES, "-sbom", sbom)
    cid = command_text(["docker", "create", "--platform", "linux/arm64", tc["ALPINE_BASE"], "/nonexistent"])
    try:
        run(["docker", "cp", f"{cid}:/lib/apk/db/installed", stage / "apk-installed.txt"])
    finally:
        run(["docker", "rm", "-f", cid], capture=True)
    tree = ROOT / "licenses"
    generated = stage / "licenses"
    generated.mkdir()
    notice = stage / "THIRD_PARTY.md"
    pinned(
        ["/src/.cache/tools-bin/cloudy-licenses", "-sbom", cpath(sbom), "-modcache", LOCKED["GOMODCACHE"],
         "-out-dir", cpath(generated), "-third-party", cpath(notice), "-apk-db", cpath(stage / "apk-installed.txt"),
         *(["-allow-unknown"] if args.allow_unknown_licenses else [])], tc=tc,
    )
    gen_names = {path.name for path in generated.iterdir() if path.is_file()}
    tree_names = {path.name for path in tree.iterdir() if path.is_file()} - MANUAL_LICENSES
    if args.refresh_licenses:
        for name in tree_names - gen_names:
            (tree / name).unlink()
        copy_files(generated, tree, gen_names)
        shutil.copy2(notice, ROOT / notice.name)
        return
    if (gen_names != tree_names or any(sha256(tree / n) != sha256(generated / n) for n in gen_names)
            or sha256(ROOT / notice.name) != sha256(notice)):
        raise ValueError("License inventory drifted. Run with --refresh-licenses and review the result.")
    copy_files(tree, generated, MANUAL_LICENSES)


def assemble_oci(tc, stage, epoch):
    ctx = stage / "oci-context"
    dist = ctx / "dist"
    dist.mkdir(parents=True)
    copy_files(ROOT, ctx, ("Containerfile", ".dockerignore"))
    shutil.copytree(ROOT / "licenses", ctx / "licenses")
    copy_files(stage, dist, (f"cloudy{part}-linux-arm64" for part in ("", "-net", "-gost", "-provision")))
    run([
        "docker", "buildx", "build", "--platform", "linux/arm64", "--provenance=false", "--sbom=false",
        "--build-arg", f"BASE_IMAGE={tc['ALPINE_BASE']}", "--build-arg", f"SOURCE_DATE_EPOCH={epoch}",
        "-f", ctx / "Containerfile", "-o", f"type=oci,dest={stage / OCI},rewrite-timestamp=true", ctx,
    ], env={**os.environ, "SOURCE_DATE_EPOCH": epoch})
    shutil.rmtree(ctx)


def bundle(signer, src, archive, *, key, public, release, system, tc, required):
    run([signer, "pack", "--dir", src, "--archive", archive, "--key-file", key,
         "--version", release, "--os", system, "--arch", "arm64"])
    pinned(
        ["/src/.cache/tools-bin/cloudy-verifybundle", "-archive", cpath(archive), "-pubkey", cpath(public),
         "-version", release, "-os", system, "-arch", "arm64",
         *(arg for name in required for arg in ("-require", name))],
        tc=tc, network="none",
    )


def bake(template, dest, **values):
    text = template.read_text(encoding="utf-8")
    for name, value in values.items():
        text, count = re.subn(rf"(?m)^{name}=@{name}@$", lambda _: f"{name}={value}", text)
        if count != 1:
            raise ValueError(f"Expected one {name} placeholder in {template.name}")
    if re.search(r"(?m)^[A-Z_]+=@[A-Z_]+@$", text):
        raise ValueError(f"Unfilled placeholder in {template.name}")
    write_text(dest, text)


def sums(directory, *, recursive=False):
    files = directory.rglob("*") if recursive else directory.iterdir()
    paths = sorted(path for path in files if path.is_file() and path != directory / "SHA256SUMS")
    write_text(directory / "SHA256SUMS", "".join(
        f"{sha256(path)}  {path.relative_to(directory).as_posix()}\n" for path in paths
    ))


def image_ids(archive):
    with tarfile.open(archive) as oci:
        manifest_id = json.load(oci.extractfile("index.json"))["manifests"][0]["digest"]
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", manifest_id):
            raise ValueError("Invalid OCI manifest digest")
        manifest = oci.extractfile("blobs/sha256/" + manifest_id[7:]).read()
        if hashlib.sha256(manifest).hexdigest() != manifest_id[7:]:
            raise ValueError("OCI manifest digest mismatch")
        config_id = json.loads(manifest)["config"]["digest"]
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", config_id):
            raise ValueError("Invalid OCI config digest")
        config = oci.extractfile("blobs/sha256/" + config_id[7:]).read()
        if hashlib.sha256(config).hexdigest() != config_id[7:]:
            raise ValueError("OCI config digest mismatch")
    return manifest_id, config_id


def package(tc, stage, signer, args, rel, private, public, pub_hash):
    termux = stage / "bundle"
    termux.mkdir()
    shutil.copy2(public, stage / "public.key")
    signed_pub = stage / "public.key"
    shared = ("sbom.json", "THIRD_PARTY.md", "engine-checksums.txt", "gost-checksums.txt")
    for name in ("cloudy", "cloudy-net", "cloudy-gost", "cloudy-provision", "cloudy-release", "cloudy-guestxfer"):
        shutil.copy2(stage / f"{name}-android-arm64", termux / name)
    shutil.copy2(PACKAGING / "termux/cloudy", termux / "cloudy-wrapper")
    copy_files(stage, termux, shared)
    copy_files(ROOT, termux, ("LICENSE",))
    copy_files(PACKAGING / "podroid", termux, ("cloudy-podroid", "run.sh"))
    if not args.skip_oci:
        copy_files(stage, termux, (OCI,))
    name = f"cloudy-{rel}-android-arm64.tar.gz"
    bundle(
        signer, termux, stage / name, key=private, public=signed_pub, release=rel, system="android",
        tc=tc, required=tuple(path.name for path in termux.iterdir()),
    )
    out = stage / f"release-{args.version}"
    for directory in ("tools", "binaries", "podroid", "licenses"):
        (out / directory).mkdir(parents=True)
    copy_files(stage, out, (*shared, name, "public.key", f"cloudy-source-{args.version}.tar.gz"))
    shutil.copy2(stage / "cloudy-release-android-arm64", out / "cloudy-release")
    copy_files(PACKAGING / "termux", out, ("install-termux.sh",))
    bake(
        PACKAGING / "termux/install.sh", out / "install.sh", RELEASE_TAG=f"v{args.version}",
        RELEASE=rel, BUNDLE=name, SHA_BUNDLE=sha256(out / name), SHA_TOOL=sha256(out / "cloudy-release"),
        SHA_INSTALLER=sha256(out / "install-termux.sh"), SHA_KEY=pub_hash,
    )
    for tool in ("release", "client", "provision"):
        for target in ("linux-amd64", "windows-amd64.exe"):
            copy_files(stage, out / "tools", (f"cloudy-{tool}-{target}",))
    for tool in ("cloudy", "cloudy-net", "cloudy-gost", "cloudy-provision", "cloudy-release", "cloudy-guestxfer"):
        for target in ("android-arm64", "linux-arm64"):
            binary = f"{tool}-{target}"
            if (stage / binary).is_file() and binary not in ("cloudy-release-linux-arm64", "cloudy-provision-linux-arm64"):
                copy_files(stage, out / "binaries", (binary,))
    copy_files(stage / "licenses", out / "licenses", (p.name for p in (stage / "licenses").iterdir()))
    guest = out / "podroid"
    copy_files(PACKAGING / "podroid", guest, ("cloudy-podroid", "run.sh"))
    if not args.skip_oci:
        copy_files(stage, guest, (OCI,))
        manifest, config = image_ids(guest / OCI)
        write_text(guest / "IMAGE", f"archive={OCI}\nconfig={config}\nmanifest={manifest}\n")
        sums(guest)
        name = f"cloudy-podroid-{rel}-linux-arm64.tar.gz"
        bundle(
            signer, guest, out / name, key=private, public=signed_pub, release=rel, system="linux",
            tc=tc, required=("cloudy-podroid", "run.sh", "IMAGE", "SHA256SUMS", OCI),
        )
        copy_files(stage, out, ("cloudy-release-linux-arm64",))
        bake(
            PACKAGING / "podroid/install-podroid.sh", out / "install-podroid.sh",
            RELEASE_TAG=f"v{args.version}", RELEASE=rel, BUNDLE=name, SHA_BUNDLE=sha256(out / name),
            SHA_TOOL=sha256(out / "cloudy-release-linux-arm64"), IMAGE_CONFIG=config,
        )
    copy_files(stage, guest, ("cloudy-guestxfer-android-arm64",))
    shutil.move(guest / "cloudy-guestxfer-android-arm64", guest / "cloudy-guestxfer")
    if not args.skip_oci:
        sums(guest)
    return out


def build(args):
    tc, head, epoch, rel, private, public, pub_hash, final, stage = distribution(args)
    try:
        executable = supplychain.build(tests=not args.skip_tests)
        supplychain.invoke(executable, "fetch", "-profiles", "controller,engine,gost,govulncheck")
        supplychain.invoke(executable, "verify", "-profiles", PROFILES)
        go_checks(tc=tc, env=LOCKED, tests=not args.skip_tests)
        web.build(check=True)
        signer = build_binaries(tc, stage, args.verify_reproducible)
        smoke = build_engines(tc, stage, executable, args.no_emulated_smoke)
        sbom_and_licenses(tc, stage, executable, head, args)
        if args.refresh_licenses:
            print("License inventory refreshed. Review and commit it before the release build.")
            return
        pinned(["sh", "tools/release/make-source-bundle.sh", args.version,
                cpath(stage / f"cloudy-source-{args.version}.tar.gz")], tc=tc)
        if not args.skip_oci:
            assemble_oci(tc, stage, epoch)
        out = package(tc, stage, signer, args, rel, private, public, pub_hash)
        write_text(out / "build-info.txt", "\n".join((
            f"release={rel}", f"version={args.version}", f"commit={head}", f"source_date_epoch={epoch}",
            f"go_image={tc['GO_IMAGE']}", f"go={tc['GO_VERSION']}", f"alpine_base={tc['ALPINE_BASE']}",
            f"public_key_sha256={pub_hash}", "engine_deps_patch=1", "gost_deps_patch=1",
            f"linux_arm64_emulated_smoke={smoke}", f"oci_built={int(not args.skip_oci)}",
            "note=Device qualification is a separate gate.\n",
        )))
        sums(out, recursive=True)
        if (command_text(["git", "status", "--porcelain", "--untracked-files=all"])
                or command_text(["git", "rev-parse", "HEAD"]) != head):
            raise ValueError("Git state changed during the build")
        out.rename(final)
        print(f"Built {final} (signing-key SHA-256 {pub_hash})")
    finally:
        shutil.rmtree(stage)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--key-dir", default="release-signing")
    for flag in ("refresh-licenses", "engine-deps-patch", "gost-deps-patch", "skip-tests",
                 "skip-oci", "verify-reproducible", "allow-unknown-licenses", "no-emulated-smoke"):
        parser.add_argument(f"--{flag}", action="store_true")
    build(parser.parse_args())


if __name__ == "__main__":
    cli(main)
