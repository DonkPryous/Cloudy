"""Run the release's authenticated public WebSocket path through locked GOST."""

from contextlib import contextmanager
import json
from pathlib import Path
import re
import subprocess
import time
from tempfile import TemporaryDirectory
from uuid import uuid4

from tools.engine.pinned import ROOT, host_target, mount, toolchain
from tools.windows_security import dpapi, private_directory


def profile(path):
    raw = path.read_bytes()
    if path.suffix.lower() == ".dpapi":
        raw = dpapi(raw)
    else:
        if path.is_symlink():
            raise ValueError("Client profile must be a regular private file.")
        private_directory(path.parent, existing=True)
    try:
        value = json.loads(raw)
        if not isinstance(value, dict) or not isinstance(value["material"], dict):
            raise ValueError
        if isinstance(value["material"]["public-profile"], str):
            value["material"]["public-profile"] = json.loads(value["material"]["public-profile"])
    except (ValueError, KeyError, TypeError):
        raise ValueError("Cloudy client profile is invalid.") from None
    return value


def client_binary():
    system, arch = host_target()
    extension = ".exe" if system == "windows" else ""
    return ROOT / "dist" / f"cloudy-client-{system}-{arch}{extension}"


def quiet(args, *, check=True, data=None, timeout=30):
    result = subprocess.run(
        [str(arg) for arg in args], cwd=ROOT, input=data, capture_output=True,
        check=False, timeout=timeout,
    )
    if check and result.returncode:
        raise ValueError(f"The {Path(args[0]).name} operation failed with status {result.returncode}.")
    return result


@contextmanager
def protected_temp():
    root = ROOT / ".local"
    root.mkdir(mode=0o700, exist_ok=True)
    with TemporaryDirectory(dir=root, prefix="client-") as name:
        yield private_directory(Path(name))


def carrier_config(directory, name, value, client, *, wrong_password=False):
    material = value["material"]
    endpoint = material["public-profile"]
    if value.get("service") != "https":
        raise ValueError("The WebSocket path requires an HTTPS profile.")
    host = endpoint.get("endpoint")
    if not host or not re.fullmatch(r"(?i)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z]{2,63}", host):
        raise ValueError("Export a profile for the public WebSocket hostname.")
    ca = directory / "ca.pem"
    ca.write_text(material["ca"], encoding="utf-8")
    path = directory / f"{name}.json"
    credentials = directory / f"{name}-credentials.json"
    try:
        credentials.write_text(json.dumps({
            "username": material["username"],
            "password": "wrong-" + uuid4().hex if wrong_password else material["password"],
        }), encoding="utf-8")
        quiet([
            client, "--mode", "gost-wss", "--output", path, "--hostname", host, "--server-name",
            endpoint["server_name"], "--ca-file", ca, "--credential-file", credentials,
        ])
    finally:
        credentials.unlink(missing_ok=True)
    config = json.loads(path.read_text(encoding="utf-8"))
    return path, config, str(ca)


def retarget(value, old_ca, *, bad):
    ports = {"19001": "19002", "28080": "28081", "21080": "21081"}
    if isinstance(value, dict):
        return {k: retarget(v, old_ca, bad=bad) for k, v in value.items()}
    if isinstance(value, list):
        return [retarget(v, old_ca, bad=bad) for v in value]
    if isinstance(value, str):
        if value.casefold() == old_ca.casefold():
            return "/w/ca.pem"
        if bad and value.startswith("127.0.0.1:"):
            port = value.rsplit(":", 1)[-1]
            if port in ports:
                return "127.0.0.1:" + ports[port]
    return value


PLAIN_COMMAND = re.compile(r'gost -L http://127\.0\.0\.1:1083 -F "(wss://([^:@/"\s]+):([A-Za-z0-9%._~-]+)@([^"\s]+))"')


def plain_script(directory, value):
    """Write the exported one-line plain-mode GOST command, unchanged except for the
    local port, plus a copy with a wrong password, as /w/run.sh (no secret in argv)."""
    if value.get("service") != "http":
        raise ValueError("The plain WebSocket path requires an HTTP profile.")
    command = value["material"].get("gost-command", "")
    match = PLAIN_COMMAND.fullmatch(command)
    if not match:
        raise ValueError("Export a public-wss profile of the plain HTTP proxy.")
    remote, user, _, rest = match.groups()
    good = command.replace("127.0.0.1:1083", "127.0.0.1:28080", 1)
    bad = f'gost -L http://127.0.0.1:28081 -F "wss://{user}:wrong-{uuid4().hex}@{rest}"'
    script = directory / "run.sh"
    script.write_text(f"{good} >/dev/null 2>&1 &\nexec {bad} >/dev/null 2>&1\n", encoding="utf-8", newline="\n")
    return remote


@contextmanager
def container(directory, binary, image=None, plain=False):
    image = image or toolchain()["GO_IMAGE"]
    if not re.fullmatch(r"[^\s]+@sha256:[0-9a-f]{64}", image):
        raise ValueError("GOST test image must be pinned by digest.")
    name = "cloudy-public-wss-" + uuid4().hex
    start = "exec sh /w/run.sh" if plain else "gost -C /w/good.json >/dev/null 2>&1 & exec gost -C /w/bad.json >/dev/null 2>&1"
    quiet([
        "docker", "run", "-d", "--name", name, *mount(directory, "/w", read_only=True),
        *mount(binary, "/usr/local/bin/gost", read_only=True), image, "sh", "-c", start,
    ], timeout=45)
    try:
        time.sleep(6)
        if quiet(["docker", "inspect", "--format", "{{.State.Running}}", name]).stdout.strip() != b"true":
            raise ValueError("The owned GOST test container stopped before the traffic check.")
        yield name
    finally:
        quiet(["docker", "rm", "-f", name], check=False)


def request(container_name, address, *, bad=False, payload=None, timeout=30):
    proxy = "http://127.0.0.1:28081" if bad else "http://127.0.0.1:28080"
    args = ["docker", "exec", "-i", container_name, "curl", "--silent", "--output", "/dev/null",
            "--write-out", "%{http_code} %{http_connect} %{ssl_verify_result} %{size_download} %{size_upload} %{time_total}",
            "--max-time", timeout, "--noproxy", "", "--proxy", proxy, "--proxytunnel"]
    if payload is not None:
        args.extend(["--request", "POST", "--data-binary", "@-"])
    result = quiet([*args, address], check=False, data=payload, timeout=timeout + 5)
    try:
        code, connect, tls, down, up, duration = result.stdout.decode("ascii").split()
        return {"http": int(code), "connect": int(connect), "tls_verify": int(tls),
                "down": int(down), "up": int(up), "seconds": float(duration), "exit": result.returncode}
    except (ValueError, UnicodeError):
        raise ValueError("Could not read a scoped HTTP test result.") from None
