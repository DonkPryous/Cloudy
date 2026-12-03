"""Verify a Cloudy Termux controller through owned USB forwards."""

import argparse
from contextlib import contextmanager, ExitStack
from datetime import datetime, timezone
from http.cookiejar import CookieJar
import json
from pathlib import Path
import sys
import time
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener
from uuid import uuid4

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.cloudflare.common import STATE
from tools.engine.pinned import cli
from tools.qualification.adb import Adb
from tools.qualification.proxy_cells import TRACE, curl_probe, protected_result
from tools.qualification.transfer import port
from tools.windows_security import dpapi


class Panel:
    def __init__(self, forwarded):
        self.url = f"http://127.0.0.1:{forwarded}"
        self.session = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
        self.csrf = None

    def request(self, method, path, payload=None):
        headers = {"Host": "127.0.0.1:18888", "Origin": "http://127.0.0.1:18888"}
        if self.csrf:
            headers.update({"X-CSRF-Token": self.csrf, "Idempotency-Key": uuid4().hex})
        if payload is not None:
            headers["Content-Type"] = "application/json"
        request = Request(self.url + path, method=method, headers=headers,
                          data=None if payload is None else json.dumps(payload).encode())
        try:
            response = self.session.open(request, timeout=60)
        except HTTPError as exc:
            response = exc
        with response:
            raw = response.read(1_048_577)
            if len(raw) > 1_048_576:
                raise ValueError("Unexpected panel response size.")
            return response.code, json.loads(raw) if raw else {}


@contextmanager
def forward(adb, local, target):
    owned = f"tcp:{local}"
    adb.require("forward", "--no-rebind", owned, f"tcp:{target}")
    try:
        yield
    finally:
        adb.require("forward", "--remove", owned)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--adb")
    parser.add_argument("--panel-port", type=port, default=28888)
    parser.add_argument("--socks-port", type=port, default=21180)
    parser.add_argument("--proof-path", type=Path)
    args = parser.parse_args()
    adb = Adb(args.serial, args.adb)
    adb.ready()
    admin = json.loads(dpapi((STATE / "private-admin.bundle.dpapi").read_bytes()))
    socks = json.loads(dpapi((STATE / "private-client.bundle.dpapi").read_bytes()))["profiles"]["socks"]
    result = {"observed_at": datetime.now(timezone.utc).isoformat()}
    with ExitStack() as stack:
        stack.enter_context(forward(adb, args.panel_port, 18888))
        stack.enter_context(forward(adb, args.socks_port, 11080))
        panel = Panel(args.panel_port)
        code, login = panel.request("POST", "/api/v1/session", {"password": admin["password"]})
        if code != 200 or not login.get("csrf_token"):
            raise ValueError(f"Owner login failed with HTTP {code}.")
        panel.csrf = login["csrf_token"]
        try:
            code, _ = panel.request("POST", "/api/v1/services/socks/start", {})
            result["socks_start_http"] = code
            if code != 200:
                raise ValueError("Cloudy did not start the SOCKS service.")
            for _ in range(30):
                _, status = panel.request("GET", "/api/v1/status")
                if status.get("controller", {}).get("observed") == "running":
                    break
                time.sleep(1)
            else:
                raise ValueError("The engine did not reach running state.")

            def test(url, password=None):
                return curl_probe("socks5h", "127.0.0.1", args.socks_port, socks["username"],
                                  password or socks["password"], url, timeout=30)

            result["socks_internet_trace"] = test(TRACE)["http"] == 200
            download = test("https://speed.cloudflare.com/__down?bytes=5000000")
            result["download_bytes"] = download["down"]
            result["download_matched"] = download["http"] == 200 and download["down"] == 5_000_000
            result["negative_wrong_password_rejected"] = test(TRACE, socks["password"] + "x")["http"] == 0
            for label, url in {
                "management": "http://127.0.0.1:18888/",
                "mapped_loopback": "http://[::ffff:127.0.0.1]:18888/",
            }.items():
                result[f"negative_{label}_rejected"] = test(url)["http"] == 0
            result["egress_check_http"], _ = panel.request("POST", "/api/v1/egress-check", {})
            _, data = panel.request("GET", "/api/v1/status")
            result["local_egress_probe_verified"] = data.get("transport", {}).get("local_egress_probe_verified") is True
            _, data = panel.request("GET", "/api/v1/metrics")
            result["socks_counter_samples"] = sum(row.get("service_id") == "socks" for row in data.get("samples", []))
        finally:
            result["stop_all_http"], _ = panel.request("POST", "/api/v1/services/stop-all", {})
    passed = (all(value for value in result.values() if isinstance(value, bool))
              and result["socks_counter_samples"] > 0 and result["stop_all_http"] == 200)
    result["status"] = "PASSED" if passed else "BLOCKED"
    protected_result(result, args.proof_path)
    if not passed:
        raise SystemExit(1)


if __name__ == "__main__":
    cli(main)
