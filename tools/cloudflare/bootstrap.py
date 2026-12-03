"""Reconcile a pinned Cloudy tunnel from the local ownership manifest."""

import argparse
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.cloudflare.common import ACCOUNTS, STATE, TUNNELS, VIP, ZONES, Cloudflare, manifest, save_token, store_json
from tools.engine.pinned import cli


def reconcile_public(api, zone, base, tunnel, record):
    hostname = "cloudy." + zone["name"]
    target = tunnel + ".cfargotunnel.com"
    records = api.require("GET", f"{ZONES}/dns_records?name={hostname}&per_page=100")
    if records:
        if (len(records) != 1 or records[0].get("id") != record.get("dns_id")
                or records[0].get("type") != "CNAME" or records[0].get("content") != target):
            raise ValueError("Public hostname has an unowned or conflicting record.")
    elif record.get("dns_id"):
        raise ValueError("Recorded public DNS record is missing; check ownership before repair.")
    config = {"ingress": [{"hostname": hostname, "service": "http://127.0.0.1:48081"},
                          {"service": "http_status:404"}]}
    api.require("PUT", base + "/configurations", {"config": config})
    if not records:
        created = api.require("POST", ZONES + "/dns_records", {
            "type": "CNAME", "name": hostname, "content": target, "proxied": True,
            "ttl": 1, "comment": "cloudy owned public WSS carrier",
        })
        record["dns_id"] = created["id"]
    record["hostname"] = hostname


def reconcile_private(api, base, tunnel, record):
    routes = api.require("GET", ACCOUNTS + "/teamnet/routes?is_deleted=false&per_page=100")
    matches = [route for route in routes if route["network"] == VIP]
    if matches:
        if (len(matches) != 1 or matches[0].get("id") != record.get("route_id")
                or matches[0].get("tunnel_id") != tunnel):
            raise ValueError("Private route is not owned by this manifest.")
    elif record.get("route_id"):
        raise ValueError("Recorded private route is missing; check ownership before repair.")
    config = {"warp-routing": {"enabled": True}, "ingress": [{"service": "http_status:404"}]}
    api.require("PUT", base + "/configurations", {"config": config})
    if not matches:
        created = api.require("POST", ACCOUNTS + "/teamnet/routes", {
            "network": VIP, "tunnel_id": tunnel, "comment": "cloudy private service VIP only",
        })
        record["route_id"] = created["id"]
    record.update(virtual_ip=VIP.split("/")[0], client_policy_status="NOT_STARTED")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=tuple(TUNNELS), required=True)
    parser.add_argument("--apply", action="store_true", required=True)
    args = parser.parse_args()
    api = Cloudflare()
    _, zone = api.verify()
    state = manifest()
    record = state["resources"][args.mode]
    name, tunnel = "cloudy-" + args.mode, TUNNELS[args.mode]
    if record["tunnel_id"] != tunnel:
        raise ValueError("Manifest tunnel does not match the pinned Cloudy tunnel.")
    base = f"{ACCOUNTS}/cfd_tunnel/{tunnel}"
    current = api.require("GET", base)
    if (current["id"], current["name"], current["config_src"]) != (tunnel, name, "cloudflare"):
        raise ValueError("Pinned Cloudy tunnel readback did not match.")
    save_token(tunnel, api.require("GET", base + "/token"))
    if args.mode == "public":
        reconcile_public(api, zone, base, tunnel, record)
    else:
        reconcile_private(api, base, tunnel, record)
    store_json("resources.json", state)
    api.require("GET", base + "/configurations")
    print(json.dumps({"mode": args.mode, "tunnel_id": tunnel, "configuration_readback": True,
                      "provider_test_status": "NOT_STARTED"}))


if __name__ == "__main__":
    cli(main)
