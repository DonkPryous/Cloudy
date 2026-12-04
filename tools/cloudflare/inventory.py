"""Read Cloudy's existing Cloudflare inventory and store a sanitized report."""

import argparse
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.cloudflare.common import ACCOUNT, ACCOUNTS, ZONE, ZONES, Cloudflare, now, store_json
from tools.engine.pinned import cli


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    client = Cloudflare()
    account, zone = client.verify()
    reads = {}
    queries = {
        "tunnels": (ACCOUNTS + "/cfd_tunnel?is_deleted=false&per_page=100", ("id", "name", "status", "config_src")),
        "routes": (ACCOUNTS + "/teamnet/routes?is_deleted=false&per_page=100", ("id", "network", "tunnel_id")),
        "dns": (ZONES + "/dns_records?per_page=100", ("id", "name", "type", "proxied")),
        "organization": (ACCOUNTS + "/access/organizations", ()),
        "applications": (ACCOUNTS + "/access/apps?per_page=100", ("id", "name", "type")),
        "enrollment": (ACCOUNTS + "/devices/registrations?per_page=100", ()),
        "device_policy": (ACCOUNTS + "/devices/policy", ()),
        "gateway_rules": (ACCOUNTS + "/gateway/rules", ("id", "name", "action", "enabled")),
        "subscriptions": (ACCOUNTS + "/subscriptions", ()),
    }
    for name, (path, fields) in queries.items():
        ok, status, codes, result = client.request("GET", path)
        entry = {"http": status, "ok": ok, "codes": codes}
        if ok and fields:
            entry["items"] = [{key: row.get(key) for key in fields} for row in result]
        elif ok and name == "organization":
            entry.update({key: result.get(key) for key in ("name", "auth_domain")})
        elif ok and name == "enrollment":
            entry["count"] = len(result)
        elif ok and name == "subscriptions":
            entry["items"] = [
                {"id": row.get("id"), "state": row.get("state"),
                 "rate_plan_id": (row.get("rate_plan") or {}).get("id"),
                 "rate_plan_public_name": (row.get("rate_plan") or {}).get("public_name")}
                for row in result
            ]
        elif ok:
            entry["observed"] = True
        reads[name] = entry
    summary = {"observed_at": now(), "account_id": ACCOUNT, "account_name": account["name"],
               "zone_id": ZONE, "zone_name": zone["name"], "zone_status": zone["status"],
               "zone_plan": zone["plan"]["name"], "reads": reads}
    store_json("inspection.json", summary)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    cli(main)
