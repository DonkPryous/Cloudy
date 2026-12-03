"""Validate and enable Cloudy's owned additive WARP profile."""

import argparse
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.cloudflare.common import ACCOUNTS, ID, VIP, Cloudflare, manifest, store_json
from tools.engine.pinned import cli

SOURCE = "5b9f0c7e-3cbb-4a8a-b3b1-576cf1754f32"
NAME = "cloudy owner Windows"
BASE = ACCOUNTS + "/devices/policy"
METADATA = {"policy_id", "name", "description", "default", "enabled", "match", "precedence", "profile_type"}
READ_ONLY = {"gateway_unique_id", "always_include", "always_exclude"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", required=True)
    parser.parse_args()
    api = Cloudflare()
    api.verify()
    state = manifest()
    record = state["resources"]["private"]
    source_path = f"{BASE}/{SOURCE}"
    source = api.require("GET", source_path)
    if (source["name"], source["precedence"]) != ("sv-manager owner PC", 10):
        raise ValueError("Unexpected source WARP profile.")
    settings = {name: value for name, value in source.items() if name not in METADATA}
    profiles = api.require("GET", ACCOUNTS + "/devices/policies")
    matches = [profile for profile in profiles if profile.get("name") == NAME]
    if len(matches) > 1 or any(p.get("precedence") == 9 and p.get("name") != NAME for p in profiles):
        raise ValueError("Cloudy profile or precedence is ambiguous.")
    expected_include = [*source.get("include", []), {"address": VIP, "description": "cloudy private VIP only"}]
    if matches:
        profile_id = matches[0]["policy_id"]
        if record.get("device_profile_id") != profile_id:
            raise ValueError("Existing profile is not owned by this manifest.")
    else:
        if record.get("device_profile_id"):
            raise ValueError("The previously recorded profile is missing.")
        body = {name: item for name, item in settings.items() if name not in READ_ONLY}
        body.update(name=NAME, description="Cloudy-owned additive VIP; source settings preserved",
                    match=source["match"], precedence=9, profile_type="warp", enabled=False,
                    include=expected_include)
        profile_id = api.require("POST", BASE, body)["policy_id"]
    if not ID.fullmatch(profile_id) or profile_id == SOURCE:
        raise ValueError("Invalid Cloudy profile identifier.")
    record["device_profile_id"] = profile_id
    store_json("resources.json", state)
    path = f"{BASE}/{profile_id}"
    owned = api.require("GET", path)
    if (owned["name"], owned["precedence"], owned["match"]) != (NAME, 9, source["match"]):
        raise ValueError("Owned profile identity or match did not verify.")
    if any(key not in owned or owned[key] != value for key, value in settings.items() if key != "include"):
        raise ValueError("Owned profile does not preserve the source settings.")
    if owned.get("include") != expected_include or api.require("GET", source_path) != source:
        raise ValueError("WARP profile readback changed before enablement.")
    if not owned.get("enabled"):
        api.require("PATCH", path, {"enabled": True})
    if not api.require("GET", path).get("enabled"):
        raise ValueError("Cloudy profile did not enable.")
    print(json.dumps({"id": profile_id, "name": NAME, "precedence": 9, "enabled": True}))


if __name__ == "__main__":
    cli(main)
