"""Pinned Cloudflare API and protected local ownership records."""

import base64
import json
import re
import tempfile
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from tools.engine.pinned import ROOT
from tools.windows_security import credential, dpapi, private_directory

ACCOUNT = "d279042021ed17656b496b0e6fa49ce5"
ZONE = "c07698f22d02daa9bf8083bba1946c37"
TUNNELS = {
    "public": "cf4797e4-b008-456c-8997-dc3e4cb2bf73",
    "private": "ec79223f-3377-4a5b-b45b-d5964e2f46dd",
}
STATE = ROOT / ".local/cloudflare"
ACCOUNTS, ZONES = f"/accounts/{ACCOUNT}", f"/zones/{ZONE}"
VIP = "172.30.255.254/32"
ID = re.compile(r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")


class RejectRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Cloudflare:
    def __init__(self):
        self._auth = "Bearer " + credential("Cloudflare/PhoneDeployment", "api-token")
        self._opener = build_opener(RejectRedirect())

    def request(self, method, path, body=None):
        if method not in ("GET", "POST", "PUT", "PATCH"):
            raise ValueError("Cloudy API method rejected")
        if (not re.fullmatch(rf"(?:/user/tokens/verify|(?:{ACCOUNTS}|{ZONES})(?:/[a-zA-Z0-9_./-]+)?)(?:\?[a-zA-Z0-9_=&./-]+)?", path)
                or ".." in path.split("?", 1)[0].split("/")):
            raise ValueError("Cloudy API target rejected")
        data = None if body is None else json.dumps(body).encode()
        request = Request(
            "https://api.cloudflare.com/client/v4" + path, data=data, method=method,
            headers={"Authorization": self._auth, "Content-Type": "application/json"},
        )
        try:
            response = self._opener.open(request, timeout=30)
        except HTTPError as exc:
            response = exc
        except (URLError, OSError):
            raise ValueError("Cloudy API request failed; inspect state before retrying.") from None
        with response:
            status = response.code
            raw = response.read(4_194_305)
        if len(raw) > 4_194_304:
            raise ValueError("Cloudy API response exceeded the size limit.")
        try:
            parsed = json.loads(raw)
        except (ValueError, TypeError):
            parsed = {}
        if not isinstance(parsed, dict):
            parsed = {}
        codes = [error["code"] for error in parsed.get("errors") or []
                 if isinstance(error, dict) and isinstance(error.get("code"), int)]
        ok = 200 <= status < 300 and parsed.get("success") is True
        return ok, status, codes, parsed.get("result")

    def require(self, method, path, body=None):
        ok, status, codes, result = self.request(method, path, body)
        if not ok:
            raise ValueError(f"Cloudy API {method} failed (HTTP {status}, codes {codes}); inspect before retrying.")
        return result

    def verify(self):
        if self.require("GET", "/user/tokens/verify")["status"] != "active":
            raise ValueError("Cloudy API credential is inactive")
        account = self.require("GET", ACCOUNTS)
        zone = self.require("GET", ZONES)
        if (account["id"], zone["id"], zone["account"]["id"]) != (ACCOUNT, ZONE, ACCOUNT):
            raise ValueError("Pinned Cloudflare account or zone did not match")
        if zone["status"] != "active" or zone["plan"]["name"] != "Free Website":
            raise ValueError("Expected an active Free Website zone")
        return account, zone


def manifest():
    result = json.loads((STATE / "resources.json").read_text(encoding="utf-8-sig"))
    if (result["account_id"], result["zone_id"]) != (ACCOUNT, ZONE):
        raise ValueError("Cloudflare ownership manifest targets another account or zone")
    return result


def store(name, data):
    private_directory(STATE)
    with tempfile.NamedTemporaryFile(dir=STATE, delete=False) as file:
        file.write(data)
        temporary = file.name
    from pathlib import Path

    try:
        Path(temporary).replace(STATE / name)
    finally:
        Path(temporary).unlink(missing_ok=True)


def store_json(name, data):
    store(name, (json.dumps(data, indent=2) + "\n").encode())


def validate_token(tunnel, token):
    try:
        decoded = json.loads(base64.b64decode(token, validate=True))
        if (decoded["a"], decoded["t"]) == (ACCOUNT, tunnel):
            return
    except (TypeError, ValueError, KeyError, UnicodeError):
        pass
    raise ValueError("Connector credential does not match the pinned account and tunnel.")


def save_token(tunnel, token):
    validate_token(tunnel, token)
    store(tunnel + ".dpapi", dpapi(token.encode(), protect=True))


def now():
    return datetime.now(timezone.utc).isoformat()
