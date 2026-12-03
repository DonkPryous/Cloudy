"""Regression cases for release guards and shared Python transport handling."""

from contextlib import ExitStack
from http.client import HTTPConnection
from ipaddress import IPv4Network
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from tools.cloudflare.common import TUNNELS, validate_token
from tools.engine.pinned import ROOT, mount, toolchain
from tools.qualification.adb import Adb
from tools.qualification import transfer, wss
from tools.qualification.phone_transfer import verify_transport
from tools.qualification.proxy_cells import destination_blocked
from tools.qualification.windows_network import effective_dns
from tools.release.build_release import bake, sums
from tools import warp_client


class ToolingTests(unittest.TestCase):
    def test_warp_rejects_hooks_and_public_endpoints(self):
        key = "A" * 43 + "="
        routes = IPv4Network("0.0.0.0/0").address_exclude(IPv4Network("172.30.255.254/32"))
        allowed = ", ".join([*(str(network) for network in routes), "::/1", "8000::/1"])
        text = f"""# Cloudy private WARP profile
[Interface]
PrivateKey = {key}
Address = 10.73.0.2/32, fd43:6c6f:7564:2::2/128
DNS = 10.73.0.1
MTU = 1280

[Peer]
PublicKey = {key}
Endpoint = 172.30.255.254:51821
AllowedIPs = {allowed}
PersistentKeepalive = 5
"""
        self.assertEqual(warp_client.profile(text, ".conf"), ("172.30.255.254", "10.73.0.1"))
        for edit in (text + "PostUp = touch /tmp/cloudy\n", text.replace("172.30.255.254", "8.8.8.8"),
                     text.replace("MTU = 1280", "MTU = 1200"), text.replace(allowed, "0.0.0.0/0, ::/0"),
                     text.replace(allowed, "0.0.0.0/1, ::/1, 8000::/1")):
            with self.assertRaises(ValueError):
                warp_client.profile(edit, ".conf")

    def test_warp_blocks_policy_managed_dns_before_network_changes(self):
        with patch.object(warp_client, "output", side_effect=[
            "Status update: Connected", "(network policy) Mode: WarpWithDnsOverHttps",
        ]):
            with self.assertRaisesRegex(ValueError, "Traffic only"):
                warp_client.baseline("172.30.255.254")

    def test_warp_dns_ignores_disconnected_tap_lease(self):
        lan = {"index": 3, "up": True, "dns": ("192.0.2.1",), "dns_suffix": ""}
        tap = {"index": 7, "up": False, "dns": ("1.1.1.1",), "dns_suffix": ""}
        self.assertEqual(effective_dns([lan, tap]), effective_dns([lan]))
        self.assertNotEqual(effective_dns([lan, {**tap, "up": True}]), effective_dns([lan]))
        self.assertNotEqual(effective_dns([{**lan, "dns": ("192.0.2.2",)}]), effective_dns([lan]))

    def test_warp_openvpn_preserves_ipv6_mtu(self):
        fingerprint = ":".join(["AA"] * 32)
        profile = f'''# Cloudy private WARP profile
pull-filter ignore "redirect-gateway"
pull-filter ignore "tun-mtu"
redirect-gateway def1 local ipv6
ifconfig-ipv6 fd43:6c6f:7564:1::2/64 fd43:6c6f:7564:1::1
block-ipv6
client
dev tun
setenv opt windows-driver wintun
proto tcp-client
remote 172.30.255.254 11195
remote-cert-tls server
peer-fingerprint {fingerprint}
tun-mtu 1280
script-security 1
<ca>
test
</ca>
<cert>
test
</cert>
<key>
test
</key>
<auth-user-pass>
test
synthetic-test-credential
</auth-user-pass>
'''
        self.assertEqual(warp_client.profile(profile, ".ovpn"), ("172.30.255.254", "1.1.1.1"))
        for edited in (profile.replace('pull-filter ignore "tun-mtu"\n', ''),
                       profile.replace('tun-mtu 1280', 'tun-mtu 1200')):
            with self.assertRaises(ValueError):
                warp_client.profile(edited, ".ovpn")

    def test_warp_waits_for_endpoint_only_when_requested(self):
        with patch.object(warp_client, "route", return_value=3):
            self.assertFalse(warp_client.verify("172.30.255.254", "10.73.0.1", 7, (), wait_for_warp=True))
            with self.assertRaisesRegex(ValueError, "intercepted its own WARP endpoint"):
                warp_client.verify("172.30.255.254", "10.73.0.1", 7, ())

    def test_wireguard_cleanup_runs_on_activation_failure(self):
        with patch.object(warp_client.sys, "platform", "linux"), patch.object(
            warp_client, "output", side_effect=ValueError("activation failed"),
        ), patch.object(warp_client, "command") as cleanup:
            with self.assertRaisesRegex(ValueError, "activation failed"):
                with warp_client.connection(Path("owned.conf"), "owned"):
                    self.fail("Activation failed but the context was entered")
            cleanup.assert_called_once_with("wg-quick", "down", Path("owned.conf"))

    def test_transfer_accepts_only_the_selected_transport_across_schemas(self):
        for profile, mode in (("private", "private"), ("public", "public-wss")):
            legacy = {"version": 1, "cloudflare": {"mode": mode, "enabled": True}}
            current = {"version": 2, "transports": {mode.replace("-", "_"): {"enabled": True}}}
            verify_transport(legacy, profile)
            verify_transport(current, profile)
            other = "public" if profile == "private" else "private"
            for cfg in (legacy, current):
                with self.assertRaises(ValueError):
                    verify_transport(cfg, other)

    def test_protected_http_response_is_never_credited_as_denial(self):
        for code in (200, 401, 404, 503):
            self.assertFalse(destination_blocked({"http": code, "curl_exit": 0}))
        self.assertFalse(destination_blocked({"http": 0, "curl_exit": 28}))
        self.assertTrue(destination_blocked({"http": 0, "curl_exit": 52}))

    def test_known_digests_and_path_spaces(self):
        self.assertIn("@sha256:", toolchain()["GO_IMAGE"])
        self.assertEqual(mount(ROOT / "a b", "/work", read_only=True),
                         ["--mount", f"type=bind,source={ROOT / 'a b'},target=/work,readonly"])

    def test_release_asset_manifest_covers_nested_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            podroid = root / "podroid"
            podroid.mkdir()
            (podroid / "IMAGE").write_bytes(b"image")
            sums(podroid)
            sums(root, recursive=True)
            manifest = (root / "SHA256SUMS").read_text()
            self.assertIn("  podroid/SHA256SUMS\n", manifest)
            self.assertIn("  podroid/IMAGE\n", manifest)

    def test_installer_rejects_missing_replacements(self):
        with tempfile.TemporaryDirectory() as temporary:
            template, output = (Path(temporary) / name for name in ("in", "out"))
            template.write_text("RELEASE=@RELEASE@\nSUM=@SUM@\n")
            with self.assertRaises(ValueError):
                bake(template, output, RELEASE="0.5.0")
            self.assertFalse(output.exists())
            bake(template, output, RELEASE="0.5.0", SUM="test")
            self.assertEqual(output.read_bytes(), b"RELEASE=0.5.0\nSUM=test\n")

    def test_wrong_android_device_argument(self):
        with self.assertRaises(ValueError):
            Adb("-s")

    def test_adb_mapping_is_removed_on_interrupt(self):
        adb = Adb("test-serial", "adb")
        with patch.object(adb, "require", return_value=b"device") as command:
            with self.assertRaises(KeyboardInterrupt):
                with adb.reverse(48180):
                    raise KeyboardInterrupt
        self.assertEqual(command.call_args.args, ("reverse", "--remove", "tcp:48180"))

    def test_connector_token_rejects_another_tunnel(self):
        import base64

        token = base64.b64encode(json.dumps({"a": "wrong-account", "t": TUNNELS["private"]}).encode()).decode()
        with self.assertRaises(ValueError) as caught:
            validate_token(TUNNELS["public"], token)
        self.assertNotIn(token, str(caught.exception))

    def test_only_one_successful_loopback_delivery(self):
        callback = lambda _: b"fixture"
        routes = {("GET", "/case"): callback}
        with transfer.HTTPServer(("127.0.0.1", 0), transfer.TransferHandler) as server:
            server.handlers, server.rejected, server.timeout = routes, 0, 2
            worker = threading.Thread(target=lambda: [server.handle_request() for _ in range(2)])
            worker.start()
            try:
                endpoint = server.server_address[1]
                with ExitStack() as stack:
                    client = HTTPConnection("127.0.0.1", endpoint, timeout=3)
                    stack.callback(client.close)
                    client.request("GET", "/case")
                    self.assertEqual(client.getresponse().read(), b"fixture")
                    client.request("GET", "/case")
                    self.assertEqual(client.getresponse().status, 404)
            finally:
                worker.join(4)
            self.assertFalse(routes)

    def test_gost_config_retarget_only_changes_known_fields(self):
        self.assertEqual(wss.retarget({"ca": "C:/x/ca.pem", "listen": "127.0.0.1:28080"}, "C:/x/ca.pem", bad=True),
                         {"ca": "/w/ca.pem", "listen": "127.0.0.1:28081"})


if __name__ == "__main__":
    unittest.main()
