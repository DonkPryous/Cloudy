"""Regression cases for release guards and shared Python transport handling."""

from contextlib import ExitStack
from http.client import HTTPConnection
from ipaddress import IPv4Network
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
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

    def test_warp_rejects_competing_linux_dns_domain(self):
        with patch.object(warp_client, "output", side_effect=[
            "Link 5 (cytest): 10.73.0.1", "Global:\nLink 5 (cytest): ~.\nLink 2 (eth0): ~corp.example",
        ]):
            with self.assertRaisesRegex(ValueError, "competing DNS domain"):
                warp_client.linux_resolver_owns_queries("cytest", "10.73.0.1")
        with patch.object(warp_client, "output", side_effect=[
            "Link 5 (cytest): 10.73.0.1", "Global:\nLink 5 (cytest): ~.\nLink 2 (eth0):",
        ]):
            warp_client.linux_resolver_owns_queries("cytest", "10.73.0.1")

    def test_warp_requires_exclusive_windows_dns_policy(self):
        root = {"Namespace": ".", "NameServers": "10.73.0.1"}
        with patch.object(warp_client, "windows_dns_policy", return_value=[root]):
            warp_client.check_windows_resolver("10.73.0.1")
        for policy in ([], [root, {"Namespace": ".corp.example", "NameServers": "192.0.2.1"}]):
            with patch.object(warp_client, "windows_dns_policy", return_value=policy):
                with self.assertRaisesRegex(ValueError, "exclusively"):
                    warp_client.check_windows_resolver("10.73.0.1")

    def test_warp_windows_dns_rule_cleanup_is_scoped_on_activation_error(self):
        with tempfile.TemporaryDirectory() as directory:
            profile = Path(directory) / "cy0123456789.conf"
            with patch.object(warp_client.sys, "platform", "win32"), patch.object(
                warp_client, "windows_dns_policy", return_value=[],
            ), patch.object(warp_client, "check_windows_resolver",
            ), patch.object(warp_client.subprocess, "CREATE_NO_WINDOW", 8, create=True), patch.object(
                warp_client.subprocess, "Popen",
            ) as guardian:
                guardian.return_value.poll.return_value = None
                guardian.return_value.wait.return_value = 0
                with self.assertRaisesRegex(ValueError, "activation failed"):
                    with warp_client.scoped_dns(5, profile, "10.73.0.1"):
                        raise ValueError("activation failed")
                command = guardian.call_args.args[0][-1]
                self.assertIn("-DisplayName 'Cloudy WARP cy0123456789'", command)
                self.assertIn("$_.DisplayName -ceq 'Cloudy WARP cy0123456789'", command)
                guardian.return_value.wait.assert_called_once()
                self.assertTrue((profile.parent / "stop-dns").exists())

    def test_warp_windows_recovers_only_the_dns_rule_of_a_stopped_lease(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "dns-session.json"
            marker.write_text('{"pid":1234,"name":"cy0123456789","started":"10","suffix":".ovpn"}', encoding="ascii")
            with patch.object(warp_client, "dns_session_file", return_value=marker), patch.object(
                warp_client, "powershell",
            ) as command, patch.object(warp_client, "process_start_time") as identity:
                identity.return_value = "10"
                with self.assertRaisesRegex(ValueError, "still owns"):
                    warp_client.recover_windows_dns()
                self.assertTrue(marker.is_file())
                identity.return_value = "11"
                warp_client.recover_windows_dns()
                self.assertIn("Cloudy WARP cy0123456789", command.call_args.args[0])
                self.assertFalse(marker.exists())

    def test_warp_rejects_public_ipv6_split_route_beyond_probes(self):
        routes = [{"dst": "2000::/4", "dev": "cytest"}, {"dst": "3000::/4", "dev": "cytest"},
                  {"dst": "2606:4700:cf1::/48", "dev": "warp"}, {"dst": "fe80::/64", "dev": "eth0"}]
        policy = [{"priority": 0, "src": "all", "table": "local"},
                  {"priority": 32766, "src": "all", "table": "main"}]
        with patch.object(warp_client.sys, "platform", "linux"), patch.object(warp_client, "output") as output:
            output.side_effect = [json.dumps(policy), json.dumps(routes)]
            warp_client.verify_ipv6("cytest", "warp", False)
            routes.append({"dst": "2a00:1450::/32", "dev": "eth0"})
            output.side_effect = [json.dumps(policy), json.dumps(routes)]
            with self.assertRaisesRegex(ValueError, "public IPv6 route"):
                warp_client.verify_ipv6("cytest", "warp", False)
            policy.append({"priority": 42, "src": "all", "table": "100", "uidrange": "1000-2000"})
            output.side_effect = [json.dumps(policy)]
            with self.assertRaisesRegex(ValueError, "IPv6 routing policy"):
                warp_client.verify_ipv6("cytest", "warp", False)

    def test_warp_active_watchdog_propagates_connection_failure(self):
        def lost():
            raise ValueError("connection lost")

        with patch.object(warp_client, "Thread"), patch.object(warp_client, "Event") as event, patch("builtins.print"):
            event.return_value.wait.return_value = False
            with self.assertRaisesRegex(ValueError, "connection lost"):
                warp_client.wait_for_disconnect(lost)

    @unittest.skipUnless(sys.platform == "linux", "POSIX terminal signals")
    def test_warp_posix_signals_unwind_the_session(self):
        for sig in (signal.SIGHUP, signal.SIGTERM):
            released = False

            def session(*_):
                nonlocal released
                try:
                    os.kill(os.getpid(), sig)
                    self.fail("The signal did not unwind the VPN session")
                finally:
                    released = True

            previous = signal.getsignal(sig)
            with patch.object(sys, "argv", ["warp_client", "connect", "fixture.conf"]), patch.object(
                warp_client, "run", side_effect=session,
            ):
                self.assertEqual(warp_client.main(), 130)
            self.assertTrue(released)
            self.assertIs(signal.getsignal(sig), previous)

    def test_warp_only_accepts_a_fresh_authenticated_handshake(self):
        with patch.object(warp_client, "command") as command, patch.object(warp_client.time, "time", return_value=1000):
            command.return_value.returncode = 0
            for stamp, expected in ((0, False), (200, False), (920, True)):
                command.return_value.stdout = f"peer-key\t{stamp}\n"
                self.assertEqual(warp_client.recent_handshake("wg", "cytest"), expected)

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
        self.assertTrue(destination_blocked({"http": 0, "curl_exit": 7, "connect": 407}))
        self.assertFalse(destination_blocked({"http": 0, "curl_exit": 7, "connect": 0}))

    def test_plain_wss_script_keeps_the_exported_command_out_of_argv(self):
        from tools.qualification.wss import plain_script
        command = 'gost -L http://127.0.0.1:1083 -F "wss://me-http:s3cret@cloudy.example.com:443?path=/ws"'
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            plain_script(directory, {"service": "http", "material": {"gost-command": command}})
            script = (directory / "run.sh").read_bytes().decode()
        self.assertNotIn("\r", script)
        good, bad = script.splitlines()
        self.assertEqual(good, command.replace(":1083", ":28080") + " >/dev/null 2>&1 &")
        self.assertIn("127.0.0.1:28081", bad)
        self.assertNotIn("s3cret", bad)
        with tempfile.TemporaryDirectory() as name, self.assertRaises(ValueError):
            plain_script(Path(name), {"service": "http", "material": {"gost-command": "gost -C x; rm -rf /"}})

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

    def test_cloudflare_inventory_runs_as_a_script(self):
        script = ROOT / "tools" / "cloudflare" / "inventory.py"
        result = subprocess.run([sys.executable, str(script), "--help"], cwd=script.parent,
                                capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
