"""Tests for Personal Panel 0.6.0 bug fixes, protocols, 2FA, stealth routing, subscriptions, and ops CLI."""
import argparse
import base64
import copy
import http.server
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit
import uuid

from werkzeug.security import generate_password_hash

from access import AccessPolicy, access_url, rate_limit_key
from accounts import generate_totp_secret, totp_code, verify_totp
from app import create_app
from core import Core, DEFAULT_SETTINGS, PanelError, clean_node, parse_certificate, share_link, sni_matches_cert
import manage
from singbox import singbox_config
from stats_rpc import query_stats
from subscriptions import export_base64, export_clash, export_singbox
import test_panel as panel_tests
from test_xray_integration import port, wait_port

SINGBOX = os.environ.get("SINGBOX_TEST_BINARY")
PAYLOAD = b"personal-panel-0.6-data-plane-ok\n" * 1024


def make_node(protocol, port_num=22000):
    base = panel_tests.node("trojan-tls" if protocol in ("anytls", "tuic") else protocol, port_num)
    base["protocol"] = protocol
    if protocol in ("anytls", "tuic"):
        base["clients"][0]["secret"] = f"{protocol}-long-secret-password-001"
    return base


class BugFixAndConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.core = Core(self.root / "data", self.root / "core", test_mode=True, engine="sing-box")
        with self.core.db() as db:
            db.execute("INSERT INTO admin VALUES(1,?,?)", ("admin", generate_password_hash("a-secure-test-password")))
        self.app = create_app(self.core, testing=True)
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def login(self):
        r = self.client.post("/api/login", json={"username": "admin", "password": "a-secure-test-password"})
        self.assertEqual(r.status_code, 200)
        return r.json["csrf"]

    def test_update_node_and_restore_reject_management_port_collision(self):
        csrf = self.login()
        n = make_node("hysteria2", 22010)
        r = self.client.post("/api/nodes", json=n, headers={"X-CSRF-Token": csrf})
        self.assertEqual(r.status_code, 200)
        mgmt_port = self.app.extensions["access"].port
        r = self.client.put(f"/api/nodes/{n['id']}", json=dict(n, port=mgmt_port), headers={"X-CSRF-Token": csrf})
        self.assertEqual(r.status_code, 400)
        self.assertEqual(self.core.state()["nodes"][0]["port"], 22010)
        backup = self.client.get("/api/backup").json
        backup["state"]["nodes"][0]["port"] = mgmt_port
        r = self.client.post("/api/restore", json=backup, headers={"X-CSRF-Token": csrf})
        self.assertEqual(r.status_code, 400)

    def test_deleting_node_or_client_prunes_orphan_usage_and_counters(self):
        csrf = self.login()
        n1 = make_node("anytls", 22011)
        n2 = make_node("tuic", 22012)
        c1, c2 = n1["clients"][0]["id"], n2["clients"][0]["id"]
        self.assertEqual(self.client.post("/api/nodes", json=n1, headers={"X-CSRF-Token": csrf}).status_code, 200)
        self.assertEqual(self.client.post("/api/nodes", json=n2, headers={"X-CSRF-Token": csrf}).status_code, 200)
        self.core.record_stats([
            {"name": f"user>>>{c1}@personal-panel>>>traffic>>>uplink", "value": 100},
            {"name": f"user>>>{c2}@personal-panel>>>traffic>>>downlink", "value": 500},
        ], "gen1")
        self.assertEqual(set(self.core.usage().keys()), {c1, c2})
        self.assertEqual(self.client.delete(f"/api/nodes/{n2['id']}", json={}, headers={"X-CSRF-Token": csrf}).status_code, 200)
        self.assertEqual(set(self.core.usage().keys()), {c1})
        with self.core.db() as db:
            counters = [row["name"] for row in db.execute("SELECT name FROM counters").fetchall()]
        self.assertEqual(len(counters), 1)
        self.assertIn(c1, counters[0])

    def test_openssl_certificate_parser_supports_wildcard_and_multi_san(self):
        cert = self.root / "fullchain.pem"
        key = self.root / "key.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30",
             "-subj", "/CN=example.com", "-addext", "subjectAltName=DNS:example.com,DNS:*.example.com",
             "-keyout", str(key), "-out", str(cert)],
            capture_output=True, check=True,
        )
        info = parse_certificate(cert)
        self.assertEqual(info["names"], ["example.com", "*.example.com"])
        self.assertGreater(info["expires_at"], time.time())
        self.assertTrue(sni_matches_cert("example.com", info["names"]))
        self.assertTrue(sni_matches_cert("hy2.example.com", info["names"]))
        self.assertFalse(sni_matches_cert("a.b.example.com", info["names"]))
        self.assertFalse(sni_matches_cert("other.com", info["names"]))

    def test_dns_system_bittorrent_and_new_protocol_compilation(self):
        hy2 = clean_node(dict(
            make_node("hysteria2", 22020),
            masquerade="site",
            up_mbps=100,
            down_mbps=200,
            bbr_profile="aggressive",
            port_hopping="30000-35000",
        ))
        anytls = clean_node(make_node("anytls", 22021))
        tuic = clean_node(dict(make_node("tuic", 22022), congestion_control="bbr", zero_rtt_handshake=True))
        reality = clean_node(dict(
            panel_tests.node("vless-reality", 22023),
            short_id="12345678,abcdef01",
            fingerprint="safari",
            max_time_difference="1m",
        ))
        state = {
            "settings": dict(DEFAULT_SETTINGS, dns_server="system", block_bittorrent=True, public_address="edge.example.com"),
            "nodes": [hy2, anytls, tuic, reality],
        }
        config = singbox_config(state)
        self.assertEqual(config["dns"]["servers"], [{"type": "local", "tag": "dns-primary"}])
        self.assertEqual(config["dns"]["final"], "dns-primary")
        self.assertIn({"action": "sniff", "sniffer": ["bittorrent"]}, config["route"]["rules"])
        self.assertIn({"protocol": "bittorrent", "action": "reject"}, config["route"]["rules"])
        inbounds = {ib["type"]: ib for ib in config["inbounds"]}
        self.assertEqual(inbounds["hysteria2"]["up_mbps"], 100)
        self.assertEqual(inbounds["hysteria2"]["down_mbps"], 200)
        self.assertEqual(inbounds["hysteria2"]["bbr_profile"], "aggressive")
        self.assertEqual(inbounds["hysteria2"]["masquerade"]["type"], "file")
        self.assertEqual(inbounds["anytls"]["users"][0]["password"], anytls["clients"][0]["secret"])
        self.assertEqual(inbounds["tuic"]["users"][0]["uuid"], tuic["clients"][0]["id"])
        self.assertTrue(inbounds["tuic"]["zero_rtt_handshake"])
        self.assertEqual(inbounds["vless"]["tls"]["reality"]["short_id"], ["12345678", "abcdef01"])
        self.assertEqual(inbounds["vless"]["tls"]["reality"]["max_time_difference"], "1m")

        # Share URIs
        hy2_uri = urlsplit(share_link(hy2, hy2["clients"][0], ""))
        self.assertEqual(parse_qs(hy2_uri.query)["mport"], ["30000-35000"])
        self.assertTrue(share_link(anytls, anytls["clients"][0], "").startswith("anytls://"))
        tuic_uri = urlsplit(share_link(tuic, tuic["clients"][0], ""))
        self.assertEqual(tuic_uri.scheme, "tuic")
        self.assertEqual(tuic_uri.username, tuic["clients"][0]["id"])
        rel_uri = urlsplit(share_link(reality, reality["clients"][0], ""))
        self.assertEqual(parse_qs(rel_uri.query)["fp"], ["safari"])
        self.assertEqual(parse_qs(rel_uri.query)["sid"], ["12345678"])

        # Hysteria2 ignore_client_bandwidth conflicts with up_mbps/down_mbps
        with self.assertRaisesRegex(PanelError, "不能同时启用"):
            clean_node(dict(make_node("hysteria2", 22024), up_mbps=50, ignore_client_bandwidth=True))
        # Port hopping cannot include node port
        with self.assertRaisesRegex(PanelError, "不能包含"):
            clean_node(dict(make_node("hysteria2", 31000), port_hopping="30000-35000"))

    def test_installer_hardening_and_wal_safety_markers(self):
        script = (Path(__file__).resolve().parents[2] / "install-personal.sh").read_text()
        self.assertIn("apt-get -o DPkg::Lock::Timeout=600 update", script)
        self.assertIn("info/refs?service=git-upload-pack", script)
        self.assertIn("runuser -u personal-panel", script)
        self.assertIn("panelctl has-admin", script)
        self.assertIn("personal-panel-maintain.service", script)


class SecurityStealthAnd2FATests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.core = Core(self.root / "data", self.root / "core", test_mode=True, engine="sing-box")
        with self.core.db() as db:
            db.execute("INSERT INTO admin VALUES(1,?,?)", ("admin", generate_password_hash("a-secure-test-password")))

    def tearDown(self):
        self.tmp.cleanup()

    def test_stealth_base_path_and_strict_host_hide_panel_at_root(self):
        env = {
            "PANEL_ACCESS": "public",
            "PANEL_BIND": "0.0.0.0:54322",
            "PANEL_ALLOWED_CLIENTS": "0.0.0.0/0,::/0",
            "PANEL_ALLOWED_HOSTS": "localhost,127.0.0.1,[::1],panel.example.com",
            "PANEL_TLS": "on",
            "PANEL_BASE_PATH": "/secret-9988",
            "PANEL_STRICT_HOST": "on",
        }
        policy = AccessPolicy.from_env(env)
        self.assertEqual(access_url(policy, "panel.example.com"), "https://panel.example.com:54322/secret-9988/")
        self.assertFalse(policy.accepts_host("203.0.113.10:54322"))
        self.assertTrue(policy.accepts_host("panel.example.com:54322"))
        with patch.dict(os.environ, env):
            client = create_app(self.core, testing=False).test_client()
        base = "https://panel.example.com:54322"
        # Root, static, api, and external healthz return empty 404
        for hidden_path in ("/", "/api/state", "/static/panel.js", "/healthz"):
            res = client.get(hidden_path, base_url=base, environ_base={"REMOTE_ADDR": "198.51.100.1"})
            self.assertEqual(res.status_code, 404, hidden_path)
            self.assertEqual(res.data, b"")
        # Bare IP host rejected with 404 in stealth mode
        res = client.get("/secret-9988/", base_url="https://203.0.113.10:54322", environ_base={"REMOTE_ADDR": "198.51.100.1"})
        self.assertEqual(res.status_code, 404)
        # Loopback healthz works
        self.assertEqual(client.get("/healthz", base_url="https://127.0.0.1:54322", environ_base={"REMOTE_ADDR": "127.0.0.1"}).status_code, 200)
        # Secret path works and sets scoped cookie path
        idx = client.get("/secret-9988/", base_url=base, environ_base={"REMOTE_ADDR": "198.51.100.1"})
        self.assertEqual(idx.status_code, 200)
        self.assertIn(b'content="/secret-9988"', idx.data)
        login = client.post("/secret-9988/api/login", json={"username": "admin", "password": "a-secure-test-password"},
                            base_url=base, environ_base={"REMOTE_ADDR": "198.51.100.1"})
        self.assertEqual(login.status_code, 200)
        self.assertIn("Path=/secret-9988/", login.headers["Set-Cookie"])

    def test_ipv6_slash64_rate_limit_aggregation_preserves_other_subnets(self):
        self.assertEqual(rate_limit_key("2001:db8:1:2::1"), "2001:db8:1:2::/64")
        self.assertEqual(rate_limit_key("2001:db8:1:2::ffff"), "2001:db8:1:2::/64")
        self.assertEqual(rate_limit_key("::ffff:198.51.100.7"), "198.51.100.7")
        env = {"PANEL_ACCESS": "public", "PANEL_BIND": "[::]:54322", "PANEL_ALLOWED_CLIENTS": "0.0.0.0/0,::/0", "PANEL_TLS": "on"}
        with patch.dict(os.environ, env):
            client = create_app(self.core, testing=False).test_client()
        base = "https://[2001:db8::10]:54322"
        for i in range(1, 9):
            r = client.post("/api/login", json={"username": "admin", "password": "wrong"},
                            base_url=base, environ_base={"REMOTE_ADDR": f"2001:db8:aaaa:bbbb::{i}"})
            self.assertEqual(r.status_code, 401)
        # 9th distinct IP inside same /64 is blocked
        r = client.post("/api/login", json={"username": "admin", "password": "a-secure-test-password"},
                        base_url=base, environ_base={"REMOTE_ADDR": "2001:db8:aaaa:bbbb::99"})
        self.assertEqual(r.status_code, 429)
        # Legitimate user in a different /64 is NOT locked out
        r = client.post("/api/login", json={"username": "admin", "password": "a-secure-test-password"},
                        base_url=base, environ_base={"REMOTE_ADDR": "2001:db8:cccc:dddd::1"})
        self.assertEqual(r.status_code, 200)

    def test_totp_2fa_setup_login_disable_and_cli_reset(self):
        client = create_app(self.core, testing=True).test_client()
        r = client.post("/api/login", json={"username": "admin", "password": "a-secure-test-password"})
        self.assertEqual(r.status_code, 200)
        csrf = r.json["csrf"]
        setup = client.post("/api/2fa/setup", json={}, headers={"X-CSRF-Token": csrf})
        self.assertEqual(setup.status_code, 200)
        secret = setup.json["secret"]
        self.assertIn("<svg", setup.json["qr_svg"])
        code = totp_code(secret, int(time.time() // 30))
        self.assertTrue(verify_totp(secret, code))
        en = client.post("/api/2fa/enable", json={"current_password": "a-secure-test-password", "secret": secret, "code": code},
                         headers={"X-CSRF-Token": csrf})
        self.assertEqual(en.status_code, 200)
        # Session revoked after enabling 2FA
        self.assertEqual(client.get("/api/state").status_code, 401)
        # Login without TOTP asks for 2FA
        need = client.post("/api/login", json={"username": "admin", "password": "a-secure-test-password"})
        self.assertEqual(need.status_code, 401)
        self.assertTrue(need.json["totp_required"])
        # Wrong TOTP fails
        bad = client.post("/api/login", json={"username": "admin", "password": "a-secure-test-password", "totp": "000000"})
        self.assertEqual(bad.status_code, 401)
        # Valid TOTP succeeds
        ok = client.post("/api/login", json={"username": "admin", "password": "a-secure-test-password", "totp": code})
        self.assertEqual(ok.status_code, 200)
        csrf2 = ok.json["csrf"]
        # Disable 2FA via API
        dis = client.post("/api/2fa/disable", json={"current_password": "a-secure-test-password", "code": code},
                          headers={"X-CSRF-Token": csrf2})
        self.assertEqual(dis.status_code, 200)
        self.assertEqual(client.post("/api/login", json={"username": "admin", "password": "a-secure-test-password"}).status_code, 200)


class SubscriptionAndOpsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.core = Core(self.root / "data", self.root / "core", test_mode=True, engine="sing-box")
        with self.core.db() as db:
            db.execute("INSERT INTO admin VALUES(1,?,?)", ("admin", generate_password_hash("a-secure-test-password")))
        self.app = create_app(self.core, testing=True)
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def test_subscription_lifecycle_formats_and_filtering(self):
        r = self.client.post("/api/login", json={"username": "admin", "password": "a-secure-test-password"})
        csrf = r.json["csrf"]
        self.assertEqual(self.client.post("/api/settings", json={"public_address": "edge.example.com"},
                                          headers={"X-CSRF-Token": csrf}).status_code, 200)
        for idx, proto in enumerate(("vless-reality", "vless-ws-tls", "vmess-ws-tls", "trojan-tls",
                                     "shadowsocks2022", "hysteria2", "anytls", "tuic")):
            n = make_node(proto, 23000 + idx)
            self.assertEqual(self.client.post("/api/nodes", json=n, headers={"X-CSRF-Token": csrf}).status_code, 200)
        # Disabled by default
        self.assertEqual(self.client.get("/sub/anything").status_code, 404)
        # Enable subscription
        tog = self.client.post("/api/subscription/toggle", json={"enabled": True}, headers={"X-CSRF-Token": csrf})
        self.assertEqual(tog.status_code, 200)
        token = tog.json["subscription"]["token"]
        # Base64 export
        b64 = self.client.get(f"/sub/{token}?format=base64")
        self.assertEqual(b64.status_code, 200)
        self.assertIn("Subscription-Userinfo", b64.headers)
        links = base64.b64decode(b64.data).decode("utf-8").splitlines()
        self.assertEqual(len(links), 8)
        self.assertTrue(any(l.startswith("anytls://") for l in links))
        self.assertTrue(any(l.startswith("tuic://") for l in links))
        # Clash / Mihomo YAML export
        clash = self.client.get(f"/sub/{token}?format=clash")
        self.assertEqual(clash.status_code, 200)
        yaml_text = clash.data.decode("utf-8")
        self.assertIn('"type": "anytls"', yaml_text)
        self.assertIn('"type": "tuic"', yaml_text)
        self.assertIn('"type": "hysteria2"', yaml_text)
        # sing-box JSON export
        sb = self.client.get(f"/sub/{token}?format=singbox")
        self.assertEqual(sb.status_code, 200)
        sb_cfg = json.loads(sb.data)
        types_present = {o["type"] for o in sb_cfg["outbounds"]}
        self.assertTrue({"selector", "urltest", "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "anytls", "tuic", "direct"}.issubset(types_present))
        if SINGBOX:
            cfg_path = self.root / "client-sub.json"
            cfg_path.write_text(json.dumps(sb_cfg))
            check = subprocess.run([SINGBOX, "check", "-c", str(cfg_path)], capture_output=True, text=True, timeout=10)
            self.assertEqual(check.returncode, 0, check.stderr)
        # Rotate invalidates old token
        rot = self.client.post("/api/subscription/rotate", json={}, headers={"X-CSRF-Token": csrf})
        new_token = rot.json["subscription"]["token"]
        self.assertNotEqual(new_token, token)
        self.assertEqual(self.client.get(f"/sub/{token}").status_code, 404)
        self.assertEqual(self.client.get(f"/sub/{new_token}").status_code, 200)

    def test_acme_wildcard_provider_and_atomic_cert_swap(self):
        script = (Path(__file__).resolve().parents[1] / "deploy/acme-renew.sh").read_text()
        script = (script.replace("/opt/personal-panel/acme", str(self.root / "acme"))
                  .replace("/var/lib/personal-acme", str(self.root / "acme-data"))
                  .replace("/var/lib/personal-panel-tls", str(self.root / "tls")))
        renew = self.root / "renew.sh"
        renew.write_text(script)
        (self.root / "acme-data").mkdir()
        (self.root / "acme").mkdir()
        (self.root / "tls").mkdir()
        fake = self.root / "acme/acme.sh"
        fake.write_text('''#!/bin/bash
set -e
printf '%s\\n' "$*" >> "$FAKE_ROOT/calls"
if [[ "$*" == *" --issue "* ]]; then
  mkdir -p "$FAKE_ROOT/acme-data/certs/example.com_ecc"
  touch "$FAKE_ROOT/acme-data/certs/example.com_ecc/example.com.conf"
fi
if [[ "$*" == *" --install-cert "* ]]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes -days 1 -subj /CN=example.com \
    -keyout "$FAKE_ROOT/tls/.key.pem.new" -out "$FAKE_ROOT/tls/.fullchain.pem.new"
fi
''')
        fake.chmod(0o755)
        env = dict(os.environ, PANEL_DOMAIN="example.com", PANEL_CERT_WILDCARD="1",
                   PANEL_DNS_PROVIDER="dns_dp", DP_Id="12345", DP_Key="secret-key-1234567890",
                   FAKE_ROOT=str(self.root))
        res = subprocess.run(["bash", str(renew)], env=env, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        calls = (self.root / "calls").read_text()
        self.assertIn("--issue --dns dns_dp -d example.com -d *.example.com", calls)
        self.assertIn("--keylength ec-384", calls)
        self.assertIn(".key.pem.new", calls)
        # Test cert-deployed.sh atomic swap
        deploy_src = (Path(__file__).resolve().parents[1] / "deploy/cert-deployed.sh").read_text()
        deploy_src = deploy_src.replace("/var/lib/personal-panel-tls", str(self.root / "tls"))
        deploy_sh = self.root / "cert-deployed.sh"
        deploy_sh.write_text(deploy_src)
        swap = subprocess.run(["bash", str(deploy_sh)], capture_output=True, text=True)
        self.assertEqual(swap.returncode, 0, swap.stderr)
        self.assertTrue((self.root / "tls/key.pem").exists())
        self.assertTrue((self.root / "tls/fullchain.pem").exists())
        self.assertTrue((self.root / "tls/reload.trigger").exists())
        self.assertFalse((self.root / "tls/.key.pem.new").exists())
        old_key = (self.root / "tls/key.pem").read_bytes()
        old_chain = (self.root / "tls/fullchain.pem").read_bytes()
        (self.root / "tls/reload.trigger").unlink()
        (self.root / "tls/.fullchain.pem.new").write_bytes(old_chain)
        subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:secp384r1",
                        "-out", str(self.root / "tls/.key.pem.new")], check=True, capture_output=True)
        failed = subprocess.run(["bash", str(deploy_sh)], capture_output=True, text=True)
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual((self.root / "tls/key.pem").read_bytes(), old_key)
        self.assertEqual((self.root / "tls/fullchain.pem").read_bytes(), old_chain)
        self.assertFalse((self.root / "tls/reload.trigger").exists())

    def test_cli_access_stealth_flags_and_firewall_sync(self):
        env_file = self.root / "panel.env"
        env_file.write_text("PANEL_ACCESS=private\nPANEL_BIND=127.0.0.1:54322\nPANEL_TLS=on\nPANEL_ALLOWED_HOSTS=localhost,127.0.0.1,[::1],panel.example.com\n")
        args = argparse.Namespace(
            mode="public", port=55555, address="panel.example.com", listen=None, allow_client=None,
            http=False, https=False, no_restart=True, no_firewall=True,
            base_path=None, random_path=True, clear_base_path=False, strict_host=True, no_strict_host=False,
        )
        with patch.object(manage, "PANEL_ENV", env_file), patch.object(manage, "root_only"), \
             patch.object(manage.ssl, "SSLContext"), patch("builtins.print"):
            manage.configure_access(args)
        values = manage.env_values(env_file)
        self.assertTrue(values["PANEL_BASE_PATH"].startswith("/p-"))
        self.assertEqual(values["PANEL_STRICT_HOST"], "on")
        # Tune kernel writes sysctl file cleanly
        sysctl_target = self.root / "99-personal-panel.conf"
        with patch.object(manage, "root_only"), patch.object(manage, "SYSCTL_FILE", sysctl_target), \
             patch.object(manage.subprocess, "run", return_value=types.SimpleNamespace(returncode=0, stdout="", stderr="")), \
             patch("builtins.print"):
            manage.tune_kernel()
        self.assertIn("net.core.rmem_max = 16777216", sysctl_target.read_text())


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(PAYLOAD)))
        self.end_headers()
        self.wfile.write(PAYLOAD)

    def log_message(self, *_):
        pass


@unittest.skipUnless(SINGBOX, "set SINGBOX_TEST_BINARY for real sing-box 1.14+ protocol integration tests")
class NewProtocolIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.core = Core(self.root / "data", self.root / "core", binary=SINGBOX, tls_dir=str(self.root), stats_port=port(), engine="sing-box")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=example.com", "-addext", "subjectAltName=DNS:example.com",
             "-keyout", str(self.root / "key.pem"), "-out", str(self.root / "fullchain.pem")],
            capture_output=True, check=True,
        )
        self.processes, self.httpds = [], []

    def tearDown(self):
        for p in self.processes:
            p.terminate()
        for p in self.processes:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        for httpd, worker in self.httpds:
            httpd.shutdown()
            httpd.server_close()
            worker.join(timeout=2)
        self.tmp.cleanup()

    def start(self, config, name):
        path, logfile = self.root / f"{name}.json", self.root / f"{name}.log"
        path.write_text(json.dumps(config))
        with logfile.open("wb") as out:
            proc = subprocess.Popen([SINGBOX, "run", "-c", str(path)], stdout=out, stderr=out)
        proc.panel_log = logfile
        self.processes.append(proc)
        return proc

    def origin(self):
        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        worker = threading.Thread(target=httpd.serve_forever, daemon=True)
        worker.start()
        self.httpds.append((httpd, worker))
        return httpd.server_port

    def transfer(self, socks_port, origin_port):
        with socket.create_connection(("127.0.0.1", socks_port), timeout=5) as raw:
            raw.settimeout(8)
            raw.sendall(b"\x05\x01\x00")
            self.assertEqual(raw.recv(2), b"\x05\x00")
            raw.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", origin_port))
            self.assertEqual(raw.recv(10)[:2], b"\x05\x00")
            raw.sendall(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n")
            out = b""
            while PAYLOAD not in out:
                chunk = raw.recv(65536)
                if not chunk:
                    break
                out += chunk
            return out

    def test_anytls_tuic_and_hysteria2_masquerade_transfer_and_stats(self):
        origin_port = self.origin()
        anytls = make_node("anytls", port())
        anytls["listen"] = "127.0.0.1"
        anytls["clients"].append(dict(anytls["clients"][0], id=str(uuid.uuid4()), name="u2", secret="anytls-second-user-password-999"))
        tuic = make_node("tuic", port())
        tuic["listen"] = "127.0.0.1"
        tuic["congestion_control"] = "bbr"
        tuic["zero_rtt_handshake"] = True
        tuic["clients"].append(dict(tuic["clients"][0], id=str(uuid.uuid4()), name="u2", secret="tuic-second-user-password-999"))
        hy2 = make_node("hysteria2", port())
        hy2["listen"] = "127.0.0.1"
        hy2["masquerade"] = "site"
        hy2["bbr_profile"] = "standard"
        hy2["ignore_client_bandwidth"] = True
        nodes = [clean_node(anytls), clean_node(tuic), clean_node(hy2)]
        state = self.core.state()
        state["settings"]["block_private"] = False
        state["settings"]["block_bittorrent"] = True
        state["nodes"] = nodes
        config = self.core.compile(state)
        self.core.validate_config(config)
        server = self.start(config, "v060-server")
        wait_port(self.core.stats_port, server)

        for n in nodes:
            for idx, user in enumerate(n["clients"]):
                with self.subTest(protocol=n["protocol"], user=idx):
                    socks_port = port()
                    tls = {"enabled": True, "server_name": "example.com", "certificate_path": str(self.root / "fullchain.pem")}
                    if n["protocol"] == "anytls":
                        outbound = {"type": "anytls", "server": "127.0.0.1", "server_port": n["port"], "password": user["secret"], "tls": tls}
                    elif n["protocol"] == "tuic":
                        outbound = {"type": "tuic", "server": "127.0.0.1", "server_port": n["port"], "uuid": user["id"],
                                    "password": user["secret"], "congestion_control": "bbr", "tls": dict(tls, alpn=["h3"])}
                    else:
                        outbound = {"type": "hysteria2", "server": "127.0.0.1", "server_port": n["port"], "password": user["secret"], "tls": dict(tls, alpn=["h3"])}
                    client_cfg = {"inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": socks_port}], "outbounds": [outbound]}
                    client = self.start(client_cfg, f"{n['protocol']}-client-{idx}")
                    wait_port(socks_port, client)
                    try:
                        self.assertIn(PAYLOAD, self.transfer(socks_port, origin_port))
                    except (OSError, AssertionError) as exc:
                        self.fail(str(exc) + server.panel_log.read_text() + client.panel_log.read_text())
                    finally:
                        client.terminate()
                        client.wait(timeout=5)
        time.sleep(0.15)
        self.core.record_stats(query_stats(self.core.stats_port), "v060-gen")
        for n in nodes:
            for user in n["clients"]:
                self.assertGreaterEqual(self.core.usage()[user["id"]]["down"], len(PAYLOAD))
                self.assertGreater(self.core.usage()[user["id"]]["up"], 0)


if __name__ == "__main__":
    unittest.main()
