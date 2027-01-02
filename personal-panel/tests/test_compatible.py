"""0.5 behavior is the contract for the optional management features."""
import base64
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import quote, urlencode

from werkzeug.security import generate_password_hash

from app import create_app
from core import Core, PROTOCOLS, clean_node, share_link
from diagnostics import doctor, service_status
import test_panel as fixtures


class ServiceTests(unittest.TestCase):
    def test_systemd_states_and_private_output(self):
        for state in ("active", "inactive", "failed", "activating", "deactivating", "reloading"):
            out = f"ActiveState={state}\nSubState=auto-restart\nResult=exit-code\nNRestarts=3\nStatusText=private"
            with self.subTest(state=state), patch("diagnostics.subprocess.run", return_value=subprocess.CompletedProcess([], 0, out)):
                self.assertEqual(service_status("personal-core.service"), {
                    "state": state, "substate": "auto-restart", "result": "exit-code", "restarts": 3})
        with patch("diagnostics.subprocess.run", side_effect=subprocess.TimeoutExpired([], 3)):
            self.assertEqual(service_status("personal-core.service"), {"state": "unknown"})
        with patch("diagnostics.subprocess.run", return_value=subprocess.CompletedProcess([], 0, "LoadState=not-found\n")):
            self.assertEqual(service_status("missing"), {"state": "not-found"})

    def test_doctor_understands_oneshot_and_failed_timer(self):
        for timer in ("active", "failed"):
            def status(unit):
                if unit == "personal-panel-maintain.service":
                    return {"state": "inactive", "result": "success"}
                return {"state": timer if unit.endswith(".timer") else "active"}
            with patch.dict(os.environ, {"PANEL_TLS_DIR": "/nonexistent"}, clear=True), \
                    patch("diagnostics.service_status", side_effect=status), \
                    patch("diagnostics.subprocess.run", return_value=subprocess.CompletedProcess(
                        [], 0, "sing-box version 1.14.4\nwith_utls,with_quic,with_v2ray_api")), \
                    patch("stats_rpc.query_stats", return_value=[{"name": "not-for-output"}]), \
                    redirect_stdout(io.StringIO()) as out:
                self.assertEqual(doctor(True), int(timer != "active"))
            report = json.loads(out.getvalue())
            self.assertEqual(report["ok"], timer == "active")
            self.assertNotIn("not-for-output", out.getvalue())


class ExportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password = "unique-test-password"
        cls.pw_hash = generate_password_hash(cls.password)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.core = Core(self.root / "data", self.root / "config", test_mode=True, engine="sing-box")
        with self.core.db() as db:
            db.execute("INSERT INTO admin VALUES(1,?,?)", ("admin", self.pw_hash))
        self.open_panel(True)

    def open_panel(self, secure):
        self.url = ("https" if secure else "http") + "://localhost"
        with patch.dict(os.environ, PANEL_TLS="on" if secure else "off"):
            self.app = create_app(self.core, testing=True)
        self.client = self.app.test_client()
        login = self.client.post("/api/login", base_url=self.url, json={"username": "admin", "password": self.password})
        self.assertEqual(login.status_code, 200)
        self.csrf = login.json["csrf"]

    def get(self, path):
        return self.client.get(path, base_url=self.url)

    def post(self, path, data):
        return self.client.post(path, base_url=self.url, json=data, headers={"X-CSRF-Token": self.csrf})

    def add(self, node):
        response = self.post("/api/nodes", node)
        self.assertEqual(response.status_code, 200, response.data)
        return response.json

    def test_profile_matches_all_six_share_links_no_reload(self):
        self.assertEqual(len(PROTOCOLS), 6)
        for i, protocol in enumerate(PROTOCOLS):
            self.add(fixtures.node(protocol, 25900 + i))
        config = self.core.config_dir / "config.json"
        marker = self.core.config_dir / "reload.trigger"
        before = self.core.state(), self.core.usage(), config.read_bytes(), marker.read_bytes()
        expected = []
        for n in self.core.state()["nodes"]:
            c = n["clients"][0]
            path = f"/{n['id']}/{c['id']}"
            expected.append(self.get("/api/share" + path).json["link"])
            self.assertEqual(self.get("/api/qr" + path).mimetype, "image/svg+xml")
        data = self.get("/api/export/base64")
        self.assertEqual(base64.b64decode(data.data).decode().splitlines(), expected)
        clash = self.get("/api/export/clash").get_data(as_text=True)
        self.assertEqual(clash.count('  - {"name":'), 6)
        sb = self.get("/api/export/singbox").json
        self.assertEqual(len({o["tag"] for o in sb["outbounds"]}), 9)
        self.assertNotIn("private_key", json.dumps(sb))
        if os.getenv("SINGBOX_TEST_BINARY"):
            subprocess.run([os.environ["SINGBOX_TEST_BINARY"], "check", "-c", "stdin"],
                           input=json.dumps(sb).encode(), check=True, timeout=10)
        self.assertEqual((self.core.state(), self.core.usage(), config.read_bytes(), marker.read_bytes()), before)

    def test_clash_names_preserve_emoji_and_escape_yaml_line_breaks(self):
        raw = fixtures.node()
        raw["name"] = '🇯🇵 "测试": #1\u2028line\u0085end'
        self.add(raw)
        clash = self.get("/api/export/clash").get_data(as_text=True)
        self.assertEqual(clash.count("🇯🇵"), 3)
        self.assertNotIn("\u2028", clash)
        self.assertNotIn("\u0085", clash)
        proxy = next(json.loads(line[4:]) for line in clash.splitlines() if line.startswith('  - {"name":'))
        self.assertEqual(proxy["name"], raw["name"] + " / " + raw["clients"][0]["name"])

    def test_reality_fresh_random_port_and_owned_site(self):
        raw = fixtures.node()
        raw.pop("port")
        raw["address"] = "example.com"
        with patch.dict(os.environ, PANEL_SITE_DOMAIN="example.com", PANEL_SITE_PORT="443"):
            result = self.add(raw)
            n = self.core.state()["nodes"][0]
            self.assertEqual(n["port"], result["port"])
            self.assertNotIn(n["port"], (443, 54322, self.core.stats_port))
            inbound = self.core.compile(self.core.state())["inbounds"][0]
            self.assertEqual(inbound["tls"]["reality"]["handshake"], {"server": "127.0.0.1", "server_port": 443})
            c = n["clients"][0]
            params = {"security":"reality", "sni":n["sni"], "type":"tcp", "encryption":"none",
                      "flow":"xtls-rprx-vision", "fp":"chrome", "pbk":n["public_key"], "sid":n["short_id"]}
            label = quote(n["name"] + " / " + c["name"])
            expected = f"vless://{c['secret']}@example.com:{n['port']}?{urlencode(params)}#{label}"
            self.assertEqual(share_link(n, c, ""), expected)
            self.assertEqual(base64.b64decode(self.get("/api/export/base64").data).decode(), expected)

    def test_export_omits_inactive_expired_limited_and_unaddressed(self):
        self.assertEqual(self.get("/api/export/singbox").status_code, 409)
        for index, kind in enumerate(("disabled", "off", "expired", "over", "missing", "ok")):
            n = fixtures.node(port=25300 + index)
            c = n["clients"][0]
            if kind == "disabled":
                n["enabled"] = False
            if kind == "off":
                c["enabled"] = False
            if kind == "expired":
                c["expires_at"] = 1
            if kind == "over":
                c["quota_bytes"] = 12
                with self.core.db() as db:
                    db.execute("INSERT INTO usage VALUES(?,?,?)", (c["id"], 5, 7))
            if kind == "missing":
                n["address"] = ""
            self.add(n)
        self.assertEqual(base64.b64decode(self.get("/api/export/base64").data).decode(), share_link(clean_node(n), c, ""))

    def test_opt_in_rotate_revoke_and_secret_isolation(self):
        self.add(fixtures.node())
        path = "/api/subscription"
        guest = self.app.test_client()
        self.assertEqual(guest.get("/api/export/base64", base_url=self.url).status_code, 401)
        self.assertEqual(self.client.post(path, base_url=self.url, json={"action":"issue"}).status_code, 403)
        self.assertFalse(self.get("/api/state").json["subscription"]["enabled"])
        url = lambda key: "/sub/" + key + "/base64"
        first = self.post(path, {"action":"issue"}).json["token"]
        response = guest.get(url(first), base_url=self.url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.data, self.get("/api/export/base64").data)
        self.assertEqual(guest.get(url(first), base_url="http://localhost").status_code, 404)
        self.assertEqual(guest.get(url(first), base_url="https://invalid.test").status_code, 400)
        self.assertEqual(guest.get(url("x" * 43), base_url=self.url).status_code, 404)
        self.assertEqual(guest.get(url(first).replace("base64", "unknown"), base_url=self.url).status_code, 404)
        with self.core.db() as db:
            meta = dict(db.execute("SELECT key,value FROM meta"))
        self.assertNotIn(first, str(meta))
        for route in ("/api/state", "/api/backup", "/api/session"):
            content = self.get(route).get_data(as_text=True)
            self.assertNotIn(first, content)
            self.assertNotIn("subscription_sha256", content)
        second = self.post(path, {"action":"issue"}).json["token"]
        self.assertNotEqual(second, first)
        self.assertEqual(self.get(url(first)).status_code, 404)
        self.assertEqual(self.get(url(second)).status_code, 200)
        self.assertEqual(self.post(path, {"action":"revoke"}).status_code, 200)
        self.assertEqual(self.get(url(second)).status_code, 404)

    def test_plain_http_private_panel_keeps_downloads_only(self):
        self.open_panel(False)
        self.add(fixtures.node())
        self.assertEqual(self.post("/api/subscription", {"action":"issue"}).status_code, 403)
        self.assertEqual(self.get("/api/export/base64").status_code, 200)
