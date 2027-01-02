"""Exercise the actual UI on loopback with the pinned core, no external pages."""
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

from werkzeug.security import generate_password_hash
from werkzeug.serving import make_server, WSGIRequestHandler

from app import create_app
from core import Core, share_link


class Quiet(WSGIRequestHandler):
    def log(self, kind, message, *args):
        pass


@unittest.skipUnless(sys.version_info[:2] == (3, 12) and shutil.which("chromedriver")
                     and os.getenv("SINGBOX_TEST_BINARY"), "requires 3.12, ChromeDriver and the integration core")
class BrowserTest(unittest.TestCase):
    def webdriver(self, method, path, data=None):
        req = Request(self.endpoint + path, method=method, headers={"Content-Type":"application/json"},
                      data=None if data is None else json.dumps(data).encode())
        try:
            with self.opener.open(req, timeout=20) as response:
                return json.load(response)["value"]
        except HTTPError as exc:
            self.fail(f"{path} returned {exc.code}: " + json.load(exc)["value"]["message"].splitlines()[0][:150])

    def js(self, script, *args):
        return self.webdriver("POST", self.session + "/execute/sync",
                              {"script": "const q = (s) => document.querySelector(s); " + script, "args":args})

    def wait(self, expr):
        end = time.monotonic() + 10
        while time.monotonic() < end:
            if self.js("return Boolean(" + expr + ")"):
                return
            time.sleep(.1)
        self.fail("Browser timeout: " + expr)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        env = patch.dict(os.environ, PANEL_SITE_DOMAIN="example.com", PANEL_SITE_PORT="443",
                         PANEL_ACCESS="private", PANEL_TLS="off", PANEL_BIND="127.0.0.1:54322")
        env.start()
        self.addCleanup(env.stop)
        self.core = Core(root/"data", root/"config", engine="sing-box", binary=os.environ["SINGBOX_TEST_BINARY"])
        with self.core.db() as db:
            db.execute("INSERT INTO admin VALUES(1,?,?)", ("tester", generate_password_hash("browser-test-only")))
        server = make_server("127.0.0.1", 0, create_app(self.core), threaded=True, request_handler=Quiet)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        self.endpoint = "http://127.0.0.1:" + str(port)
        self.opener = build_opener(ProxyHandler({}))
        driver = subprocess.Popen(["chromedriver", f"--port={port}"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(driver.wait, timeout=5)
        self.addCleanup(driver.terminate)
        for _ in range(60):
            try:
                self.webdriver("GET", "/status")
                break
            except URLError:
                time.sleep(.1)
        else:
            self.fail("ChromeDriver did not start")
        opts = {"args": ["--headless=new", "--no-first-run", "--disable-background-networking",
                         "--disable-sync", "--window-size=1400,940"]}
        response = self.webdriver("POST", "/session", {
            "capabilities": {"alwaysMatch": {"browserName": "chrome", "goog:chromeOptions": opts}}})
        self.session = "/session/" + response["sessionId"]
        self.addCleanup(self.webdriver, "DELETE", self.session)
        self.webdriver("POST", self.session + "/url", {"url": f"http://127.0.0.1:{server.server_port}/"})

    def test_create_reality_share_qr_and_optional_controls(self):
        self.wait("!q('#login').hidden && !q('#login-form button').disabled && document.readyState==='complete'")
        # Hold the initial state request to exercise a fast first click deterministically.
        requested, resume = threading.Event(), threading.Event()
        status = self.core.status

        def delayed_status():
            requested.set()
            if not resume.wait(15):
                raise TimeoutError("Browser did not release the first state response")
            return status()

        with patch.object(self.core, "status", delayed_status):
            try:
                self.js("q('#login-form [name=username]').value='tester';"
                        "q('#login-form [name=password]').value='browser-test-only'; q('#login-form').requestSubmit()")
                self.assertTrue(requested.wait(10))
                self.assertTrue(self.js("return q('#workspace').hidden && q('#login-form button').disabled"))
            finally:
                resume.set()
        self.wait("!q('#workspace').hidden && q('#node-count').textContent === '0 / 0' && !q('#empty').hidden")
        self.js("q('#new-node').click()")
        self.wait("q('#node-dialog').open && q('#node-form [name=public_key]').value.length > 30")
        self.assertEqual(self.js("return ['sni','dest','address','dest_port','port'].map(k => q('#node-form').elements[k].value)"),
                         ["example.com", "example.com", "example.com", "443", ""])
        self.js("q('#node-form').requestSubmit()")
        self.wait("!q('#node-dialog').open && q('#node-count').textContent==='1 / 1'")
        n = self.core.state()["nodes"][0]
        self.assertEqual(n["protocol"], "vless-reality")
        self.assertNotIn(n["port"], (443, 54322, self.core.stats_port))
        cfg = self.core.config_dir / "config.json"
        before = cfg.read_bytes()
        self.assertEqual(json.loads(before)["inbounds"][0]["tls"]["reality"]["handshake"]["server"], "127.0.0.1")
        self.js("q('.client-buttons button').click()")
        self.wait("q('#share-dialog').open && q('#share-qr').naturalWidth > 0")
        self.assertTrue(self.js("return q('#share-text').value === arguments[0]", share_link(n, n["clients"][0], "")))
        self.js("q('#share-dialog').close(); q('#open-export').click()")
        self.wait("q('#export-dialog').open && q('#feed-issue').hidden && document.querySelectorAll('[data-export]').length===3")
        self.js("q('#export-dialog').close(); q('#open-account').click(); q('#otp-start').click()")
        self.wait("!q('#otp-form').hidden && q('#otp-qr').naturalWidth>0")
        self.js("q('#account-dialog').close()")
        self.wait("!q('#otp-secret').textContent && !q('#otp-qr').hasAttribute('src')")
        self.assertEqual(cfg.read_bytes(), before)
        # Browser windows can impose a minimum width. Set and verify the actual
        # viewport instead, then check the session restoration path as well.
        self.webdriver("POST", self.session + "/refresh", {})
        self.wait("!q('#workspace').hidden && q('#node-count').textContent === '1 / 1'")
        for width in (360, 393, 420):
            with self.subTest(width=width):
                self.webdriver("POST", self.session + "/goog/cdp/execute", {
                    "cmd": "Emulation.setDeviceMetricsOverride",
                    "params": {"mobile": True, "width": width, "height": 844, "deviceScaleFactor": 2}})
                self.wait(f"document.documentElement.clientWidth === {width}")
                self.assertLessEqual(self.js("return document.documentElement.scrollWidth"), width)
                for button, dialog, ready in (
                    (".client-buttons button", "share-dialog", "q('#share-qr').naturalWidth > 0"),
                    ("#open-export", "export-dialog", "true"),
                    ("#new-node", "node-dialog", "q('#node-form [name=short_id]').value.length > 0"),
                ):
                    self.js("q(arguments[0]).click()", button)
                    self.wait(f"q('#{dialog}').open && {ready}")
                    dims = self.js("const d = q(arguments[0]); return [d.offsetWidth, d.scrollWidth - d.clientWidth]",
                                   "#" + dialog)
                    self.js("q(arguments[0]).close()", "#" + dialog)
                    self.assertLessEqual(dims[0], width, dialog)
                    self.assertLessEqual(dims[1], 1, dialog)
        self.assertEqual(cfg.read_bytes(), before)
        print("Browser session restore and node, QR and export dialogs passed at 360, 393 and 420 CSS pixels")
