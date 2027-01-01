"""Optional account controls for an existing 0.5 database."""
from contextlib import redirect_stdout, redirect_stderr
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from werkzeug.security import generate_password_hash

from access import rate_limit_key
from accounts import totp_code
from app import create_app
from core import Core
import manage


class TwoFactorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password = "test-owner-password"
        cls.password_hash = generate_password_hash(cls.password)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.core = Core(Path(temp.name)/"data", Path(temp.name)/"config", engine="sing-box", test_mode=True)
        with self.core.db() as db:
            db.execute("INSERT INTO admin VALUES(1,?,?)", ("owner", self.password_hash))
        self.app = create_app(self.core, testing=True)
        self.client = self.app.test_client()
        self.now = 1999999981
        self.secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        for p in (patch("accounts.generate_totp_secret", return_value=self.secret),
                  patch("accounts.time.time", side_effect=lambda: self.now)):
            p.start()
            self.addCleanup(p.stop)
        self.assertEqual(self.login().status_code, 200)

    def otp(self):
        return totp_code(self.secret, self.now // 30)

    def login(self, code=""):
        res = self.client.post("/api/login", json={"username":"owner", "password":self.password, "totp":code})
        if res.status_code == 200:
            self.csrf = res.json["csrf"]
        return res

    def change(self, action, **kwargs):
        return self.client.post("/api/2fa/" + action, json={"current_password": self.password, "code":self.otp(), **kwargs},
                                headers={"X-CSRF-Token":self.csrf})

    def assert_private(self):
        self.assertNotIn(self.secret, json.dumps(self.core.status()))
        for path in ("/api/state", "/api/session", "/api/backup"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200)
            self.assertNotIn(self.secret, response.get_data(as_text=True))

    def test_explicit_enrollment_session_revocation_replay_and_disable(self):
        self.assertFalse(self.client.get("/api/state").json["totp_enabled"])
        original = self.core.state()
        setup = self.change("setup")
        self.assertIn("<svg", setup.json["qr_svg"])
        self.assert_private()
        self.assertEqual(self.change("enable", code="１２３４５６").status_code, 400)
        self.assertEqual(self.change("enable", current_password="bad").status_code, 403)
        self.assertEqual(self.change("enable").status_code, 200)
        self.assertEqual(self.client.get("/api/session").status_code, 401)
        self.assertTrue(self.login().json["totp_required"])
        self.assertEqual(self.login(self.otp()).status_code, 401)
        self.now += 30
        self.assertEqual(self.login(self.otp()).status_code, 200)
        self.assertTrue(self.client.get("/api/state").json["totp_enabled"])
        self.assert_private()
        self.assertEqual(self.change("setup").status_code, 400)
        self.assertEqual(self.change("enable").status_code, 400)
        self.assertEqual(self.change("disable").status_code, 400)
        self.now += 30
        self.assertEqual(self.change("disable").status_code, 200)
        self.assertEqual(self.client.get("/api/session").status_code, 401)
        self.assertEqual(self.login().status_code, 200)
        self.assertEqual(self.core.state(), original)
        self.assertFalse((self.core.config_dir / "reload.trigger").exists())

    def test_pending_bound_to_session_and_expires(self):
        self.assertEqual(self.client.post("/api/2fa/setup", json={}).status_code, 403)
        self.assertEqual(self.change("setup").status_code, 200)
        other = self.app.test_client()
        session = other.post("/api/login", json={"username":"owner", "password":self.password})
        self.assertEqual(other.post("/api/2fa/enable", headers={"X-CSRF-Token":session.json["csrf"]},
                                    json={"current_password":self.password, "code":self.otp()}).status_code, 400)
        self.now += 601
        self.assertEqual(self.change("enable").status_code, 400)
        self.assertFalse(self.client.get("/api/state").json["totp_enabled"])

    def test_recovery_is_local_root_only_and_never_changes_password(self):
        self.change("setup")
        self.change("enable")
        self.now += 30
        self.assertEqual(self.login(self.otp()).status_code, 200)
        output = io.StringIO()
        with patch.object(sys,"argv",["manage.py","totp-reset"]), patch.object(manage, "Core", return_value=self.core), \
                patch.object(manage,"unprivileged_cli") as drop, redirect_stdout(output), redirect_stderr(output):
            with patch("manage.os.geteuid", return_value=1001):
                self.assertEqual(manage.main(), 1)
                drop.assert_not_called()
            with patch("manage.os.geteuid", return_value=0):
                self.assertEqual(manage.main(), 0)
                drop.assert_called_once()
        self.assertNotIn(self.secret, output.getvalue())
        self.assertEqual(self.client.get("/api/session").status_code, 401)
        self.assertEqual(self.login().status_code, 200)
        with self.core.db() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM meta WHERE key LIKE 'totp_%'").fetchone()[0], 0)

    def test_ipv6_login_throttling_and_normalization(self):
        self.assertEqual(rate_limit_key("::ffff:192.0.2.4"), "192.0.2.4")
        self.assertEqual(rate_limit_key("::1"), "::1")
        for index in range(1, 10):
            r = self.client.post("/api/login", json={"username":"owner", "password":"wrong"},
                                 environ_base={"REMOTE_ADDR": f"2001:db8::{index}"})
            self.assertEqual(r.status_code, 401 if index <= 8 else 429)
        ok = self.client.post("/api/login", json={"username":"owner", "password": self.password},
                              environ_base={"REMOTE_ADDR":"2001:db8:0:1::1"})
        self.assertEqual(ok.status_code, 200)
