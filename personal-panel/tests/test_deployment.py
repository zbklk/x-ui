import codecs
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
import zipfile

import manage
from core import PanelError


class CLIEncodingTests(unittest.TestCase):
    def run_ascii_cli(self, script, stdin=""):
        # Minimal VPS images and SSH environments can disable UTF-8 mode or
        # explicitly set an ASCII PYTHONIOENCODING, even on Python 3.11+.
        env = dict(os.environ, LC_ALL="C", PYTHONCOERCECLOCALE="0",
                   PYTHONUTF8="0", PYTHONIOENCODING="ascii")
        return subprocess.run([sys.executable, "-c", script], env=env,
                              cwd=Path(__file__).resolve().parents[1],
                              input=stdin.encode("utf-8"), capture_output=True, timeout=15)

    def test_acme_install_success_message_does_not_fail_after_files_are_written(self):
        result = self.run_ascii_cli('''
import hashlib,json,sys,tempfile
from pathlib import Path
from unittest.mock import patch
import manage
payload=b"#!/bin/sh\\n"
with tempfile.TemporaryDirectory() as folder:
    root=Path(folder)
    metadata={"acme":{"commit":"test", "files":[{"path":"acme.sh", "sha256":hashlib.sha256(payload).hexdigest()}]}}
    (root/"upstream.json").write_text(json.dumps(metadata),encoding="utf-8")
    with patch.object(manage,"ROOT",root), patch.object(manage,"INSTALL",root), patch.object(manage,"root_only"), patch.object(manage,"download",return_value=payload), patch.object(sys,"argv",["manage.py","install-acme"]):
        status=manage.main()
    assert (root/"acme/acme.sh").read_bytes()==payload
    sys.exit(status)
''')
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8"))
        self.assertIn("acme.sh 已固定到已校验的上游提交", result.stdout.decode("utf-8"))

    def test_chinese_errors_are_readable_and_exception_secrets_stay_hidden(self):
        result = self.run_ascii_cli('''
import sys
from unittest.mock import patch
import manage
with patch.object(manage,"install_acme",side_effect=ValueError("mock-secret-never-print")), patch.object(sys,"argv",["manage.py","install-acme"]):
    sys.exit(manage.main())
''')
        self.assertEqual(result.returncode, 1)
        self.assertIn("操作失败（ValueError）", result.stderr.decode("utf-8"))
        self.assertNotIn(b"mock-secret-never-print", result.stdout + result.stderr)

    def test_help_is_readable_with_ascii_stdio(self):
        result = self.run_ascii_cli('''
import sys
import manage
sys.argv=["manage.py","--help"]
sys.exit(manage.main())
''')
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8"))
        self.assertIn("本机管理工具", result.stdout.decode("utf-8"))

    def test_utf8_input_status_and_child_interpreters(self):
        result = self.run_ascii_cli('''
import subprocess,sys
from unittest.mock import Mock,patch
import manage
def status():
    name=input()
    child=subprocess.run([sys.executable,"-c","import sys; print(sys.stdin.read())"], input=name.encode("utf-8"),capture_output=True,check=True)
    return {"name":name,"child":child.stdout.decode("utf-8").strip()}
with patch.object(manage,"unprivileged_cli"), patch.object(manage,"Core",return_value=Mock(status=status)), patch.object(sys,"argv",["manage.py","status"]):
    sys.exit(manage.main())
''', stdin="中文节点\n")
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8"))
        self.assertEqual(json.loads(result.stdout), {"name": "中文节点", "child": "中文节点"})

    def test_panelctl_overrides_inherited_ascii_for_interpreter_startup(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "venv/bin").mkdir(parents=True)
            (root / "venv/bin/python").symlink_to(sys.executable)
            (root / "manage.py").write_text(
                'import json,locale,sys\nprint(json.dumps({"utf8":sys.flags.utf8_mode,"stdio":sys.stdout.encoding,"files":locale.getpreferredencoding(False)}))\n',
                encoding="utf-8")
            source = (Path(__file__).resolve().parents[1] / "deploy/panelctl").read_text(encoding="utf-8")
            wrapper = root / "panelctl"
            wrapper.write_text(source.replace("/opt/personal-panel", str(root)), encoding="utf-8")
            env = dict(os.environ, LC_ALL="C", PYTHONCOERCECLOCALE="0",
                       PYTHONUTF8="0", PYTHONIOENCODING="ascii")
            result = subprocess.run(["bash", str(wrapper), "status"], env=env,
                                    capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8"))
            actual = json.loads(result.stdout)
            self.assertEqual(actual["utf8"], 1)
            for key in ("stdio", "files"):
                self.assertEqual(codecs.lookup(actual[key]).name, "utf-8")


class CoreDownloadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_checksum_mismatch_never_installs_core(self):
        with patch.object(manage, 'INSTALL', self.root), patch.object(manage, 'root_only'), patch.object(manage, 'download', return_value=b'tampered download'):
            with self.assertRaisesRegex(PanelError, 'SHA-256'):
                manage.core_install(types.SimpleNamespace(action='install'))
        self.assertFalse((self.root / 'core/xray').exists())

    def test_failed_upgrade_restores_previous_binary(self):
        folder = self.root / 'core'
        folder.mkdir()
        (folder / 'xray').write_bytes(b'old-tested-binary')
        data = io.BytesIO()
        with zipfile.ZipFile(data, 'w') as z:
            z.writestr('xray', b'new-binary')
            z.writestr('../../should-not-extract', b'do not extract this')
        payload = data.getvalue()
        asset = {'name': 'Xray-linux-64.zip', 'digest': 'sha256:' + hashlib.sha256(payload).hexdigest(), 'browser_download_url': 'https://github.com/XTLS/Xray-core/test.zip'}
        release = json.dumps({'tag_name': 'test', 'assets': [asset]}).encode()
        failed = subprocess.CalledProcessError(1, 'systemctl')
        with patch.object(manage, 'INSTALL', self.root), patch.object(manage, 'root_only'), patch.object(manage.platform, 'machine', return_value='x86_64'), patch.object(manage, 'check_core'), patch.object(manage, 'download', side_effect=[release, payload]), patch.object(manage, 'service', side_effect=[failed, None]):
            with self.assertRaisesRegex(PanelError, '恢复前一'):
                manage.core_install(types.SimpleNamespace(action='update'))
        self.assertEqual((folder / 'xray').read_bytes(), b'old-tested-binary')
        self.assertFalse((self.root / 'should-not-extract').exists())


class AcmeRenewalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        source = (Path(__file__).resolve().parents[1] / 'deploy/acme-renew.sh').read_text()
        source = source.replace('/opt/personal-panel/acme', str(self.root / 'acme')).replace('/var/lib/personal-acme', str(self.root / 'data')).replace('/var/lib/personal-panel-tls', str(self.root / 'tls'))
        (self.root / 'renew.sh').write_text(source)
        (self.root / 'data').mkdir()
        (self.root / 'acme').mkdir()
        fake = self.root / 'acme/acme.sh'
        fake.write_text('''#!/bin/bash
set -e
printf '%s\\n' "$*" >> "$FAKE_ROOT/calls"
if [[ "$*" == *" --issue "* ]]; then
  mkdir -p "$FAKE_ROOT/data/certs/panel.example.com_ecc"
  echo "Le_Domain=panel.example.com" > "$FAKE_ROOT/data/certs/panel.example.com_ecc/panel.example.com.conf"
  [[ "${FAKE_ISSUE_FAIL:-0}" == 0 ]] || exit 42
fi
if [[ "$*" == *" --renew "* ]]; then exit "${FAKE_RENEW_RESULT:-2}"; fi
''')
        fake.chmod(0o755)
        self.env = dict(os.environ, CF_Token='dummy-token-never-sent', CF_Zone_ID='0'*32, PANEL_DOMAIN='panel.example.com', FAKE_ROOT=str(self.root))

    def tearDown(self):
        self.tmp.cleanup()

    def run_script(self, **extra):
        return subprocess.run(['bash', str(self.root / 'renew.sh')], env=dict(self.env, **extra), capture_output=True, text=True)

    def test_initial_issue_install_then_skipped_renewal(self):
        self.assertEqual(self.run_script().returncode, 0)
        calls = (self.root / 'calls').read_text()
        self.assertIn('--issue --dns dns_cf', calls)
        self.assertIn('--keylength ec-384', calls)
        self.assertNotIn('--force', calls)
        self.assertIn('--install-cert', calls)
        self.assertNotIn('dummy-token', calls)
        self.assertEqual(self.run_script().returncode, 0)
        calls = (self.root / 'calls').read_text()
        self.assertEqual(calls.count('--install-cert'), 1)
        self.assertIn('--renew', calls)

    def test_failed_renewal_is_not_hidden(self):
        self.assertEqual(self.run_script().returncode, 0)
        self.assertEqual(self.run_script(FAKE_RENEW_RESULT='1').returncode, 1)

    def test_failed_initial_issue_does_not_mark_certificate_installed(self):
        self.assertEqual(self.run_script(FAKE_ISSUE_FAIL='1').returncode, 42)
        self.assertFalse((self.root / 'data/panel.example.com.installed').exists())
        # The real ACME client writes .conf before DNS validation.
        self.assertEqual(self.run_script().returncode, 0)
        calls = (self.root / 'calls').read_text()
        self.assertEqual(calls.count('--issue'), 2)
        self.assertEqual(calls.count('--install-cert'), 1)

    def test_standalone_uses_the_same_supported_key_and_no_dns_hook(self):
        result = self.run_script(PANEL_ACME_MODE="standalone", CF_Token="", CF_Zone_ID="")
        self.assertEqual(result.returncode, 0, result.stderr)
        issue = (self.root / 'calls').read_text().splitlines()[0]
        self.assertIn("--issue --standalone -d panel.example.com --keylength ec-384", issue)
        self.assertNotIn("--dns", issue)
        self.assertNotIn("--force", issue)

    def test_retry_after_successful_issue_only_installs_existing_pair(self):
        cache = self.root / "data/certs/panel.example.com_ecc"
        cache.mkdir(parents=True)
        (cache / "panel.example.com.conf").write_text("Le_Domain=panel.example.com\n")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1",
                        "-nodes", "-days", "1", "-subj", "/CN=panel.example.com",
                        "-keyout", str(cache / "panel.example.com.key"), "-out", str(cache / "fullchain.cer")],
                       check=True, capture_output=True)
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = (self.root / 'calls').read_text()
        self.assertNotIn("--issue", calls)
        self.assertEqual(calls.count("--install-cert"), 1)

    @unittest.skipUnless(os.environ.get("GITHUB_ACTIONS") == "true" or os.environ.get("ACME_TEST_SCRIPT"),
                         "Set ACME_TEST_SCRIPT to a local copy of the pinned acme.sh for the offline key test")
    def test_pinned_acme_accepts_our_keylength_without_contacting_a_ca(self):
        # --create-domain-key shares --issue's key policy. No DNS, account
        # registration or ACME orders are needed for this compatibility check.
        self.assertEqual(self.run_script().returncode, 0)
        args = shlex.split((self.root / "calls").read_text().splitlines()[0])
        meta = json.loads((manage.ROOT / "upstream.json").read_text())["acme"]
        pin = next(item for item in meta["files"] if item["path"] == "acme.sh")
        local = os.environ.get("ACME_TEST_SCRIPT")
        script = Path(local).read_bytes() if local else manage.download(
            f"https://raw.githubusercontent.com/acmesh-official/acme.sh/{meta['commit']}/acme.sh", 2 * 1024 * 1024)
        self.assertEqual(hashlib.sha256(script).hexdigest(), pin["sha256"])
        path = self.root / "acme/acme.sh"
        path.write_bytes(script)
        folder = self.root / "data/certs/panel.example.com_ecc"
        result = subprocess.run(["sh", str(path), *args[:args.index("--issue")],
                                 "--create-domain-key", "-d", "panel.example.com",
                                 "--keylength", args[args.index("--keylength") + 1]],
                                env={"PATH": os.environ["PATH"], "HOME": str(self.root)},
                                timeout=20, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        key = folder / "panel.example.com.key"
        self.assertGreater(key.stat().st_size, 0)

        # Exercise the real install-cert and reload hook with a short-lived
        # local certificate. Never pass --issue or DNS credentials to this client.
        tls = self.root / "tls"
        tls.mkdir()
        hook = self.root / "cert-deployed.sh"
        hook.write_text((manage.ROOT / "deploy/cert-deployed.sh").read_text().replace(
            "/var/lib/personal-panel-tls", str(tls)))
        hook.chmod(0o755)
        subprocess.run(["openssl", "req", "-x509", "-key", str(key), "-days", "1",
                        "-subj", "/CN=panel.example.com", "-addext", "subjectAltName=DNS:panel.example.com",
                        "-out", str(folder / "fullchain.cer")], check=True, capture_output=True)
        install = shlex.split((self.root / "calls").read_text().splitlines()[1])
        self.assertIn("--install-cert", install)
        self.assertNotIn("--issue", install)
        install[install.index("--reloadcmd") + 1] = str(hook)
        result = subprocess.run(["sh", str(path), *install], timeout=20, capture_output=True, text=True,
                                env={"PATH": os.environ["PATH"], "HOME": str(self.root)})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((tls / "reload.trigger").exists())
        self.assertTrue((tls / "key.pem").read_bytes() == key.read_bytes())
        self.assertEqual((tls / "fullchain.pem").read_bytes(), (folder / "fullchain.cer").read_bytes())
        self.assertEqual((tls / "key.pem").stat().st_mode & 0o777, 0o640)


class AcmeServiceTests(unittest.TestCase):
    def test_systemctl_wait_exceeds_acme_unit_only_for_issuance(self):
        with patch.object(manage.subprocess, "run") as run:
            manage.service("start", "personal-acme.service")
            self.assertGreater(run.call_args.kwargs["timeout"], 600)
            manage.service("restart", "personal-panel.service")
            self.assertEqual(run.call_args.kwargs["timeout"], 90)

    def test_failed_issuance_reports_unit_and_safe_hint_only(self):
        failure = subprocess.CalledProcessError(1, "systemctl", stderr="private-token")
        with patch.object(manage, "service", side_effect=failure) as service, \
                patch.object(manage.subprocess, "run", return_value=types.SimpleNamespace(
                    stdout="--keylength ec-256 is no longer recommended, please use ec-384 instead.\nprivate-token")):
            with self.assertRaisesRegex(PanelError, "ec-256") as error:
                manage.start_acme()
        self.assertIn("personal-acme.service", str(error.exception))
        self.assertNotIn("private-token", str(error.exception))
        service.assert_called_once_with("start", "personal-acme.service")

    def test_timer_failure_is_distinct_from_issue_failure(self):
        with patch.object(manage, "service", side_effect=[None, subprocess.CalledProcessError(1, "systemctl")]):
            with self.assertRaisesRegex(PanelError, "personal-acme.timer"):
                manage.start_acme()


class SecurityDefaultTests(unittest.TestCase):
    def test_new_installer_binds_private_http_until_https_is_ready(self):
        script = (Path(__file__).resolve().parents[2] / "install-personal.sh").read_text()
        self.assertIn("PANEL_ACCESS=private", script)
        self.assertIn("PANEL_BIND=127.0.0.1:54322", script)
        self.assertIn("publish_after_https", script)

    def test_legacy_installer_verifies_https_certificates(self):
        script = (Path(__file__).resolve().parents[2] / "install.sh").read_text()
        self.assertNotIn("--no-check-certificate", script)
        self.assertIn("--https-only", script)
        self.assertIn("ca-certificates", script)


if __name__ == '__main__':
    unittest.main()
