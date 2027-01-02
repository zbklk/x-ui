"""Disposable GitHub-hosted Ubuntu installation check. No access to a user's VPS."""
import base64
import hashlib
from http.cookiejar import CookieJar
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
from urllib.request import build_opener, HTTPCookieProcessor, ProxyHandler, Request
import uuid

BASE = "3230c29fc71f59bb9ccc4af6002e254e48a4ba8c"
UPGRADES = {
    "upgrade": (BASE, "0.5.0"),
    "dev-upgrade": ("f366821917620fbfffd5bc30c316d65b6989d363", "0.5.1-dev"),
}
PORT = 55322
ROOT = Path(__file__).resolve().parents[2]
CORE = "/opt/personal-panel/core/sing-box"
CONFIG = "/var/lib/personal-core/config.json"


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def root(*args):
    return output("sudo", "-n", *args)


def pid():
    return output("systemctl", "show", "personal-core.service", "-p", "MainPID", "--value")


def install(script, sha, job_token):
    # Hosted runners can exhaust GitHub's shared anonymous API limit. Scope the
    # job's read-only credential to api.github.com, never to release downloads.
    with tempfile.TemporaryDirectory() as folder:
        auth = Path(folder) / "api.netrc"
        auth.touch(mode=0o600)
        auth.write_text("machine api.github.com login x-access-token password " + job_token + "\n")
        (Path(folder) / ".curlrc").write_text(f'netrc-optional\nnetrc-file = "{auth}"\n')
        subprocess.run(["sudo", "-n", "env", "CURL_HOME=" + folder, "PANEL_SOURCE_REF=" + sha,
                        "PANEL_ACCESS=private", f"PANEL_PORT={PORT}", "bash", str(script)],
                       check=True, stdin=subprocess.DEVNULL, timeout=420)
    assert Path("/opt/personal-panel/SOURCE_COMMIT").read_text().strip() == sha
    assert root("panelctl", "access", "check")
    for unit in ("personal-panel.service", "personal-core.service", "personal-panel-maintain.timer"):
        assert output("systemctl", "is-active", unit) == "active"
    assert output(CORE, "version").splitlines()[0] == "sing-box version 1.14.4"


class Client:
    def __init__(self, password, version):
        self.opener = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
        self.csrf = ""
        self.csrf = self.request("login", {"username": "owner", "password": password})["csrf"]
        assert self.request("state")["status"]["version"] == version

    def request(self, path, data=None, *, raw=False):
        req = Request(f"http://127.0.0.1:{PORT}/api/" + path, headers={
            "Content-Type": "application/json", "X-CSRF-Token": self.csrf},
            data=json.dumps(data).encode() if data is not None else None)
        with self.opener.open(req, timeout=10) as response:
            return response.read() if raw else json.load(response)

    def add_node(self):
        keys = self.request("keypair", {})
        prev = pid()
        node = {"protocol": "vless-reality", "listen": "127.0.0.1", "address": "example.com",
                "sni": "example.com", "dest": "example.com", "clients": [{"secret": str(uuid.uuid4())}], **keys}
        result = self.request("nodes", node)
        assert result["port"] not in (443, PORT, 18387)
        for _ in range(60):
            if pid() not in ("0", prev) and output("systemctl", "is-active", "personal-core.service") == "active":
                break
            time.sleep(.2)
        else:
            raise AssertionError("Core did not pick up a new inbound")
        n = self.request("state")["state"]["nodes"][-1]
        assert n["port"] == result["port"] and n["id"] == result["id"]
        path = n["id"] + "/" + n["clients"][0]["id"]
        assert b"<svg" in self.request("qr/" + path, raw=True)
        return self.request("share/" + path)["link"]

    def snapshot(self):
        data = self.request("state")
        paths = [n["id"] + "/" + c["id"] for n in data["state"]["nodes"] for c in n["clients"]]
        links = [self.request("share/" + path)["link"] for path in paths]
        qr = [hashlib.sha256(self.request("qr/" + path, raw=True)).digest() for path in paths]
        return (data["state"], data["usage"], links, qr, root("sha256sum", CONFIG, CORE), pid())


def main(scenario):
    if (os.getenv("RUNNER_ENVIRONMENT") != "github-hosted" or os.getenv("GITHUB_ACTIONS") != "true"
            or os.getenv("GITHUB_REPOSITORY") != "zbklk/x-ui"
            or os.getenv("GITHUB_REF") not in ("refs/heads/main", "refs/heads/dev/panel-0.5-compatible")
            or scenario not in ("fresh", *UPGRADES) or os.geteuid() == 0):
        sys.exit("This test runs only in the hosted installation workflow for approved branches")
    job_token = os.environ.pop("CI_REPO_READ_TOKEN")
    for target in ("/opt/personal-panel", "/etc/personal-panel", "/var/lib/personal-panel", "/var/lib/personal-core"):
        root("test", "!", "-e", target)
    sha = os.environ["GITHUB_SHA"]
    assert sha == output("git", "rev-parse", "HEAD")
    subprocess.run(["git", "diff", "--exit-code", BASE, "HEAD", "--", *(
        "personal-panel/" + p for p in ("singbox.py", "singbox-source.json", "upstream.json", "stats_rpc.py",
        "core_deploy.py", "ownsite.py", "site_server.py", "requirements.txt", "deploy/*.service",
        "deploy/*.path", "deploy/*.timer", "deploy/*.sh"))], check=True)
    script = ROOT / "install-personal.sh"
    assert 'ref=${PANEL_SOURCE_REF:-main}' in script.read_text()
    password = secrets.token_urlsafe(24)
    if scenario in UPGRADES:
        previous_sha, previous_version = UPGRADES[scenario]
        with tempfile.TemporaryDirectory() as folder:
            previous = Path(folder) / "previous.sh"
            previous.write_bytes(subprocess.check_output(["git", "show", previous_sha + ":install-personal.sh"]))
            install(previous, previous_sha, job_token)
    else:
        install(script, sha, job_token)
    subprocess.run(["sudo", "-n", "panelctl", "admin", "--username", "owner"],
                   input=(password + "\n") * 2, text=True, capture_output=True, check=True, timeout=30)
    if scenario in UPGRADES:
        old = Client(password, previous_version)
        old.add_node()
        backup = old.request("backup")
        cid = backup["state"]["nodes"][0]["clients"][0]["id"]
        backup["usage"] = {cid: {"up": 123456, "down": 987654}}
        old.request("restore", backup)
        before = old.snapshot()
        assert before[1] == backup["usage"]
        install(script, sha, job_token)
    current = Client(password, "0.5.1")
    if scenario in UPGRADES:
        assert before == current.snapshot(), "Account, nodes, traffic, links, QR, config, binary or PID changed"
        print("Existing credentials, settings, usage, URI, QR, compiled configuration, core binary and PID preserved")
    current.add_node()
    after = current.snapshot()
    if scenario in UPGRADES:
        assert before[0]["nodes"] == after[0]["nodes"][:1] and after[1][cid] == before[1][cid]
        assert after[2][0] == before[2][0] and after[3][0] == before[3][0]
        print("Existing link, QR and nonzero uploads/downloads preserved after a second node was created")
    assert base64.b64decode(current.request("export/base64", raw=True)).decode().splitlines() == after[2]
    assert json.loads(root("panelctl", "doctor", "--json"))["ok"]
    assert current.snapshot() == after
    print(f"{scenario}: local login, REALITY creation, share URL, QR, export and doctor passed")


if __name__ == "__main__":
    main(sys.argv[1])
