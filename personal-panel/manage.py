#!/usr/bin/env python3
"""Local-only administration. Privileged operations are never exposed to the web API."""
from __future__ import annotations

import argparse
import getpass
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import pwd
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.request import Request, urlopen
from urllib.request import build_opener, ProxyHandler, HTTPSHandler
from urllib.parse import urlsplit
import zipfile

from accounts import disable_totp, save_admin, validate_password, validate_username
from core import Core, PanelError, atomic_write, host, node_socket_types, parse_certificate, system_metrics
from access import AccessPolicy, DEFAULT_HOSTS, access_url, make_bind, validate_base_path

ROOT = Path(__file__).resolve().parent
INSTALL = Path("/opt/personal-panel")
PANEL_ENV = Path("/etc/personal-panel/panel.env")
CLOUDFLARE_ENV = Path("/etc/personal-panel/cloudflare.env")
SYSCTL_FILE = Path("/etc/sysctl.d/99-personal-panel.conf")

DNS_PROVIDERS = {
    "cloudflare": ("dns_cf", [("CF_Token", "Cloudflare API Token（输入不显示）：", True, r"[A-Za-z0-9_-]{20,512}"),
                              ("CF_Zone_ID", "该域名所属 Cloudflare Zone ID：", False, r"[0-9a-fA-F]{32}")]),
    "dnspod": ("dns_dp", [("DP_Id", "DNSPod API ID：", False, r"[A-Za-z0-9_-]{1,128}"),
                          ("DP_Key", "DNSPod API Token（输入不显示）：", True, r"[A-Za-z0-9_-]{16,256}")]),
    "alidns": ("dns_ali", [("Ali_Key", "阿里云 AccessKey ID：", False, r"[A-Za-z0-9_-]{8,128}"),
                           ("Ali_Secret", "阿里云 AccessKey Secret（输入不显示）：", True, r"[A-Za-z0-9_-]{16,256}")]),
    "porkbun": ("dns_porkbun", [("PORKBUN_API_KEY", "Porkbun API Key（输入不显示）：", True, r"[A-Za-z0-9_-]{16,256}"),
                                ("PORKBUN_SECRET_API_KEY", "Porkbun Secret API Key（输入不显示）：", True, r"[A-Za-z0-9_-]{16,256}")]),
}


def root_only():
    if os.geteuid() != 0:
        raise PanelError("此操作需要 sudo / root")


def download(url, limit=100 * 1024 * 1024):
    if not url.startswith("https://"):
        raise PanelError("下载地址必须使用 HTTPS")
    with urlopen(Request(url, headers={"User-Agent": "zbklk-personal-panel/0.6"}), timeout=60) as response:
        if not response.geturl().startswith("https://"):
            raise PanelError("拒绝非 HTTPS 下载重定向")
        content = response.read(limit + 1)
    if len(content) > limit:
        raise PanelError("下载内容超过大小限制")
    return content


def service(*args, check=True):
    # DNS propagation can take longer than the normal service timeout. Wait
    # for the result of the oneshot unit (TimeoutStartSec=600) before retrying.
    timeout = 630 if args == ("start", "personal-acme.service") else 90
    return subprocess.run(["systemctl", *args], check=check, capture_output=True, text=True, timeout=timeout)


def check_core(path):
    user = pwd.getpwnam("personal-panel")
    permissions = {"user": user.pw_uid, "group": user.pw_gid, "extra_groups": [], "umask": 0o077}
    subprocess.run([str(path), "version"], capture_output=True, check=True, timeout=10, **permissions)
    config = Path(os.environ.get("PANEL_XRAY_DIR", "/var/lib/personal-xray")) / "config.json"
    if config.exists():
        result = subprocess.run([str(path), "run", "-test", "-config", str(config)], capture_output=True, timeout=15, **permissions)
        if result.returncode:
            raise PanelError("新核心无法通过现有配置校验，已保留原核心")


def core_install(args):
    root_only()
    folder = INSTALL / "core"
    folder.mkdir(mode=0o755, exist_ok=True)
    arch = {"x86_64": "Xray-linux-64.zip", "aarch64": "Xray-linux-arm64-v8a.zip"}.get(platform.machine())
    if not arch:
        raise PanelError("目前只支持 Linux amd64 / arm64")
    if args.action == "install":
        metadata = json.loads((ROOT / "upstream.json").read_text(encoding="utf-8"))["xray"]
    else:
        metadata = json.loads(download("https://api.github.com/repos/XTLS/Xray-core/releases/latest", 2 * 1024 * 1024))
    asset = next((a for a in metadata["assets"] if a["name"] == arch), None)
    if not asset or not re.fullmatch(r"sha256:[0-9a-f]{64}", asset.get("digest", "")):
        raise PanelError("上游未提供有效 SHA-256，拒绝安装")
    expected = asset["digest"].split(":")[1]
    blob = download(asset["browser_download_url"])
    if hashlib.sha256(blob).hexdigest() != expected:
        raise PanelError("Xray 下载的 SHA-256 不匹配，拒绝安装")
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        info = archive.getinfo("xray")
        if info.file_size > 100 * 1024 * 1024:
            raise PanelError("核心文件大小异常")
        executable = archive.read(info)  # Only this exact file; no archive path extraction.
    candidate = folder / "xray.candidate"
    atomic_write(candidate, executable, 0o755)
    try:
        check_core(candidate)
        active, previous = folder / "xray", folder / "xray.previous"
        if active.exists():
            atomic_write(previous, active.read_bytes(), 0o755)
        os.replace(candidate, active)
        if args.action == "update":
            try:
                service("restart", "personal-xray.service")
                time.sleep(1)
                service("is-active", "--quiet", "personal-xray.service")
            except subprocess.SubprocessError:
                if previous.exists():
                    atomic_write(active, previous.read_bytes(), 0o755)
                    service("restart", "personal-xray.service", check=False)
                raise PanelError("核心启动失败，已恢复前一二进制；请检查服务日志") from None
        print("Xray 已安装：", metadata["tag_name"], "（SHA-256 已验证）")
    finally:
        candidate.unlink(missing_ok=True)


def core_rollback():
    root_only()
    active, previous = INSTALL / "core/xray", INSTALL / "core/xray.previous"
    if not previous.exists():
        raise PanelError("没有上一个核心版本")
    check_core(previous)
    old, replacement = active.read_bytes(), previous.read_bytes()
    atomic_write(active, replacement, 0o755)
    try:
        service("restart", "personal-xray.service")
        time.sleep(1)
        service("is-active", "--quiet", "personal-xray.service")
    except subprocess.SubprocessError:
        atomic_write(active, old, 0o755)
        service("restart", "personal-xray.service", check=False)
        raise PanelError("旧核心启动失败，已撤销此次回滚") from None
    atomic_write(previous, old, 0o755)
    print("已回滚到前一个 Xray 核心")


def install_acme():
    root_only()
    metadata = json.loads((ROOT / "upstream.json").read_text(encoding="utf-8"))["acme"]
    folder = INSTALL / "acme"
    for item in metadata["files"]:
        content = download(f"https://raw.githubusercontent.com/acmesh-official/acme.sh/{metadata['commit']}/{item['path']}", 2 * 1024 * 1024)
        if hashlib.sha256(content).hexdigest() != item["sha256"]:
            raise PanelError("acme.sh 源文件 SHA-256 不匹配")
        atomic_write(folder / item["path"], content, 0o755)
    print("acme.sh 已固定到已校验的上游提交")


def env_values(path):
    if not path.exists():
        return {}
    values = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            values[k] = v
    return values


def discover_public_address():
    """Use SSH and local interfaces, without sending requests to IP lookup sites."""
    import ipaddress
    candidates = []
    ssh = os.environ.get("SSH_CONNECTION", "").split()
    if len(ssh) == 4:
        candidates.append(ssh[2])
    try:
        result = subprocess.run(["ip", "-j", "address", "show", "scope", "global"],
                                capture_output=True, text=True, timeout=3, check=True)
        candidates.extend(a["local"] for interface in json.loads(result.stdout)
                          for a in interface.get("addr_info", []) if a.get("local"))
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    valid = []
    for candidate in candidates:
        try:
            address = ipaddress.ip_address(candidate)
            if address.is_global:
                valid.append(address)
        except ValueError:
            continue
    valid.sort(key=lambda a: a.version)
    return str(valid[0]) if valid else ""


def open_management_firewall(port, old_port=None):
    ufw = shutil.which("ufw")
    if ufw:
        try:
            result = subprocess.run([ufw, "status"], capture_output=True, text=True, timeout=10,
                                    check=True, env=dict(os.environ, LC_ALL="C"))
            if "Status: active" not in result.stdout:
                return "UFW 未启用，不修改其状态；如有云防火墙，请放行 TCP " + str(port)
            subprocess.run([ufw, "allow", f"{port}/tcp", "comment", "Personal Panel management"],
                           capture_output=True, text=True, timeout=15, check=True)
            note = "已在 UFW 放行 TCP " + str(port) + "；如有云防火墙仍需同步放行"
            if old_port and old_port != port:
                note += f"（如需关闭旧端口，可运行 sudo ufw delete allow {old_port}/tcp）"
            return note
        except (OSError, subprocess.SubprocessError):
            return "UFW 未能自动放行；请手动检查本机及云防火墙的 TCP " + str(port) + " 规则"
    firewall_cmd = shutil.which("firewall-cmd")
    if firewall_cmd:
        try:
            state = subprocess.run([firewall_cmd, "--state"], capture_output=True, text=True, timeout=10, check=False)
            if state.returncode == 0 and "running" in state.stdout:
                subprocess.run([firewall_cmd, "--permanent", f"--add-port={port}/tcp"], capture_output=True, text=True, timeout=15, check=True)
                subprocess.run([firewall_cmd, "--reload"], capture_output=True, text=True, timeout=15, check=True)
                return "已在 firewalld 放行 TCP " + str(port) + "；如有云防火墙仍需同步放行"
        except (OSError, subprocess.SubprocessError):
            return "firewalld 未能自动放行；请手动检查本机及云防火墙的 TCP " + str(port) + " 规则"
    return "未检测到 UFW / firewalld；如有其他本机防火墙或云防火墙，请放行管理端口 TCP " + str(port)


def panel_health(policy):
    address = str(policy.address)
    if policy.address.is_unspecified:
        address = "::1" if policy.address.version == 6 else "127.0.0.1"
    host_part = f"[{address}]" if ":" in address else address
    scheme = "https" if policy.tls else "http"
    url = f"{scheme}://{host_part}:{policy.port}/healthz"
    # This is only a local startup check. Certificate trust is handled by browsers.
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=ssl._create_unverified_context()))
    for _ in range(12):
        try:
            with opener.open(url, timeout=.5) as response:
                if response.status == 200 and json.loads(response.read(1024)).get("ok") is True:
                    return
        except (OSError, ValueError):
            pass
        time.sleep(.25)
    raise PanelError("面板未通过本机启动检查")


def show_access(values):
    policy = AccessPolicy.from_env(values)
    address = values.get("PANEL_PUBLIC_ADDRESS", "")
    print("访问模式：" + ("公网 HTTPS 直连" if policy.mode == "public" else "本机 / SSH 隧道"))
    print("面板地址：" + access_url(policy, address))
    print("监听地址：" + policy.bind)
    print("来源范围：" + values.get("PANEL_ALLOWED_CLIENTS", "默认"))
    if policy.base_path:
        print("隐蔽路径：" + policy.base_path + "（根路径返回 404）")
    if policy.strict_host:
        print("严格域名校验：已开启（拒绝裸 IP Host 访问）")
    if policy.mode == "public" and not policy.tls:
        print("当前为 HTTP 明文连接；可通过 panelctl cert DOMAIN --panel-https 启用 HTTPS。")
    return policy


def configure_access(args):
    root_only()
    if not PANEL_ENV.exists():
        raise PanelError("请先安装 Personal Panel")
    values = env_values(PANEL_ENV)
    if args.mode in ("show", "check"):
        policy = show_access(values)
        if args.mode == "check":
            panel_health(policy)
        return
    original = PANEL_ENV.read_bytes()
    previous = dict(values)
    try:
        previous_port = urlsplit("//" + values.get("PANEL_BIND", "127.0.0.1:54322")).port or 54322
        port = args.port if args.port is not None else previous_port
        address = host(args.address) if args.address else values.get("PANEL_PUBLIC_ADDRESS", "") or discover_public_address()
        if args.listen:
            listen = args.listen
        elif args.mode == "private":
            listen = "127.0.0.1"
        elif previous.get("PANEL_ACCESS") == "public" and previous.get("PANEL_PUBLIC_ADDRESS"):
            listen = urlsplit("//" + previous.get("PANEL_BIND", "0.0.0.0:54322")).hostname
        else:
            listen = "::" if ":" in address else "0.0.0.0"
        values.update(PANEL_ACCESS=args.mode, PANEL_BIND=make_bind(listen, port))
        if args.allow_client:
            values["PANEL_ALLOWED_CLIENTS"] = ",".join(["127.0.0.0/8", "::1/128"] + args.allow_client)
        elif previous.get("PANEL_ACCESS") != args.mode or "PANEL_ALLOWED_CLIENTS" not in values:
            values["PANEL_ALLOWED_CLIENTS"] = "0.0.0.0/0,::/0" if args.mode == "public" else "127.0.0.0/8,::1/128"
        allowed_hosts = list(DEFAULT_HOSTS) + values.get("PANEL_ALLOWED_HOSTS", "").split(",")
        if address:
            values["PANEL_PUBLIC_ADDRESS"] = address
            allowed_hosts.append(address)
        values["PANEL_ALLOWED_HOSTS"] = ",".join(dict.fromkeys(h for h in allowed_hosts if h))
        if getattr(args, "random_path", False):
            values["PANEL_BASE_PATH"] = "/p-" + secrets.token_hex(6)
        elif getattr(args, "clear_base_path", False):
            values.pop("PANEL_BASE_PATH", None)
        elif getattr(args, "base_path", None) is not None:
            cleaned = validate_base_path(args.base_path)
            if cleaned:
                values["PANEL_BASE_PATH"] = cleaned
            else:
                values.pop("PANEL_BASE_PATH", None)
        if getattr(args, "strict_host", False):
            values["PANEL_STRICT_HOST"] = "on"
        elif getattr(args, "no_strict_host", False):
            values["PANEL_STRICT_HOST"] = "off"
        if args.http:
            values["PANEL_TLS"] = "off"
        elif args.https:
            values["PANEL_TLS"] = "on"
        values.setdefault("PANEL_TLS", "off")
        if args.mode == "public" and values["PANEL_TLS"] != "on":
            raise PanelError("禁止公网 HTTP 管理；请先用 panelctl cert 域名 --panel-https 配置证书，或使用私有模式")
        policy = AccessPolicy.from_env(values)
        if port == int(values.get("PANEL_STATS_PORT", "18387")):
            raise PanelError("管理端口不能与统计端口相同")
        if port == int(values.get("PANEL_SITE_PORT", "0")):
            raise PanelError("管理端口不能与自有小站端口相同")
        if policy.tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            cert_folder = Path(values.get("PANEL_TLS_DIR", "/var/lib/personal-panel-tls"))
            context.load_cert_chain(cert_folder / "fullchain.pem", cert_folder / "key.pem")
    except (ValueError, OSError) as error:
        if isinstance(error, PanelError):
            raise
        raise PanelError("访问设置不正确，请检查端口（1024–65535）、监听 IP、路径前缀、来源范围或证书") from None
    atomic_write(PANEL_ENV.with_suffix(".env.previous"), original, 0o600)
    atomic_write(PANEL_ENV, "".join(f"{k}={v}\n" for k, v in values.items()), 0o600)
    if not args.no_restart:
        try:
            service("restart", "personal-panel.service")
            panel_health(policy)
        except (OSError, PanelError, subprocess.SubprocessError):
            atomic_write(PANEL_ENV, original, 0o600)
            service("restart", "personal-panel.service", check=False)
            raise PanelError("新访问设置启动失败，已恢复原设置；请检查端口占用和服务日志") from None
    if policy.mode == "public" and not args.no_firewall:
        old_port = previous_port if previous.get("PANEL_ACCESS") == "public" and previous_port != policy.port else None
        if old_port:
            print(open_management_firewall(policy.port, old_port=old_port))
        else:
            print(open_management_firewall(policy.port))
    show_access(values)


def _reset_acme_state():
    CLOUDFLARE_ENV.unlink(missing_ok=True)
    acme_dir = Path("/var/lib/personal-acme")
    if acme_dir.exists():
        for marker in acme_dir.glob("*.installed"):
            marker.unlink(missing_ok=True)
        certs_dir = acme_dir / "certs"
        if certs_dir.exists():
            shutil.rmtree(certs_dir, ignore_errors=True)


def acme_failure_hint(started):
    # Match known diagnostics from this invocation without echoing DNS
    # credentials, TXT challenges, paths or raw third-party error messages.
    try:
        result = subprocess.run(
            ["journalctl", "-u", "personal-acme.service", "--since", "@" + str(started),
             "--no-pager", "-o", "cat", "-n", "60"],
            capture_output=True, text=True, errors="replace", check=False, timeout=5)
        log = result.stdout.lower()
    except (OSError, subprocess.SubprocessError):
        return ""
    hints = (
        ("--keylength ec-256 is no longer recommended", "签发脚本仍指定 ec-256，请更新至 0.6.1 或更高版本。"),
        ("certificate/key validation failed", "新证书或私钥不完整，或两者不匹配。"),
        ("rate limit", "签发请求已限流，请按证书机构提示的时间重试。"),
        ("too many certificates", "证书签发已限流，请按证书机构提示的时间重试。"),
        ("invalid domain", "DNS 服务商未能识别域名，请核对域名所属区域、凭据与授权范围。"),
        ("error adding txt record", "DNS TXT 验证记录写入失败，请检查 DNS 编辑权限和区域设置。"),
        ("timed out waiting for dns", "等待 DNS TXT 生效超时，请检查权威 DNS 解析。"),
        ("permission denied", "证书任务遇到权限错误，请检查服务目录及脚本权限。"),
    )
    return next((hint for pattern, hint in hints if pattern in log), "")


def start_acme():
    print("正在申请或检查证书，DNS 验证可能需要几分钟。", flush=True)
    started = int(time.time())
    logs = "请在本机查看 sudo journalctl -u personal-acme.service -n 40 --no-pager -o cat，勿公开敏感信息。"
    try:
        service("start", "personal-acme.service")
    except subprocess.TimeoutExpired:
        raise PanelError("等待证书服务超时，请先确认任务状态，避免重复申请。" + logs) from None
    except subprocess.CalledProcessError:
        raise PanelError("证书签发或部署失败。" + acme_failure_hint(started) + logs) from None
    try:
        service("enable", "--now", "personal-acme.timer")
    except subprocess.SubprocessError:
        raise PanelError("证书任务已完成，但自动续签定时器启用失败，请检查 personal-acme.timer。") from None


def certificate(args):
    root_only()
    reset = getattr(args, "reset", False)
    if reset and not getattr(args, "domain", None):
        _reset_acme_state()
        service("disable", "--now", "personal-acme.timer", check=False)
        print("已清理本面板专用 ACME 状态与凭据（不影响旧 x-ui）；之后可运行 sudo panelctl cert 新域名 重新签发。")
        return
    if not getattr(args, "domain", None):
        raise PanelError("请提供域名，或使用 --reset 清理现有证书状态")
    domain = host(args.domain)
    if "." not in domain or ":" in domain or re.fullmatch(r"[\d.]+", domain):
        raise PanelError("需要可公开验证的域名，不能使用 IP 或通配符")
    path = CLOUDFLARE_ENV
    existing = {} if reset else env_values(path)
    # A same-domain 'site' retry must retain the selected DNS backend and SANs.
    wildcard = getattr(args, "wildcard", False) or existing.get("PANEL_CERT_WILDCARD") == "1"
    provider = getattr(args, "provider", None)
    if not provider:
        plugin = existing.get("PANEL_DNS_PROVIDER", "dns_cf")
        provider = "standalone" if existing.get("PANEL_ACME_MODE") == "standalone" else next(
            (name for name, (hook, _) in DNS_PROVIDERS.items() if hook == plugin), None)
    if provider != "standalone" and provider not in DNS_PROVIDERS:
        raise PanelError("支持的证书验证方式：cloudflare、dnspod、alidns、porkbun、standalone")
    if wildcard and provider == "standalone":
        raise PanelError("通配符证书（--wildcard）必须使用 DNS 验证（如 cloudflare / dnspod / alidns / porkbun）")
    if reset:
        _reset_acme_state()
    if existing.get("PANEL_DOMAIN") and existing["PANEL_DOMAIN"] != domain:
        raise PanelError("当前已配置其他域名证书；如需更换域名请附加 --reset（仅重置本面板专用 ACME，不影响旧 x-ui）")
    if not (INSTALL / "acme/acme.sh").exists():
        install_acme()
    env_lines = [f"PANEL_DOMAIN={domain}"]
    if wildcard:
        env_lines.append("PANEL_CERT_WILDCARD=1")
    if provider == "standalone":
        env_lines.append("PANEL_ACME_MODE=standalone")
    else:
        dns_plugin, fields = DNS_PROVIDERS[provider]
        env_lines.append(f"PANEL_DNS_PROVIDER={dns_plugin}")
        same_provider = existing.get("PANEL_ACME_MODE") != "standalone" and existing.get("PANEL_DNS_PROVIDER", "dns_cf") == dns_plugin
        reuse = existing.get("PANEL_DOMAIN") == domain and same_provider and not getattr(args, "replace_token", False)
        for key, prompt, secret, pattern in fields:
            val = existing.get(key, "") if reuse else (getpass.getpass(prompt).strip() if secret else input(prompt).strip())
            if not re.fullmatch(pattern, val):
                raise PanelError(f"{key} 格式不正确")
            env_lines.append(f"{key}={val}")
    # Only this dedicated service receives DNS tokens. The web service cannot read them.
    atomic_write(path, "\n".join(env_lines) + "\n", 0o600)
    start_acme()
    if args.panel_https:
        panel_env = PANEL_ENV
        values = env_values(panel_env)
        values["PANEL_TLS"] = "on"
        values["PANEL_PUBLIC_ADDRESS"] = domain
        hosts = values.get("PANEL_ALLOWED_HOSTS", "localhost,127.0.0.1,[::1]").split(",")
        values["PANEL_ALLOWED_HOSTS"] = ",".join(dict.fromkeys(hosts + [domain]))
        atomic_write(panel_env, "".join(f"{k}={v}\n" for k, v in values.items()), 0o600)
        service("restart", "personal-panel.service")
    scope_desc = f"{domain} 与 *.{domain}" if wildcard else domain
    print(f"证书（{scope_desc}）已配置；专用 systemd timer 会自动续签。凭据未回显，网页用户无权读取。")
    if args.panel_https:
        print("面板已改用 HTTPS，监听范围未改变。请使用证书域名访问；私有模式下仍需 SSH 隧道。")


def cert_deployed():
    root_only()
    cert = Path("/var/lib/personal-panel-tls")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert / "fullchain.pem", cert / "key.pem")
    # A renewal is not complete until the services actually load the installed pair.
    values = env_values(PANEL_ENV)
    folder = values.get("PANEL_CONFIG_DIR", values.get("PANEL_XRAY_DIR", "/var/lib/personal-xray"))
    config = Path(folder) / "config.json"
    if config.exists() and any(key in config.read_text() for key in ('"certificateFile"', '"certificate_path"')):
        atomic_write(config.parent / "reload.trigger", str(time.time_ns()))
        os.chown(config.parent / "reload.trigger", pwd.getpwnam("personal-panel").pw_uid, pwd.getpwnam("personal-panel").pw_gid)
    if values.get("PANEL_TLS") == "on":
        service("reload", "personal-panel.service")
    from ownsite import SITE_ENV
    if SITE_ENV.exists():
        service("try-restart", "personal-site.service")


def admin(args):
    if os.geteuid() == 0:
        user = pwd.getpwnam("personal-panel")
        os.initgroups(user.pw_name, user.pw_gid)
        os.setgid(user.pw_gid)
        os.setuid(user.pw_uid)
    if args.username is not None:
        username = args.username
        validate_username(username)
    else:
        while True:
            username = input("管理员用户名 [admin]：").strip() or "admin"
            try:
                validate_username(username)
                break
            except PanelError as error:
                print(error, file=sys.stderr)
    while True:
        password = getpass.getpass("设置密码（7–128 个字符，输入不显示）：")
        try:
            validate_password(password)
        except PanelError as error:
            print(error, file=sys.stderr)
            continue
        if getpass.getpass("再次输入密码：") == password:
            break
        print("两次密码不一致，请重新设置密码。", file=sys.stderr)
    core = Core()
    with core.db() as db:
        save_admin(db, username, password)
        if getattr(args, "reset_2fa", False):
            disable_totp(db)
    core.audit("本机重设管理员；所有会话失效")
    print("管理员已保存：", username)


def has_admin():
    core = Core()
    with core.db() as db:
        count = db.execute("SELECT count(*) FROM admin").fetchone()[0]
    print("1" if count else "0")


def totp_reset():
    core = Core()
    with core.db() as db:
        disable_totp(db)
    core.audit("本机重置两步验证（2FA）；所有会话失效")
    print("已关闭管理员两步验证（2FA），所有已有会话已失效。")


def maintain_daemon(interval=15):
    stop = threading.Event()

    def handle_stop(signum, frame):
        stop.set()

    signal.signal(signal.SIGTERM, handle_stop)
    signal.signal(signal.SIGINT, handle_stop)
    core = Core()
    while not stop.is_set():
        try:
            core.maintain()
        except Exception as exc:
            print(f"maintain cycle failed: {type(exc).__name__}", file=sys.stderr, flush=True)
        stop.wait(interval)


def _read_panel_state_as_user(values):
    database = Path(values.get("PANEL_DATA_DIR", "/var/lib/personal-panel")) / "panel.sqlite3"
    if not database.exists():
        return {"settings": {}, "nodes": []}
    if os.geteuid() == 0:
        try:
            user = pwd.getpwnam("personal-panel")
            script = (
                "import sqlite3,sys; "
                "db=sqlite3.connect(sys.argv[1], timeout=10); "
                "row=db.execute('SELECT body FROM state WHERE id=1').fetchone(); "
                "print(row[0] if row else '{\"settings\":{},\"nodes\":[]}')"
            )
            result = subprocess.run(
                [sys.executable, "-c", script, str(database)],
                capture_output=True, text=True, timeout=10, check=True,
                user=user.pw_uid, group=user.pw_gid, extra_groups=[], umask=0o077,
            )
            return json.loads(result.stdout)
        except (KeyError, OSError, subprocess.SubprocessError, ValueError):
            pass
    return Core().state()


def _sync_hy2_port_hopping(hops):
    """Apply or clear dedicated nftables / iptables UDP DNAT rules for Hysteria2 port hopping."""
    nft = shutil.which("nft")
    if nft:
        subprocess.run([nft, "delete", "table", "inet", "personal_panel_hy2"], capture_output=True, text=True, check=False)
        if not hops:
            return "无 Hysteria2 端口跳跃规则需要配置"
        rules = ["table inet personal_panel_hy2 {", "  chain prerouting {", "    type nat hook prerouting priority dstnat; policy accept;"]
        for port, rng in hops:
            rules.append(f"    udp dport {rng} redirect to :{port}")
        rules.extend(["  }", "}"])
        proc = subprocess.run([nft, "-f", "-"], input="\n".join(rules) + "\n", capture_output=True, text=True, timeout=15)
        if proc.returncode == 0:
            return f"已通过 nftables 同步 {len(hops)} 条 Hysteria2 端口跳跃规则"
    iptables = shutil.which("iptables")
    if iptables:
        chain = "PERSONAL_PANEL_HY2"
        subprocess.run([iptables, "-t", "nat", "-D", "PREROUTING", "-j", chain], capture_output=True, check=False)
        subprocess.run([iptables, "-t", "nat", "-F", chain], capture_output=True, check=False)
        subprocess.run([iptables, "-t", "nat", "-X", chain], capture_output=True, check=False)
        if not hops:
            return "无 Hysteria2 端口跳跃规则需要配置"
        subprocess.run([iptables, "-t", "nat", "-N", chain], capture_output=True, check=True)
        for port, rng in hops:
            start, end = rng.split("-")
            subprocess.run([iptables, "-t", "nat", "-A", chain, "-p", "udp", "--dport", f"{start}:{end}",
                            "-j", "REDIRECT", "--to-ports", str(port)], capture_output=True, check=True)
        subprocess.run([iptables, "-t", "nat", "-I", "PREROUTING", "-j", chain], capture_output=True, check=True)
        return f"已通过 iptables 同步 {len(hops)} 条 Hysteria2 端口跳跃规则"
    if hops:
        return "未检测到 nftables / iptables，请手动配置 Hysteria2 端口跳跃 UDP DNAT 规则"
    return "无 Hysteria2 端口跳跃规则"


def firewall_sync():
    root_only()
    values = env_values(PANEL_ENV)
    if not values:
        raise PanelError("请先安装 Personal Panel")
    state = _read_panel_state_as_user(values)
    tcp_ports, udp_ports, hops = set(), set(), []
    for node in state.get("nodes", []):
        if not node.get("enabled"):
            continue
        kinds = node_socket_types(node["protocol"])
        if socket.SOCK_STREAM in kinds:
            tcp_ports.add(node["port"])
        if socket.SOCK_DGRAM in kinds:
            udp_ports.add(node["port"])
        if node["protocol"] == "hysteria2" and node.get("port_hopping"):
            hops.append((node["port"], node["port_hopping"]))
    ufw = shutil.which("ufw")
    firewall_cmd = shutil.which("firewall-cmd")
    applied = []
    if ufw:
        status = subprocess.run([ufw, "status"], capture_output=True, text=True, timeout=10,
                                check=False, env=dict(os.environ, LC_ALL="C"))
        if status.returncode == 0 and "Status: active" in status.stdout:
            for p in sorted(tcp_ports):
                subprocess.run([ufw, "allow", f"{p}/tcp", "comment", "Personal Panel inbound"], capture_output=True, check=True)
                applied.append(f"{p}/tcp")
            for p in sorted(udp_ports):
                subprocess.run([ufw, "allow", f"{p}/udp", "comment", "Personal Panel inbound"], capture_output=True, check=True)
                applied.append(f"{p}/udp")
            for _, rng in hops:
                subprocess.run([ufw, "allow", f"{rng.replace('-', ':')}/udp", "comment", "Personal Panel HY2 hop"], capture_output=True, check=True)
                applied.append(f"{rng}/udp")
            print("UFW 已同步放行入站端口：" + (", ".join(applied) if applied else "无启用入站"))
        else:
            print("UFW 未启用，未修改 UFW 状态。")
    elif firewall_cmd:
        status = subprocess.run([firewall_cmd, "--state"], capture_output=True, text=True, timeout=10, check=False)
        if status.returncode == 0 and "running" in status.stdout:
            for p in sorted(tcp_ports):
                subprocess.run([firewall_cmd, "--permanent", f"--add-port={p}/tcp"], capture_output=True, check=True)
                applied.append(f"{p}/tcp")
            for p in sorted(udp_ports):
                subprocess.run([firewall_cmd, "--permanent", f"--add-port={p}/udp"], capture_output=True, check=True)
                applied.append(f"{p}/udp")
            for _, rng in hops:
                subprocess.run([firewall_cmd, "--permanent", f"--add-port={rng}/udp"], capture_output=True, check=True)
                applied.append(f"{rng}/udp")
            subprocess.run([firewall_cmd, "--reload"], capture_output=True, check=True)
            print("firewalld 已同步放行入站端口：" + (", ".join(applied) if applied else "无启用入站"))
        else:
            print("firewalld 未运行，未修改其状态。")
    else:
        print("未检测到 UFW / firewalld；如有云防火墙请同步放行：")
    print("当前启用入站需放行端口：TCP=" + (",".join(map(str, sorted(tcp_ports))) or "无") +
          "  UDP=" + (",".join(map(str, sorted(udp_ports))) or "无"))
    print(_sync_hy2_port_hopping(hops))


def tune_kernel():
    """Apply safe BBR + FQ + 16 MiB UDP/TCP socket buffer sysctl defaults for QUIC/HY2."""
    root_only()
    lines = [
        "# Managed by Personal Panel (panelctl tune)",
        "net.core.rmem_max = 16777216",
        "net.core.wmem_max = 16777216",
        "net.core.rmem_default = 1048576",
        "net.core.wmem_default = 1048576",
        "net.ipv4.tcp_rmem = 4096 87380 16777216",
        "net.ipv4.tcp_wmem = 4096 65536 16777216",
    ]
    bbr_ok = False
    try:
        avail = Path("/proc/sys/net/ipv4/tcp_available_congestion_control").read_text(encoding="utf-8")
        if "bbr" not in avail:
            subprocess.run(["modprobe", "tcp_bbr"], capture_output=True, timeout=5, check=False)
            avail = Path("/proc/sys/net/ipv4/tcp_available_congestion_control").read_text(encoding="utf-8")
        bbr_ok = "bbr" in avail
    except OSError:
        bbr_ok = False
    if bbr_ok:
        lines.insert(1, "net.core.default_qdisc = fq")
        lines.insert(2, "net.ipv4.tcp_congestion_control = bbr")
    atomic_write(SYSCTL_FILE, "\n".join(lines) + "\n", 0o644)
    result = subprocess.run(["sysctl", "-p", str(SYSCTL_FILE)], capture_output=True, text=True, timeout=15, check=False)
    metrics = system_metrics()
    if result.returncode != 0:
        print("部分内核参数受容器/内核限制未能全部生效，已跳过不可写项。")
    print(f"内核网络优化完成：TCP 拥塞控制={metrics.get('tcp_cc', '未知')}，UDP 接收缓冲={metrics.get('rmem_max', 0) // 1048576} MiB，发送缓冲={metrics.get('wmem_max', 0) // 1048576} MiB")


def doctor(args):
    values = env_values(PANEL_ENV)
    report = {"ok": True, "checks": []}

    def add(name, ok, detail):
        report["checks"].append({"name": name, "ok": ok, "detail": detail})
        if not ok:
            report["ok"] = False

    engine = values.get("PANEL_CORE_ENGINE", "sing-box")
    binary = Path(values.get("PANEL_CORE_BINARY", "/opt/personal-panel/core/sing-box"))
    if binary.exists():
        ver = subprocess.run([str(binary), "version"], capture_output=True, text=True, timeout=5, check=False)
        first = ver.stdout.splitlines()[0] if ver.stdout else "unknown"
        has_tags = all(t in ver.stdout for t in ("with_quic", "with_utls", "with_v2ray_api")) if engine == "sing-box" else True
        add("proxy_core", ver.returncode == 0 and has_tags, f"{first} ({'含 QUIC/uTLS/统计' if has_tags else '缺少必需编译标签'})")
    else:
        add("proxy_core", False, f"核心不存在：{binary}")

    for unit in ("personal-panel.service", "personal-core.service", "personal-panel-maintain.service"):
        res = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True, timeout=5, check=False)
        state = res.stdout.strip() or "unknown"
        add(unit, state == "active", state)

    if values:
        try:
            policy = AccessPolicy.from_env(values)
            panel_health(policy)
            add("panel_health", True, access_url(policy, values.get("PANEL_PUBLIC_ADDRESS", "")))
        except Exception as exc:
            add("panel_health", False, str(exc))
    else:
        add("panel_env", False, "未找到 /etc/personal-panel/panel.env")

    stats_port = int(values.get("PANEL_STATS_PORT", "18387"))
    try:
        from stats_rpc import query_stats
        stats = query_stats(stats_port, timeout=1.5)
        add("stats_api", True, f"127.0.0.1:{stats_port} 正常（{len(stats)} 条计数器）")
    except Exception as exc:
        add("stats_api", False, f"127.0.0.1:{stats_port} 不可达（{type(exc).__name__}）")

    cert_path = Path(values.get("PANEL_TLS_DIR", "/var/lib/personal-panel-tls")) / "fullchain.pem"
    if cert_path.exists():
        try:
            info = parse_certificate(cert_path)
            days = int((info["expires_at"] - time.time()) / 86400)
            add("certificate", days > 7, f"{', '.join(info['names'])}（剩余 {days} 天）")
        except Exception as exc:
            add("certificate", False, f"证书解析失败：{exc}")
    else:
        expected = values.get("PANEL_TLS") == "on" or CLOUDFLARE_ENV.exists()
        add("certificate", not expected, "尚未部署证书，请查看 personal-acme.service 日志" if expected
            else "未配置（仅使用 REALITY / SS2022 时无需证书）")

    metrics = system_metrics()
    tcp_cc = metrics.get("tcp_cc", "unknown")
    rmem = metrics.get("rmem_max", 0)
    add("network_tuning", tcp_cc == "bbr" and rmem >= 4 * 1024 * 1024,
        f"TCP={tcp_cc}，rmem_max={rmem // 1024} KiB（建议运行 sudo panelctl tune 开启 BBR 与 16 MiB 缓冲）")

    if getattr(args, "json", False):
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        for item in report["checks"]:
            mark = "[OK]  " if item["ok"] else "[WARN]"
            print(f"{mark} {item['name']}: {item['detail']}")
        print("\n整体状态：" + ("全部正常" if report["ok"] else "存在待检查项，请按上方提示排查"))
    return 0 if report["ok"] else 1


def uninstall(args):
    root_only()
    if not getattr(args, "yes", False):
        confirm = input("确认卸载 Personal Panel（不影响旧 x-ui，数据库会先备份到 /var/backups/personal-panel）？输入 yes 继续：").strip()
        if confirm != "yes":
            print("已取消卸载。")
            return
    units = [
        "personal-panel.service", "personal-core.service", "personal-core.path", "personal-core-reload.service",
        "personal-xray.service", "personal-xray.path", "personal-xray-reload.service",
        "personal-panel-maintain.service", "personal-panel-maintain.timer",
        "personal-site.service", "personal-acme.timer", "personal-acme.service",
        "personal-cert.path", "personal-cert-reload.service",
    ]
    service("disable", "--now", *units, check=False)
    db_path = Path("/var/lib/personal-panel/panel.sqlite3")
    if db_path.exists():
        backup_dir = Path("/var/backups/personal-panel")
        backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        dest = backup_dir / f"before-uninstall-{time.strftime('%Y%m%d-%H%M%S')}.sqlite3"
        shutil.copy2(db_path, dest)
        dest.chmod(0o600)
        print("数据库已备份至：", dest)
    _sync_hy2_port_hopping([])
    for unit in units:
        Path("/etc/systemd/system", unit).unlink(missing_ok=True)
    service("daemon-reload", check=False)
    SYSCTL_FILE.unlink(missing_ok=True)
    Path("/usr/local/bin/panelctl").unlink(missing_ok=True)
    if INSTALL.exists():
        shutil.rmtree(INSTALL, ignore_errors=True)
    if getattr(args, "purge", False):
        for folder in ("/etc/personal-panel", "/var/lib/personal-panel", "/var/lib/personal-core",
                       "/var/lib/personal-xray", "/var/lib/personal-acme", "/var/lib/personal-panel-tls"):
            shutil.rmtree(folder, ignore_errors=True)
        print("已彻底卸载 Personal Panel 并清理数据目录（/var/backups/personal-panel 备份已保留）。")
    else:
        print("已卸载 Personal Panel 程序与服务（配置 /etc/personal-panel 与数据 /var/lib/personal-panel 已保留；彻底清理可加 --purge）。")


def unprivileged_cli():
    if os.geteuid() == 0:
        for key, value in env_values(Path("/etc/personal-panel/panel.env")).items():
            if key.startswith("PANEL_"):
                os.environ.setdefault(key, value)
        user = pwd.getpwnam("personal-panel")
        os.initgroups(user.pw_name, user.pw_gid)
        os.setgid(user.pw_gid)
        os.setuid(user.pw_uid)


def main():
    # Also cover direct systemd/Python invocations and inherited ASCII stdio.
    # Set child interpreter defaults before migration or other subprocesses.
    os.environ.update(PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="Personal Panel 本机管理工具")
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser("admin", help="创建或重设管理员，不在命令行传递密码")
    p.add_argument("--username")
    p.add_argument("--reset-2fa", action="store_true", help="同时重置管理员两步验证（2FA）")
    commands.add_parser("has-admin", help="检查是否已创建管理员（输出 1 或 0）")
    commands.add_parser("totp-reset", help="关闭管理员两步验证（2FA）")
    commands.add_parser("maintain", help="单次执行流量采集、额度检查与每日备份")
    p = commands.add_parser("maintain-daemon", help="常驻轻量化流量采集与额度维护循环")
    p.add_argument("--interval", type=int, default=15)
    commands.add_parser("status", help="输出面板与核心 JSON 状态")
    p = commands.add_parser("doctor", help="一键诊断核心、服务、证书、统计与网络优化状态")
    p.add_argument("--json", action="store_true")
    p = commands.add_parser("check-node", help="本机测试 sing-box REALITY 节点的 IP 和域名转发，会计入少量流量")
    p.add_argument("port", type=int, help="入站端口")
    commands.add_parser("tune", help="优化系统 BBR 拥塞控制与 QUIC/UDP 缓冲区参数")
    p = commands.add_parser("firewall", help="防火墙与 Hysteria2 端口跳跃同步")
    p.add_argument("action", choices=("sync",))
    commands.add_parser("install-acme")
    commands.add_parser("cert-deployed")
    p = commands.add_parser("access", help="设置公网 / 私有访问、管理端口、隐蔽路径或查看访问地址")
    p.add_argument("mode", choices=("public", "private", "show", "check"))
    p.add_argument("--port", type=int)
    p.add_argument("--listen", help="监听 IP，例如 0.0.0.0 或 ::")
    p.add_argument("--address", help="用于显示访问 URL 的公网 IP 或域名")
    p.add_argument("--allow-client", action="append", help="可选：限制来源 CIDR；公网模式默认不限来源")
    path_group = p.add_mutually_exclusive_group()
    path_group.add_argument("--base-path", help="隐蔽访问路径前缀，例如 /my-secret-panel")
    path_group.add_argument("--random-path", action="store_true", help="自动生成随机隐蔽访问路径前缀")
    path_group.add_argument("--clear-base-path", action="store_true", help="清除隐蔽访问路径前缀，恢复根路径")
    strict_group = p.add_mutually_exclusive_group()
    strict_group.add_argument("--strict-host", action="store_true", help="公网模式拒绝裸 IP Host 访问，仅允许已配置域名")
    strict_group.add_argument("--no-strict-host", action="store_true", help="允许通过裸 IP Host 访问")
    protocols = p.add_mutually_exclusive_group()
    protocols.add_argument("--http", action="store_true")
    protocols.add_argument("--https", action="store_true")
    p.add_argument("--no-restart", action="store_true", help="安装流程先写配置，稍后启动服务")
    p.add_argument("--no-firewall", action="store_true", help="不修改防火墙规则")
    p = commands.add_parser("cert", help="申请与自动续签 TLS 证书（支持泛域名与多 DNS 服务商）")
    p.add_argument("domain", nargs="?")
    p.add_argument("--panel-https", action="store_true")
    p.add_argument("--replace-token", action="store_true", help="重新输入 DNS API 凭据")
    p.add_argument("--wildcard", action="store_true", help="同时签发通配符证书 *.域名（DNS 验证）")
    p.add_argument("--provider", choices=("cloudflare", "dnspod", "alidns", "porkbun", "standalone"),
                   help="默认沿用已配置的验证方式，首次默认 cloudflare")
    p.add_argument("--reset", action="store_true", help="清理本面板专用 ACME 状态（用于更换域名）")
    p = commands.add_parser("site", help="创建自有 HTTPS 小站、自动续签并预设 REALITY 目标")
    p.add_argument("domain")
    p.add_argument("--port", type=int, help="网站端口；默认自动选择 443 / 8443 / 9443")
    p.add_argument("--panel-https", action="store_true", help="小站验证成功后，面板共用证书并输出域名 HTTPS 登录地址")
    p = commands.add_parser("core")
    p.add_argument("action", choices=("install", "update", "rollback", "migrate"))
    p = commands.add_parser("uninstall", help="卸载 Personal Panel（保留备份，不影响旧 x-ui）")
    p.add_argument("--yes", action="store_true", help="跳过交互确认")
    p.add_argument("--purge", action="store_true", help="同时删除配置与数据目录（仍保留 /var/backups/personal-panel）")
    args = parser.parse_args()
    try:
        if args.command in ("admin", "has-admin", "totp-reset", "maintain", "maintain-daemon", "status", "check-node"):
            unprivileged_cli()
        if args.command == "admin":
            admin(args)
        elif args.command == "has-admin":
            has_admin()
        elif args.command == "totp-reset":
            totp_reset()
        elif args.command == "core":
            if args.action == "migrate":
                import core_deploy
                core_deploy.migrate(sys.modules[__name__])
            elif env_values(PANEL_ENV).get("PANEL_CORE_ENGINE") == "sing-box":
                import core_deploy
                core_deploy.rollback(sys.modules[__name__]) if args.action == "rollback" else core_deploy.install(args, sys.modules[__name__])
            else:
                core_rollback() if args.action == "rollback" else core_install(args)
        elif args.command == "install-acme":
            install_acme()
        elif args.command == "cert":
            certificate(args)
        elif args.command == "cert-deployed":
            cert_deployed()
        elif args.command == "site":
            from ownsite import setup
            setup(args, sys.modules[__name__])
        elif args.command == "access":
            configure_access(args)
        elif args.command == "firewall":
            firewall_sync()
        elif args.command == "tune":
            tune_kernel()
        elif args.command == "doctor":
            return doctor(args)
        elif args.command == "check-node":
            from check_node import check_node
            return check_node(args.port)
        elif args.command == "uninstall":
            uninstall(args)
        elif args.command == "maintain":
            Core().maintain()
        elif args.command == "maintain-daemon":
            maintain_daemon(max(5, args.interval))
        elif args.command == "status":
            print(json.dumps(Core().status(), ensure_ascii=False, indent=2))
    except PanelError as e:
        print(str(e), file=sys.stderr)
        return 1
    except Exception as e:
        print(f"操作失败（{type(e).__name__}），请检查服务状态及网络；不会输出凭据", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
