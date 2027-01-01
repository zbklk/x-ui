"""Personal Panel: validated state, proxy configuration and durable accounting.

New implementation. No legacy x-ui database or binaries are loaded.
"""
from __future__ import annotations

import base64
import contextlib
import copy
import errno
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import time
import uuid
from urllib.parse import quote, urlencode, urlsplit

VERSION = "0.6.2"
PROTOCOLS = (
    "vless-reality",
    "vless-ws-tls",
    "vmess-ws-tls",
    "trojan-tls",
    "shadowsocks2022",
    "hysteria2",
    "anytls",
    "tuic",
)
REALITY_FINGERPRINTS = ("chrome", "firefox", "safari", "ios", "android", "edge", "random", "randomized")
BBR_PROFILES = ("", "conservative", "standard", "aggressive")
TUIC_CONGESTION = ("bbr", "cubic", "new_reno")
DEFAULT_SETTINGS = {
    "public_address": "",
    "ipv4_only": True,
    "block_private": True,
    "block_bittorrent": False,
    "dns_server": "1.1.1.1",
    "loglevel": "warning",
}
PRIVATE_IPS = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
               "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4",
               "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"]


class PanelError(ValueError):
    pass


def config_text(config):
    """Use identical bytes for migrations, web edits and daemon comparisons."""
    return json.dumps(config, indent=2)


def atomic_write(path, data, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".panel-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data.encode() if isinstance(data, str) else data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
        dirfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def text(value, name, limit=200, empty=False):
    if not isinstance(value, str) or (not empty and not value) or len(value) > limit or any(ord(c) < 32 for c in value):
        raise PanelError(f"{name}格式不正确")
    return value


def host(value, empty=False):
    value = text(value, "域名或 IP", 253, empty).strip().strip("[]")
    if not value and empty:
        return ""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if not re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", value):
            raise PanelError("域名或 IP 格式不正确") from None
        return value.lower()


def integer(value, name, low, high):
    if type(value) is not int or not low <= value <= high:
        raise PanelError(f"{name}必须在 {low}–{high} 之间")
    return value


def boolean(value, name):
    if type(value) is not bool:
        raise PanelError(f"{name}必须为布尔值")
    return value


def uid(value):
    try:
        return str(uuid.UUID(value))
    except (ValueError, TypeError, AttributeError):
        raise PanelError("ID 必须为 UUID") from None


def b64key(value, size=32):
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
        if len(raw) != size:
            raise ValueError()
    except (ValueError, TypeError):
        raise PanelError(f"密钥必须为 {size} 字节 Base64") from None
    return value


def clean_masquerade(value):
    value = text(value, "伪装配置", 253, empty=True).strip()
    if not value or value == "site":
        return value
    parsed = urlsplit(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise PanelError("Hysteria2 伪装仅支持留空、内置小站（site）或 http(s):// 目标网址")
    host(parsed.hostname)
    try:
        port = parsed.port
    except ValueError:
        raise PanelError("Hysteria2 伪装地址端口无效") from None
    if port is not None and not 1 <= port <= 65535:
        raise PanelError("Hysteria2 伪装地址端口无效")
    return value


def clean_port_hopping(value, node_port):
    value = text(value, "端口跳跃范围", 32, empty=True).strip()
    if not value:
        return ""
    match = re.fullmatch(r"(\d{1,5})-(\d{1,5})", value)
    if not match:
        raise PanelError("端口跳跃范围格式应为 起始端口-结束端口，例如 30000-35000")
    start, end = int(match[1]), int(match[2])
    if not (1024 <= start < end <= 65535) or (end - start) > 20000:
        raise PanelError("端口跳跃范围需在 1024–65535 之间，且跨度不超过 20000")
    if start <= node_port <= end:
        raise PanelError("端口跳跃范围不能包含入站自身监听端口")
    return f"{start}-{end}"


def clean_short_ids(value):
    raw = text(value, "Short ID", 200)
    parts = [item.strip() for item in raw.split(",") if item.strip()]
    if not 1 <= len(parts) <= 8 or len(set(parts)) != len(parts):
        raise PanelError("Short ID 需提供 1–8 个不重复的值（逗号分隔）")
    for item in parts:
        if not re.fullmatch(r"(?:[0-9a-f]{2}){1,8}", item):
            raise PanelError("Short ID 需要 2–16 位偶数长度的小写十六进制")
    return ",".join(parts)


def clean_dns_server(value):
    value = text(value, "DNS 服务器", 64, empty=True).strip().lower()
    if not value:
        return "1.1.1.1"
    if value == "system":
        return "system"
    try:
        return str(ipaddress.ip_address(value.strip("[]")))
    except ValueError:
        raise PanelError("DNS 服务器必须为有效 IP 地址（如 1.1.1.1 / 8.8.8.8）或 system") from None


def parse_certificate(cert_path):
    """Read certificate expiry and DNS SANs via OpenSSL CLI (no private CPython API)."""
    path = Path(cert_path)
    if not path.is_file():
        raise FileNotFoundError(cert_path)
    result = subprocess.run(
        ["openssl", "x509", "-in", str(path), "-noout", "-enddate", "-ext", "subjectAltName"],
        capture_output=True, text=True, timeout=5,
    )
    if result.returncode != 0:
        raise ValueError("Invalid X.509 certificate")
    not_after = None
    for line in result.stdout.splitlines():
        if line.startswith("notAfter="):
            not_after = line.split("=", 1)[1].strip()
            break
    if not not_after:
        raise ValueError("Certificate missing notAfter")
    expires = ssl.cert_time_to_seconds(not_after)
    names = list(dict.fromkeys(
        m.group(1).strip()
        for m in re.finditer(r"(?:^|[,\s])DNS:([^\s,]+)", result.stdout)
    ))
    return {"expires_at": expires, "notAfter": not_after, "names": names}


def sni_matches_cert(sni, names):
    target = sni.lower()
    for raw in names:
        candidate = raw.lower()
        if target == candidate:
            return True
        if candidate.startswith("*.") and target.split(".", 1)[-1] == candidate[2:] and target.count(".") == candidate.count("."):
            return True
    return False


def node_socket_types(protocol):
    if protocol in ("hysteria2", "tuic"):
        return (socket.SOCK_DGRAM,)
    if protocol == "shadowsocks2022":
        return (socket.SOCK_STREAM, socket.SOCK_DGRAM)
    return (socket.SOCK_STREAM,)


def probe_port(listen, port, kind):
    family = socket.AF_INET6 if ":" in listen else socket.AF_INET
    with socket.socket(family, kind) as check:
        check.bind((listen, port))


def random_node_port(listen, protocol, reserved):
    for _ in range(128):
        port = 10000 + secrets.randbelow(65536 - 10000)
        if port in reserved:
            continue
        try:
            for kind in node_socket_types(protocol):
                probe_port(listen, port, kind)
        except OSError as error:
            if error.errno in (errno.EADDRINUSE, errno.EACCES, errno.EPERM):
                continue
            raise PanelError("无法在此监听 IP 上分配端口，请检查监听地址") from None
        return port
    raise PanelError("未找到可用的随机端口，请重试或手动填写端口")


def clean_node(data, *, reserved_ports=None):
    if not isinstance(data, dict):
        raise PanelError("入站格式不正确")
    protocol = data.get("protocol")
    if protocol not in PROTOCOLS:
        raise PanelError("不支持的协议")
    try:
        listen = str(ipaddress.ip_address(data.get("listen", "::")))
    except ValueError:
        raise PanelError("监听地址必须是 IP") from None
    port = data.get("port")
    if reserved_ports is not None and port in (None, ""):
        port = random_node_port(listen, protocol, reserved_ports)
    port = integer(port, "端口", 1, 65535)
    if reserved_ports is not None and port in reserved_ports:
        raise PanelError("端口已用于其他入站、面板管理、统计服务或自有小站")
    n = {"id": uid(data.get("id", str(uuid.uuid4()))),
         "name": text(data.get("name", "新入站"), "名称", 80),
         "protocol": protocol, "listen": listen,
         "port": port,
         "enabled": boolean(data.get("enabled", True), "启用状态"),
         "address": host(data.get("address", ""), empty=True)}
    if protocol == "vless-reality":
        n["sni"] = host(data.get("sni", ""))
        n["dest"] = host(data.get("dest", n["sni"]))
        n["dest_port"] = integer(data.get("dest_port", 443), "目标端口", 1, 65535)
        n["private_key"] = b64key(data.get("private_key", ""))
        n["public_key"] = b64key(data.get("public_key", ""))
        n["short_id"] = clean_short_ids(data.get("short_id", ""))
        fp = text(data.get("fingerprint", "chrome") or "chrome", "客户端指纹", 32).strip().lower()
        if fp not in REALITY_FINGERPRINTS:
            raise PanelError("不支持的 REALITY 客户端指纹")
        n["fingerprint"] = fp
        mtd = text(data.get("max_time_difference", ""), "最大时间差", 16, empty=True).strip()
        if mtd and not re.fullmatch(r"[1-9][0-9]{0,2}[sm]", mtd):
            raise PanelError("最大时间差格式应如 1m 或 30s")
        n["max_time_difference"] = mtd
    elif protocol != "shadowsocks2022":
        n["sni"] = host(data.get("sni", ""))
    if "ws" in protocol:
        n["path"] = text(data.get("path", "/ws"), "WebSocket 路径", 200)
        if not n["path"].startswith("/") or "?" in n["path"] or "#" in n["path"]:
            raise PanelError("WebSocket 路径需以 / 开头且不含查询串")
    if protocol == "shadowsocks2022":
        n["server_key"] = b64key(data.get("server_key", ""), 16)
    if protocol == "hysteria2":
        n["obfs_password"] = text(data.get("obfs_password", ""), "Salamander 混淆密码", 128, empty=True)
        if n["obfs_password"] and len(n["obfs_password"]) < 8:
            raise PanelError("Salamander 混淆密码至少 8 字符，留空则不启用")
        n["up_mbps"] = integer(data.get("up_mbps", 0), "上行带宽 Mbps", 0, 100000)
        n["down_mbps"] = integer(data.get("down_mbps", 0), "下行带宽 Mbps", 0, 100000)
        n["ignore_client_bandwidth"] = boolean(data.get("ignore_client_bandwidth", False), "忽略客户端带宽")
        if n["ignore_client_bandwidth"] and (n["up_mbps"] or n["down_mbps"]):
            raise PanelError("忽略客户端带宽与固定上下行限速不能同时启用")
        bbr_profile = text(data.get("bbr_profile", ""), "BBR 模式", 32, empty=True).strip().lower()
        if bbr_profile not in BBR_PROFILES:
            raise PanelError("不支持的 BBR 模式")
        n["bbr_profile"] = bbr_profile
        n["masquerade"] = clean_masquerade(data.get("masquerade", ""))
        n["port_hopping"] = clean_port_hopping(data.get("port_hopping", ""), port)
    if protocol == "tuic":
        cc = text(data.get("congestion_control", "bbr") or "bbr", "拥塞控制", 16).strip().lower()
        if cc not in TUIC_CONGESTION:
            raise PanelError("TUIC 拥塞控制仅支持 bbr、cubic 或 new_reno")
        n["congestion_control"] = cc
        n["zero_rtt_handshake"] = boolean(data.get("zero_rtt_handshake", False), "0-RTT 握手")
    clients = data.get("clients", [])
    if not isinstance(clients, list) or not 1 <= len(clients) <= 200:
        raise PanelError("每个入站需要 1–200 个用户")
    n["clients"] = []
    for c in clients:
        if not isinstance(c, dict):
            raise PanelError("用户格式不正确")
        password = text(c.get("secret", ""), "用户密钥", 128)
        if protocol.startswith(("vless", "vmess")):
            password = uid(password)
        elif protocol == "shadowsocks2022":
            password = b64key(password, 16)
        elif len(password) < 16:
            labels = {"hysteria2": "Hysteria2", "anytls": "AnyTLS", "tuic": "TUIC"}
            raise PanelError(f"{labels.get(protocol, 'Trojan')} 密码至少 16 字符")
        if protocol in ("hysteria2", "anytls") and any(old["secret"] == password for old in n["clients"]):
            label = "Hysteria2" if protocol == "hysteria2" else "AnyTLS"
            raise PanelError(f"同一 {label} 入站的用户密码不能重复")
        n["clients"].append({"id": uid(c.get("id", str(uuid.uuid4()))),
                             "name": text(c.get("name", "用户"), "用户名称", 80), "secret": password,
                             "enabled": boolean(c.get("enabled", True), "用户启用状态"),
                             "expires_at": integer(c.get("expires_at", 0), "到期时间", 0, 253402300799),
                             "quota_bytes": integer(c.get("quota_bytes", 0), "流量上限", 0, 10**18)})
    return n


def clean_state(data, stats_port=18387, reserved_ports=()):
    if not isinstance(data, dict) or not isinstance(data.get("nodes"), list) or len(data["nodes"]) > 100:
        raise PanelError("备份或状态格式不正确（最多 100 个入站）")
    raw = data.get("settings", {})
    if not isinstance(raw, dict):
        raise PanelError("设置格式不正确")
    settings = dict(DEFAULT_SETTINGS, **{k: v for k, v in raw.items() if k in DEFAULT_SETTINGS})
    settings["public_address"] = host(settings["public_address"], empty=True)
    boolean(settings["ipv4_only"], "IPv4 出站")
    boolean(settings["block_private"], "内网保护")
    boolean(settings["block_bittorrent"], "屏蔽 BitTorrent")
    settings["dns_server"] = clean_dns_server(settings["dns_server"])
    if settings["loglevel"] not in ("warning", "error", "info"):
        raise PanelError("日志等级不正确")
    nodes = [clean_node(n) for n in data["nodes"]]
    blocked_ports = set(reserved_ports) | {stats_port}
    ids, ports, client_ids = set(), set(), set()
    for n in nodes:
        if n["id"] in ids or n["port"] in ports or n["port"] in blocked_ports:
            raise PanelError("入站 ID 或端口重复，或与管理/统计/自有小站端口冲突")
        ids.add(n["id"])
        ports.add(n["port"])
        for c in n["clients"]:
            if c["id"] in client_ids:
                raise PanelError("用户 ID 重复")
            client_ids.add(c["id"])
    return {"settings": settings, "nodes": nodes}


def active_client(c, usage, now):
    u = usage.get(c["id"], {})
    return c["enabled"] and (not c["expires_at"] or c["expires_at"] > now) and (
        not c["quota_bytes"] or u.get("up", 0) + u.get("down", 0) < c["quota_bytes"])


def owned_site(environ=None):
    env = os.environ if environ is None else environ
    domain = env.get("PANEL_SITE_DOMAIN", "")
    if not domain:
        return None
    domain = host(domain)
    port = int(env.get("PANEL_SITE_PORT", "443"))
    if not 1 <= port <= 65535:
        raise PanelError("自有小站端口无效")
    return {"domain": domain, "port": port, "url": f"https://{domain}" + (f":{port}" if port != 443 else "") + "/"}


def xray_config(state, usage=None, now=None, stats_port=18387, tls_dir="/var/lib/personal-panel-tls"):
    if any(n["protocol"] in ("hysteria2", "anytls", "tuic") for n in state["nodes"]):
        raise PanelError("Hysteria2 / AnyTLS / TUIC 需要 sing-box 核心，请先运行最新版安装脚本")
    usage, now = usage or {}, time.time() if now is None else now
    settings = state["settings"]
    site = owned_site()
    config = {"log": {"loglevel": settings["loglevel"]},
              "stats": {}, "api": {"tag": "panel-api", "services": ["StatsService"]},
              "policy": {"levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True}}},
              "dns": {"servers": ["1.1.1.1", "8.8.8.8"],
                      "queryStrategy": "UseIPv4" if settings["ipv4_only"] else "UseIP"},
              "inbounds": [{"tag": "panel-api-in", "listen": "127.0.0.1", "port": stats_port,
                            "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}}],
              "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}},
                            {"tag": "block", "protocol": "blackhole", "settings": {}}],
              "routing": {"domainStrategy": "IPOnDemand", "rules": [
                  {"type": "field", "inboundTag": ["panel-api-in"], "outboundTag": "panel-api"}]}}
    if settings["ipv4_only"]:
        config["outbounds"][0].update({"sendThrough": "0.0.0.0", "streamSettings": {
            "sockopt": {"domainStrategy": "ForceIPv4"}}})
        config["routing"]["rules"].append({"type": "field", "ip": ["::/0"], "outboundTag": "block"})
    if settings["block_private"]:
        config["routing"]["rules"].append({"type": "field", "ip": PRIVATE_IPS, "outboundTag": "block"})
        # Enforce again after DNS resolution, including DNS rebinding targets.
        config["outbounds"][0]["settings"]["finalRules"] = [{"action": "block", "ip": PRIVATE_IPS, "blockDelay": "0-0"}]
    else:
        # Current Xray also blocks private destinations by default. Make the UI
        # switch explicit rather than leaving that hidden default in effect.
        config["outbounds"][0]["settings"]["finalRules"] = [{"action": "allow", "ip": ["0.0.0.0/0", "::/0"]}]
    for n in state["nodes"]:
        clients = [c for c in n["clients"] if active_client(c, usage, now)]
        if not n["enabled"] or not clients:
            continue
        if site and n["port"] == site["port"]:
            raise PanelError(f"入站端口不能与自有 HTTPS 小站端口 {site['port']} 相同，请选择其他入站端口")
        protocol = n["protocol"].split("-")[0]
        inbound = {"tag": n["id"], "listen": n["listen"], "port": n["port"], "protocol": protocol,
                   "settings": {"clients": []}, "streamSettings": {"network": "tcp"}}
        for c in clients:
            entry = {"email": c["id"] + "@personal-panel", "level": 0}
            entry["id" if protocol in ("vless", "vmess") else "password"] = c["secret"]
            if n["protocol"] == "vless-reality":
                entry["flow"] = "xtls-rprx-vision"
            inbound["settings"]["clients"].append(entry)
        if protocol == "vless":
            inbound["settings"]["decryption"] = "none"
        if n["protocol"] == "shadowsocks2022":
            inbound["protocol"] = "shadowsocks"
            inbound["settings"].update({"method": "2022-blake3-aes-128-gcm", "password": n["server_key"], "network": "tcp,udp"})
        elif n["protocol"] == "vless-reality":
            dest = f"[{n['dest']}]" if ":" in n["dest"] else n["dest"]
            if site and n["dest"] == site["domain"]:
                if n["dest_port"] != site["port"]:
                    raise PanelError(f"自有域名的 REALITY 目标端口应为小站端口 {site['port']}，不能填写入站端口")
                # Avoid public-DNS hairpinning and accidental recursion into an inbound.
                dest = "127.0.0.1"
            inbound["streamSettings"].update({"security": "reality", "realitySettings": {
                "show": False, "target": f"{dest}:{n['dest_port']}", "xver": 0,
                "serverNames": [n["sni"]], "privateKey": n["private_key"],
                "shortIds": [s for s in n["short_id"].split(",") if s]}})
        else:
            inbound["streamSettings"].update({"security": "tls", "tlsSettings": {
                "minVersion": "1.2", "certificates": [{"certificateFile": tls_dir + "/fullchain.pem",
                                                         "keyFile": tls_dir + "/key.pem"}]}})
            if "ws" in n["protocol"]:
                inbound["streamSettings"].update({"network": "ws", "wsSettings": {"path": n["path"]}})
        config["inbounds"].append(inbound)
    return config


def share_link(n, c, default_address):
    address = n["address"] or default_address
    if not address:
        raise PanelError("请先设置分享地址（公网 IP 或域名）")
    address = f"[{address}]" if ":" in address else address
    label = n["name"] + " / " + c["name"]
    if n["protocol"] == "hysteria2":
        params = {"sni": n["sni"]}
        if n.get("obfs_password"):
            params.update({"obfs": "salamander", "obfs-password": n["obfs_password"]})
        if n.get("port_hopping"):
            params["mport"] = n["port_hopping"]
        return f"hysteria2://{quote(c['secret'], safe='')}@{address}:{n['port']}/?{urlencode(params)}#{quote(label)}"
    if n["protocol"] == "anytls":
        params = {"sni": n["sni"]}
        return f"anytls://{quote(c['secret'], safe='')}@{address}:{n['port']}/?{urlencode(params)}#{quote(label)}"
    if n["protocol"] == "tuic":
        params = {
            "congestion_control": n.get("congestion_control") or "bbr",
            "alpn": "h3",
            "sni": n["sni"],
            "udp_relay_mode": "native",
        }
        return f"tuic://{c['id']}:{quote(c['secret'], safe='')}@{address}:{n['port']}?{urlencode(params)}#{quote(label)}"
    if n["protocol"] == "shadowsocks2022":
        auth = base64.urlsafe_b64encode(f"2022-blake3-aes-128-gcm:{n['server_key']}:{c['secret']}".encode()).decode().rstrip("=")
        return f"ss://{auth}@{address}:{n['port']}#{quote(label)}"
    if n["protocol"].startswith("vmess"):
        body = {"v": "2", "ps": label, "add": n["address"] or default_address, "port": str(n["port"]),
                "id": c["secret"], "aid": "0", "scy": "auto", "net": "ws", "type": "none", "host": n["sni"],
                "path": n["path"], "tls": "tls", "sni": n["sni"]}
        return "vmess://" + base64.b64encode(json.dumps(body, ensure_ascii=False).encode()).decode()
    params = {"security": "tls", "sni": n["sni"], "type": "ws" if "ws" in n["protocol"] else "tcp"}
    if n["protocol"].startswith("vless"):
        params["encryption"] = "none"
    if "ws" in n["protocol"]:
        params.update({"path": n["path"], "host": n["sni"]})
    if n["protocol"] == "vless-reality":
        first_sid = n["short_id"].split(",")[0]
        params.update({
            "security": "reality",
            "flow": "xtls-rprx-vision",
            "fp": n.get("fingerprint") or "chrome",
            "pbk": n["public_key"],
            "sid": first_sid,
        })
    return f"{n['protocol'].split('-')[0]}://{quote(c['secret'], safe='')}@{address}:{n['port']}?{urlencode(params)}#{quote(label)}"


def system_metrics():
    """Lightweight /proc + statvfs host summary; zero subprocesses."""
    metrics = {}
    try:
        load1, load5, load15 = os.getloadavg()
        metrics["load"] = [round(load1, 2), round(load5, 2), round(load15, 2)]
        metrics["cpus"] = os.cpu_count() or 1
    except OSError:
        pass
    try:
        meminfo = {}
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if ":" in line:
                key, rest = line.split(":", 1)
                parts = rest.split()
                if parts:
                    meminfo[key] = int(parts[0]) * 1024
        total = meminfo.get("MemTotal", 0)
        avail = meminfo.get("MemAvailable", meminfo.get("MemFree", 0))
        if total > 0:
            metrics["mem_total"] = total
            metrics["mem_used"] = max(0, total - avail)
    except (OSError, ValueError):
        pass
    try:
        stat = os.statvfs("/")
        metrics["disk_total"] = stat.f_blocks * stat.f_frsize
        metrics["disk_used"] = (stat.f_blocks - stat.f_bavail) * stat.f_frsize
    except OSError:
        pass
    try:
        metrics["uptime"] = int(float(Path("/proc/uptime").read_text(encoding="utf-8").split()[0]))
    except (OSError, ValueError, IndexError):
        pass
    try:
        metrics["tcp_cc"] = Path("/proc/sys/net/ipv4/tcp_congestion_control").read_text(encoding="utf-8").strip()
    except OSError:
        pass
    try:
        metrics["rmem_max"] = int(Path("/proc/sys/net/core/rmem_max").read_text(encoding="utf-8").strip())
        metrics["wmem_max"] = int(Path("/proc/sys/net/core/wmem_max").read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        pass
    return metrics


class Core:
    def __init__(self, data_dir=None, config_dir=None, binary=None, tls_dir=None, stats_port=None, test_mode=False, engine=None):
        self.data = Path(data_dir or os.environ.get("PANEL_DATA_DIR", "/var/lib/personal-panel"))
        self.engine = engine or os.environ.get("PANEL_CORE_ENGINE", "xray")
        if self.engine not in ("xray", "sing-box"):
            raise PanelError("不支持的核心类型")
        self.service = "personal-core.service" if self.engine == "sing-box" else "personal-xray.service"
        default_dir = "/var/lib/personal-core" if self.engine == "sing-box" else "/var/lib/personal-xray"
        self.config_dir = Path(config_dir or os.environ.get("PANEL_CONFIG_DIR", os.environ.get("PANEL_XRAY_DIR", default_dir)))
        default_binary = "/opt/personal-panel/core/" + ("sing-box" if self.engine == "sing-box" else "xray")
        self.binary = str(binary or os.environ.get("PANEL_CORE_BINARY", os.environ.get("PANEL_XRAY_BINARY", default_binary)))
        self.tls_dir = str(tls_dir or os.environ.get("PANEL_TLS_DIR", "/var/lib/personal-panel-tls"))
        self.stats_port = int(stats_port or os.environ.get("PANEL_STATS_PORT", "18387"))
        self.test_mode = test_mode
        self._version_cache = None
        for d in (self.data, self.config_dir):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.db_path = self.data / "panel.sqlite3"
        with self.db() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS state(id INTEGER PRIMARY KEY CHECK(id=1),body TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS admin(id INTEGER PRIMARY KEY CHECK(id=1),username TEXT, password_hash TEXT);
                CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,csrf TEXT,expires REAL);
                CREATE TABLE IF NOT EXISTS attempts(ip TEXT,at REAL);
                CREATE TABLE IF NOT EXISTS usage(client_id TEXT PRIMARY KEY,up INTEGER DEFAULT 0,down INTEGER DEFAULT 0);
                CREATE TABLE IF NOT EXISTS counters(name TEXT PRIMARY KEY,value INTEGER,generation TEXT);
                CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT);
                CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,at REAL,action TEXT);
            """)
            db.execute("INSERT OR IGNORE INTO state VALUES(1,?)", (json.dumps({"settings": DEFAULT_SETTINGS, "nodes": []}),))
        os.chmod(self.db_path, 0o600)

    @contextlib.contextmanager
    def db(self):
        db = sqlite3.connect(self.db_path, timeout=30)
        db.row_factory = sqlite3.Row
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    @contextlib.contextmanager
    def lock(self):
        with open(self.data / "mutation.lock", "a", encoding="utf-8") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            yield

    def state(self):
        with self.db() as db:
            raw = json.loads(db.execute("SELECT body FROM state WHERE id=1").fetchone()[0])
        raw["settings"] = dict(DEFAULT_SETTINGS, **raw.get("settings", {}))
        return raw

    def usage(self):
        with self.db() as db:
            return {r["client_id"]: {"up": r["up"], "down": r["down"]} for r in db.execute("SELECT * FROM usage")}

    def audit(self, action):
        with self.db() as db:
            db.execute("INSERT INTO audit(at,action) VALUES(?,?)", (time.time(), action))
            db.execute("DELETE FROM audit WHERE id <= (SELECT coalesce(max(id),0)-500 FROM audit)")

    def compile(self, state, usage=None):
        if self.engine == "sing-box":
            from singbox import singbox_config
            return singbox_config(state, usage, stats_port=self.stats_port, tls_dir=self.tls_dir)
        return xray_config(state, usage, stats_port=self.stats_port, tls_dir=self.tls_dir)

    def validate_config(self, config):
        content = config_text(config)
        if self.test_mode:
            return content
        fd, path = tempfile.mkstemp(prefix="validate-", suffix=".json", dir=self.config_dir)
        try:
            with os.fdopen(fd, "w") as f:
                f.write(content)
            try:
                result = subprocess.run(([self.binary, "check", "-c", path] if self.engine == "sing-box" else [self.binary, "run", "-test", "-config", path]), capture_output=True, text=True, timeout=15)
            except (OSError, subprocess.TimeoutExpired):
                raise PanelError("核心配置校验未完成，请检查核心安装及证书") from None
            if result.returncode:
                # Do not send core output, which can contain paths or credentials, to browsers.
                raise PanelError("核心拒绝该配置，请检查协议参数、密钥及 TLS 证书；原配置未改动")
            return content
        finally:
            os.unlink(path)

    def apply(self, transform, action="更新配置", imported_usage=None, reserved_ports=()):
        with self.lock():
            self.collect_stats()
            current = self.state()
            state = clean_state(transform(copy.deepcopy(current)), self.stats_port, reserved_ports=reserved_ports)
            usage = self.usage() if imported_usage is None else imported_usage
            if not self.test_mode:
                self.check_materials(state, usage)
                self.check_new_ports(current, state, usage)
            content = self.validate_config(self.compile(state, usage))
            # Commit desired state first. A failed disk write is reconciled by the timer.
            previous = json.dumps({"format": "personal-panel-v1", "state": current, "usage": self.usage()})
            atomic_write(self.data / "previous.json", previous)
            with self.db() as db:
                db.execute("UPDATE state SET body=? WHERE id=1", (json.dumps(state),))
                if imported_usage is not None:
                    db.execute("DELETE FROM usage")
                    db.executemany("INSERT INTO usage VALUES(?,?,?)", [(k, v["up"], v["down"]) for k, v in usage.items()])
                else:
                    # Prune orphan traffic rows for deleted clients/inbounds so
                    # dashboard totals and backups stay accurate over time.
                    valid_ids = {c["id"] for n in state["nodes"] for c in n["clients"]}
                    for row in db.execute("SELECT client_id FROM usage").fetchall():
                        if row["client_id"] not in valid_ids:
                            db.execute("DELETE FROM usage WHERE client_id=?", (row["client_id"],))
                    for row in db.execute("SELECT name FROM counters").fetchall():
                        m = re.fullmatch(r"user>>>([0-9a-f-]{36})@personal-panel>>>traffic>>>(?:uplink|downlink)", row["name"])
                        if m and m[1] not in valid_ids:
                            db.execute("DELETE FROM counters WHERE name=?", (row["name"],))
            self.write_config(content)
            self.audit(action)
        return state

    def check_materials(self, state, usage):
        certificate = None
        for n in state["nodes"]:
            if not n["enabled"] or not any(active_client(c, usage, time.time()) for c in n["clients"]):
                continue
            if n["protocol"] == "vless-reality":
                private = base64.b64decode(n["private_key"] + "=" * (-len(n["private_key"]) % 4), altchars=b"-_")
                public = base64.b64decode(n["public_key"] + "=" * (-len(n["public_key"]) % 4), altchars=b"-_")
                # PKCS#8 X25519: send the private material over stdin, never argv.
                try:
                    result = subprocess.run(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
                                            input=bytes.fromhex("302e020100300506032b656e04220420") + private,
                                            capture_output=True, timeout=5, check=True)
                except (OSError, subprocess.SubprocessError):
                    raise PanelError("REALITY 密钥检查失败") from None
                if result.stdout[-32:] != public:
                    raise PanelError("REALITY 公钥与私钥不匹配，请重新生成密钥对")
            elif n["protocol"] != "shadowsocks2022":
                try:
                    if certificate is None:
                        certificate = parse_certificate(self.tls_dir + "/fullchain.pem")
                    if not sni_matches_cert(n["sni"], certificate["names"]):
                        raise PanelError("TLS 入站 SNI 未被当前证书覆盖")
                    if certificate["expires_at"] <= time.time():
                        raise PanelError("TLS 证书已过期，请先续签")
                except PanelError:
                    raise
                except (OSError, ValueError, ssl.SSLError, subprocess.SubprocessError):
                    raise PanelError("请先通过 panelctl cert 配置可用的 TLS 证书") from None

    def check_new_ports(self, current, state, usage):
        def live(n):
            return n["enabled"] and any(active_client(c, usage, time.time()) for c in n["clients"])
        previous = {(n["listen"], n["port"], kind) for n in current["nodes"] if live(n)
                    for kind in node_socket_types(n["protocol"])}
        for n in state["nodes"]:
            if not live(n):
                continue
            for kind in node_socket_types(n["protocol"]):
                if (n["listen"], n["port"], kind) in previous:
                    continue
                try:
                    probe_port(n["listen"], n["port"], kind)
                except OSError as error:
                    if n["port"] < 1024 and error.errno in (errno.EACCES, errno.EPERM):
                        # Only the separate proxy core has CAP_NET_BIND_SERVICE.
                        continue
                    raise PanelError(f"端口 {n['port']} 不可绑定，请检查端口占用、监听 IP 以及低端口权限") from None

    def write_config(self, content):
        path = self.config_dir / "config.json"
        if not path.exists() or path.read_text() != content:
            if path.exists():
                atomic_write(self.config_dir / "config.previous.json", path.read_bytes())
            atomic_write(path, content)
            atomic_write(self.config_dir / "reload.trigger", str(time.time_ns()))

    def backup(self):
        with self.lock():
            return {"format": "personal-panel-v1", "created_at": int(time.time()), "state": self.state(), "usage": self.usage()}

    def restore(self, data, reserved_ports=()):
        if not isinstance(data, dict) or data.get("format") != "personal-panel-v1":
            raise PanelError("只支持 Personal Panel v1 JSON 备份，不能导入旧 x-ui 数据库")
        state = clean_state(data.get("state"), self.stats_port, reserved_ports=reserved_ports)
        raw = data.get("usage", {})
        if not isinstance(raw, dict) or len(raw) > 20000:
            raise PanelError("流量备份格式不正确")
        usage = {}
        for k, v in raw.items():
            if not isinstance(v, dict):
                raise PanelError("流量备份格式不正确")
            usage[uid(k)] = {"up": integer(v.get("up", 0), "上传量", 0, 10**18),
                             "down": integer(v.get("down", 0), "下载量", 0, 10**18)}
        return self.apply(lambda _: state, "恢复备份", imported_usage=usage, reserved_ports=reserved_ports)

    def keypair(self):
        try:
            result = subprocess.run(([self.binary, "generate", "reality-keypair"] if self.engine == "sing-box" else [self.binary, "x25519"]), text=True, capture_output=True, timeout=5, check=True)
            private = re.search(r"PrivateKey:\s*(\S+)", result.stdout)[1]
            public = re.search(r"(?:PublicKey|Password(?: \(PublicKey\))?):\s*(\S+)", result.stdout)[1]
            return {"private_key": b64key(private), "public_key": b64key(public), "short_id": secrets.token_hex(8)}
        except (OSError, subprocess.SubprocessError, TypeError):
            raise PanelError("密钥生成失败，请检查代理核心") from None

    def collect_stats(self):
        if self.test_mode:
            return
        try:
            pid = subprocess.run(["systemctl", "show", self.service, "--property=MainPID", "--value"],
                                 capture_output=True, text=True, timeout=3, check=True).stdout.strip()
            start = Path(f"/proc/{int(pid)}/stat").read_text().rsplit(")", 1)[1].split()[19]
            generation = Path("/proc/sys/kernel/random/boot_id").read_text().strip() + ":" + pid + ":" + start
            if self.engine == "sing-box":
                from stats_rpc import query_stats
                stats = query_stats(self.stats_port)
            else:
                result = subprocess.run([self.binary, "api", "statsquery", f"--server=127.0.0.1:{self.stats_port}", "-pattern", "user>>>"],
                                        capture_output=True, text=True, timeout=5, check=True)
                stats = json.loads(result.stdout).get("stat", [])
            self.record_stats(stats, generation)
        except (OSError, ValueError, subprocess.SubprocessError, IndexError):
            with self.db() as db:
                db.execute("INSERT OR REPLACE INTO meta VALUES('stats_error',?)", (str(int(time.time())),))

    def record_stats(self, stats, generation):
        with self.db() as db:
            for s in stats:
                m = re.fullmatch(r"user>>>([0-9a-f-]{36})@personal-panel>>>traffic>>>(uplink|downlink)", s.get("name", ""))
                if not m:
                    continue
                value = int(s.get("value", 0))
                if value < 0:
                    continue
                old = db.execute("SELECT value,generation FROM counters WHERE name=?", (s["name"],)).fetchone()
                before = old["value"] if old and old["generation"] == generation else 0
                delta = value - before if value >= before else value
                column = "up" if m[2] == "uplink" else "down"
                db.execute("INSERT OR IGNORE INTO usage(client_id) VALUES(?)", (m[1],))
                db.execute(f"UPDATE usage SET {column}={column}+? WHERE client_id=?", (delta, m[1]))
                db.execute("INSERT OR REPLACE INTO counters VALUES(?,?,?)", (s["name"], value, generation))
            db.execute("INSERT OR REPLACE INTO meta VALUES('stats_success',?)", (str(int(time.time())),))
            db.execute("DELETE FROM meta WHERE key='stats_error'")

    def maintain(self):
        with self.lock():
            self.collect_stats()
            config = self.compile(self.state(), self.usage())
            content = config_text(config)
            path = self.config_dir / "config.json"
            if not path.exists() or path.read_text() != content:
                self.write_config(self.validate_config(config))
            with self.db() as db:
                db.execute("DELETE FROM sessions WHERE expires < ?", (time.time(),))
                db.execute("DELETE FROM attempts WHERE at < ?", (time.time() - 900,))
            backups = self.data / "auto-backups"
            backups.mkdir(mode=0o700, exist_ok=True)
            today = backups / (time.strftime("%Y-%m-%d", time.gmtime()) + ".json")
            if not today.exists():
                atomic_write(today, json.dumps({"format": "personal-panel-v1", "created_at": int(time.time()),
                                               "state": self.state(), "usage": self.usage()}))
                for stale in sorted(backups.glob("????-??-??.json"))[:-7]:
                    stale.unlink()

    def _binary_version(self):
        try:
            st = os.stat(self.binary)
            cache_key = (self.binary, st.st_mtime_ns, st.st_size)
            if self._version_cache and self._version_cache[0] == cache_key:
                return self._version_cache[1]
            out = subprocess.run([self.binary, "version"], capture_output=True, text=True, timeout=3).stdout.splitlines()[0]
            self._version_cache = (cache_key, out)
            return out
        except (OSError, IndexError, subprocess.TimeoutExpired):
            return "未安装"

    def recent_logs(self, lines=60):
        """Return recent redacted core logs if readable by the current user."""
        lines = max(1, min(int(lines), 200))
        try:
            result = subprocess.run(
                ["journalctl", "-u", self.service, "-n", str(lines), "--no-pager", "-o", "short-iso"],
                capture_output=True, text=True, timeout=3,
            )
            if result.returncode != 0:
                return {"available": False, "lines": [], "note": "当前无权读取系统日志，请在服务器运行 sudo journalctl -u personal-core.service -n 60"}
            raw_lines = [line for line in result.stdout.splitlines() if line.strip()]
        except (OSError, subprocess.TimeoutExpired):
            return {"available": False, "lines": [], "note": "无法调用 journalctl，请在服务器查看服务日志"}
        secrets_to_mask = set()
        for n in self.state()["nodes"]:
            for key in ("private_key", "server_key", "obfs_password"):
                if n.get(key):
                    secrets_to_mask.add(n[key])
            for c in n["clients"]:
                if c.get("secret"):
                    secrets_to_mask.add(c["secret"])
        redacted = []
        for line in raw_lines:
            for item in secrets_to_mask:
                if item and item in line:
                    line = line.replace(item, "[REDACTED]")
            redacted.append(line)
        if not redacted:
            return {"available": True, "lines": [], "note": "暂无日志（部分系统需将 personal-panel 加入 systemd-journal 组或在服务器使用 sudo journalctl 查看）"}
        return {"available": True, "lines": redacted, "note": ""}

    def status(self):
        version = self._binary_version()
        try:
            running = subprocess.run(["systemctl", "is-active", self.service], capture_output=True, text=True, timeout=3).stdout.strip() or "unknown"
        except (OSError, subprocess.TimeoutExpired):
            running = "unknown"
        with self.db() as db:
            meta = {r["key"]: r["value"] for r in db.execute("SELECT * FROM meta WHERE key IN ('stats_success', 'stats_error')")}
            audit = [dict(r) for r in db.execute("SELECT at,action FROM audit ORDER BY id DESC LIMIT 10")]
        cert = {"present": False}
        try:
            parsed = parse_certificate(self.tls_dir + "/fullchain.pem")
            expires = parsed["expires_at"]
            cert = {"present": True, "expires_at": expires, "days_left": int((expires - time.time()) / 86400),
                    "names": parsed["names"]}
        except (OSError, ValueError, ssl.SSLError, subprocess.SubprocessError):
            pass
        return {"version": VERSION, "core": version, "core_status": running, "core_engine": self.engine,
                "stats": meta, "certificate": cert, "site": owned_site(), "system": system_metrics(), "audit": audit}
