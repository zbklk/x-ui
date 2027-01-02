"""Opt-in HTTPS feeds and authenticated exports. Never mutate the node store."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time

from flask import jsonify, request

from core import PanelError, active_client, share_link

TOKEN_KEY = "subscription_sha256"
FORMATS = {"base64": ("txt", "text/plain"), "clash": ("yaml", "text/yaml"),
           "singbox": ("json", "application/json")}


def subscription_id(db):
    row = db.execute("SELECT value FROM meta WHERE key=?", (TOKEN_KEY,)).fetchone()
    return row[0] if row else ""


def collect_entries(state, usage, now):
    entries = []
    for node in state["nodes"]:
        address = node["address"] or state["settings"]["public_address"]
        if node["enabled"] and address:
            for client in node["clients"]:
                if active_client(client, usage, now):
                    entries.append((node, client, address))
    return entries


def userinfo_header(entries, usage=None):
    usage = usage or {}
    seen = {}
    for _, client, _ in entries:
        seen[client["id"]] = client
    up = sum(usage.get(cid, {}).get("up", 0) for cid in seen)
    down = sum(usage.get(cid, {}).get("down", 0) for cid in seen)
    quotas = [c["quota_bytes"] for c in seen.values() if c.get("quota_bytes")]
    total = sum(quotas) if quotas and len(quotas) == len(seen) else 0
    expiries = [c["expires_at"] for c in seen.values() if c.get("expires_at")]
    expire = min(expiries) if expiries else 0
    return f"upload={up}; download={down}; total={total}; expire={expire}"


def export_base64(entries):
    # The exact same encoder as the existing share button and QR code.
    links = [share_link(node, client, address) for node, client, address in entries]
    return base64.b64encode("\n".join(links).encode()).decode("ascii")


def _yaml_flow(value):
    # YAML readers may reject JSON surrogate pairs. Keep emoji as UTF-8,
    # escaping control characters and line separators inside quoted values.
    return re.sub(r"[\x7f-\x9f\u2028\u2029\ufeff\ufffe\uffff]",
                  lambda m: f"\\u{ord(m[0]):04x}", json.dumps(value, ensure_ascii=False))


def _clash_proxy(node, client, address, label):
    proto = node["protocol"]
    proxy = {"name": label, "server": address, "port": node["port"]}
    if proto == "vless-reality":
        proxy.update({
            "type": "vless",
            "uuid": client["secret"],
            "network": "tcp",
            "tls": True,
            "udp": True,
            "flow": "xtls-rprx-vision",
            "servername": node["sni"],
            "client-fingerprint": "chrome",
            "reality-opts": {
                "public-key": node["public_key"],
                "short-id": node["short_id"],
            },
        })
    elif proto == "vless-ws-tls":
        proxy.update({
            "type": "vless",
            "uuid": client["secret"],
            "network": "ws",
            "tls": True,
            "udp": True,
            "servername": node["sni"],
            "ws-opts": {"path": node["path"], "headers": {"Host": node["sni"]}},
        })
    elif proto == "vmess-ws-tls":
        proxy.update({
            "type": "vmess",
            "uuid": client["secret"],
            "alterId": 0,
            "cipher": "auto",
            "network": "ws",
            "tls": True,
            "udp": True,
            "servername": node["sni"],
            "ws-opts": {"path": node["path"], "headers": {"Host": node["sni"]}},
        })
    elif proto == "trojan-tls":
        proxy.update({
            "type": "trojan",
            "password": client["secret"],
            "sni": node["sni"],
            "udp": True,
        })
    elif proto == "shadowsocks2022":
        proxy.update({
            "type": "ss",
            "cipher": "2022-blake3-aes-128-gcm",
            "password": f"{node['server_key']}:{client['secret']}",
            "udp": True,
        })
    elif proto == "hysteria2":
        proxy.update({
            "type": "hysteria2",
            "password": client["secret"],
            "sni": node["sni"],
            "alpn": ["h3"],
        })
        if node.get("obfs_password"):
            proxy["obfs"] = "salamander"
            proxy["obfs-password"] = node["obfs_password"]
    else:
        raise PanelError("不支持的协议")
    return proxy


def _unique_labels(entries):
    used = set()
    counters = {}
    for node, client, address in entries:
        base = f"{node['name']} / {client['name']}"
        label = base
        while label in used:
            counters[base] = counters.get(base, 1) + 1
            label = f"{base} ({counters[base]})"
        used.add(label)
        yield node, client, address, label


def export_clash(entries):
    lines = ["mixed-port: 7890", "allow-lan: false", "mode: rule", "log-level: warning", "proxies:"]
    names = []
    for node, client, address, label in _unique_labels(entries):
        proxy = _clash_proxy(node, client, address, label)
        names.append(label)
        lines.append("  - " + _yaml_flow(proxy))
    if not names:
        lines.append("  []")
    lines.append("proxy-groups:")
    select_list = names + ["DIRECT"]
    lines.append("  - name: " + _yaml_flow("PROXY"))
    lines.append("    type: select")
    lines.append("    proxies:")
    if names:
        lines.append("      - " + _yaml_flow("AUTO"))
    for name in select_list:
        lines.append("      - " + _yaml_flow(name))
    if names:
        lines.append("  - name: " + _yaml_flow("AUTO"))
        lines.append("    type: url-test")
        lines.append("    url: " + _yaml_flow("https://www.gstatic.com/generate_204"))
        lines.append("    interval: 300")
        lines.append("    proxies:")
        for name in names:
            lines.append("      - " + _yaml_flow(name))
    lines.extend([
        "rules:",
        "  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        "  - MATCH,PROXY",
    ])
    return "\n".join(lines) + "\n"


def singbox_outbound(node, client, address, label):
    proto = node["protocol"]
    if proto == "vless-reality":
        return {
            "type": "vless",
            "tag": label,
            "server": address,
            "server_port": node["port"],
            "uuid": client["secret"],
            "flow": "xtls-rprx-vision",
            "tls": {
                "enabled": True,
                "server_name": node["sni"],
                "utls": {"enabled": True, "fingerprint": "chrome"},
                "reality": {
                    "enabled": True,
                    "public_key": node["public_key"],
                    "short_id": node["short_id"],
                },
            },
        }
    if proto == "vless-ws-tls":
        return {
            "type": "vless",
            "tag": label,
            "server": address,
            "server_port": node["port"],
            "uuid": client["secret"],
            "tls": {"enabled": True, "server_name": node["sni"]},
            "transport": {"type": "ws", "path": node["path"], "headers": {"Host": node["sni"]}},
        }
    if proto == "vmess-ws-tls":
        return {
            "type": "vmess",
            "tag": label,
            "server": address,
            "server_port": node["port"],
            "uuid": client["secret"],
            "security": "auto",
            "alter_id": 0,
            "tls": {"enabled": True, "server_name": node["sni"]},
            "transport": {"type": "ws", "path": node["path"], "headers": {"Host": node["sni"]}},
        }
    if proto == "trojan-tls":
        return {
            "type": "trojan",
            "tag": label,
            "server": address,
            "server_port": node["port"],
            "password": client["secret"],
            "tls": {"enabled": True, "server_name": node["sni"]},
        }
    if proto == "shadowsocks2022":
        return {
            "type": "shadowsocks",
            "tag": label,
            "server": address,
            "server_port": node["port"],
            "method": "2022-blake3-aes-128-gcm",
            "password": f"{node['server_key']}:{client['secret']}",
        }
    if proto == "hysteria2":
        out = {
            "type": "hysteria2",
            "tag": label,
            "server": address,
            "server_port": node["port"],
            "password": client["secret"],
            "tls": {"enabled": True, "server_name": node["sni"], "alpn": ["h3"]},
        }
        if node.get("obfs_password"):
            out["obfs"] = {"type": "salamander", "password": node["obfs_password"]}
        return out
    raise PanelError("不支持的协议")


def export_singbox(entries):
    proxies = [singbox_outbound(node, client, address, label) for node, client, address, label in _unique_labels(entries)]
    tags = [p["tag"] for p in proxies]
    outbounds = []
    if tags:
        outbounds.append({"type": "selector", "tag": "proxy", "outbounds": ["auto", *tags, "direct"], "default": "auto"})
        outbounds.append({"type": "urltest", "tag": "auto", "outbounds": tags, "url": "https://www.gstatic.com/generate_204", "interval": "5m"})
        outbounds.extend(proxies)
    outbounds.append({"type": "direct", "tag": "direct"})
    return {
        "log": {"level": "warn", "timestamp": True},
        "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890}],
        "outbounds": outbounds,
        "route": {"final": "proxy" if tags else "direct"},
    }


def register_exports(app, core, tls):
    def export(fmt, *, token=None):
        if fmt not in FORMATS:
            return "", 404
        # One consistent read, even if maintenance or an edit runs in parallel.
        with core.db() as db:
            db.execute("BEGIN")
            if token is not None:
                expected = subscription_id(db)
                if not expected or not hmac.compare_digest(expected, hashlib.sha256(token.encode()).hexdigest()):
                    return "", 404
            state = json.loads(db.execute("SELECT body FROM state WHERE id=1").fetchone()[0])
            usage = {cid: {"up": up, "down": down} for cid, up, down in db.execute("SELECT client_id,up,down FROM usage")}
        entries = collect_entries(state, usage, time.time())
        if not entries:
            return jsonify(error="没有可导出的用户，请检查分享地址、启用状态、有效期与额度"), 409
        suffix, mime = FORMATS[fmt]
        if fmt == "singbox":
            body = json.dumps(export_singbox(entries), ensure_ascii=False, indent=2)
        elif fmt == "clash":
            body = export_clash(entries)
        else:
            body = export_base64(entries)
        disposition = "attachment" if token is None else "inline"
        return app.response_class(body, mimetype=mime, headers={
            "Subscription-Userinfo": userinfo_header(entries, usage),
            "Profile-Update-Interval": "12",
            "Content-Disposition": f'{disposition}; filename="personal-panel.{suffix}"',
        })

    @app.get("/api/export/<fmt>")
    def export_download(fmt):
        return export(fmt)

    @app.post("/api/subscription")
    def subscription_change():
        body = request.get_json()
        action = body.get("action") if isinstance(body, dict) else None
        if action not in ("issue", "revoke"):
            raise PanelError("请选择生成或停用订阅")
        if action == "revoke":
            with core.db() as db:
                db.execute("DELETE FROM meta WHERE key=?", (TOKEN_KEY,))
            core.audit("停用订阅")
            return jsonify(enabled=False)
        if not tls or not request.is_secure:
            return jsonify(error="请在 HTTPS 面板生成订阅链接"), 403
        token = secrets.token_urlsafe(32)
        with core.db() as db:
            db.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (TOKEN_KEY, hashlib.sha256(token.encode()).hexdigest()))
        core.audit("生成新订阅，旧链接失效")
        return jsonify(enabled=True, token=token)

    @app.get("/sub/<token>/<fmt>")
    def feed(token, fmt):
        # The global Host and source checks apply to this route too.
        if not tls or not request.is_secure or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
            return "", 404
        return export(fmt, token=token)
