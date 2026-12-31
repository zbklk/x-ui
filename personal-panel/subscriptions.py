"""Token-authenticated subscription export (Base64 URIs, Clash/Mihomo YAML, sing-box JSON)."""
from __future__ import annotations

import base64
import hmac
import json
import secrets
import time

from core import PanelError, active_client, share_link


def get_subscription_meta(db):
    rows = dict(db.execute("SELECT key, value FROM meta WHERE key IN ('sub_enabled', 'sub_token')").fetchall())
    return {
        "enabled": rows.get("sub_enabled") == "1" and bool(rows.get("sub_token")),
        "token": rows.get("sub_token", ""),
    }


def set_subscription_enabled(db, enabled):
    meta = get_subscription_meta(db)
    token = meta["token"] or secrets.token_urlsafe(32)
    db.execute("INSERT OR REPLACE INTO meta VALUES('sub_token', ?)", (token,))
    db.execute("INSERT OR REPLACE INTO meta VALUES('sub_enabled', ?)", ("1" if enabled else "0",))
    return {"enabled": bool(enabled), "token": token}


def rotate_subscription_token(db):
    meta = get_subscription_meta(db)
    token = secrets.token_urlsafe(32)
    db.execute("INSERT OR REPLACE INTO meta VALUES('sub_token', ?)", (token,))
    db.execute("INSERT OR REPLACE INTO meta VALUES('sub_enabled', ?)", ("1" if meta["enabled"] else "0",))
    return {"enabled": meta["enabled"], "token": token}


def verify_subscription_token(db, provided):
    if not isinstance(provided, str) or not provided:
        return False
    meta = get_subscription_meta(db)
    if not meta["enabled"] or not meta["token"]:
        return False
    return hmac.compare_digest(meta["token"], provided)


def collect_entries(state, usage=None, now=None, user_filter=None):
    usage = usage or {}
    now = time.time() if now is None else now
    default_address = state["settings"].get("public_address", "")
    entries = []
    for node in state["nodes"]:
        if not node.get("enabled"):
            continue
        address = node.get("address") or default_address
        if not address:
            continue
        for client in node["clients"]:
            if not active_client(client, usage, now):
                continue
            if user_filter and client["id"] != user_filter and client["name"] != user_filter:
                continue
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


def export_base64(state, usage=None, now=None, user_filter=None):
    default_address = state["settings"].get("public_address", "")
    entries = collect_entries(state, usage, now, user_filter)
    links = [share_link(node, client, default_address) for node, client, _ in entries]
    return base64.b64encode("\n".join(links).encode("utf-8")).decode("ascii")


def _yaml_scalar(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    return json.dumps(str(value), ensure_ascii=False)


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
            "client-fingerprint": node.get("fingerprint") or "chrome",
            "reality-opts": {
                "public-key": node["public_key"],
                "short-id": node["short_id"].split(",")[0],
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
        if node.get("port_hopping"):
            proxy["ports"] = node["port_hopping"]
        if node.get("up_mbps"):
            proxy["down"] = f"{node['up_mbps']} Mbps"
        if node.get("down_mbps"):
            proxy["up"] = f"{node['down_mbps']} Mbps"
    elif proto == "anytls":
        proxy.update({
            "type": "anytls",
            "password": client["secret"],
            "sni": node["sni"],
            "udp": True,
        })
    elif proto == "tuic":
        proxy.update({
            "type": "tuic",
            "uuid": client["id"],
            "password": client["secret"],
            "sni": node["sni"],
            "alpn": ["h3"],
            "congestion-controller": node.get("congestion_control") or "bbr",
            "udp-relay-mode": "native",
            "reduce-rtt": bool(node.get("zero_rtt_handshake", False)),
        })
    return proxy


def _unique_labels(entries):
    used = {}
    result = []
    for node, client, address in entries:
        base = f"{node['name']} / {client['name']}"
        count = used.get(base, 0) + 1
        used[base] = count
        label = base if count == 1 else f"{base} ({count})"
        result.append((node, client, address, label))
    return result


def export_clash(state, usage=None, now=None, user_filter=None):
    entries = _unique_labels(collect_entries(state, usage, now, user_filter))
    lines = ["mixed-port: 7890", "allow-lan: false", "mode: rule", "log-level: warning", "proxies:"]
    names = []
    for node, client, address, label in entries:
        proxy = _clash_proxy(node, client, address, label)
        names.append(label)
        lines.append("  - " + json.dumps(proxy, ensure_ascii=False))
    if not names:
        lines.append("  []")
    lines.append("proxy-groups:")
    select_list = names + ["DIRECT"]
    lines.append("  - name: " + _yaml_scalar("PROXY"))
    lines.append("    type: select")
    lines.append("    proxies:")
    if names:
        lines.append("      - " + _yaml_scalar("AUTO"))
    for name in select_list:
        lines.append("      - " + _yaml_scalar(name))
    if names:
        lines.append("  - name: " + _yaml_scalar("AUTO"))
        lines.append("    type: url-test")
        lines.append("    url: " + _yaml_scalar("https://www.gstatic.com/generate_204"))
        lines.append("    interval: 300")
        lines.append("    proxies:")
        for name in names:
            lines.append("      - " + _yaml_scalar(name))
    lines.extend([
        "rules:",
        "  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        "  - MATCH,PROXY",
    ])
    return "\n".join(lines) + "\n"


def _singbox_outbound(node, client, address, label):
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
                "utls": {"enabled": True, "fingerprint": node.get("fingerprint") or "chrome"},
                "reality": {
                    "enabled": True,
                    "public_key": node["public_key"],
                    "short_id": node["short_id"].split(",")[0],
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
        if node.get("port_hopping"):
            out["server_ports"] = [node["port_hopping"].replace("-", ":")]
        return out
    if proto == "anytls":
        return {
            "type": "anytls",
            "tag": label,
            "server": address,
            "server_port": node["port"],
            "password": client["secret"],
            "tls": {"enabled": True, "server_name": node["sni"]},
        }
    if proto == "tuic":
        return {
            "type": "tuic",
            "tag": label,
            "server": address,
            "server_port": node["port"],
            "uuid": client["id"],
            "password": client["secret"],
            "congestion_control": node.get("congestion_control") or "bbr",
            "udp_relay_mode": "native",
            "zero_rtt_handshake": bool(node.get("zero_rtt_handshake", False)),
            "tls": {"enabled": True, "server_name": node["sni"], "alpn": ["h3"]},
        }
    raise PanelError("不支持的协议")


def export_singbox(state, usage=None, now=None, user_filter=None):
    entries = _unique_labels(collect_entries(state, usage, now, user_filter))
    proxies = [_singbox_outbound(node, client, address, label) for node, client, address, label in entries]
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
