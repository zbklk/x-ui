"""Compile the existing panel state for unmodified sing-box 1.14+."""
import base64
from pathlib import Path
import time

from core import PRIVATE_IPS, PanelError, active_client, owned_site

SITE_DIR = str(Path(__file__).resolve().parent / "site")


def singbox_config(state, usage=None, now=None, stats_port=18387, tls_dir="/var/lib/personal-panel-tls"):
    usage, now = usage or {}, time.time() if now is None else now
    settings, site = state["settings"], owned_site()
    strategy = "ipv4_only" if settings["ipv4_only"] else "prefer_ipv4"
    dns_setting = settings.get("dns_server") or "1.1.1.1"
    if dns_setting == "system":
        dns_servers = [{"type": "local", "tag": "dns-primary"}]
    else:
        dns_servers = [{"type": "udp", "tag": "dns-primary", "server": dns_setting}]
    config = {
        "log": {"level": "warn" if settings["loglevel"] == "warning" else settings["loglevel"], "timestamp": True},
        "dns": {"servers": dns_servers, "final": "dns-primary"},
        "inbounds": [], "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct", "default_domain_resolver": {"server": "dns-primary", "strategy": strategy},
                  "rules": [{"action": "resolve", "strategy": strategy}]},
        "experimental": {"v2ray_api": {"listen": f"127.0.0.1:{stats_port}", "stats": {"enabled": True, "users": []}}}}
    if settings["ipv4_only"]:
        config["outbounds"][0]["inet4_bind_address"] = "0.0.0.0"
        config["route"]["rules"].append({"ip_cidr": ["::/0"], "action": "reject"})
    if settings["block_private"]:
        # Resolve before testing addresses, so domain requests cannot bypass the
        # private-address policy. Direct dials use those resolved addresses.
        config["route"]["rules"].append({"ip_cidr": PRIVATE_IPS, "action": "reject"})
    if settings.get("block_bittorrent"):
        # Limit sniffing to bittorrent only so server-first protocols (e.g. SSH)
        # never incur generic sniff timeout latency.
        config["route"]["rules"].append({"action": "sniff", "sniffer": ["bittorrent"]})
        config["route"]["rules"].append({"protocol": "bittorrent", "action": "reject"})
    for node in state["nodes"]:
        clients = [c for c in node["clients"] if active_client(c, usage, now)]
        if not node["enabled"] or not clients:
            continue
        if site and node["port"] == site["port"]:
            raise PanelError(f"入站端口不能与自有 HTTPS 小站端口 {site['port']} 相同，请选择其他入站端口")
        protocol = node["protocol"].split("-")[0]
        inbound = {"type": "shadowsocks" if protocol == "shadowsocks2022" else protocol,
                   "tag": node["id"], "listen": node["listen"], "listen_port": node["port"], "users": []}
        for client in clients:
            name = client["id"] + "@personal-panel"
            if protocol == "tuic":
                user = {"name": name, "uuid": client["id"], "password": client["secret"]}
            else:
                user = {"name": name, "uuid" if protocol in ("vless", "vmess") else "password": client["secret"]}
            if node["protocol"] == "vless-reality":
                user["flow"] = "xtls-rprx-vision"
            if protocol == "vmess":
                user["alterId"] = 0
            inbound["users"].append(user)
            config["experimental"]["v2ray_api"]["stats"]["users"].append(name)
        if protocol == "shadowsocks2022":
            inbound.update(method="2022-blake3-aes-128-gcm", password=node["server_key"])
        elif node["protocol"] == "vless-reality":
            target = node["dest"]
            if site and target == site["domain"]:
                if node["dest_port"] != site["port"]:
                    raise PanelError(f"自有域名的 REALITY 目标端口应为小站端口 {site['port']}")
                target = "127.0.0.1"
            private = base64.b64decode(node["private_key"] + "=" * (-len(node["private_key"]) % 4), altchars=b"-_")
            reality = {
                "enabled": True,
                "handshake": {"server": target, "server_port": node["dest_port"]},
                "private_key": base64.urlsafe_b64encode(private).decode().rstrip("="),
                "short_id": [s for s in node["short_id"].split(",") if s],
            }
            if node.get("max_time_difference"):
                reality["max_time_difference"] = node["max_time_difference"]
            inbound["tls"] = {"enabled": True, "server_name": node["sni"], "reality": reality}
        else:
            inbound["tls"] = {"enabled": True, "server_name": node["sni"], "min_version": "1.2",
                              "certificate_path": tls_dir + "/fullchain.pem", "key_path": tls_dir + "/key.pem"}
            if protocol == "hysteria2":
                inbound["tls"].update(min_version="1.3", alpn=["h3"])
                if node.get("obfs_password"):
                    inbound["obfs"] = {"type": "salamander", "password": node["obfs_password"]}
                if node.get("ignore_client_bandwidth"):
                    inbound["ignore_client_bandwidth"] = True
                else:
                    if node.get("up_mbps"):
                        inbound["up_mbps"] = node["up_mbps"]
                    if node.get("down_mbps"):
                        inbound["down_mbps"] = node["down_mbps"]
                if node.get("bbr_profile"):
                    inbound["bbr_profile"] = node["bbr_profile"]
                masq = node.get("masquerade") or ""
                if masq == "site":
                    inbound["masquerade"] = {"type": "file", "directory": SITE_DIR}
                elif masq:
                    inbound["masquerade"] = {"type": "proxy", "url": masq, "rewrite_host": True}
            elif protocol == "tuic":
                inbound["tls"].update(min_version="1.3", alpn=["h3"])
                inbound["congestion_control"] = node.get("congestion_control") or "bbr"
                inbound["zero_rtt_handshake"] = bool(node.get("zero_rtt_handshake", False))
            if "ws" in node["protocol"]:
                inbound["transport"] = {"type": "ws", "path": node["path"]}
        config["inbounds"].append(inbound)
    return config
