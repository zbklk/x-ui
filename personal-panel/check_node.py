"""Local sing-box REALITY smoke test. Never print a share link or a core error."""
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import time

from core import PanelError, active_client, owned_site
from subscriptions import _singbox_outbound


def probe_config(port):
    if os.environ.get("PANEL_CORE_ENGINE", "sing-box") != "sing-box":
        raise PanelError("节点自检仅支持 sing-box")
    data = Path(os.environ.get("PANEL_DATA_DIR", "/var/lib/personal-panel"))
    config = Path(os.environ.get("PANEL_CONFIG_DIR", "/var/lib/personal-core")) / "config.json"
    db = sqlite3.connect((data / "panel.sqlite3").as_uri() + "?mode=ro", uri=True, timeout=5)
    try:
        db.execute("BEGIN")
        state = json.loads(db.execute("SELECT body FROM state WHERE id=1").fetchone()[0])
        usage = {key: {"up": up, "down": down} for key, up, down in db.execute("SELECT client_id,up,down FROM usage")}
    finally:
        db.close()
    node = next((n for n in state["nodes"] if n["port"] == port and n["protocol"] == "vless-reality"), None)
    if not node or not node["enabled"]:
        raise PanelError("此端口没有启用的 VLESS REALITY 入站")
    client = next((c for c in node["clients"] if active_client(c, usage, time.time())), None)
    if not client:
        raise PanelError("没有可用用户，请检查启用状态、有效期和额度")
    inbound = next((i for i in json.loads(config.read_text())["inbounds"]
                    if i["tag"] == node["id"] and i["listen_port"] == port), None)
    if not inbound or not any(u.get("uuid") == client["secret"] for u in inbound.get("users", [])):
        raise PanelError("核心配置与面板中的入站或用户不一致，请检查维护服务")
    # Never dial a public address or use the user-editable subscription address.
    loopback = {"::": "::1", "::1": "::1", "0.0.0.0": "127.0.0.1", "127.0.0.1": "127.0.0.1"}
    address = loopback.get(inbound["listen"])
    if not address:
        raise PanelError("此入站绑定了指定网卡地址，跳过本机回环自检")
    target = inbound["tls"]["reality"]["handshake"]
    site = owned_site()
    if site and node["dest"] == site["domain"] and (
            target["server"] != "127.0.0.1" or target["server_port"] != site["port"]):
        print("警告：自有小站目标与核心配置不一致，请检查维护服务")
    print("握手目标：", "本机回环" if target["server"] in ("127.0.0.1", "::1") else "域名或其他地址")
    return _singbox_outbound(node, client, address, "node-check")


def fetch(binary, outbound, url):
    # Force an explicit outbound. Pass credentials only over stdin, with no
    # temporary files or local proxy listeners. Discard responses and logs.
    config = {"outbounds": [outbound], "log": {"disabled": True}}
    try:
        result = subprocess.run([binary, "-c", "stdin", "tools", "fetch", "--outbound", outbound["tag"], url],
                                input=json.dumps(config).encode(), stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=10, check=False)
        return result.returncode == 0
    except subprocess.TimeoutExpired:
        return False


def check_node(port):
    try:
        proxy = probe_config(port)
        binary = os.environ.get("PANEL_CORE_BINARY", "/opt/personal-panel/core/sing-box")
        print("使用首个有效用户测试，少量流量计入该用户。仅检查 VPS 本机到出口的链路。", flush=True)
        passed = True
        for kind, host in (("IP", "1.1.1.1"), ("域名", "one.one.one.one")):
            url = f"https://{host}/cdn-cgi/trace"
            if fetch(binary, proxy, url):
                print(f"节点访问 {kind} HTTPS：通过", flush=True)
            else:
                passed = False
                direct = fetch(binary, {"type": "direct", "tag": "direct-check"}, url)
                print(f"节点访问 {kind} HTTPS：失败，VPS 直连同一目标{'通过' if direct else '也失败'}", flush=True)
        return 0 if passed else 1
    except PanelError as exc:
        print(str(exc), file=sys.stderr)
    except (OSError, sqlite3.Error, KeyError, TypeError, ValueError, subprocess.SubprocessError):
        print("无法完成节点自检，请检查核心、数据库与配置文件。", file=sys.stderr)
    return 1


if __name__ == "__main__":
    # Also usable from an existing installation's working directory.
    if (os.geteuid() == 0 or len(sys.argv) != 2 or len(sys.argv[1]) > 5
            or not sys.argv[1].isascii() or not sys.argv[1].isdigit()):
        sys.exit("请以 personal-panel 用户运行，参数为入站端口")
    sys.exit(check_node(int(sys.argv[1])))
