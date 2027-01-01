"""Read-only checks for the 0.5 timer-based installation."""
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import time


def service_status(unit):
    """Keep version detection separate from the unit state. Never relay raw output."""
    result = {"state": "unknown"}
    try:
        output = subprocess.run(
            ["systemctl", "show", unit, "--property=LoadState,ActiveState,SubState,Result,NRestarts"],
            capture_output=True, text=True, timeout=3, check=True,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return result
    props = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
    if props.get("LoadState") == "not-found":
        return {"state": "not-found"}
    for key, prop in (("state", "ActiveState"), ("substate", "SubState"), ("result", "Result")):
        if re.fullmatch("[a-z-]{1,40}", props.get(prop, "")):
            result[key] = props[prop]
    if re.fullmatch("[0-9]{1,10}", props.get("NRestarts", "")):
        result["restarts"] = int(props["NRestarts"])
    return result


def system_metrics():
    """Lightweight /proc + statvfs host summary; zero subprocesses."""
    metrics = {}
    try:
        load1, load5, load15 = os.getloadavg()
        metrics["load"] = [round(load1, 2), round(load5, 2), round(load15, 2)]
        metrics["cpus"] = os.cpu_count() or 1
    except (AttributeError, OSError):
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
        metrics["disk_used"] = (stat.f_blocks - stat.f_bfree) * stat.f_frsize
    except (AttributeError, OSError):
        pass
    try:
        metrics["uptime"] = int(float(Path("/proc/uptime").read_text(encoding="utf-8").split()[0]))
    except (OSError, ValueError, IndexError):
        pass
    try:
        metrics["tcp_cc"] = Path("/proc/sys/net/ipv4/tcp_congestion_control").read_text(encoding="utf-8").strip()
    except (AttributeError, OSError):
        pass
    try:
        metrics["rmem_max"] = int(Path("/proc/sys/net/core/rmem_max").read_text(encoding="utf-8").strip())
        metrics["wmem_max"] = int(Path("/proc/sys/net/core/wmem_max").read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        pass
    return metrics


def doctor(as_json=False):
    """No DB initialization, active probes of remote hosts, or configuration changes."""
    checks = []

    def record(item, ok, detail):
        checks.append({"name": item, "ok": ok, "detail": detail})

    singbox = os.getenv("PANEL_CORE_ENGINE", "sing-box") == "sing-box"
    binary = os.getenv("PANEL_CORE_BINARY", "/opt/personal-panel/core/" + ("sing-box" if singbox else "xray"))
    try:
        version = subprocess.run([binary, "version"], capture_output=True, text=True, check=True, timeout=4).stdout
        tags_ok = not singbox or all(tag in version for tag in ("with_quic", "with_utls", "with_v2ray_api"))
        record("核心版本", tags_ok, version.splitlines()[0] if tags_ok else "缺少 QUIC、uTLS 或统计模块")
    except (OSError, IndexError, subprocess.SubprocessError):
        record("核心版本", False, "无法读取版本")

    for unit in ("personal-panel.service", "personal-core.service" if singbox else "personal-xray.service",
                 "personal-panel-maintain.timer"):
        info = service_status(unit)
        desc = info["state"] + "/" + info.get("substate", "-")
        if info.get("restarts"):
            desc += f" 自动重启 {info['restarts']} 次"
        record(unit, info["state"] == "active", desc)
    # A successful oneshot is normally inactive between runs.
    last = service_status("personal-panel-maintain.service")
    record("维护任务", last["state"] not in ("unknown", "not-found", "failed") and
           last.get("result") in (None, "success"), last.get("result") or last["state"])
    if singbox:
        from stats_rpc import query_stats
        try:
            counters = query_stats(int(os.getenv("PANEL_STATS_PORT", "18387")), timeout=2)
            record("统计接口", True, f"可读，共 {len(counters)} 项")
        except (ValueError, OSError, OverflowError):
            record("统计接口", False, "本机统计接口不可用")

    cert = Path(os.getenv("PANEL_TLS_DIR", "/var/lib/personal-panel-tls")) / "fullchain.pem"
    if os.getenv("PANEL_TLS") == "on" or os.getenv("PANEL_SITE_DOMAIN") or cert.is_file():
        try:
            end = ssl._ssl._test_decode_cert(str(cert))["notAfter"]
            left = int((ssl.cert_time_to_seconds(end) - time.time()) // 86400)
            record("证书", left >= 7, f"剩余 {left} 天" if left >= 0 else "已过期")
        except (KeyError, OSError, ValueError):
            record("证书", False, "缺失或无法读取")
    ok = all(item["ok"] for item in checks)
    if as_json:
        print(json.dumps({"ok": ok, "checks": checks}, ensure_ascii=False, indent=2))
    else:
        for item in checks:
            print("[正常]" if item["ok"] else "[检查]", item["name"], item["detail"])
    return 0 if ok else 1
