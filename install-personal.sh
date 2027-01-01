#!/bin/bash
# Separate installation entry. Does not stop, remove or migrate legacy x-ui.
set -euo pipefail
umask 022
# Minimal VPS/SSH environments may force ASCII despite a recent Python. Keep
# this process and its children UTF-8 without changing the system locale.
export PYTHONUTF8=1 PYTHONIOENCODING=utf-8
[[ $EUID == 0 ]] || { echo '请使用 sudo bash install-personal.sh'; exit 1; }
[[ -d /run/systemd/system ]] || { echo '需要运行 systemd 的 Debian / Ubuntu 服务器'; exit 1; }
command -v apt-get >/dev/null || { echo '目前仅支持 Debian / Ubuntu'; exit 1; }
export DEBIAN_FRONTEND=noninteractive
echo '正在更新软件源并安装面板依赖。如系统正在更新，将等待 dpkg 锁释放，最多 10 分钟。'
apt-get -o DPkg::Lock::Timeout=600 update
apt-get -o DPkg::Lock::Timeout=600 install -y ca-certificates curl python3 python3-venv openssl
python3 -c 'import sys; assert sys.version_info >= (3, 10), "需要 Python 3.10+，建议 Ubuntu 22.04+ / Debian 12+"'

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl_opts=(--fail --location --silent --show-error --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 120 --retry 3 --retry-delay 2)
# Never auto-trust a sibling directory beside an installer downloaded into /tmp.
# Always resolve the requested GitHub ref once and fetch that immutable snapshot.
ref=${PANEL_SOURCE_REF:-main}
[[ "$ref" == main || "$ref" =~ ^[a-f0-9]{40}$ ]] || { echo 'PANEL_SOURCE_REF 仅接受 main 或完整提交 SHA'; exit 1; }
if [[ "$ref" =~ ^[a-f0-9]{40}$ ]]; then
  source_commit="$ref"
else
  # Prefer Git Smart HTTP ref discovery to avoid anonymous GitHub API 60/hr rate limits.
  if curl "${curl_opts[@]}" "https://github.com/zbklk/x-ui.git/info/refs?service=git-upload-pack" -o "$work/refs.txt" 2>/dev/null; then
    source_commit=$(python3 - "$work/refs.txt" <<'PY' || true
import re, sys
data = open(sys.argv[1], "rb").read().decode("latin1")
m = re.search(r"([a-f0-9]{40})\s+refs/heads/main\b", data)
if m:
    print(m.group(1))
PY
    )
  else
    source_commit=""
  fi
  if [[ ! "$source_commit" =~ ^[a-f0-9]{40}$ ]]; then
    curl "${curl_opts[@]}" "https://api.github.com/repos/zbklk/x-ui/commits/$ref" -o "$work/commit.json"
    source_commit=$(python3 -c 'import json,sys,re; s=json.load(open(sys.argv[1]))["sha"]; assert re.fullmatch("[a-f0-9]{40}",s); print(s)' "$work/commit.json")
  fi
fi
curl "${curl_opts[@]}" "https://github.com/zbklk/x-ui/archive/$source_commit.tar.gz" -o "$work/source.tar.gz"
mkdir "$work/source"
tar --extract --gzip --file "$work/source.tar.gz" --directory "$work/source" --strip-components=1
source_dir="$work/source/personal-panel"

# Never expose an HTTP management listener on the public Internet.
# Fresh installs start on loopback; an existing public HTTPS installation stays public.
# A legacy public HTTP installation moves to SSH-only access until HTTPS is issued.
[[ -z ${PANEL_ACCESS:-} || "${PANEL_ACCESS:-}" == public || "${PANEL_ACCESS:-}" == private ]] || { echo '访问模式只能为 public 或 private'; exit 1; }
readarray -t prior_access < <(python3 - <<'PY'
from pathlib import Path
p=Path('/etc/personal-panel/panel.env')
values=dict(line.split('=',1) for line in p.read_text().splitlines() if '=' in line and not line.startswith('#')) if p.exists() else {}
print(values.get('PANEL_ACCESS', 'new'))
print(values.get('PANEL_TLS', 'off'))
PY
)
requested_access=${PANEL_ACCESS:-${prior_access[0]}}
existing_tls=${prior_access[1]}
[[ "$requested_access" == new || "$requested_access" == public || "$requested_access" == private ]] || { echo '原访问模式无效'; exit 1; }
install_access=private
publish_after_https=0
if [[ "$requested_access" != private ]]; then
  publish_after_https=1
  if [[ "$requested_access" == public && "$existing_tls" == on ]]; then
    install_access=public
  fi
fi
if [[ "$requested_access" == public && "$install_access" == private ]]; then
  printf '%s\n' '安全升级：原公网 HTTP 管理将暂时切为仅 SSH 隧道访问；成功配置 HTTPS 后才恢复公网。'
fi

default_port=$(python3 - <<'PY'
from pathlib import Path
from urllib.parse import urlsplit
p=Path('/etc/personal-panel/panel.env')
values=dict(line.split('=',1) for line in p.read_text().splitlines() if '=' in line and not line.startswith('#')) if p.exists() else {}
print(urlsplit('//'+values.get('PANEL_BIND','127.0.0.1:54322')).port or 54322)
PY
)
selected_port=${PANEL_PORT:-$default_port}
if [[ -t 0 && -z ${PANEL_PORT:-} ]]; then
  read -r -p "面板管理端口 [默认 $default_port]：" input_port
  selected_port=${input_port:-$default_port}
fi
selected_port=$(python3 - "$selected_port" <<'PY'
import sys
from pathlib import Path
try:
    port=int(sys.argv[1])
    assert 1024 <= port <= 65535
    p=Path('/etc/personal-panel/panel.env')
    values=dict(line.split('=',1) for line in p.read_text().splitlines() if '=' in line and not line.startswith('#')) if p.exists() else {}
    assert port != int(values.get('PANEL_STATS_PORT','18387'))
    assert port != int(values.get('PANEL_SITE_PORT','0'))
except (ValueError,AssertionError):
    sys.exit('管理端口需在 1024–65535 之间，且不能与统计或自有小站端口相同')
print(port)
PY
)

getent group personal-panel >/dev/null || groupadd --system personal-panel
getent group personal-acme >/dev/null || groupadd --system personal-acme
id personal-panel >/dev/null 2>&1 || useradd --system --gid personal-panel --home-dir /nonexistent --shell /usr/sbin/nologin personal-panel
id personal-acme >/dev/null 2>&1 || useradd --system --gid personal-acme --home-dir /var/lib/personal-acme --shell /usr/sbin/nologin personal-acme
id personal-site >/dev/null 2>&1 || useradd --system --gid personal-panel --home-dir /nonexistent --shell /usr/sbin/nologin personal-site
install -d -m 755 /opt/personal-panel
install -d -m 700 /etc/personal-panel
install -d -m 700 -o personal-panel -g personal-panel /var/lib/personal-panel /var/lib/personal-xray /var/lib/personal-core
install -d -m 700 -o personal-acme -g personal-acme /var/lib/personal-acme
install -d -m 2750 -o personal-acme -g personal-panel /var/lib/personal-panel-tls

panel_was_active=0
if systemctl is-active --quiet personal-panel.service; then panel_was_active=1; fi
recover_install() {
  install_error=$?
  if [[ "$panel_was_active" == 1 ]]; then
    systemctl restart personal-panel.service 2>/dev/null || true
    systemctl start personal-panel-maintain.service 2>/dev/null || true
  fi
  printf '%s\n' '安装未完成，已尝试恢复原面板与维护任务；请根据上方错误检查。'
  return "$install_error"
}
trap recover_install ERR
systemctl stop personal-panel.service personal-panel-maintain.timer personal-panel-maintain.service 2>/dev/null || true
if [[ -f /var/lib/personal-panel/panel.sqlite3 ]]; then
  install -d -m 700 /var/backups/personal-panel
  # Run SQLite backup as personal-panel so root never touches WAL/SHM files.
  staging_backup="/var/lib/personal-panel/.before-install.sqlite3"
  rm -f "$staging_backup"
  runuser -u personal-panel -- python3 - "$staging_backup" <<'PY'
import sqlite3, sys
from pathlib import Path
target = Path(sys.argv[1])
with sqlite3.connect('/var/lib/personal-panel/panel.sqlite3') as src, sqlite3.connect(target) as dst:
    src.backup(dst)
target.chmod(0o600)
PY
  backup_file="/var/backups/personal-panel/before-install-$(date +%Y%m%d-%H%M%S).sqlite3"
  mv -f "$staging_backup" "$backup_file"
  chown root:root "$backup_file"
  chmod 600 "$backup_file"
  python3 - <<'PY'
from pathlib import Path
for old in sorted(Path('/var/backups/personal-panel').glob('before-install-*.sqlite3'))[:-7]:
    old.unlink()
PY
fi
# Cleanly sync application modules and asset directories while preserving venv, core and acme.
find /opt/personal-panel -maxdepth 1 -type f \( -name '*.py' -o -name '*.json' -o -name 'requirements.txt' \) -delete
for file in "$source_dir"/*.py "$source_dir"/*.json "$source_dir/requirements.txt"; do
  [[ -f "$file" ]] || continue
  install -m 644 "$file" "/opt/personal-panel/$(basename "$file")"
done
for directory in templates static deploy site; do
  rm -rf "/opt/personal-panel/$directory"
  install -d -m 755 "/opt/personal-panel/$directory"
  cp -a "$source_dir/$directory/." "/opt/personal-panel/$directory/"
done
chown -R root:root /opt/personal-panel
chmod 755 /opt/personal-panel /opt/personal-panel/deploy/*.sh /opt/personal-panel/deploy/panelctl
printf '%s\n' "$source_commit" > /opt/personal-panel/SOURCE_COMMIT
python3 -m venv /opt/personal-panel/venv
/opt/personal-panel/venv/bin/python -m pip install --disable-pip-version-check --only-binary=:all: -r /opt/personal-panel/requirements.txt
/opt/personal-panel/venv/bin/python -m pip check
if [[ ! -f /etc/personal-panel/panel.env ]]; then
  cat > /etc/personal-panel/panel.env <<'ENV'
PANEL_ACCESS=private
PANEL_BIND=127.0.0.1:54322
PANEL_ALLOWED_HOSTS=localhost,127.0.0.1,[::1]
PANEL_ALLOWED_CLIENTS=127.0.0.0/8,::1/128
PANEL_TLS=off
PANEL_STATS_PORT=18387
PANEL_CORE_ENGINE=sing-box
PANEL_CORE_BINARY=/opt/personal-panel/core/sing-box
PANEL_CONFIG_DIR=/var/lib/personal-core
ENV
  chmod 600 /etc/personal-panel/panel.env
fi

/opt/personal-panel/venv/bin/python /opt/personal-panel/manage.py install-acme
install -m 755 /opt/personal-panel/deploy/panelctl /usr/local/bin/panelctl
# Migrate off legacy 15s systemd timer to lightweight resident maintain daemon.
systemctl disable --now personal-panel-maintain.timer 2>/dev/null || true
rm -f /etc/systemd/system/personal-panel-maintain.timer
install -m 644 /opt/personal-panel/deploy/personal-*.service /opt/personal-panel/deploy/personal-*.timer /opt/personal-panel/deploy/personal-*.path /etc/systemd/system/
systemctl daemon-reload
# Validate all saved nodes before stopping Xray. Restore the original runtime if
# sing-box fails to start or its per-user statistics API is unavailable.
panelctl core migrate
# Run one initial reconciliation synchronously as personal-panel before enabling daemon.
panelctl maintain
systemctl enable --now personal-core.service personal-core.path personal-cert.path personal-panel-maintain.service
has_admin=$(panelctl has-admin)
if [[ -t 0 && "$has_admin" == 0 ]]; then
  panelctl admin
  has_admin=$(panelctl has-admin)
fi
# Apply secure policy to upgrades as well; keep nodes, accounting and TLS settings.
# Public HTTP is never started, even temporarily during a legacy migration.
panelctl access "$install_access" --port "$selected_port" --no-restart
systemctl enable --now personal-panel.service
for unit in personal-panel.service personal-core.service personal-panel-maintain.service; do
  systemctl is-active --quiet "$unit" || { printf '服务未运行：%s\n' "$unit" >&2; exit 1; }
done
panelctl access check
if [[ "${PANEL_SKIP_TUNE:-0}" != 1 ]]; then
  panelctl tune || true
fi
# An existing owned site keeps its domain and certificate during upgrades.
site_domain=${PANEL_SITE_DOMAIN:-$(python3 - <<'PY'
from pathlib import Path
p=Path('/etc/personal-panel/site.env')
values=dict(line.split('=',1) for line in p.read_text().splitlines() if '=' in line and not line.startswith('#')) if p.exists() else {}
print(values.get('PANEL_SITE_DOMAIN',''))
PY
)}
if [[ -t 0 && -z "$site_domain" ]]; then
  printf '%s\n' '可选：创建 HTTPS 小站，启用域名 HTTPS 面板登录，并预设 REALITY 目标。域名 A/AAAA 应指向本机，Cloudflare 使用 DNS only（灰云）。'
  printf '%s\n' '证书使用本域名的 DNS 编辑 API Token（无需 Global API Key）；输入留在 VPS 上，定时自动续签。'
  read -r -p '自有域名（留空跳过）：' site_domain
fi
if [[ -n "$site_domain" ]]; then
  site_options=(--panel-https)
  [[ -z ${PANEL_SITE_PORT:-} ]] || site_options+=(--port "$PANEL_SITE_PORT")
  if ! panelctl site "$site_domain" "${site_options[@]}"; then
    printf '%s\n' '面板已安装，但小站或 HTTPS 设置未完成。请用 sudo panelctl access show 确认当前访问方式。' >&2
    printf '%s\n' '排除上方错误后，运行 sudo panelctl site 你的域名 --panel-https 重试，无需重装。' >&2
    if [[ "$publish_after_https" == 1 && "$install_access" == private ]]; then
      printf '%s\n' '当前仍为私有模式。重试成功且需要公网登录时，再运行 sudo panelctl access public。' >&2
    fi
    exit 1
  fi
  if [[ "$publish_after_https" == 1 && "$install_access" == private ]]; then
    panelctl access public --port "$selected_port"
    install_access=public
  fi
fi
cat <<'MSG'

Personal Panel 0.6.2 已安装，代理核心为 sing-box（支持 REALITY / Hysteria2 / AnyTLS / TUIC v5 / SS2022）。
填入域名且证书配置成功时，请使用上方输出的 HTTPS 域名 + 管理端口登录。
仅在启用公网 HTTPS 管理时，才需要在云防火墙放行管理端口 TCP。
旧 x-ui 未被修改；原有 Personal Panel 管理员、节点及数据已保留。
登录后可在右上角「账户设置」修改用户名、密码或启用两步验证（2FA）。
首次创建账号或忘记密码时，在服务器运行 sudo panelctl admin

查看访问地址：sudo panelctl access show
启用随机隐蔽路径 + 严格域名校验：sudo panelctl access public --random-path --strict-host
修改管理端口（HTTPS 公网模式）：sudo panelctl access public --port 54323
使用 SSH 隧道模式：sudo panelctl access private
证书与泛域名自动续签：sudo panelctl cert example.com --wildcard --panel-https
自有小站、HTTPS 面板与 REALITY 预设：sudo panelctl site www.example.com --panel-https
一键健康诊断：sudo panelctl doctor
同步入站防火墙与 HY2 端口跳跃：sudo panelctl firewall sync
内核 BBR / UDP 缓冲优化：sudo panelctl tune
干净卸载（保留备份）：sudo panelctl uninstall
MSG
if [[ ! -t 0 && "$has_admin" == 0 ]]; then
  printf '%s\n' '提示：当前为非交互模式（例如通过管道执行），未创建管理员账号。请立即运行 sudo panelctl admin 完成初始化。'
fi
if [[ "$install_access" == private ]]; then
  printf '%s\n' '当前使用私有模式，管理面板仅监听本机。请先在自己的电脑建立 SSH 隧道：'
  printf 'ssh -N -L %s:127.0.0.1:%s root@SERVER_IP\n' "$selected_port" "$selected_port"
fi
