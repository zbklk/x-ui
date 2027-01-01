# Personal Panel · 自用 sing-box 面板

独立实现的私人节点管理面板，当前版本 **0.6.2**，默认核心为 **sing-box 1.14.13**（含 QUIC / Hysteria2 / TUIC / AnyTLS 与逐用户统计模块）。

管理面板**默认只监听本机**，避免在公网明文 HTTP 传输登录凭据。安装时配置域名并完成证书签发后，可通过 **HTTPS 域名 + 管理端口** 公网登录，并支持**随机隐蔽路径前缀**、**严格域名校验**、**IPv6 `/64` 登录限流**与**TOTP 两步验证（2FA）**；支持 **Base64 / Clash(Mihomo) / sing-box** 聚合订阅导出、**泛域名证书与多 DNS 服务商**自动续签、**BBR 与 QUIC 缓冲区优化**及一键健康诊断。采用 Python / Flask / Gunicorn / SQLite 与 sing-box 官方源码统计构建，前端无需外部 CDN。

**这不是旧 x-ui 的完整升级版，不使用闭源发布包。** 原有 Go 代码与 `install.sh` 保留，旧说明见 [README.legacy.md](README.legacy.md)。新代码位于 [personal-panel/](personal-panel/)。

## 安装与访问

支持运行 systemd 的 **Ubuntu 22.04+ / Debian 12+**，Python 3.10+，amd64 / arm64。暂不支持 Alpine / OpenRC。

以 **root 用户登录 VPS**，执行一行安装命令：

```bash
bash <(curl -fsSL --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/zbklk/x-ui/main/install-personal.sh)
```

普通用户先执行 `sudo -i`。管理端口回车使用默认 **54322**。首次安装时，用户名回车使用 `admin`，密码接受 **7–128 个字符**，输入不回显。安装脚本会自动等待 dpkg 锁释放（包含 `apt-get update`），并优先通过 Git Smart HTTP 解析提交避免匿名 GitHub API 限流。

安装后半段可输入已解析到 VPS 的域名，自动创建简单 HTTPS 网站、申请证书、启用自动续签，并让面板共用证书，输出 **HTTPS 域名 + 管理端口** 登录地址。登录后新建 REALITY 会预填 SNI、目标域名和目标端口，新建 Hysteria2 也可直接填 `site` 复用内置小站作为 HTTP/3 伪装。没有域名可直接回车跳过，之后随时运行 `panelctl site 你的域名 --panel-https`。

填写域名并成功配置证书后，可在浏览器直接访问 `https://你的域名:54322/`。如跳过域名，则面板仅监听 `127.0.0.1:54322`，**不会开放公网 HTTP 登录**。此时在本地电脑通过 SSH 建立隧道：

```bash
ssh -N -L 54322:127.0.0.1:54322 root@SERVER_IP
```

然后在浏览器访问 `http://127.0.0.1:54322/`；若已启用 HTTPS，按证书覆盖的域名访问。使用安装时创建的账号登录。非交互 / 管道方式安装不会创建默认账号，请在 VPS 运行 `sudo panelctl admin`。

登录后，点右上角 **账户与安全**，可修改用户名/密码或开启 **TOTP 两步验证（2FA）**。忘记密码或遗失 2FA 设备时可通过 SSH 运行 `sudo panelctl admin --reset-2fa` 或 `sudo panelctl totp-reset`。

公网管理必须启用 HTTPS；`panelctl access public` 在没有证书时会拒绝执行。如需防止扫描器探测管理入口，建议启用随机隐蔽路径与严格域名校验：

```bash
sudo panelctl access public --random-path --strict-host
```

### 0.6.2 小站和节点自检

首次配置小站或修改小站时，面板和正在运行的维护服务都会重新读取域名及端口。这样，后台进行流量采集时就不会把自有小站的 REALITY 握手目标从本机改回公网域名。配置失败回滚时，两者也会一起恢复。迁移和维护使用同一配置格式，避免首次维护时仅因缩进变化就重启核心。

如果面板可以登录，但新建的 sing-box VLESS REALITY 入站没有流量，在 VPS 上运行 `sudo panelctl check-node 23456`，将 23456 换成实际入站端口。测试通过本机回环连接入站，用第一个有效用户分别访问 Cloudflare 的 IP 和域名 HTTPS 地址，失败时再直连相同目标做对照。会计入少量流量，不改配置、不开放额外端口，也不显示凭据。

- 两项都通过，说明这台 VPS 上的节点认证和转发正常。继续检查客户端实际选择的节点、域名解析和从客户端到入站端口的网络。
- 仅域名失败，优先检查核心 DNS 和域名出站路径。若直连也失败，还需检查 VPS 到测试站点的网络。
- 普通浏览器能打开入站端口的小站，只能确认 HTTPS 回落可达，不能确认节点认证成功。

### 0.6.1 证书修复

新版 acme.sh 会拒绝旧脚本指定的 `ec-256`。0.6.1 使用 `ec-384` 签发 DNS 验证和独立验证证书。已有证书继续按期续签，无需重置凭据、删除证书或强制签发。

如果安装曾停在域名 HTTPS 设置，先更新到 0.6.1 或更高版本。若已安装修复版，只需把下方示例域名换成自己的域名再执行。

```bash
sudo panelctl site www.example.com --panel-https
sudo panelctl access check
```

证书任务最长等待 10 分钟。遇到失败时按终端提示检查本机日志，分享前请隐去凭据、验证记录和私密路径。重试会保留已有的 DNS 服务商、凭据、泛域名设置和面板访问方式。尚未完成签发时会重新申请，已签发且部署中断时优先使用现有证书。

小站和面板使用不同的端口。若面板仍监听 `127.0.0.1`，可继续使用 SSH 隧道。确需公网登录时，在 HTTPS 检查成功后再运行 `sudo panelctl access public`，并在云防火墙限制管理端口的来源 IP。原来已启用公网 HTTPS 的实例重新安装时会保留客户端 IP 白名单。

### 已有面板升级与 0.6.0 功能

再次执行上方安装命令即可升级到 **0.6.2**。原有管理员、节点、密钥、累计流量与证书均保留。以下功能从 0.6.0 开始提供。

- **核心升级与协议扩展**：升级至 **sing-box 1.14.13**；新增 **AnyTLS** 与 **TUIC v5** 协议；Hysteria2 新增内置小站/反代 HTTP/3 `masquerade` 伪装、上下行带宽/忽略客户端带宽、BBR 拥塞模式与端口跳跃（`mport` + `panelctl firewall sync`）；REALITY 支持多 Short ID、客户端指纹与 `max_time_difference`。
- **订阅与可视化**：新增独立 Token 保护的聚合订阅导出（Base64 / Clash Mihomo YAML / sing-box JSON，附 `Subscription-Userinfo` 流量/到期头）；新增用户上传/下载明细、入站总流量、VPS 系统状态条及脱敏核心日志查看。
- **安全与稳健性**：新增可选隐蔽路径（`PANEL_BASE_PATH`）、严格域名 Host 校验、IPv6 `/64` 登录限流、TOTP 2FA；修复 root 直接打开 WAL SQLite、编辑/恢复入站漏检管理端口冲突、删节点残留孤儿流量、无效 `dns-secondary` 及私有证书解析 API 等问题。
- **性能与运维**：每 15 秒拉起进程的 systemd timer 升级为常驻轻量化守护进程 `personal-panel-maintain.service`；支持泛域名证书（`--wildcard`）、多 DNS 服务商（Cloudflare / DNSPod / 阿里云 / Porkbun / Standalone）与原子证书部署；新增 `panelctl doctor`、`panelctl tune`（BBR + 16 MiB QUIC 缓冲）、`panelctl firewall sync` 与 `panelctl uninstall`。

已安装 sing-box 的实例在重新运行安装脚本后会保持原有核心不中断，如需立即升级核心二进制至 1.14.13，执行：

```bash
sudo panelctl core update
```

### 查看地址或修改端口

在 VPS 执行：

```bash
panelctl access show
panelctl access public --port 55443
panelctl access public --random-path --strict-host
```

## 功能范围

| 功能 | 当前实现 |
| --- | --- |
| 协议 | VLESS REALITY Vision、Hysteria2（伪装/限速/BBR/端口跳跃）、AnyTLS、TUIC v5、VLESS/VMess WS TLS、Trojan TCP TLS、SS2022 AES-128-GCM |
| 用户 | 单端口多用户、启停、UUID / 密码、到期时间、累计流量额度、上传/下载明细、自动清理已删用户孤儿流量 |
| 分享与订阅 | 单个分享链接、本地二维码；独立 Token 聚合订阅（Base64 / Clash Mihomo / sing-box JSON） |
| 管理与安全 | 默认本机 / SSH 隧道；公网强制 HTTPS；可选随机隐蔽路径、严格域名校验、来源白名单、IPv6 `/64` 限流与 TOTP 2FA |
| 出站与路由 | 可选仅 IPv4 / 双栈、自定义上游 DNS（支持 `system` 本地解析）、默认阻断内网、可选屏蔽 BitTorrent |
| 证书 | 单域名或泛域名（`--wildcard`）、支持 Cloudflare / DNSPod / 阿里云 / Porkbun / Standalone、原子部署与自动续签加载 |
| 自有网站 | 可选独立静态 HTTPS 小站（TLS 1.3 / HTTP/2），同时可作为 REALITY 目标及 Hysteria2 HTTP/3 文件伪装 |
| 运维与恢复 | `panelctl doctor` / `tune` / `firewall sync` / `uninstall`；JSON 导出恢复、配置回退、每日备份保留 7 份、核心二进制回滚 |

REALITY 可使用安装器创建的自有小站，或自行选择并验证其他 TLS 目标。REALITY 入站本身和 SS2022 无需证书；自有 HTTPS 目标网站及 TLS 协议（含 Hysteria2 / AnyTLS / TUIC）需要证书。

仅公网 HTTPS 管理需要放行面板管理 TCP 端口；VLESS / VMess / Trojan / AnyTLS 使用 TCP，SS2022 使用 TCP / UDP，Hysteria2 / TUIC 使用 UDP（执行 `sudo panelctl firewall sync` 可一键同步本机防火墙与 HY2 端口跳跃规则）。统计端口 18387 始终不对公网开放。

## 可选：自有 HTTPS 网站与 REALITY 目标

域名的 A 记录指向本机 IPv4；如果添加 AAAA，也需指向本机可用 IPv6。**Cloudflare 记录使用 DNS only（灰云）**，让节点直接连接 VPS。按下一节创建只授权该 Zone 的 API Token，准备好 Zone ID。

新装或升级时输入该域名即可。也可以在升级到当前版本后单独执行：

```bash
sudo panelctl site www.example.com --panel-https
# 如需指定网站端口：
sudo panelctl site www.example.com --port 8443 --panel-https
```

脚本在 VPS 提示输入 Token（隐藏输入）及 Zone ID。已有同域名的凭据会复用。自动创建的网页文件位于 `/opt/personal-panel/site/`，独立 `personal-site.service` 运行；后续安装升级会覆盖内置网页。网站监听 IPv4 及系统支持的 IPv6。启动时验证证书链、域名、TLS 1.3 和 HTTP/2 首页；设置失败恢复原面板及小站配置。请另用浏览器确认公网网址能打开，云防火墙仍需手动放行。

默认优先选 **443**；被其他服务或节点占用时选 **8443 / 9443**。不会停止占用端口的服务。显式指定的端口不可用时直接报错。新建入站自动填入：

| 字段 | 示例：网站使用 443 | 网站使用 8443 时 |
| --- | --- | --- |
| SNI 域名 | `www.example.com` | `www.example.com` |
| REALITY 目标域名 | `www.example.com` | `www.example.com` |
| 目标端口 | `443` | `8443` |
| 入站端口 | 手填或留空随机分配 | 手填或留空随机分配 |

新建入站时，端口可手填 **1–65535**。留空时，服务器在 **10000–65535** 中选择可绑定的端口，并避开已有入站、面板管理、统计和自有小站端口。保存后可在节点列表查看实际端口，并按所选协议在防火墙放行。编辑已有入站时会显示原端口。

网站地址分别为 `https://www.example.com/` 或 `https://www.example.com:8443/`。域名字段不填写协议、路径或端口。**安装器会自动让管理面板共用证书**，面板地址为 `https://www.example.com:管理端口/`，例如 `https://www.example.com:54322/`；用安装时设置的管理员账号登录后即可创建节点。管理端口、节点、账号与来源限制保留；续签后网站及面板自动加载证书。原来的 `http://IP:管理端口/` 需改用 HTTPS 域名地址，HTTP 与 HTTPS 不在该端口并行提供。

单独执行 `panelctl site` 时，`--panel-https` 表示同时切换面板 HTTPS；省略此参数只创建网站并保留当前面板协议。切换失败会恢复原面板配置。明确选择过 `private` 的实例仍保留私有监听，需通过原有 SSH 隧道访问，不自动扩大来源范围。

**入站与网站不能占同一个监听端口。** 生成核心配置时，自有目标被转换为 `127.0.0.1:网站端口`，SNI 仍是你的域名，避免绕公网 DNS 或回到自身入站。新建节点使用默认值；已有节点不会被批量更改。若现有启用节点与新的小站配置冲突，需先调整或停用该节点再重试。

当前网站与节点 TLS 共用一个证书域名。如果已配置 `panel.example.com` 的证书，建站也应使用这个域名。域名切换与多个证书不在当前自动化范围。

```bash
sudo systemctl status personal-site.service
sudo journalctl -u personal-site.service -n 60 --no-pager
```

## Cloudflare 证书与自动续签

创建 API Token，权限为 `Zone → DNS → Edit`，资源只包含所属 Zone，例如 `example.com`。复制该 Zone 的 Zone ID。在服务器执行：

```bash
sudo panelctl cert panel.example.com
```

按提示输入 Token（不回显）与 Zone ID。无需 Global API Key。Token 授权的是整个 Zone 的 DNS 编辑能力，证书只签 `panel.example.com`；不是限制到单条记录。可限制 Token 到固定的 API 出口 IP，注意 IPv4 / IPv6；设置有效期后需提前替换。

当前管理一个证书域名，不申请通配符；DNS 验证不要求面板服务器开放入站 80/443，也不要求先把 A/AAAA 指向该服务器。TLS 入站的 SNI 需被证书覆盖。

专用 `personal-acme` 用户运行固定上游提交的 acme.sh，`personal-acme.timer` 每日自动检查是否需要续签，达到续签条件才申请新证书，无需手动操作；服务器重启后也会继续运行。完整证书及私钥安装后，校验配对，再通知服务加载。凭据不会经过网页，网页用户不能读取 Token；不自动升级执行 ACME 上游代码。

续签后，已启用的小站自动重启加载新证书；面板 HTTPS 和使用证书的 sing-box 入站也收到加载通知。同域名重复运行 `cert` / `site` 会复用凭据；更换 Token 使用 `sudo panelctl cert 你的域名 --replace-token`，按提示重新输入，不放入命令参数。

```bash
sudo systemctl status personal-acme.timer --no-pager
systemctl list-timers personal-acme.timer
sudo journalctl -u personal-acme.service -n 60 --no-pager
sudo systemctl start personal-acme.service
```

正常情况下 timer 为 `active (waiting)`，列表显示下一次检查时间。最后一条执行正常续签检查，不强制重新签发。自动续签需要 Cloudflare Token 持续有效；有有效期的 Token 请提前替换。不要公开环境文件、签发配置或调试日志中的凭据。

如果旧面板曾使用 Global API Key，本安装不改动它的任务。新配置验证后，应在 Cloudflare 轮换旧全局密钥，并同步处理其他使用旧密钥的服务。

## HTTPS 公网访问与私有管理

默认仅本机 / SSH 隧道可访问管理面板。需要从公网管理时，先将域名解析到 VPS，申请并启用证书，然后手动开放公网管理：

```bash
sudo panelctl cert panel.example.com --panel-https
sudo panelctl access public
```

完成后使用 `https://panel.example.com:管理端口/` 登录；证书自动续签。请用证书覆盖的域名访问，避免 IP 和域名证书不匹配。已有 HTTPS 公网实例升级时保留访问模式。

如需限制到指定来源 IP，可显式配置（默认不限制）：

```bash
sudo panelctl access public --allow-client 203.0.113.10/32
```

该设置会同时保留本机健康检查访问。不读取浏览器提供的 `X-Forwarded-For`。使用域名时，需已通过证书命令添加该域名，或在 `/etc/personal-panel/panel.env` 的 `PANEL_ALLOWED_HOSTS` 中明确配置；任意未配置的域名会被拒绝，以防 DNS 重绑定。

如果以后要恢复仅本机访问：

```bash
sudo panelctl access private
```

然后在自己的电脑建立 SSH 隧道，再打开本机地址：

```bash
ssh -N -L 54322:127.0.0.1:54322 root@SERVER_IP
```

私有模式是新安装的默认设置。管理端口不是 54322 时同步替换隧道端口；SSH 端口不是 22 时在 `ssh` 后加 `-p 实际SSH端口`。已经启用 HTTPS 时需使用证书域名访问（可通过本地 DNS/hosts 将域名指向隧道端点）。

## 维护与恢复

```bash
sudo panelctl status
sudo /opt/personal-panel/core/sing-box version
sudo systemctl status personal-core.service --no-pager
sudo panelctl admin
sudo panelctl access show
sudo panelctl access public --port 54322
sudo panelctl core update
sudo panelctl core rollback
sudo systemctl restart personal-panel.service
sudo journalctl -u personal-core.service -n 60 --no-pager
sudo journalctl -u personal-panel-maintain.service -n 40 --no-pager
```

`panelctl status` 正常应显示 `"core_engine": "sing-box"`、`"core_status": "active"`，`core` 字段显示 sing-box 版本。当前核心日志使用 `personal-core.service`；`personal-xray.service` 属于迁移前的服务。核心可执行文件安装在上面的完整路径，无需系统全局的 `sing-box` 命令。

核心更新是手动操作：`panelctl core update` 安装当前面板清单固定的 sing-box 统计构建，校验 SHA-256、源码清单及现有配置，再替换核心；服务启动或统计 API 检查失败会恢复前一二进制。要获取更新的固定版本，先重新运行面板安装命令，再执行核心更新；不会直接换成缺少统计模块的上游默认包。配置更改或核心重启会短暂中断节点连接，仅重启面板不主动重启核心。

`panelctl core rollback` 需要此前核心更新留下的备份，只回滚到上一个 sing-box 二进制，不切换回 Xray。网页中的“回退上次配置”恢复节点配置，与核心二进制回滚分别使用。

再次运行新安装脚本可更新面板，短暂停止面板及统计任务。0.3.x 的 Xray 实例自动迁移到 sing-box；0.4.x 的 sing-box 若缺少 QUIC，会自动更新到支持 Hysteria2 的固定构建。已支持 QUIC 的实例保留现有核心，其他版本更新需显式运行核心更新命令。更新前 SQLite 备份至 `/var/backups/personal-panel/`，保留最近 7 份。

网页支持下载、恢复 JSON 备份及回退上次状态。备份包含节点私钥、用户凭据与流量，不含管理员密码、Cloudflare Token 或证书私钥。自动备份位于 `/var/lib/personal-panel/auto-backups/`，每天 UTC 日期一份、保留最近 7 份；离机保存请自行加密。

旧 x-ui 数据库不能直接导入：用不同端口并行测试，手动迁移需要的节点，再自行停用旧服务。不要把旧 `x-ui.db` 覆盖到新数据库。

## 内核来源与逐用户统计

默认使用 **sing-box 1.14.13**。为了提供 Hysteria2 / TUIC / AnyTLS 并保留流量统计及用户额度，内核由本仓库公开的 [GitHub Actions](.github/workflows/sing-box-core.yml) 从 **未修改的 SagerNet/sing-box 官方源码**构建，开启官方 `with_quic,with_utls,with_v2ray_api` 编译标签；这不是上游的默认发布包，也没有修改协议或加入第三方补丁。

- 源码提交、Go 版本及编译标签：[singbox-source.json](personal-panel/singbox-source.json)。
- amd64 / arm64 构建、源码描述与许可证：[发布包](https://github.com/zbklk/x-ui/releases/tag/personal-sing-box-v1.14.13-1)。VPS 下载预先构建好的包，不在 VPS 编译。
- 下载地址与 SHA-256 固定在 [upstream.json](personal-panel/upstream.json)。安装还检查包内源码清单和统计模块，拒绝缺少逐用户统计的内核。
- 统计 API 只监听 `127.0.0.1:18387`。面板直接读取累计计数，不依赖 Xray 程序，也不开放到公网。重启代次及累计流量继续保存在原 SQLite 数据库。

## 服务与权限

| 服务 / 路径 | 用途 |
| --- | --- |
| `personal-panel.service` | 普通用户网页进程，无 sudo、root 或 Linux capabilities |
| `personal-core.service` | 独立普通用户 sing-box 核心，仅授予绑定低端口的能力 |
| `personal-site.service` | 独立 personal-site 用户，只读静态网站，仅授予绑定低端口的能力；不能读取面板数据库或 DNS Token |
| `personal-panel-maintain.service` | 常驻轻量化维护守护进程，约每 15 秒采集流量、检查额度与到期（替代旧 timer 频繁拉起进程） |
| `personal-core.path` | 固定服务处理配置加载请求，不提供任意命令接口 |
| `personal-acme.timer` / `personal-cert.path` | 独立续签；原子部署并校验配对后通知服务加载 |
| `/opt/personal-panel` | root 拥有的代码、虚拟环境和核心 |
| `/opt/personal-panel/core/sing-box` | 当前 sing-box 可执行文件 |
| `/etc/personal-panel/panel.env` | root 管理的面板访问、隐蔽路径及核心设置 |
| `/var/lib/personal-panel` | 普通用户独占的数据库、备份及审计 |
| `/var/lib/personal-core` | sing-box 配置与上次配置，目录权限 0700 |
| `/etc/personal-panel/cloudflare.env` | root:root 0600；systemd 只传给证书服务 |
| `/var/lib/personal-acme` | ACME 用户独占的账户、Token 缓存和签发状态 |
| `/var/lib/personal-panel-tls` | 证书用户可写、面板用户只读；私钥 0640 |

密码使用 scrypt 哈希；可选 TOTP 两步验证；随机会话 Token 只存摘要；Cookie 为 HttpOnly / SameSite=Strict，HTTPS 时启用 Secure；写请求检查 CSRF / Origin；按来源 IP（IPv6 按 `/64` 聚合）持久化限制登录失败次数，其他来源的失败不会锁住所有用户。拥有服务器 root 权限的人仍能读取节点密钥与证书。

## 限制与验证范围

- 当前版本没有旧 x-ui 的 Telegram 机器人、设备数限制、任意手写 JSON 编辑和旧数据库自动迁移器。
- 额度不是实时计费边界，约 15 秒检查一次，可能超额；异常重启前尚未采集的尾部流量可能丢失，不用于对外计费。
- `::` 在部分系统上接受双栈；严格仅 IPv6 入站需配合防火墙。网页进程不能完整试绑低于 1024 的端口；端口检查与实际绑定间也存在竞争窗口，请确认核心状态。
- 未来核心可能移除协议，更新前保留备份。初装固定版本见 `personal-panel/upstream.json`。
- 自动化测试覆盖认证、2FA、隐蔽路径、IPv6 `/64` 限流、CSRF、IP 白名单、备份恢复、孤儿流量清理、额度、订阅导出（Base64 / Mihomo / sing-box JSON）、泛域名与多 DNS 续签流程模拟、迁移及更新失败恢复；sing-box 的八种协议多用户传输 / 统计测试包含 REALITY Vision、Hysteria2（TCP/UDP、Salamander、伪装）、AnyTLS、TUIC v5 及内网访问阻断。小站验证 TLS 1.3、HTTP/2 与证书域名。
- 首次安装仍需在自己的 VPS 确认公网访问，并用自己的域名 / Token 完成真实 ACME 签发。自动化测试中的续签流程模拟不等于真实 CA 签发，也不构成第三方安全审计。

## 本地测试

```bash
cd personal-panel
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m unittest discover -s tests -v
# 下载并校验 upstream.json 固定的统计版 sing-box 和测试工作流固定的 Xray 后：
SINGBOX_TEST_BINARY=/absolute/path/to/sing-box XRAY_TEST_BINARY=/absolute/path/to/xray .venv/bin/python -m unittest discover -s tests -v
```

`XRAY_TEST_BINARY` 仅用于跨核心兼容及旧版 Xray 相关测试，线上 sing-box 服务和逐用户统计不依赖 Xray。未设置测试二进制时，相应真实传输集成测试会跳过；完整验证方式见 [测试工作流](.github/workflows/personal-panel.yml)。

原项目与本仓库代码遵循根目录 [GPL-3.0 LICENSE](LICENSE)。
