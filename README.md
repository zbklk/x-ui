# Personal Panel · 0.5.1

自用节点管理面板。默认核心为 **sing-box 1.14.4**，支持 QUIC、Hysteria2 和逐用户流量统计。0.5.1 沿用 0.5.0 的六种入站、REALITY 配置、单条分享链接和二维码，新增系统状态、入站流量汇总、导出与订阅、两步验证和本机诊断。

[版本对照与使用说明](personal-panel/COMPATIBILITY.md) · [安装和升级验证](https://github.com/zbklk/x-ui/actions/workflows/panel-dev-install.yml?query=branch%3Amain)

管理面板**默认只监听本机**，避免在公网明文 HTTP 传输登录凭据。安装时配置域名并完成证书签发后，可通过 **HTTPS 域名 + 管理端口** 公网登录；未启用 HTTPS 时请通过 SSH 隧道访问。Cloudflare API Token 与网页进程隔离，并提供自动续签、配置校验、流量额度和备份恢复。采用 Python / Flask / Gunicorn / SQLite 与 sing-box 官方源码统计构建，前端无需外部 CDN。

**这不是旧 x-ui 的完整升级版，不使用闭源发布包。** 原有 Go 代码与 `install.sh` 保留，旧说明见 [README.legacy.md](README.legacy.md)。新代码位于 [personal-panel/](personal-panel/)。

## 安装与访问

支持运行 systemd 的 **Ubuntu 22.04+ / Debian 12+**，Python 3.10+，amd64 / arm64。暂不支持 Alpine / OpenRC。

以 **root 用户登录 VPS**，执行一行安装命令：

```bash
bash <(curl -fsSL --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/zbklk/x-ui/main/install-personal.sh)
```

普通用户先执行 `sudo -i`。管理端口回车使用默认 **54322**。首次安装时，用户名回车使用 `admin`，密码接受 **7–128 个字符**，输入不回显。长度不符或两次密码不一致时，按提示重新输入密码即可。

安装后半段可输入已解析到 VPS 的域名，自动创建简单 HTTPS 网站、申请证书、启用自动续签，并让面板共用证书，输出 **HTTPS 域名 + 管理端口** 登录地址。登录后新建 REALITY 会预填 SNI、目标域名和目标端口。没有域名可直接回车跳过，之后随时运行 `panelctl site 你的域名 --panel-https`。

填写域名并成功配置证书后，可在浏览器直接访问 `https://你的域名:54322/`。如跳过域名，则面板仅监听 `127.0.0.1:54322`，**不会开放公网 HTTP 登录**。此时在本地电脑通过 SSH 建立隧道：

```bash
ssh -N -L 54322:127.0.0.1:54322 root@SERVER_IP
```

然后在浏览器访问 `http://127.0.0.1:54322/`；若已启用 HTTPS，按证书覆盖的域名访问。使用安装时创建的账号登录。无人值守安装不会创建默认账号，可在 VPS 运行 `sudo panelctl admin`。

登录后，点右上角 **账户设置**，输入当前密码即可修改用户名、密码或两者。已开启两步验证时还需输入动态码。仅改用户名时，新密码和确认框留空。保存后所有设备需重新登录。忘记密码时可通过 SSH 在 VPS 上运行 `sudo panelctl admin` 重设。

公网管理必须启用 HTTPS；`panelctl access public` 在没有证书时会拒绝执行。SSH 隧道模式允许本机 HTTP，因为流量通过 SSH 加密。已配置的 HTTPS 在升级时保留。

只有启用 HTTPS 公网管理后才需在防火墙放行管理 TCP 端口；脚本不会启用 UFW 或更改 SSH 规则。统计端口 18387 始终仅供本机使用，不对公网开放。

安装器和 `panelctl` 自动使用 UTF-8，兼容 Debian 12 等精简系统及 SSH 会话中继承的 ASCII 编码设置，无需修改系统 locale。旧版若在依赖安装后提示 `UnicodeEncodeError`，重新执行上方安装命令获取修复即可；`Ignoring ... markers` 和 `Requirement already satisfied` 是正常依赖提示。

### 已有面板升级

从 **0.5.0 或 0.5.1-dev** 升级，先备份，再执行上方同一条主分支安装命令。原来的管理员、密码、节点、流量与证书保留。无需重建入站或更换原分享链接。安装完成后运行 `panelctl status` 核对版本，运行 `panelctl doctor` 检查服务。

**旧版公网 HTTP 实例升级时会先改为本机 / SSH 隧道管理**；完成域名 HTTPS 配置后恢复公网入口。如未配置域名，将继续保持私有模式，避免明文账号密码泄露。

已有公网 HTTPS 实例继续保持公网 HTTPS；明确通过 `panelctl access private` 设为私有模式的实例，升级后仍保持私有模式，不会自动对公网开放。管理端口可直接回车保留。

### 0.4.x 升级并增加 Hysteria2

执行上方同一条安装命令即可升级到 0.5.1。安装器会检查现有 sing-box；缺少 QUIC 时自动安装含 `with_quic,with_utls,with_v2ray_api` 的固定构建，校验原配置及统计 API。更新失败会恢复原核心二进制。已支持 QUIC 的核心保持原版本。

**已有 VLESS、Trojan、VMess、Shadowsocks 节点及账号、密钥、累计流量和证书保留。** 更新核心会短暂中断连接，原分享链接可继续使用。安装完成后刷新面板，“新建入站”的协议列表即可选择 **Hysteria2 · QUIC · TLS**。

Hysteria2 的填写与使用：

- 先通过安装器或 `sudo panelctl cert 你的域名` 配置证书；已有域名证书和自动续签可直接复用。
- SNI 填证书覆盖的域名；入站端口另选，例如 `20001`，避开已有节点、管理端口和自有小站端口。
- 用户密码自动生成，可在同一入站添加多个用户；支持启停、到期、额度、逐用户统计、二维码及备份恢复。
- Salamander 混淆密码可留空；启用时客户端需与服务端一致，分享链接会携带所需参数。
- **在主机防火墙和云防火墙放行节点端口的 UDP**，例如 `sudo ufw allow 20001/udp`（使用 UFW 时）。HY2 的代理连接使用 UDP，放行 TCP 不能代替 UDP。
- 使用支持 Hysteria2 的客户端导入 `hysteria2://` 分享链接；保持正常证书校验。REALITY 目标域名和目标端口不适用于 HY2。

### 0.3.x 升级到 sing-box

再次运行同一条安装命令即可：自动安装 **sing-box 1.14.4**，读取现有节点生成新核心配置，校验成功后才停止本面板的 Xray 服务并切换。管理员、节点、UUID / 密钥、端口、累计流量、备份、HTTPS 面板与证书续签设置保留，原分享链接可继续使用。

切换时节点连接会短暂中断。新核心或逐用户统计 API 启动检查失败时，自动恢复原核心及访问设置。原 Xray 二进制和配置留作恢复依据，不卸载原来的独立旧 x-ui。

切换用于避开新版 Xray 的部分 REALITY ClientHello 兼容限制。自动化测试已验证不包含 ML-KEM 的客户端指纹可进行 REALITY Vision HTTPS 传输，也覆盖 sing-box 客户端连接；客户端仍需支持 VLESS / REALITY / Vision。已有节点可先保留原分享链接测试，无需重新生成密钥。

升级后可按下方“维护与恢复”检查 `core_engine`、版本及 `personal-core.service` 日志，确认实际运行的核心。

### 查看地址或修改端口

在 VPS 执行：

```bash
panelctl access show
panelctl access public --port 55443
```

公网管理要求事先签发并启用 HTTPS 证书；未配置证书时执行 `panelctl access public` 会报错，无法退化为明文 HTTP。修改后使用输出的新地址登录，也可通过 `--listen ::` 监听 IPv6。命令仅重启面板，保留节点和账号；启动失败恢复原访问配置。

安装不会卸载旧 x-ui，不会修改其数据库和证书。新旧节点不能占用同一端口。GitHub 保存代码和安装脚本，面板实际运行在 VPS，不能部署到 GitHub Pages。

## 功能范围

| 功能 | 当前实现 |
| --- | --- |
| 协议 | VLESS REALITY Vision、VLESS WS TLS、VMess WS TLS、Trojan TCP TLS、SS2022 AES-128-GCM、Hysteria2 |
| 用户 | 单端口多用户、启停、UUID / 密码、到期时间、累计流量额度 |
| 分享 | 分享链接、本地二维码、IPv4 / IPv6 分享地址；通过安全管理入口复制链接 |
| 导出与订阅 | Base64、Clash/Mihomo YAML 和 sing-box JSON。在线订阅默认关闭，需要 HTTPS，可重发或停用 |
| 账户保护 | 可选动态验证码（TOTP），默认关闭。遗失验证器可在 VPS 用 root 执行 `panelctl totp-reset` |
| 监控与诊断 | 系统负载、内存、磁盘、核心状态、上传和下载明细、入站汇总、`panelctl doctor` 和 `panelctl check-node 端口` |
| 管理访问 | 首次安装默认本机 / SSH 隧道；成功配置域名证书后启用公网 HTTPS；支持来源限制 |
| 出站 | 默认仅 IPv4；可切换双栈；默认阻止访问本机及内网 |
| 配置 | 校验 REALITY 密钥对、TLS SNI、新端口和核心配置后写入；独立服务加载 |
| 证书 | 单个域名、Cloudflare 指定 Zone 的 Token、DNS-01、自动续签与加载钩子 |
| 自有网站 | 可选独立静态 HTTPS 小站、TLS 1.3 / HTTP/2、自有域名 REALITY 默认值、端口冲突与循环检查 |
| 恢复 | JSON 导出 / 恢复、上次配置回退、每日备份保留最近 7 份 |
| 核心 | 固定官方源码版本、统计构建 SHA-256 校验、更新前校验配置、失败恢复及二进制回滚 |

**订阅链接仅供管理员自用。** 文件和订阅包含所有可导出用户的连接凭据。给单个用户分享时，请使用对应的单条链接或二维码。停用订阅只会阻止再次下载，已导入的节点仍可使用。

REALITY 可使用安装器创建的自有小站，或自行选择并验证其他 TLS 目标。REALITY 入站本身和 SS2022 无需证书；自有 HTTPS 目标网站及 TLS 协议需要证书。自有目标更便于维护，但不保证在所有网络下比第三方目标更合适。

仅公网 HTTPS 管理需要放行面板管理 TCP 端口；VLESS / VMess / Trojan 节点使用 TCP，SS2022 使用 TCP / UDP，Hysteria2 节点使用 UDP。统计端口 18387 不对公网开放，原 SSH 放行规则照常保留。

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

网页支持下载、恢复 JSON 备份及回退上次状态。备份包含节点私钥、用户凭据与流量，不含管理员密码、两步验证密钥、订阅授权、Cloudflare Token 或证书私钥。自动备份位于 `/var/lib/personal-panel/auto-backups/`，每天 UTC 日期一份、保留最近 7 份；离机保存请自行加密。

旧 x-ui 数据库不能直接导入：用不同端口并行测试，手动迁移需要的节点，再自行停用旧服务。不要把旧 `x-ui.db` 覆盖到新数据库。

## 内核来源与逐用户统计

默认使用 **sing-box 1.14.4**。为了提供 Hysteria2 并保留流量统计及用户额度，内核由本仓库公开的 [GitHub Actions](.github/workflows/sing-box-core.yml) 从 **未修改的 SagerNet/sing-box 官方源码**构建，开启官方 `with_quic,with_utls,with_v2ray_api` 编译标签；这不是上游的默认发布包，也没有修改协议或加入第三方补丁。

- 源码提交、Go 版本及编译标签：[singbox-source.json](personal-panel/singbox-source.json)。
- amd64 / arm64 构建、源码描述与许可证：[发布包](https://github.com/zbklk/x-ui/releases/tag/personal-sing-box-v1.14.4-2)。VPS 下载预先构建好的包，不在 VPS 编译。
- 下载地址与 SHA-256 固定在 [upstream.json](personal-panel/upstream.json)。安装还检查包内源码清单和统计模块，拒绝缺少逐用户统计的内核。
- 统计 API 只监听 `127.0.0.1:18387`。面板直接读取累计计数，不依赖 Xray 程序，也不开放到公网。重启代次及累计流量继续保存在原 SQLite 数据库。

## 服务与权限

| 服务 / 路径 | 用途 |
| --- | --- |
| `personal-panel.service` | 普通用户网页进程，无 sudo、root 或 Linux capabilities |
| `personal-core.service` | 独立普通用户 sing-box 核心，仅授予绑定低端口的能力 |
| `personal-site.service` | 独立 personal-site 用户，只读静态网站，仅授予绑定低端口的能力；不能读取面板数据库或 DNS Token |
| `personal-panel-maintain.timer` | 约每 15 秒采集流量、检查额度及到期 |
| `personal-core.path` | 固定服务处理配置加载请求，不提供任意命令接口 |
| `personal-acme.timer` / `personal-cert.path` | 独立续签；完整部署后通知服务加载 |
| `/opt/personal-panel` | root 拥有的代码、虚拟环境和核心 |
| `/opt/personal-panel/core/sing-box` | 当前 sing-box 可执行文件 |
| `/etc/personal-panel/panel.env` | root 管理的面板访问及核心设置 |
| `/var/lib/personal-panel` | 普通用户独占的数据库、备份及审计 |
| `/var/lib/personal-core` | sing-box 配置与上次配置，目录权限 0700 |
| `/etc/personal-panel/cloudflare.env` | root:root 0600；systemd 只传给证书服务 |
| `/var/lib/personal-acme` | ACME 用户独占的账户、Token 缓存和签发状态 |
| `/var/lib/personal-panel-tls` | 证书用户可写、面板用户只读；私钥 0640 |

密码使用 scrypt 哈希；随机会话 Token 只存摘要；Cookie 为 HttpOnly / SameSite=Strict，HTTPS 时启用 Secure；写请求检查 CSRF / Origin；IPv4 按来源地址、IPv6 按 /64 网段限制登录失败次数。拥有服务器 root 权限的人仍能读取节点密钥与证书。

## 限制与验证范围

- 当前版本仅提供管理员聚合订阅。未提供独立用户订阅、设备数限制、自定义完整 JSON 或旧 x-ui 数据库迁移器。
- 额度不是实时计费边界，约 15 秒检查一次，可能超额；异常重启前尚未采集的尾部流量可能丢失，不用于对外计费。
- `::` 在部分系统上接受双栈；严格仅 IPv6 入站需配合防火墙。网页进程不能完整试绑低于 1024 的端口；端口检查与实际绑定间也存在竞争窗口，请确认核心状态。
- 未来核心可能移除协议，更新前保留备份。初装固定版本见 `personal-panel/upstream.json`。
- 测试覆盖认证、CSRF、IP 白名单、备份恢复、额度、续签流程模拟、迁移及更新失败恢复；sing-box 的六种协议多用户传输 / 统计测试包含 Hysteria2 的 TCP / UDP 转发、Salamander、错误密码拒绝，以及 REALITY Vision 的真实 HTTPS、非 ML-KEM 指纹和域名解析到内网地址后的访问阻断。小站验证 TLS 1.3、HTTP/2 与证书域名。
- [面板自动化测试](https://github.com/zbklk/x-ui/actions/workflows/personal-panel.yml?query=branch%3Amain)覆盖 Python 3.10、3.11 和 3.12。3.12 另用 Chrome 检查网页，用 systemd 验证核心迁移、启动失败恢复、原账号 HTTPS 登录、订阅重发与撤销、Hysteria2 入站加载及证书部署后的服务加载。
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
