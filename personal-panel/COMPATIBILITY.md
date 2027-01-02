# 0.5.1-dev 版本对照与验收

开发分支为 [dev/panel-0.5-compatible](https://github.com/zbklk/x-ui/tree/dev/panel-0.5-compatible)。基线为 [0.5.0 · 3230c29](https://github.com/zbklk/x-ui/tree/3230c29fc71f59bb9ccc4af6002e254e48a4ba8c)，功能参考为 [0.6.2 · 042ca38](https://github.com/zbklk/x-ui/tree/042ca385e79f7aa24addc5270747577fdfb5d15f)。未经仓库所有者明确许可不得合并或发布到 `main`。

## 功能差异

| 项目 | 稳定版 0.5.0 | 参考版 0.6.2 | 0.5.1-dev 的处理 |
| --- | --- | --- | --- |
| 默认核心 | sing-box 1.14.4 | sing-box 1.14.13 | 保留 1.14.4 的源码提交、构建标签、校验清单及更新策略 |
| 协议 | VLESS REALITY、VLESS WS TLS、VMess WS TLS、Trojan TLS、SS2022、Hysteria2 | 另有 AnyTLS、TUIC v5 | 保留六种，未增加协议和依赖 |
| REALITY | TCP、Vision、Chrome、单一 Short ID | 可选指纹、多 Short ID、握手时间差限制 | 保留 0.5.0 表单、密钥、自动端口、握手目标、分享 URI 和二维码逻辑 |
| Hysteria2 | UDP、TLS、可选 Salamander | 增加带宽、拥塞控制、端口跳跃和小站等选项 | 保留原参数，不增加端口转发 |
| 出站与 DNS | 声明两个 UDP DNS，路由使用主解析器 | 可选上游或系统解析，另有 BT 规则 | 完整保留 0.5.0 的 DNS、IPv4 和内网保护逻辑 |
| 管理入口 | 本机或公网 HTTPS，来源白名单 | 增加随机入口路径和严格 Host 校验 | 保持原访问策略和健康检查路径，不切换监听范围 |
| 证书 | 固定版本的 acme.sh 与 Cloudflare DNS | 增加 DNS 服务商、泛域名、独立验证、EC-384 新签及部署修复 | 保留 0.5.0 的脚本、权限和续签流程 |
| 后台维护 | systemd 定时器约每 15 秒触发一次 | 常驻维护进程，随小站设置重读环境 | 保留定时器，诊断能识别两次运行之间的正常空闲状态 |
| 用户与流量 | 按用户计量、额度和到期控制 | 上传下载明细、入站汇总、清理历史残留 | 展示上传、下载和入站合计。概览按当前用户汇总，保留账本原始数据 |
| 系统状态 | 核心与证书概览 | 增加系统指标、日志查看 | 展示负载、内存、磁盘、运行时长、拥塞算法及自动重启次数。日志留在服务器上 |
| 订阅 | 单条链接、二维码 | 多格式聚合与订阅 Token | 增加三种文件下载和可撤销 HTTPS 订阅。默认关闭，只存 Token 摘要 |
| 账号保护 | 密码、会话、IP 限流 | 可选 TOTP、IPv6 /64 限流 | 默认密码登录。可选动态码、绑定时效、重复使用拦截、本机恢复及 IPv6 /64 限流 |
| 本机管理 | 状态、访问、证书、核心更新与回滚 | 另有诊断、自检、调优、防火墙同步、卸载 | 新增 doctor、check-node、totp-reset。没有引入调优、防火墙同步或卸载动作 |
| 安装程序 | 默认下载 main | 增加获取源码、升级及维护服务处理 | 仅改测试来源与校验、三个 Python 模块的复制和版本提示。依赖、服务、迁移、端口与签发步骤不变 |

两个历史版本都支持自有小站。使用默认指纹和单个 Short ID 时，两者生成的常规 REALITY 连接字段相同。历史部署还涉及核心版本、配置生成和维护方式一起变动。回退成功不足以认定某一项导致了小火箭异常。

## 测试注意事项

**只在隔离的测试机使用。** 安装目录、数据库和 systemd 单元名与稳定版共用。同一台机器运行安装器会替换当前面板。分支采用 0.5.0 的安装策略，若机器已经装有支持 QUIC 的其他核心，安装器可能保留该核心。

入口为本分支的 [install-personal.sh](../install-personal.sh)。使用独立的 Ubuntu 或 Debian 测试服务器，以 root 执行。

```bash
bash <(curl -fsSL --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/zbklk/x-ui/dev/panel-0.5-compatible/install-personal.sh)
```

设置 `PANEL_SOURCE_REF` 可锁定完整的 40 位提交 SHA。复现某次测试时也将下载地址中的分支名替换为同一 SHA。用 `sudo panelctl status` 核对面板为 0.5.1-dev，用 `/opt/personal-panel/core/sing-box version` 核对实际核心版本。

### 下载、订阅与登录

- 在「概览与节点 → 导出与订阅」可下载 Base64、Clash/Mihomo YAML 或 sing-box JSON。Base64 逐条调用原分享函数。没有可用用户时返回提示，避免下发空配置。
- 只有 HTTPS 面板可以生成在线订阅。原 Host 和来源白名单仍生效。链接包含**所有已启用且有分享地址、未到期、未超额用户的连接凭据**，不适合发给单个用户。链接只在签发窗口显示，丢失时重新生成。
- 停用或重发后旧链接无法再获取配置，已导入的凭据仍有效。需要取消节点访问时，另行停用相应用户或更换其密钥。
- 在「账户设置」可启用两步验证。十分钟内完成绑定，绑定后原会话失效，等待下一组动态码再登录。丢失验证器时，在本机用 root 运行 `sudo panelctl totp-reset`，密码保持不变，所有会话注销。
- 节点 JSON 备份不含管理员、动态码和订阅授权。不要把测试数据库直接交给早期面板，0.5.0 不执行两步验证。

### 诊断

```bash
sudo panelctl doctor
sudo panelctl doctor --json
sudo panelctl check-node 23456
```

前两条检查本机核心、服务、维护定时器、统计接口和适用的证书，不修改网络设置。最后一条仅适用于 sing-box REALITY，端口换成目标入站。它经回环使用首个有效用户分别请求 Cloudflare 的 IP 和域名 HTTPS 地址，失败时与 VPS 直连结果对照，会计入少量流量。测试无法代替手机到服务器的真实链路。

## 自动验证与实机边界

- [面板测试](https://github.com/zbklk/x-ui/actions/workflows/personal-panel.yml?query=branch%3Adev%2Fpanel-0.5-compatible)覆盖 Python 3.10、3.11、3.12，包含六种协议、实际 sing-box 与 Xray、REALITY HTTPS 传输、账号保护、导出、令牌撤销和失败恢复。3.12 额外运行 Chrome 浏览器和真实 systemd 测试。
- [安装验证](https://github.com/zbklk/x-ui/actions/workflows/panel-dev-install.yml)只在这个分支的 GitHub 托管临时环境运行。全新安装和已有 0.5.0 升级分别使用不同机器。检查原账号登录、非零流量、配置和二进制摘要、核心进程号、旧分享链接和二维码及新增入站。安装测试使用仅本机监听，不使用生产域名、证书或账号。
- REALITY 订阅测试将 Base64 导出的链接解析为 Xray 客户端配置，并单独加载 sing-box 导出的 JSON。两者都要经过真实的本机入站取回 HTTPS 测试页的完整正文。网页测试会延迟首个状态响应，确认登录后第一次新建入站时小站预填信息已就绪，并在 360、393、420 像素宽度下检查弹窗。
- HTTPS 和续签逻辑用临时证书及测试替身验证。没有用生产 DNS Token 发起公开签发。浏览器测试覆盖界面和二维码显示，无法代表 iOS 端导入与联网结果。
- 发布前应在独立测试机上，以同一网络和客户端对比稳定版与开发版。分别测试小火箭和 v2rayN 的旧链接、新建入站二维码、在线订阅及 HTTPS 网页访问，再检查双向流量和服务重启记录。单次延迟不能替代网页测试。发布前还需要单独审查测试分支的安装来源，并取得明确授权。
