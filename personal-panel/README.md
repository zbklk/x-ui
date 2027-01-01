# Personal Panel 0.6.2

新实现的自用面板，默认代理核心为 **sing-box 1.14.13**，支持 **VLESS REALITY Vision、Hysteria2、AnyTLS、TUIC v5、VLESS/VMess WS TLS、Trojan TLS 和 Shadowsocks 2022**，不依赖旧 Go 面板或闭源发布包。

从旧版升级时自动保留账号、原节点、密钥、累计流量与证书，原分享链接可继续使用；启动检查失败恢复原核心。内核由 [公开工作流](../.github/workflows/sing-box-core.yml) 从未修改的官方源码构建，开启官方 `with_quic,with_utls,with_v2ray_api` 标签，支持 Hysteria2 / TUIC、AnyTLS、REALITY 和逐用户流量统计。版本、源码提交及构建信息见 [singbox-source.json](singbox-source.json)。VPS 下载已构建并校验 SHA-256 的发布包。

新安装默认仅监听本机，跳过域名时必须使用 SSH 隧道访问，不再开放公网 HTTP。安装时填写已解析域名、完成证书签发后，面板启用 HTTPS 并保留原访问范围。需要公网登录时可执行 `sudo panelctl access public --strict-host`；支持随机隐蔽路径前缀（`--random-path`）、严格域名校验（`--strict-host`）以及可选 TOTP 两步验证（2FA）。

安装、访问、泛域名与多 DNS 自动续签、订阅导出、权限、备份及验证范围见 [根目录 README](../README.md)。安装入口为 [install-personal.sh](../install-personal.sh)。

在 VPS 检查与运维：

```bash
sudo panelctl doctor
# 仅限 sing-box VLESS REALITY，用实际入站端口替换 23456。会计入少量用户流量。
sudo panelctl check-node 23456
sudo panelctl status
sudo panelctl tune
sudo panelctl firewall sync
sudo /opt/personal-panel/core/sing-box version
sudo journalctl -u personal-core.service -n 60 --no-pager
```

`core_engine` 应为 `sing-box`，`core_status` 应为 `active`。代理核心使用 `personal-core.service`，常驻轻量维护服务使用 `personal-panel-maintain.service`（替代原每 15 秒拉起进程的 timer），配置位于 `/var/lib/personal-core/config.json`，数据库位于 `/var/lib/personal-panel/panel.sqlite3`。

开发测试先进入本目录：

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m unittest discover -s tests -v
# 下载并校验 upstream.json 固定的统计版 sing-box 和测试工作流固定的 Xray 后：
SINGBOX_TEST_BINARY=/absolute/path/to/sing-box XRAY_TEST_BINARY=/absolute/path/to/xray .venv/bin/python -m unittest discover -s tests -v
```

`XRAY_TEST_BINARY` 仅用于跨核心兼容及旧版 Xray 迁移测试，线上运行不依赖 Xray。完整 CI 及真实 systemd 迁移验证见 [测试工作流](../.github/workflows/personal-panel.yml)。
