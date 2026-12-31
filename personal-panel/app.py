"""Authenticated management API. Run with Gunicorn, not Flask's dev server."""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import ipaddress
import secrets
import time
from urllib.parse import urlsplit

from flask import Blueprint, Flask, g, jsonify, render_template, request
import qrcode
from qrcode.image.svg import SvgPathImage
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash

from access import AccessPolicy, rate_limit_key
from accounts import (
    disable_totp,
    enable_totp,
    generate_totp_secret,
    get_totp,
    save_admin,
    totp_uri,
    validate_password,
    validate_username,
    verify_totp,
)
from core import Core, PanelError, VERSION, atomic_write, clean_node, owned_site, share_link, uid
from subscriptions import (
    collect_entries,
    export_base64,
    export_clash,
    export_singbox,
    get_subscription_meta,
    rotate_subscription_token,
    set_subscription_enabled,
    userinfo_header,
    verify_subscription_token,
)

COOKIE = "personal_panel_session"


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def _is_loopback(raw_address):
    try:
        addr = ipaddress.ip_address(raw_address)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        return addr.is_loopback
    except (ValueError, TypeError):
        return False


def create_app(core=None, testing=False):
    core = core or Core()
    policy = AccessPolicy.from_env()
    base = policy.base_path
    cookie_path = f"{base}/" if base else "/"
    app = Flask(__name__, static_url_path=f"{base}/static")
    app.config.update(MAX_CONTENT_LENGTH=1024 * 1024, TESTING=testing)
    secure = policy.tls
    app.extensions["core"] = core
    app.extensions["access"] = policy

    bp = Blueprint("panel", __name__, url_prefix=base or None)

    def reserved_system_ports():
        reserved = {policy.port, core.stats_port}
        site = owned_site()
        if site:
            reserved.add(site["port"])
        return reserved

    def rel_path(path):
        if base and path.startswith(base):
            rest = path[len(base):]
            return rest or "/"
        return path

    @app.before_request
    def guard():
        if base and request.path == "/healthz":
            if not testing and not _is_loopback(request.remote_addr):
                return "", 404
            return None
        if base and request.path != base and not request.path.startswith(base + "/"):
            return "", 404
        if not policy.accepts_host(request.host):
            if base:
                return "", 404
            return jsonify(error="请使用 VPS 的 IP 地址或已配置的面板域名访问"), 400
        if not testing and not policy.accepts_client(request.remote_addr):
            return jsonify(error="该来源 IP 不在管理白名单中"), 403
        rel = rel_path(request.path)
        if rel.startswith("/sub/"):
            if request.method not in ("GET", "HEAD"):
                return "", 405
            return None
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("Origin")
            if origin:
                parsed = urlsplit(origin)
                if parsed.netloc != request.host or parsed.scheme not in ("http", "https"):
                    return jsonify(error="来源校验失败"), 403
            if not request.is_json:
                return jsonify(error="需要 JSON 请求"), 415
        if not rel.startswith("/api/") or rel == "/api/login":
            return None
        token = request.cookies.get(COOKIE, "")
        with core.db() as db:
            row = db.execute("SELECT csrf,expires FROM sessions WHERE token_hash=?", (digest(token),)).fetchone()
        if not row or row["expires"] <= time.time():
            return jsonify(error="请先登录"), 401
        g.csrf = row["csrf"]
        if request.method not in ("GET", "HEAD", "OPTIONS") and not hmac.compare_digest(
                request.headers.get("X-CSRF-Token", ""), g.csrf):
            return jsonify(error="CSRF 校验失败，请刷新页面"), 403
        if rel == "/api/restore":
            # A complete multi-inbound backup can exceed the per-edit limit.
            # Raise the budget only after authentication and CSRF validation.
            request.max_content_length = 32 * 1024 * 1024

    @app.after_request
    def security_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @app.errorhandler(PanelError)
    def invalid(error):
        return jsonify(error=str(error)), 400

    @app.errorhandler(HTTPException)
    def http_error(error):
        if base and error.code == 404:
            return "", 404
        return jsonify(error=error.name), error.code

    @app.errorhandler(Exception)
    def unexpected(error):
        # Exception text may include secrets from malformed configs; log only its class.
        app.logger.error("Request failed: %s", type(error).__name__)
        return jsonify(error="操作未完成，请查看服务状态后重试"), 500

    @app.get("/healthz")
    def health():
        return jsonify(ok=True)

    @bp.get("/")
    def index():
        return render_template("index.html", version=VERSION, base_path=base)

    def verify_admin(password, username=None):
        now = time.time()
        bucket = rate_limit_key(request.remote_addr)
        with core.db() as db:
            db.execute("DELETE FROM attempts WHERE at < ?", (now - 900,))
            count = db.execute("SELECT count(*) FROM attempts WHERE ip=?", (bucket,)).fetchone()[0]
            if count >= 8:
                response = jsonify(error="密码验证次数过多，请 15 分钟后重试")
                response.headers["Retry-After"] = "900"
                return None, (response, 429)
            admin = db.execute("SELECT username,password_hash FROM admin WHERE id=1").fetchone()
            # Count attempts before checking the expensive password hash.
            db.execute("INSERT INTO attempts VALUES(?,?)", (bucket, now))
        if admin and check_password_hash(admin["password_hash"], password):
            if username is None or hmac.compare_digest(admin["username"].encode(), username.encode()):
                return admin, None
        if username is None:
            return None, (jsonify(error="当前密码不正确"), 403)
        return None, (jsonify(error="用户名或密码不正确"), 401)

    @bp.post("/api/login")
    def login():
        body = request.get_json()
        if not isinstance(body, dict):
            raise PanelError("登录格式不正确")
        username, password = body.get("username", ""), body.get("password", "")
        totp = body.get("totp", "")
        if not isinstance(username, str) or not isinstance(password, str) or not isinstance(totp, str) or len(username) > 80 or len(password) > 128 or len(totp) > 16:
            raise PanelError("登录格式不正确")
        admin, error = verify_admin(password, username)
        if error:
            return error
        with core.db() as db:
            totp_enabled, totp_secret = get_totp(db)
        if totp_enabled:
            if not totp.strip():
                return jsonify(error="请输入 6 位动态验证码", totp_required=True), 401
            if not verify_totp(totp_secret, totp):
                return jsonify(error="动态验证码不正确", totp_required=True), 401
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        bucket = rate_limit_key(request.remote_addr)
        with core.db() as db:
            # An old password verified just before rotation must not open a new session.
            saved = db.execute("INSERT INTO sessions SELECT ?,?,? FROM admin WHERE id=1 AND password_hash=?",
                               (digest(token), csrf, time.time() + 12 * 3600, admin["password_hash"]))
            if not saved.rowcount:
                return jsonify(error="账户已更改，请重新登录"), 401
            db.execute("DELETE FROM attempts WHERE ip=?", (bucket,))
        response = jsonify(ok=True, csrf=csrf, username=admin["username"], totp_enabled=totp_enabled)
        response.set_cookie(COOKIE, token, max_age=12 * 3600, httponly=True, secure=secure, samesite="Strict", path=cookie_path)
        core.audit("管理员登录")
        return response

    @bp.get("/api/session")
    def session_info():
        with core.db() as db:
            row = db.execute("SELECT username FROM admin WHERE id=1").fetchone()
            totp_enabled, _ = get_totp(db)
        return jsonify(csrf=g.csrf, username=row[0], totp_enabled=totp_enabled, base_path=base)

    def signed_out():
        response = jsonify(ok=True)
        response.delete_cookie(COOKIE, path=cookie_path, secure=secure, httponly=True, samesite="Strict")
        return response

    @bp.post("/api/logout")
    def logout():
        with core.db() as db:
            db.execute("DELETE FROM sessions WHERE token_hash=?", (digest(request.cookies.get(COOKIE, "")),))
        return signed_out()

    @bp.post("/api/account")
    def change_account():
        body = request.get_json()
        if not isinstance(body, dict):
            raise PanelError("账户设置格式不正确")
        username = body.get("username")
        validate_username(username)
        current = body.get("current_password")
        if not isinstance(current, str) or not 1 <= len(current) <= 128:
            raise PanelError("请输入当前密码")
        password = body.get("new_password", "")
        if password != "":
            validate_password(password)
        if password != body.get("confirm_password", ""):
            raise PanelError("两次新密码不一致")
        admin, error = verify_admin(current)
        if error:
            return error
        if not password and username == admin["username"]:
            raise PanelError("请修改用户名或输入新密码")
        with core.db() as db:
            save_admin(db, username, password or current, previous_hash=admin["password_hash"])
        core.audit("管理员修改账户")
        return signed_out()

    @bp.post("/api/2fa/setup")
    def setup_2fa():
        with core.db() as db:
            row = db.execute("SELECT username FROM admin WHERE id=1").fetchone()
            username = row["username"] if row else "admin"
        secret = generate_totp_secret()
        uri = totp_uri(secret, username)
        output = io.BytesIO()
        qrcode.make(uri, image_factory=SvgPathImage, border=2).save(output)
        return jsonify(secret=secret, uri=uri, qr_svg=output.getvalue().decode("utf-8"))

    @bp.post("/api/2fa/enable")
    def enable_2fa():
        body = request.get_json()
        if not isinstance(body, dict):
            raise PanelError("两步验证格式不正确")
        current = body.get("current_password", "")
        if not isinstance(current, str) or not 1 <= len(current) <= 128:
            raise PanelError("请输入当前密码")
        admin, error = verify_admin(current)
        if error:
            return error
        secret = body.get("secret", "")
        code = body.get("code", "")
        if not verify_totp(secret, code):
            raise PanelError("动态验证码不正确，请检查手机时间后重试")
        with core.db() as db:
            enable_totp(db, secret)
        core.audit("管理员启用两步验证（2FA）")
        return signed_out()

    @bp.post("/api/2fa/disable")
    def disable_2fa():
        body = request.get_json()
        if not isinstance(body, dict):
            raise PanelError("两步验证格式不正确")
        current = body.get("current_password", "")
        if not isinstance(current, str) or not 1 <= len(current) <= 128:
            raise PanelError("请输入当前密码")
        admin, error = verify_admin(current)
        if error:
            return error
        with core.db() as db:
            enabled, secret = get_totp(db)
            if not enabled:
                raise PanelError("两步验证未启用")
            if not verify_totp(secret, body.get("code", "")):
                raise PanelError("动态验证码不正确")
            disable_totp(db)
        core.audit("管理员关闭两步验证（2FA）")
        return signed_out()

    @bp.get("/api/state")
    def state():
        with core.db() as db:
            sub = get_subscription_meta(db)
            totp_enabled, _ = get_totp(db)
        return jsonify(
            state=core.state(),
            usage=core.usage(),
            status=core.status(),
            subscription=sub,
            totp_enabled=totp_enabled,
        )

    @bp.get("/api/logs")
    def logs():
        lines = request.args.get("lines", "60")
        try:
            count = int(lines)
        except ValueError:
            count = 60
        return jsonify(core.recent_logs(count))

    @bp.post("/api/subscription/toggle")
    def toggle_subscription():
        body = request.get_json()
        if not isinstance(body, dict) or type(body.get("enabled")) is not bool:
            raise PanelError("订阅设置格式不正确")
        with core.db() as db:
            meta = set_subscription_enabled(db, body["enabled"])
        core.audit("启用订阅链接" if meta["enabled"] else "停用订阅链接")
        return jsonify(ok=True, subscription=meta)

    @bp.post("/api/subscription/rotate")
    def rotate_subscription():
        with core.db() as db:
            meta = rotate_subscription_token(db)
        core.audit("重置订阅链接 Token")
        return jsonify(ok=True, subscription=meta)

    @bp.get("/sub/<token>")
    def subscription_export(token):
        with core.db() as db:
            if not verify_subscription_token(db, token):
                return "", 404
        fmt = (request.args.get("format") or "base64").strip().lower()
        user_filter = (request.args.get("user") or "").strip() or None
        s, u = core.state(), core.usage()
        entries = collect_entries(s, u, user_filter=user_filter)
        headers = {
            "Subscription-Userinfo": userinfo_header(entries, u),
            "Profile-Update-Interval": "12",
        }
        if fmt in ("clash", "mihomo", "yaml"):
            body = export_clash(s, u, user_filter=user_filter)
            headers["Content-Disposition"] = 'inline; filename="personal-panel.yaml"'
            return app.response_class(body, mimetype="text/yaml; charset=utf-8", headers=headers)
        if fmt in ("singbox", "sing-box", "json"):
            body = json.dumps(export_singbox(s, u, user_filter=user_filter), ensure_ascii=False, indent=2)
            headers["Content-Disposition"] = 'inline; filename="personal-panel-singbox.json"'
            return app.response_class(body, mimetype="application/json; charset=utf-8", headers=headers)
        body = export_base64(s, u, user_filter=user_filter)
        return app.response_class(body, mimetype="text/plain; charset=utf-8", headers=headers)

    @bp.post("/api/nodes")
    def add_node():
        body = request.get_json()
        sys_reserved = reserved_system_ports()

        def transform(s):
            reserved = set(sys_reserved)
            reserved.update(n["port"] for n in s["nodes"])
            s["nodes"].append(clean_node(body, reserved_ports=reserved))
            return s
        saved = core.apply(transform, "新增入站", reserved_ports=sys_reserved)
        node = saved["nodes"][-1]
        return jsonify(ok=True, id=node["id"], port=node["port"])

    @bp.put("/api/nodes/<node_id>")
    def update_node(node_id):
        node_id = uid(node_id)
        body = request.get_json()
        if not isinstance(body, dict):
            raise PanelError("入站格式不正确")
        if body.get("port") in (None, ""):
            raise PanelError("端口必须在 1–65535 之间")
        sys_reserved = reserved_system_ports()

        def transform(s):
            if not any(n["id"] == node_id for n in s["nodes"]):
                raise PanelError("入站不存在")
            reserved = set(sys_reserved) | {n["port"] for n in s["nodes"] if n["id"] != node_id}
            node = clean_node(dict(body, id=node_id), reserved_ports=reserved)
            s["nodes"] = [node if n["id"] == node_id else n for n in s["nodes"]]
            return s
        core.apply(transform, "修改入站或用户", reserved_ports=sys_reserved)
        return jsonify(ok=True)

    @bp.delete("/api/nodes/<node_id>")
    def delete_node(node_id):
        node_id = uid(node_id)
        def transform(s):
            s["nodes"] = [n for n in s["nodes"] if n["id"] != node_id]
            return s
        core.apply(transform, "删除入站")
        return jsonify(ok=True)

    @bp.post("/api/settings")
    def settings():
        body = request.get_json()
        if not isinstance(body, dict):
            raise PanelError("设置格式不正确")
        def transform(s):
            s["settings"].update(body)
            return s
        core.apply(transform, "修改全局设置")
        return jsonify(ok=True)

    @bp.post("/api/keypair")
    def keypair():
        return jsonify(core.keypair())

    def find_link(node_id, client_id):
        s = core.state()
        for n in s["nodes"]:
            if n["id"] == node_id:
                for c in n["clients"]:
                    if c["id"] == client_id:
                        return share_link(n, c, s["settings"]["public_address"])
        raise PanelError("入站或用户不存在")

    @bp.get("/api/share/<node_id>/<client_id>")
    def share(node_id, client_id):
        return jsonify(link=find_link(uid(node_id), uid(client_id)))

    @bp.get("/api/qr/<node_id>/<client_id>")
    def qr(node_id, client_id):
        output = io.BytesIO()
        qrcode.make(find_link(uid(node_id), uid(client_id)), image_factory=SvgPathImage, border=3).save(output)
        return app.response_class(output.getvalue(), mimetype="image/svg+xml")

    @bp.get("/api/backup")
    def backup():
        response = jsonify(core.backup())
        response.headers["Content-Disposition"] = f'attachment; filename="personal-panel-{time.strftime("%Y%m%d-%H%M%S", time.gmtime())}.json"'
        return response

    @bp.post("/api/restore")
    def restore():
        core.restore(request.get_json(), reserved_ports=reserved_system_ports())
        return jsonify(ok=True)

    @bp.post("/api/rollback")
    def rollback():
        path = core.data / "previous.json"
        if not path.exists():
            raise PanelError("还没有可回退的配置")
        core.restore(json.loads(path.read_text()), reserved_ports=reserved_system_ports())
        return jsonify(ok=True)

    @bp.post("/api/usage/<client_id>/reset")
    def reset_usage(client_id):
        client_id = uid(client_id)
        if not any(c["id"] == client_id for n in core.state()["nodes"] for c in n["clients"]):
            raise PanelError("用户不存在")
        with core.lock():
            core.collect_stats()
            with core.db() as db:
                db.execute("INSERT OR REPLACE INTO usage VALUES(?,0,0)", (client_id,))
            content = core.validate_config(core.compile(core.state(), core.usage()))
            core.write_config(content)
        core.audit("重置用户流量")
        return jsonify(ok=True)

    @bp.post("/api/restart-core")
    def restart_core():
        with core.lock():
            core.collect_stats()
            content = core.validate_config(core.compile(core.state(), core.usage()))
            core.write_config(content)
            atomic_write(core.config_dir / "reload.trigger", str(time.time_ns()))
        core.audit("请求重启代理核心")
        return jsonify(ok=True)

    app.register_blueprint(bp)
    return app
