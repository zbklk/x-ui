'use strict';
const $ = id => document.getElementById(id);
const BASE = document.querySelector('meta[name="panel-base"]')?.content || '';
let csrf = '', snapshot = null, editing = null, refreshing = false, pendingTotpSecret = '';
const names = {
  'vless-reality': 'VLESS · REALITY · Vision',
  'vless-ws-tls': 'VLESS · WS · TLS',
  'vmess-ws-tls': 'VMess · WS · TLS',
  'trojan-tls': 'Trojan · TLS',
  'shadowsocks2022': 'Shadowsocks 2022',
  'hysteria2': 'Hysteria2 · QUIC · TLS',
  'anytls': 'AnyTLS · TLS',
  'tuic': 'TUIC v5 · QUIC · TLS',
};
const nodeForm = $('node-form');
const accountForm = $('account-form');
const totpEnableForm = $('totp-enable-form');
const totpDisableForm = $('totp-disable-form');
function el(tag, attrs = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') n.className = v;
    else if (k === 'onclick') n.addEventListener('click', v);
    else if (k === 'text') n.textContent = v;
    else if (k === 'checked') n.checked = v;
    else if (k === 'value') n.value = v;
    else n.setAttribute(k, v);
  }
  for (const c of children) n.append(typeof c === 'string' ? document.createTextNode(c) : c);
  return n;
}
function toast(msg) {
  $('toast').textContent = msg;
  $('toast').hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { $('toast').hidden = true; }, 5000);
}
async function copyText(value, successMsg = '已复制') {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(value);
    toast(successMsg);
    return;
  }
  const area = el('textarea', { value });
  area.style.position = 'fixed';
  area.style.opacity = '0';
  document.body.append(area);
  area.focus();
  area.select();
  const ok = typeof document.execCommand === 'function' && document.execCommand('copy');
  area.remove();
  toast(ok ? successMsg : '当前环境无法自动复制，请手动复制');
}
async function api(path, method = 'GET', data) {
  const res = await fetch(BASE + path, {
    method,
    headers: { ...(method !== 'GET' ? { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf } : {}) },
    body: method !== 'GET' ? JSON.stringify(data ?? {}) : undefined,
    credentials: 'same-origin',
  });
  const out = await res.json();
  if (!res.ok) {
    if (res.status === 401 && path !== '/api/login') showLogin();
    const err = Error(out.error || '请求失败');
    err.data = out;
    throw err;
  }
  return out;
}
function showLogin() {
  csrf = '';
  snapshot = null;
  for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();
  $('workspace').hidden = true;
  $('login').hidden = false;
}
function showWorkspace(username) {
  $('login').hidden = true;
  $('workspace').hidden = false;
  $('username').textContent = username;
  $('totp-wrap').hidden = true;
  $('login-form').elements.totp.value = '';
}
function bytes(v) {
  if (!v) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let i = 0;
  while (v >= 1024 && i < 4) { v /= 1024; i++; }
  return `${v.toFixed(i ? 1 : 0)} ${units[i]}`;
}
function uptimeText(sec) {
  if (!sec && sec !== 0) return '—';
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return d ? `${d}天 ${h}小时` : h ? `${h}小时 ${m}分` : `${m}分钟`;
}
function date(v) { return v ? new Date(v * 1000).toLocaleString() : '不限期'; }
function localInput(v) {
  if (!v) return '';
  const d = new Date(v * 1000);
  return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}
function userState(c, u) {
  if (!c.enabled) return '已禁用';
  if (c.expires_at && c.expires_at <= Date.now() / 1000) return '已到期';
  if (c.quota_bytes && u.up + u.down >= c.quota_bytes) return '额度用尽';
  return '可用';
}
async function refresh() {
  if (refreshing || !csrf) return;
  refreshing = true;
  try {
    snapshot = await api('/api/state');
    render();
  } finally {
    refreshing = false;
  }
}
function renderSystemBar(sys) {
  const bar = $('sys-bar');
  if (!sys || !Object.keys(sys).length) { bar.hidden = true; return; }
  const items = [];
  if (sys.load) items.push(`负载 ${sys.load[0]} (${sys.cpus || 1}C)`);
  if (sys.mem_total) items.push(`内存 ${bytes(sys.mem_used)} / ${bytes(sys.mem_total)}`);
  if (sys.disk_total) items.push(`磁盘 ${bytes(sys.disk_used)} / ${bytes(sys.disk_total)}`);
  if (sys.uptime != null) items.push(`运行 ${uptimeText(sys.uptime)}`);
  if (sys.tcp_cc) items.push(`拥塞 ${sys.tcp_cc}`);
  if (sys.rmem_max) items.push(`UDP缓冲 ${(sys.rmem_max / 1048576).toFixed(1)} MiB`);
  bar.replaceChildren(...items.map(text => el('span', { class: 'sys-pill', text })));
  bar.hidden = false;
}
function renderSubscription(sub) {
  const enabled = Boolean(sub?.enabled && sub?.token);
  const badge = $('sub-badge');
  badge.textContent = enabled ? '已启用' : '未启用';
  badge.className = `badge ${enabled ? '' : 'off'}`;
  $('sub-toggle').textContent = enabled ? '停用订阅' : '启用订阅';
  $('sub-rotate').hidden = !enabled;
  $('sub-links').hidden = !enabled;
}
function render() {
  const { state, usage, status, subscription } = snapshot;
  $('version').textContent = `v${status.version}`;
  $('core-status').textContent = status.core_status === 'active' ? '运行中' : status.core_status === 'activating' ? '启动中' : '未运行';
  $('core-version').textContent = status.core;
  $('core-detail').textContent = status.core;
  $('node-count').textContent = `${state.nodes.length} / ${state.nodes.reduce((n, x) => n + x.clients.length, 0)}`;
  const activeIds = new Set(state.nodes.flatMap(n => n.clients.map(c => c.id)));
  const totalBytes = Object.entries(usage).reduce((sum, [id, x]) => sum + (activeIds.has(id) ? x.up + x.down : 0), 0);
  $('total-traffic').textContent = bytes(totalBytes);
  $('stats-time').textContent = status.stats.stats_success ? `最近采集 ${date(Number(status.stats.stats_success))}` : '等待首次流量采集';
  if (status.stats.stats_error) $('stats-time').textContent = '采集异常，请检查代理核心与维护服务';
  const c = status.certificate;
  $('cert-days').textContent = c.present ? `${c.days_left} 天` : '未配置';
  $('cert-name').textContent = c.present ? c.names.join(', ') : 'REALITY / SS2022 无需证书';
  $('cert-detail').textContent = c.present ? `${c.names.join(', ')} · 到期 ${date(c.expires_at)}` : '尚未配置证书。';
  const site = status.site;
  $('site-detail').textContent = site ? `${site.url} · REALITY 目标端口 ${site.port}，新建入站会自动填写。` : '尚未配置。安装时输入域名，或在 VPS 运行下方命令。';
  renderSystemBar(status.system);
  renderSubscription(subscription);
  $('empty').hidden = state.nodes.length > 0;
  $('nodes').replaceChildren();
  for (const n of state.nodes) {
    const nodeTotal = n.clients.reduce((sum, cl) => {
      const u = usage[cl.id] || { up: 0, down: 0 };
      return sum + u.up + u.down;
    }, 0);
    const edit = el('button', { onclick: () => openNode(n) }, '编辑 / 用户');
    const toggle = el('button', { onclick: () => attempt(async () => { await api(`/api/nodes/${n.id}`, 'PUT', { ...n, enabled: !n.enabled }); await refresh(); }) }, n.enabled ? '停用' : '启用');
    const del = el('button', { class: 'danger', onclick: () => attempt(async () => { if (confirm(`删除入站“${n.name}”及其用户？`)) { await api(`/api/nodes/${n.id}`, 'DELETE'); await refresh(); } }) }, '删除');
    const title = el('h3', {}, n.name, el('span', { class: `badge ${n.enabled ? '' : 'off'}` }, n.enabled ? '启用' : '停用'));
    const extraMeta = n.port_hopping ? ` · 跳跃 ${n.port_hopping}` : '';
    const header = el('div', { class: 'node-head' },
      el('div', { class: 'node-heading' },
        el('div', { class: 'node-icon' }, '↗'),
        el('div', {}, title, el('div', { class: 'node-meta' }, `${names[n.protocol] || n.protocol} · ${n.listen}:${n.port}${extraMeta} · 流量 ${bytes(nodeTotal)}`))),
      el('div', { class: 'node-actions' }, edit, toggle, del));
    const clients = el('div', { class: 'clients' });
    for (const cl of n.clients) {
      const u = usage[cl.id] || { up: 0, down: 0 };
      const st = userState(cl, u);
      clients.append(el('div', { class: 'client-row' },
        el('div', {},
          el('span', {}, cl.name, el('span', { class: `badge ${st === '可用' ? '' : 'off'}` }, st)),
          el('small', {}, `↑ ${bytes(u.up)}  ↓ ${bytes(u.down)} · 合计 ${bytes(u.up + u.down)} / ${cl.quota_bytes ? bytes(cl.quota_bytes) : '不限量'} · ${cl.expires_at ? `到期 ${date(cl.expires_at)}` : '不限期'}`)),
        el('div', { class: 'client-buttons' },
          el('button', { onclick: () => attempt(() => openShare(n.id, cl.id)) }, '分享 / 二维码'),
          el('button', { onclick: () => attempt(async () => { if (confirm(`重置“${cl.name}”累计流量？`)) { await api(`/api/usage/${cl.id}/reset`, 'POST'); await refresh(); } }) }, '重置流量'))));
    }
    $('nodes').append(el('article', { class: 'node' }, header, clients));
  }
  const f = $('settings-form');
  if (!f.contains(document.activeElement)) {
    for (const [k, v] of Object.entries(state.settings)) {
      const input = f.elements[k];
      if (!input) continue;
      if (input.type === 'checkbox') input.checked = v;
      else input.value = v;
    }
  }
  $('audit').replaceChildren(...status.audit.map(x => el('li', {}, el('span', {}, x.action), el('small', {}, date(x.at)))));
}
async function attempt(fn) { try { await fn(); } catch (e) { toast(e.message); } }
$('login-form').addEventListener('submit', async e => {
  e.preventDefault();
  const button = e.target.querySelector('button');
  button.disabled = true;
  $('login-error').textContent = '';
  try {
    const payload = {
      username: e.target.elements.username.value,
      password: e.target.elements.password.value,
    };
    if (!$('totp-wrap').hidden && e.target.elements.totp.value.trim()) {
      payload.totp = e.target.elements.totp.value.trim();
    }
    const r = await api('/api/login', 'POST', payload);
    csrf = r.csrf;
    e.target.elements.password.value = '';
    e.target.elements.totp.value = '';
    showWorkspace(r.username);
    await refresh();
  } catch (error) {
    if (error.data?.totp_required) {
      $('totp-wrap').hidden = false;
      e.target.elements.totp.focus();
    }
    $('login-error').textContent = error.message;
  } finally {
    button.disabled = false;
  }
});
$('logout').onclick = () => attempt(async () => { await api('/api/logout', 'POST'); showLogin(); });
function syncTotpDialog() {
  const enabled = Boolean(snapshot?.totp_enabled);
  const badge = $('totp-badge');
  badge.textContent = enabled ? '已启用' : '未启用';
  badge.className = `badge ${enabled ? '' : 'off'}`;
  $('start-2fa').hidden = enabled;
  totpEnableForm.hidden = true;
  totpDisableForm.hidden = !enabled;
  totpEnableForm.reset();
  totpDisableForm.reset();
  $('totp-enable-error').textContent = '';
  $('totp-disable-error').textContent = '';
  pendingTotpSecret = '';
}
$('open-account').onclick = () => {
  accountForm.reset();
  accountForm.elements.username.value = $('username').textContent;
  $('account-error').textContent = '';
  syncTotpDialog();
  $('account-dialog').showModal();
};
$('account-dialog').addEventListener('close', () => {
  accountForm.reset();
  totpEnableForm.reset();
  totpDisableForm.reset();
  pendingTotpSecret = '';
});
accountForm.addEventListener('submit', async event => {
  event.preventDefault();
  const fields = accountForm.elements;
  const username = fields.username.value.trim();
  const error = $('account-error');
  error.textContent = '';
  if (fields.new_password.value !== fields.confirm_password.value) {
    error.textContent = '两次新密码不一致';
    fields.confirm_password.focus();
    return;
  }
  if (username === $('username').textContent && !fields.new_password.value) {
    error.textContent = '请修改用户名或输入新密码';
    return;
  }
  const button = accountForm.querySelector('[type=submit]');
  button.disabled = true;
  try {
    await api('/api/account', 'POST', {
      username, current_password: fields.current_password.value,
      new_password: fields.new_password.value, confirm_password: fields.confirm_password.value,
    });
    showLogin();
    $('login-form').elements.username.value = username;
    $('login-error').textContent = '';
    $('login-form').elements.password.focus();
    toast('账户已更新，请重新登录');
  } catch (failure) {
    error.textContent = failure.message;
  } finally {
    button.disabled = false;
  }
});
$('start-2fa').onclick = () => attempt(async () => {
  const data = await api('/api/2fa/setup', 'POST');
  pendingTotpSecret = data.secret;
  $('totp-secret').textContent = `密钥：${data.secret}`;
  $('totp-qr').src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(data.qr_svg);
  $('totp-enable-error').textContent = '';
  totpEnableForm.hidden = false;
});
totpEnableForm.addEventListener('submit', async e => {
  e.preventDefault();
  const btn = totpEnableForm.querySelector('[type=submit]');
  btn.disabled = true;
  $('totp-enable-error').textContent = '';
  try {
    await api('/api/2fa/enable', 'POST', {
      current_password: totpEnableForm.elements.current_password.value,
      secret: pendingTotpSecret,
      code: totpEnableForm.elements.code.value.trim(),
    });
    showLogin();
    toast('两步验证已启用，请使用密码与 6 位动态码重新登录');
  } catch (err) {
    $('totp-enable-error').textContent = err.message;
  } finally {
    btn.disabled = false;
  }
});
totpDisableForm.addEventListener('submit', async e => {
  e.preventDefault();
  const btn = totpDisableForm.querySelector('[type=submit]');
  btn.disabled = true;
  $('totp-disable-error').textContent = '';
  try {
    await api('/api/2fa/disable', 'POST', {
      current_password: totpDisableForm.elements.current_password.value,
      code: totpDisableForm.elements.code.value.trim(),
    });
    showLogin();
    toast('两步验证已关闭，请重新登录');
  } catch (err) {
    $('totp-disable-error').textContent = err.message;
  } finally {
    btn.disabled = false;
  }
});
$('sub-toggle').onclick = () => attempt(async () => {
  const next = !snapshot?.subscription?.enabled;
  const r = await api('/api/subscription/toggle', 'POST', { enabled: next });
  snapshot.subscription = r.subscription;
  renderSubscription(r.subscription);
  toast(next ? '订阅链接已启用' : '订阅链接已停用');
});
$('sub-rotate').onclick = () => attempt(async () => {
  if (!confirm('重置 Token 后，旧订阅链接立即失效。继续？')) return;
  const r = await api('/api/subscription/rotate', 'POST');
  snapshot.subscription = r.subscription;
  renderSubscription(r.subscription);
  toast('订阅 Token 已重置');
});
for (const btn of document.querySelectorAll('[data-sub-fmt]')) {
  btn.onclick = () => attempt(async () => {
    const token = snapshot?.subscription?.token;
    if (!token) throw Error('请先启用订阅');
    const fmt = btn.dataset.subFmt;
    const url = `${window.location.origin}${BASE}/sub/${token}?format=${fmt}`;
    await copyText(url, `已复制 ${fmt} 订阅链接`);
  });
}
$('load-logs').onclick = () => attempt(async () => {
  const res = await api('/api/logs?lines=60');
  $('logs-note').textContent = res.note || `已加载最近 ${res.lines.length} 条记录（敏感凭据已自动脱敏）。`;
  const box = $('logs-output');
  if (res.lines && res.lines.length) {
    box.textContent = res.lines.join('\n');
    box.hidden = false;
  } else {
    box.hidden = true;
  }
});
$('refresh').onclick = () => attempt(refresh);
for (const button of document.querySelectorAll('[data-tab]')) {
  button.onclick = () => {
    for (const b of document.querySelectorAll('[data-tab]')) b.classList.toggle('active', b === button);
    for (const s of document.querySelectorAll('.tab')) s.hidden = s.id !== button.dataset.tab;
    $('page-title').textContent = button.textContent.replace(/0[123]/, '').trim();
  };
}
for (const button of document.querySelectorAll('[data-close]')) button.onclick = () => $(button.dataset.close).close();
function randKey() { return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16)))); }
function randomUUID() {
  if (typeof crypto.randomUUID === 'function') return crypto.randomUUID();
  const b = crypto.getRandomValues(new Uint8Array(16));
  b[6] = (b[6] & 15) | 64;
  b[8] = (b[8] & 63) | 128;
  const h = Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}
function newClient() {
  const p = nodeForm.elements.protocol.value;
  return {
    id: randomUUID(),
    name: '用户 ' + ($('client-editor').children.length + 1),
    secret: p === 'shadowsocks2022' ? randKey() : ['trojan-tls', 'hysteria2', 'anytls', 'tuic'].includes(p)
      ? Array.from(crypto.getRandomValues(new Uint8Array(18)), x => x.toString(16).padStart(2, '0')).join('')
      : randomUUID(),
    enabled: true,
    expires_at: 0,
    quota_bytes: 0,
  };
}
function field(label, name, value, type = 'text', attrs = {}) {
  const input = el('input', { 'data-field': name, type, value, ...attrs });
  return el('label', {}, label, input);
}
function addClient(c) {
  const row = el('div', { class: 'client-edit', 'data-id': c.id });
  const head = el('div', { class: 'client-edit-head' }, el('strong', {}, '连接用户'), el('button', { type: 'button', class: 'danger', onclick: () => row.remove() }, '移除'));
  const gb = c.quota_bytes ? Number((c.quota_bytes / 1073741824).toFixed(4)) : 0;
  row.append(head, el('div', { class: 'form-grid' },
    field('名称', 'name', c.name, 'text', { required: '', maxlength: 80 }),
    field('密钥 / UUID', 'secret', c.secret, 'text', { required: '', maxlength: 128, autocomplete: 'off' }),
    field('到期时间（本机时区）', 'expires_at', localInput(c.expires_at), 'datetime-local'),
    field('流量上限 GiB（0 为不限）', 'quota_gb', gb, 'number', { min: 0, max: 931322574, step: 'any' }),
    el('label', { class: 'check' }, el('input', { 'data-field': 'enabled', type: 'checkbox', checked: c.enabled }), '启用用户')));
  $('client-editor').append(row);
}
function protocolFields() {
  const p = nodeForm.elements.protocol.value;
  const visible = {
    reality: p === 'vless-reality',
    ws: p.includes('ws'),
    ss: p === 'shadowsocks2022',
    hy2: p === 'hysteria2',
    tuic: p === 'tuic',
    tls: p !== 'vless-reality' && p !== 'shadowsocks2022',
  };
  for (const group of document.querySelectorAll('[data-protocol]')) {
    group.hidden = !group.dataset.protocol.split(' ').some(x => visible[x]);
  }
  const site = snapshot?.status.site;
  $('protocol-note').textContent =
    p === 'vless-reality' ? (site ? `已配置自有 HTTPS 小站 ${site.domain}:${site.port}。使用它时 SNI 和目标域名均填 ${site.domain}，目标端口填 ${site.port}；入站请使用其他端口。` : 'REALITY 不使用面板证书。可在安装时创建自有 HTTPS 小站，或自行选择并验证可达的 TLS 1.3 目标域名。')
      : p === 'shadowsocks2022' ? 'SS2022 使用服务端主密钥与用户密钥组合，不需要域名证书（需放行 TCP 与 UDP）。'
        : p === 'hysteria2' ? 'Hysteria2 使用 UDP 端口和域名 TLS 证书；伪装填 site 可直接复用内置静态小站，端口跳跃需在保存后运行 sudo panelctl firewall sync。'
          : p === 'anytls' ? 'AnyTLS 使用 TCP 端口与域名 TLS 证书，原生填充抗 TLS-in-TLS 特征，需使用支持 AnyTLS 的现代客户端（如 sing-box / Mihomo / Shadowrocket）。'
            : p === 'tuic' ? 'TUIC v5 使用 UDP 端口和域名 TLS 证书（ALPN h3），请放行该端口 UDP；每个用户自动使用其 UUID 与独立密码。'
              : 'TLS 入站需要先在“证书与维护”中签发证书；SNI 应被该证书覆盖。';
}
async function openNode(n = null) {
  editing = n ? n.id : null;
  nodeForm.reset();
  $('node-error').textContent = '';
  $('node-title').textContent = n ? '编辑入站与用户' : '新建入站';
  $('client-editor').replaceChildren();
  nodeForm.elements.port.required = Boolean(n);
  nodeForm.elements.port.placeholder = n ? '请输入端口' : '留空随机分配';
  nodeForm.elements.protocol.disabled = Boolean(n);
  if (n) {
    for (const [k, v] of Object.entries(n)) {
      const input = nodeForm.elements[k];
      if (!input) continue;
      if (input.type === 'checkbox') input.checked = Boolean(v);
      else input.value = v ?? '';
    }
    n.clients.forEach(addClient);
  } else {
    nodeForm.elements.name.value = '我的节点';
    nodeForm.elements.server_key.value = randKey();
    nodeForm.elements.fingerprint.value = 'chrome';
    nodeForm.elements.congestion_control.value = 'bbr';
    const site = snapshot?.status.site;
    if (site) {
      nodeForm.elements.sni.value = site.domain;
      nodeForm.elements.dest.value = site.domain;
      nodeForm.elements.dest_port.value = site.port;
      nodeForm.elements.masquerade.value = 'site';
      if (!snapshot.state.settings.public_address) nodeForm.elements.address.value = site.domain;
    }
    addClient(newClient());
  }
  protocolFields();
  $('node-dialog').showModal();
  if (!n) {
    try {
      const keys = await api('/api/keypair', 'POST');
      for (const [k, v] of Object.entries(keys)) nodeForm.elements[k].value = v;
    } catch (e) {
      $('node-error').textContent = e.message;
    }
  }
}
$('new-node').onclick = () => attempt(() => openNode());
$('empty-new').onclick = $('new-node').onclick;
nodeForm.elements.protocol.onchange = () => {
  protocolFields();
  if (!editing) {
    $('client-editor').replaceChildren();
    addClient(newClient());
  }
};
$('add-client').onclick = () => addClient(newClient());
$('generate-keys').onclick = () => attempt(async () => {
  if (editing && !confirm('更换密钥后，所有已有 REALITY 分享链接需要重新导入。继续？')) return;
  const keys = await api('/api/keypair', 'POST');
  for (const [k, v] of Object.entries(keys)) nodeForm.elements[k].value = v;
});
nodeForm.addEventListener('submit', async e => {
  e.preventDefault();
  $('node-error').textContent = '';
  const button = e.target.querySelector('[type=submit]');
  button.disabled = true;
  try {
    const n = {};
    for (const k of ['name', 'protocol', 'listen', 'address', 'sni', 'dest', 'private_key', 'public_key',
      'short_id', 'fingerprint', 'max_time_difference', 'path', 'server_key', 'masquerade',
      'bbr_profile', 'port_hopping', 'congestion_control']) {
      if (nodeForm.elements[k]) n[k] = nodeForm.elements[k].value.trim();
    }
    n.obfs_password = nodeForm.elements.obfs_password.value;
    if (nodeForm.elements.port.value !== '') n.port = nodeForm.elements.port.valueAsNumber;
    n.dest_port = Number(nodeForm.elements.dest_port.value);
    n.up_mbps = Number(nodeForm.elements.up_mbps.value || 0);
    n.down_mbps = Number(nodeForm.elements.down_mbps.value || 0);
    n.ignore_client_bandwidth = nodeForm.elements.ignore_client_bandwidth.checked;
    n.zero_rtt_handshake = nodeForm.elements.zero_rtt_handshake.checked;
    n.enabled = nodeForm.elements.enabled.checked;
    n.clients = Array.from($('client-editor').children, row => {
      const f = k => row.querySelector(`[data-field="${k}"]`);
      return {
        id: row.dataset.id,
        name: f('name').value,
        secret: f('secret').value,
        enabled: f('enabled').checked,
        expires_at: f('expires_at').value ? Math.floor(new Date(f('expires_at').value).getTime() / 1000) : 0,
        quota_bytes: Math.round(Number(f('quota_gb').value) * 1073741824),
      };
    });
    const result = await api(editing ? `/api/nodes/${editing}` : '/api/nodes', editing ? 'PUT' : 'POST', n);
    $('node-dialog').close();
    toast(editing ? '入站配置已保存' : `入站已创建，端口 ${result.port}`);
    await refresh();
  } catch (error) {
    $('node-error').textContent = error.message;
  } finally {
    button.disabled = false;
  }
});
$('settings-form').addEventListener('submit', e => {
  e.preventDefault();
  attempt(async () => {
    const f = e.target.elements;
    await api('/api/settings', 'POST', {
      public_address: f.public_address.value.trim(),
      dns_server: f.dns_server.value.trim(),
      ipv4_only: f.ipv4_only.checked,
      block_private: f.block_private.checked,
      block_bittorrent: f.block_bittorrent.checked,
      loglevel: f.loglevel.value,
    });
    toast('设置已保存');
    await refresh();
  });
});
async function openShare(n, c) {
  const r = await api(`/api/share/${n}/${c}`);
  $('share-text').value = r.link;
  $('share-qr').src = `${BASE}/api/qr/${n}/${c}`;
  $('share-dialog').showModal();
}
$('copy-link').onclick = () => attempt(async () => {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText($('share-text').value);
    toast('链接已复制');
  } else {
    const fieldEl = $('share-text');
    fieldEl.focus();
    fieldEl.select();
    fieldEl.setSelectionRange(0, fieldEl.value.length);
    const copied = typeof document.execCommand === 'function' && document.execCommand('copy');
    toast(copied ? '链接已复制' : '链接已选中，请按 Ctrl+C / ⌘C 或长按复制');
  }
});
$('backup').onclick = () => attempt(async () => {
  const r = await fetch(BASE + '/api/backup', { credentials: 'same-origin' });
  if (!r.ok) throw Error('备份下载失败，请重新登录');
  const blob = await r.blob();
  const url = URL.createObjectURL(blob);
  const a = el('a', { href: url, download: `personal-panel-${new Date().toISOString().slice(0, 10)}.json` });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
$('restore').onclick = () => $('restore-file').click();
$('restore-file').onchange = () => attempt(async () => {
  const file = $('restore-file').files[0];
  $('restore-file').value = '';
  if (!file) return;
  if (file.size > 32 * 1024 * 1024) throw Error('备份不能超过 32 MiB');
  if (!confirm('恢复将替换本面板的入站、用户、设置和累计流量。继续？')) return;
  await api('/api/restore', 'POST', JSON.parse(await file.text()));
  toast('备份已恢复');
  await refresh();
});
$('rollback').onclick = () => attempt(async () => {
  if (confirm('回退到上一次保存配置前的状态？')) {
    await api('/api/rollback', 'POST');
    toast('已回退');
    await refresh();
  }
});
$('restart-core').onclick = () => attempt(async () => {
  if (confirm('重启代理核心会短暂中断节点连接。继续？')) {
    await api('/api/restart-core', 'POST');
    toast('已请求重启');
    setTimeout(() => attempt(refresh), 2000);
  }
});
(async () => {
  try {
    const r = await api('/api/session');
    csrf = r.csrf;
    showWorkspace(r.username);
    await refresh();
  } catch {
    showLogin();
  }
})();
setInterval(() => {
  if (!document.hidden && !$('workspace').hidden && !$('node-dialog').open) attempt(refresh);
}, 15000);
