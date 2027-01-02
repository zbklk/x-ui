'use strict';
const $ = id => document.getElementById(id);
let csrf = '', snapshot = null, editing = null, refreshing = false;
const names = {'vless-reality':'VLESS · REALITY · Vision','vless-ws-tls':'VLESS · WS · TLS','vmess-ws-tls':'VMess · WS · TLS','trojan-tls':'Trojan · TLS','shadowsocks2022':'Shadowsocks 2022','hysteria2':'Hysteria2 · QUIC · TLS'};
const nodeForm = $('node-form');
const accountForm = $('account-form');
function el(tag, attrs={}, ...children) {
  const n=document.createElement(tag);
  for (const [k,v] of Object.entries(attrs)) {
    if (k==='class') n.className=v;
    else if (k==='onclick') n.addEventListener('click',v);
    else if (k==='text') n.textContent=v;
    else if (k==='checked') n.checked=v;
    else if (k==='value') n.value=v;
    else n.setAttribute(k,v);
  }
  for (const c of children) n.append(typeof c==='string'?document.createTextNode(c):c);
  return n;
}
function toast(msg) {$('toast').textContent=msg;$('toast').hidden=false;clearTimeout(toast.timer);toast.timer=setTimeout(()=>{$('toast').hidden=true},5000);}
async function api(path,method='GET',data) {
  const res=await fetch(path,{method,headers:{...(method!=='GET'?{'Content-Type':'application/json','X-CSRF-Token':csrf}:{})},body:method!=='GET'?JSON.stringify(data??{}):undefined,credentials:'same-origin'});
  const out=await res.json();
  if (!res.ok) {
    if (res.status === 401 && path !== '/api/login') showLogin();
    const error = Error(out.error || '请求失败');
    error.totpRequired = Boolean(out.totp_required);
    throw error;
  }
  return out;
}
function showLogin() {
  csrf='';snapshot=null;
  clearFeed();
  for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();
  $('workspace').hidden=true;$('login').hidden=false;
  $('login-otp').hidden = true;
  $('login-form').elements.totp.value = '';
}
async function showWorkspace(session) {
  // Site defaults and the public address must be available on the very first click.
  snapshot = await api('/api/state');
  render();
  csrf = session.csrf;
  $('username').textContent = session.username;
  $('login').hidden = true;
  $('workspace').hidden = false;
}
function bytes(v){if(!v)return '0 B';const units=['B','KiB','MiB','GiB','TiB'];let i=0;while(v>=1024&&i<4){v/=1024;i++;}return `${v.toFixed(i?1:0)} ${units[i]}`;}
function date(v){return v?new Date(v*1000).toLocaleString():'不限期';}
function localInput(v){if(!v)return '';const d=new Date(v*1000);return new Date(d.getTime()-d.getTimezoneOffset()*60000).toISOString().slice(0,16);}
function userState(c,u){if(!c.enabled)return '已禁用';if(c.expires_at&&c.expires_at<=Date.now()/1000)return '已到期';if(c.quota_bytes&&u.up+u.down>=c.quota_bytes)return '额度用尽';return '可用';}
async function refresh() {
  if (refreshing || !csrf) return;
  const token = csrf;
  refreshing = true;
  try {
    const state = await api('/api/state');
    if (csrf !== token) return;
    snapshot = state;
    render();
  } finally { refreshing = false; }
}
function renderHealth(status) {
  const info = status.core_service || {};
  const state = status.core_status;
  const labels = { active: '运行中', activating: '启动中', reloading: '重载中', deactivating: '停止中',
    inactive: '已停止', failed: '运行失败', 'not-found': '服务缺失' };
  const label = info.substate?.startsWith('auto-restart') ? '重启中' : labels[state] || '状态未知';
  const details = [status.core, label];
  if (info.result && info.result !== 'success') details.push(info.result);
  if (info.restarts) details.push('自动重启 ' + info.restarts + ' 次');
  $('core-status').textContent = label;
  $('core-status').classList.toggle('needs-attention', !['active', 'reloading'].includes(state));
  $('core-version').textContent = status.core;
  $('core-detail').textContent = details.join(' · ');
  const sys = status.system || {}, summary = [];
  if (sys.load) summary.push('负载 ' + sys.load[0] + ' / ' + sys.cpus + ' 核');
  if (sys.mem_total) summary.push('内存 ' + bytes(sys.mem_used) + ' / ' + bytes(sys.mem_total));
  if (sys.disk_total) summary.push('磁盘 ' + bytes(sys.disk_used) + ' / ' + bytes(sys.disk_total));
  if (sys.uptime != null) summary.push('已运行 ' + Math.floor(sys.uptime / 86400) + ' 天 ' + Math.floor(sys.uptime / 3600 % 24) + ' 小时');
  if (sys.tcp_cc) summary.push('TCP ' + sys.tcp_cc);
  if (info.restarts) summary.push('核心自动重启 ' + info.restarts + ' 次');
  $('host-metrics').replaceChildren(...summary.map(s => el('span', {}, s)));
  $('host-metrics').hidden = !summary.length;
}

let issuedToken = '';
function clearFeed() {
  issuedToken = '';
  $('feed-links').hidden = $('feed-manual').hidden = true;
  $('feed-url').value = '';
  $('export-error').textContent = '';
}
function renderSubscription({enabled, available}) {
  $('feed-badge').className = enabled ? 'badge' : 'badge off';
  $('feed-badge').textContent = enabled ? '已启用' : '未启用';
  $('feed-issue').hidden = !available;
  $('feed-issue').textContent = enabled ? '重新生成链接' : '生成订阅链接';
  $('feed-revoke').hidden = !enabled;
  $('feed-note').textContent = available
    ? '使用独立链接自动更新。重新生成或停用后，旧链接立即失效，已经导入的节点仍可使用。'
    : '在线订阅需要通过 HTTPS 登录面板，现可下载配置文件。';
}
$('open-export').onclick = () => {
  clearFeed();
  renderSubscription(snapshot.subscription);
  $('export-dialog').showModal();
};
$('export-dialog').addEventListener('close', clearFeed);
for (const button of document.querySelectorAll('[data-export]')) {
  button.onclick = async () => {
    $('export-error').textContent = '';
    button.disabled = true;
    try {
      const fmt = button.dataset.export;
      const response = await fetch('/api/export/' + fmt, { credentials: 'same-origin' });
      if (response.status === 401) { showLogin(); return; }
      if (!response.ok) throw Error((await response.json()).error || '导出失败');
      const link = document.createElement('a');
      link.href = URL.createObjectURL(await response.blob());
      link.download = 'personal-panel.' + ({base64: 'txt', clash: 'yaml', singbox: 'json'})[fmt];
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 15000);
    } catch (e) { $('export-error').textContent = e.message; }
    finally { button.disabled = false; }
  };
}
async function changeFeed(action) {
  if (snapshot.subscription.enabled && !confirm('所有旧订阅链接将立即失效，继续？')) return;
  $('feed-issue').disabled = $('feed-revoke').disabled = true;
  try {
    const result = await api('/api/subscription', 'POST', {action});
    if (!snapshot) return;
    clearFeed();
    snapshot.subscription.enabled = result.enabled;
    renderSubscription(snapshot.subscription);
    if ($('export-dialog').open && result.token) {
      issuedToken = result.token;
      $('feed-links').hidden = false;
    }
  } catch (e) { $('export-error').textContent = e.message; }
  finally { $('feed-issue').disabled = $('feed-revoke').disabled = false; }
}
$('feed-issue').onclick = () => changeFeed('issue');
$('feed-revoke').onclick = () => changeFeed('revoke');
for (const button of document.querySelectorAll('[data-feed]')) {
  button.onclick = async () => {
    if (!issuedToken) return;
    const url = location.origin + '/sub/' + issuedToken + '/' + button.dataset.feed;
    $('feed-manual').hidden = true;
    $('feed-url').value = '';
    try {
      await navigator.clipboard.writeText(url);
      $('feed-note').textContent = '已复制 ' + button.dataset.feed + ' 订阅链接，请妥善保存。';
    } catch {
      if (!$('export-dialog').open || !issuedToken) return;
      $('feed-manual').hidden = false;
      $('feed-url').value = url;
      $('feed-url').select();
    }
  };
}

function render(){
  const {state,usage,status}=snapshot;
  $('version').textContent = 'v' + status.version + ' · 测试版';
  renderHealth(status);
  renderSubscription(snapshot.subscription);
  $('node-count').textContent=`${state.nodes.length} / ${state.nodes.reduce((n,x)=>n+x.clients.length,0)}`;
  let total = 0;
  for (const node of state.nodes) for (const client of node.clients) {
    const u = usage[client.id];
    if (u) total += u.up + u.down;
  }
  $('total-traffic').textContent = bytes(total);
  $('stats-time').textContent=status.stats.stats_success?`最近采集 ${date(Number(status.stats.stats_success))}`:'等待首次流量采集';
  if(status.stats.stats_error)$('stats-time').textContent='采集异常，请检查代理核心与维护任务';
  const c=status.certificate;$('cert-days').textContent=c.present?`${c.days_left} 天`:'未配置';
  $('cert-name').textContent=c.present?c.names.join(', '):'REALITY / SS2022 无需证书';
  $('cert-detail').textContent=c.present?`${c.names.join(', ')} · 到期 ${date(c.expires_at)}`:'尚未配置证书。';
  const site=status.site;$('site-detail').textContent=site?`${site.url} · REALITY 目标端口 ${site.port}，新建入站会自动填写。`:'尚未配置。安装时输入域名，或在 VPS 运行下方命令。';
  $('empty').hidden=state.nodes.length>0;$('nodes').replaceChildren();
  for(const n of state.nodes){
    const edit=el('button',{onclick:()=>openNode(n)},'编辑 / 用户');
    const toggle=el('button',{onclick:()=>attempt(async()=>{await api(`/api/nodes/${n.id}`,'PUT',{...n,enabled:!n.enabled});await refresh();})},n.enabled?'停用':'启用');
    const del=el('button',{class:'danger',onclick:()=>attempt(async()=>{if(confirm(`删除入站“${n.name}”及其用户？`)){await api(`/api/nodes/${n.id}`,'DELETE');await refresh();}})},'删除');
    const nodeTotal = n.clients.reduce((sum, c) => {
      const u = usage[c.id];
      return u ? sum + u.up + u.down : sum;
    }, 0);
    const title=el('h3',{},n.name,el('span',{class:`badge ${n.enabled?'':'off'}`},n.enabled?'启用':'停用'));
    const header=el('div',{class:'node-head'},el('div',{class:'node-heading'},el('div',{class:'node-icon'},'↗'),el('div',{},title,el('div',{class:'node-meta'},`${names[n.protocol]} · ${n.listen}:${n.port} · 合计 ${bytes(nodeTotal)}`))),el('div',{class:'node-actions'},edit,toggle,del));
    const clients=el('div',{class:'clients'});
    for(const c of n.clients){const u=usage[c.id]||{up:0,down:0};clients.append(el('div',{class:'client-row'},el('div',{},el('span',{},c.name,el('span',{class:`badge ${userState(c,u)==='可用'?'':'off'}`},userState(c,u))),el('small',{}, `↑ ${bytes(u.up)} · ↓ ${bytes(u.down)} · ${bytes(u.up+u.down)} / ${c.quota_bytes?bytes(c.quota_bytes):'不限量'} · ${c.expires_at?`到期 ${date(c.expires_at)}`:'不限期'}`)),el('div',{class:'client-buttons'},el('button',{onclick:()=>attempt(()=>openShare(n.id,c.id))},'分享 / 二维码'),el('button',{onclick:()=>attempt(async()=>{if(confirm(`重置“${c.name}”累计流量？`)){await api(`/api/usage/${c.id}/reset`,'POST');await refresh();}})},'重置流量'))));}
    $('nodes').append(el('article',{class:'node'},header,clients));
  }
  const f=$('settings-form');
  if(!f.contains(document.activeElement))for(const [k,v] of Object.entries(state.settings)){const input=f.elements[k];if(!input)continue;if(input.type==='checkbox')input.checked=v;else input.value=v;}
  $('audit').replaceChildren(...status.audit.map(x=>el('li',{},el('span',{},x.action),el('small',{},date(x.at)))));
}
async function attempt(fn){try{await fn();}catch(e){toast(e.message);}}
$('login-form').addEventListener('submit', async event => {
  event.preventDefault();
  const form = event.target, fields = form.elements, button = form.querySelector('button');
  if (button.disabled) return;
  button.disabled = true;
  $('login-error').textContent = '';
  try {
    const r = await api('/api/login', 'POST', {
      username: fields.username.value, password: fields.password.value, totp: fields.totp.value
    });
    fields.password.value = fields.totp.value = '';
    $('login-otp').hidden = true;
    await showWorkspace(r);
  } catch (error) {
    if (error.totpRequired) {
      $('login-otp').hidden = false;
      fields.totp.value = '';
      fields.totp.focus();
    }
    $('login-error').textContent = error.message;
  } finally { button.disabled = false; }
});
$('logout').onclick=()=>attempt(async()=>{await api('/api/logout','POST');showLogin();});
$('open-account').onclick = () => {
  accountForm.reset();
  accountForm.elements.username.value = $('username').textContent;
  $('account-error').textContent = '';
  $('account-otp').hidden = !snapshot?.totp_enabled;
  resetOtp();
  $('account-dialog').showModal();
};
const otpForm = $('otp-form');
function resetOtp() {
  const enabled = Boolean(snapshot?.totp_enabled);
  $('otp-badge').textContent = enabled ? '已启用' : '未启用';
  $('otp-badge').className = enabled ? 'badge' : 'badge off';
  $('otp-start').textContent = enabled ? '关闭两步验证' : '绑定身份验证器';
  $('otp-start').hidden = false;
  $('otp-start').disabled = false;
  otpForm.reset();
  otpForm.hidden = $('otp-enroll').hidden = true;
  $('otp-secret').textContent = $('otp-error').textContent = '';
  const image = $('otp-qr');
  if (image.src) URL.revokeObjectURL(image.src);
  image.removeAttribute('src');
}
$('account-dialog').addEventListener('close', () => {accountForm.reset(); resetOtp();});
$('otp-cancel').onclick = resetOtp;
$('otp-start').onclick = async () => {
  $('otp-start').disabled = true;
  $('otp-error').textContent = '';
  try {
    const enabled = snapshot.totp_enabled;
    if (!enabled) {
      const setup = await api('/api/2fa/setup', 'POST');
      if (!$('account-dialog').open) return;
      $('otp-qr').src = URL.createObjectURL(new Blob([setup.qr_svg], {type: 'image/svg+xml'}));
      $('otp-secret').textContent = setup.secret;
      $('otp-enroll').hidden = false;
    }
    $('otp-submit').textContent = enabled ? '确认关闭' : '确认启用';
    $('otp-start').hidden = true;
    otpForm.hidden = false;
    otpForm.scrollIntoView({block:'nearest'});
  } catch (error) { $('otp-error').textContent = error.message; }
  finally { $('otp-start').disabled = false; }
};
otpForm.addEventListener('submit', async event => {
  event.preventDefault();
  const fields = otpForm.elements, enabled = snapshot.totp_enabled;
  $('otp-submit').disabled = true;
  $('otp-error').textContent = '';
  try {
    await api('/api/2fa/' + (enabled ? 'disable' : 'enable'), 'POST', {
      current_password: fields.current_password.value, code: fields.totp.value
    });
    showLogin();
    $('login-otp').hidden = enabled;
    $('login-error').textContent = '';
    toast(enabled ? '两步验证已关闭，请重新登录' : '已启用，请等待下一组动态码后登录');
  } catch (error) { $('otp-error').textContent = error.message; }
  finally { $('otp-submit').disabled = false; }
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
      new_password: fields.new_password.value, confirm_password: fields.confirm_password.value, totp: fields.totp.value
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
$('refresh').onclick=()=>attempt(refresh);
for(const button of document.querySelectorAll('[data-tab]'))button.onclick=()=>{for(const b of document.querySelectorAll('[data-tab]'))b.classList.toggle('active',b===button);for(const s of document.querySelectorAll('.tab'))s.hidden=s.id!==button.dataset.tab;$('page-title').textContent=button.textContent.replace(/0[123]/,'').trim();};
for(const button of document.querySelectorAll('[data-close]'))button.onclick=()=>$(button.dataset.close).close();
function randKey(){return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16))));}
function randomUUID(){if(typeof crypto.randomUUID==='function')return crypto.randomUUID();const b=crypto.getRandomValues(new Uint8Array(16));b[6]=(b[6]&15)|64;b[8]=(b[8]&63)|128;const h=Array.from(b,x=>x.toString(16).padStart(2,'0')).join('');return `${h.slice(0,8)}-${h.slice(8,12)}-${h.slice(12,16)}-${h.slice(16,20)}-${h.slice(20)}`;}
function newClient(){const p=nodeForm.elements.protocol.value;return {id:randomUUID(),name:'用户 '+($('client-editor').children.length+1),secret:p==='shadowsocks2022'?randKey():['trojan-tls','hysteria2'].includes(p)?Array.from(crypto.getRandomValues(new Uint8Array(18)),x=>x.toString(16).padStart(2,'0')).join(''):randomUUID(),enabled:true,expires_at:0,quota_bytes:0};}
function field(label,name,value,type='text',attrs={}){const input=el('input',{'data-field':name,type,value,...attrs});return el('label',{},label,input);}
function addClient(c){
 const row=el('div',{class:'client-edit','data-id':c.id});
 const head=el('div',{class:'client-edit-head'},el('strong',{},'连接用户'),el('button',{type:'button',class:'danger',onclick:()=>row.remove()},'移除'));
 row.append(head,el('div',{class:'form-grid'},field('名称','name',c.name,'text',{required:'',maxlength:80}),field('密钥 / UUID','secret',c.secret,'text',{required:'',maxlength:128,autocomplete:'off'}),field('到期时间（本机时区）','expires_at',localInput(c.expires_at),'datetime-local'),field('流量上限 GiB（0 为不限）','quota_gb',c.quota_bytes/1073741824,'number',{min:0,max:931322574,step:'any'}),el('label',{class:'check'},el('input',{'data-field':'enabled',type:'checkbox',checked:c.enabled}),'启用用户')));
 $('client-editor').append(row);
}
function protocolFields(){const p=nodeForm.elements.protocol.value;const visible={reality:p==='vless-reality',ws:p.includes('ws'),ss:p==='shadowsocks2022',hy2:p==='hysteria2',tls:p!=='vless-reality'&&p!=='shadowsocks2022'};for(const group of document.querySelectorAll('[data-protocol]'))group.hidden=!group.dataset.protocol.split(' ').some(x=>visible[x]);
 const site=snapshot?.status.site;
 $('protocol-note').textContent=p==='vless-reality'?(site?`已配置自有 HTTPS 小站 ${site.domain}:${site.port}。使用它时 SNI 和目标域名均填 ${site.domain}，目标端口填 ${site.port}；入站请使用其他端口。`:'REALITY 不使用面板证书。可在安装时创建自有 HTTPS 小站，或自行选择并验证可达的 TLS 1.3 目标域名。公钥需要与私钥对应。'):p==='shadowsocks2022'?'SS2022 使用服务端主密钥与用户密钥组合，不需要域名证书。':p==='hysteria2'?'Hysteria2 使用 UDP 端口和域名 TLS 证书，SNI 填证书覆盖的域名。请在本机防火墙和云防火墙放行此端口 UDP；使用支持 Hysteria2 的客户端。混淆密码留空即可。':'TLS 入站需要先在“证书与维护”中签发证书；SNI 应被该证书覆盖。';
}
async function openNode(n=null){
 editing=n?n.id:null;nodeForm.reset();$('node-error').textContent='';$('node-title').textContent=n?'编辑入站与用户':'新建入站';$('client-editor').replaceChildren();
 nodeForm.elements.port.required=Boolean(n);
 nodeForm.elements.port.placeholder=n?'请输入端口':'留空随机分配';
 if(n){for(const [k,v] of Object.entries(n)){const input=nodeForm.elements[k];if(input){if(input.type==='checkbox')input.checked=v;else input.value=v;}}n.clients.forEach(addClient);}else{nodeForm.elements.name.value='我的节点';nodeForm.elements.server_key.value=randKey();const site=snapshot?.status.site;if(site){nodeForm.elements.sni.value=site.domain;nodeForm.elements.dest.value=site.domain;nodeForm.elements.dest_port.value=site.port;if(!snapshot.state.settings.public_address)nodeForm.elements.address.value=site.domain;}addClient(newClient());}
 protocolFields();$('node-dialog').showModal();
 if(!n)try{const keys=await api('/api/keypair','POST');for(const [k,v] of Object.entries(keys))nodeForm.elements[k].value=v;}catch(e){$('node-error').textContent=e.message;}
}
$('new-node').onclick=()=>attempt(()=>openNode());$('empty-new').onclick=$('new-node').onclick;
nodeForm.elements.protocol.onchange=()=>{protocolFields();if(!editing){$('client-editor').replaceChildren();addClient(newClient());}};
$('add-client').onclick=()=>addClient(newClient());
$('generate-keys').onclick=()=>attempt(async()=>{if(editing&&!confirm('更换密钥后，所有已有 REALITY 分享链接需要重新导入。继续？'))return;const keys=await api('/api/keypair','POST');for(const [k,v] of Object.entries(keys))nodeForm.elements[k].value=v;});
nodeForm.addEventListener('submit',async e=>{e.preventDefault();$('node-error').textContent='';const button=e.target.querySelector('[type=submit]');button.disabled=true;try{
 const n={};for(const k of ['name','protocol','listen','address','sni','dest','private_key','public_key','short_id','path','server_key'])n[k]=nodeForm.elements[k].value.trim();n.obfs_password=nodeForm.elements.obfs_password.value;
 if(nodeForm.elements.port.value!=='') n.port=nodeForm.elements.port.valueAsNumber;
 n.dest_port=Number(nodeForm.elements.dest_port.value);n.enabled=nodeForm.elements.enabled.checked;
 n.clients=Array.from($('client-editor').children,row=>{const f=k=>row.querySelector(`[data-field="${k}"]`);return{id:row.dataset.id,name:f('name').value,secret:f('secret').value,enabled:f('enabled').checked,expires_at:f('expires_at').value?Math.floor(new Date(f('expires_at').value).getTime()/1000):0,quota_bytes:Math.round(Number(f('quota_gb').value)*1073741824)};});
 const result=await api(editing?`/api/nodes/${editing}`:'/api/nodes',editing?'PUT':'POST',n);
 $('node-dialog').close();toast(editing?'入站配置已保存':`入站已创建，端口 ${result.port}`);await refresh();
 }catch(error){$('node-error').textContent=error.message;}finally{button.disabled=false;}});
$('settings-form').addEventListener('submit',e=>{e.preventDefault();attempt(async()=>{const f=e.target.elements;await api('/api/settings','POST',{public_address:f.public_address.value.trim(),ipv4_only:f.ipv4_only.checked,block_private:f.block_private.checked,loglevel:f.loglevel.value});toast('设置已保存');await refresh();});});
async function openShare(n,c){const r=await api(`/api/share/${n}/${c}`);$('share-text').value=r.link;$('share-qr').src=`/api/qr/${n}/${c}`;$('share-dialog').showModal();}
$('copy-link').onclick=()=>attempt(async()=>{if(navigator.clipboard&&window.isSecureContext){await navigator.clipboard.writeText($('share-text').value);toast('链接已复制');}else{const field=$('share-text');field.focus();field.select();field.setSelectionRange(0,field.value.length);const copied=typeof document.execCommand==='function'&&document.execCommand('copy');toast(copied?'链接已复制':'链接已选中，请按 Ctrl+C / ⌘C 或长按复制');}});
$('backup').onclick=()=>attempt(async()=>{const r=await fetch('/api/backup',{credentials:'same-origin'});if(!r.ok)throw Error('备份下载失败，请重新登录');const blob=await r.blob(),url=URL.createObjectURL(blob),a=el('a',{href:url,download:`personal-panel-${new Date().toISOString().slice(0,10)}.json`});document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);});
$('restore').onclick=()=>$('restore-file').click();
$('restore-file').onchange=()=>attempt(async()=>{const file=$('restore-file').files[0];$('restore-file').value='';if(!file)return;if(file.size>32*1024*1024)throw Error('备份不能超过 32 MiB');if(!confirm('恢复将替换本面板的入站、用户、设置和累计流量。继续？'))return;await api('/api/restore','POST',JSON.parse(await file.text()));toast('备份已恢复');await refresh();});
$('rollback').onclick=()=>attempt(async()=>{if(confirm('回退到上一次保存配置前的状态？')){await api('/api/rollback','POST');toast('已回退');await refresh();}});
$('restart-core').onclick=()=>attempt(async()=>{if(confirm('重启代理核心 会短暂中断节点连接。继续？')){await api('/api/restart-core','POST');toast('已请求重启');setTimeout(()=>attempt(refresh),2000);}});
(async () => {
  const submit = $('login-form').querySelector('[type=submit]');
  submit.disabled = true;
  try { await showWorkspace(await api('/api/session')); }
  catch { showLogin(); }
  finally { submit.disabled = false; }
})();
setInterval(()=>{if(!document.hidden&&!$('workspace').hidden&&!document.querySelector('dialog[open]'))attempt(refresh);},15000);
