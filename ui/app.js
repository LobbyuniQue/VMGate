'use strict';

const icons = {
  diagnose: '<circle cx="10" cy="10" r="7.5"/><path d="m16 16 5 5M5 10h2.8l1.6-3.8 2.1 7.5L13 10h2"/>',
  radio: '<circle cx="12" cy="12" r="2"/><path d="M7.7 7.7a6 6 0 0 0 0 8.6m8.6 0a6 6 0 0 0 0-8.6M5 5a10 10 0 0 0 0 14m14 0a10 10 0 0 0 0-14"/>',
  pause: '<path d="M8 5v14m8-14v14" stroke-width="3"/>',
  play: '<path d="M7 4v16l13-8z"/>',
  plus: '<path d="M5 12h14m-7-7v14"/>',
  expand: '<path d="m7 10 5 5 5-5"/>',
  grid: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  route: '<circle cx="5" cy="6" r="2.2"/><circle cx="19" cy="18" r="2.2"/><path d="M7.5 6H16a3 3 0 0 1 0 6H8a3 3 0 0 0 0 6h8.5"/>',
  package: '<path d="m3.5 7.2 8.5-4.7 8.5 4.7v9.5l-8.5 4.8-8.5-4.8z"/><path d="m3.8 7.5 8.2 4.6 8.2-4.6M12 12.1v9M7.8 4.9l8.5 4.7"/>',
  history: '<path d="M3 11a9 9 0 1 1 2.7 7.5M3 4v7h7m2-4v5l3 2"/>',
  server: '<rect x="3" y="3.5" width="18" height="7" rx="1.9"/><rect x="3" y="13.5" width="18" height="7" rx="1.9"/><path d="M6.5 7h1m-1 10h1"/>',
  power: '<path d="M12 2.5v9.8M6.4 5.6a8.4 8.4 0 1 0 11.2 0"/>',
  monitor: '<rect x="2.5" y="3.5" width="19" height="13.5" rx="2"/><path d="M8 21h8m-4-4v4"/>',
  gateway: '<rect x="4" y="4" width="16" height="16" rx="3"/><rect x="8" y="8" width="8" height="8" rx="1.5"/><path d="M8 1.5V4m8-2.5V4M8 20v2.5m8-2.5v2.5M1.5 8H4m-2.5 8H4M20 8h2.5M20 16h2.5"/>',
  globe: '<circle cx="12" cy="12" r="9.5"/><ellipse cx="12" cy="12" rx="4" ry="9.5"/><path d="M3 9h18M3 15h18"/>',
  lock: '<rect x="4.8" y="10" width="14.4" height="11" rx="2"/><path d="M8 10V7a4 4 0 1 1 8 0v3m-4 5v2"/>',
  'arrow-right': '<path d="M4 12h15m-5.5-5.5L19 12l-5.5 5.5"/>',
  shield: '<path d="m12 2.5 8 3.2v5.5c0 5-3.2 8.4-8 10.5-4.8-2.1-8-5.5-8-10.5V5.7z"/><path d="m8.5 11.9 2.2 2.2 4.8-4.8"/>',
  checklist: '<path d="m2.5 6.5 1.8 1.9L7.5 5m3 2h10m-18 9.5 1.8 1.9 3.2-3.4m3 2h10"/>',
  save: '<path d="M4 3h13l3 3v14H4zM7 3v6h9V3M8 20v-6h8v6"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5m0-8.5v.5"/>',

  search: '<circle cx="10" cy="10" r="6.5"/><path d="m15 15 5.5 5.5"/>',
  download: '<path d="M12 3v12m-4-4 4 4 4-4M4 16v4h16v-4"/>',
  upload: '<path d="M12 16V4m-4 4 4-4 4 4M4 16v4h16v-4"/>',
  check: '<path d="m4 12 5 5L20 6"/>',
  pulse: '<path d="M2 12h5l3-8 4 16 3-8h5"/>',
  exit: '<path d="M10 4H4v16h6m-1-8h12m-5-5 5 5-5 5"/>',
  x: '<path d="m5 5 14 14M19 5 5 19"/>'
};

const $ = id => document.getElementById(id);
function decorate(root = document) {
  for (const item of root.querySelectorAll('[data-icon]')) {
    if (item.firstChild || !icons[item.dataset.icon]) continue;
    item.setAttribute('aria-hidden', 'true');
    item.innerHTML = '<svg viewBox="0 0 24 24" class="ico" focusable="false">' + icons[item.dataset.icon] + '</svg>';
  }
}
function elem(tag, className, value) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (value !== undefined) node.textContent = value;
  return node;
}
function glyph(name) {
  const node = elem('span');
  node.dataset.icon = name;
  return node;
}
const pages = {overview:'网关总览', monitor:'实时通信', diagnose:'故障诊断', profiles:'虚拟机档案', route:'出网链路', deploy:'部署与检查', health:'安全体检', activity:'运行记录'};
const checks = [
  {key: 'host', name: '宿主机隔离', icon: 'server', waiting: '待检查', done: '已通过'},
  {key: 'guest', name: '来宾部署回执', icon: 'monitor', waiting: '待导入', done: '已匹配'},
  {key: 'upstream', name: '上游连通性', icon: 'globe', waiting: '待测试', done: '已通过'}
];
let state = null;
let connected = false;
let token = '';
let pending = '';
let epoch = 0;
let fetching = false;
let refreshQueued = false;
let dirty = false;
// Keep the version used to populate the form. Background polling replaces state.
let formBase = null;
let draftRejected = false;
let healthReceivedAt = 0;
let formFingerprint = '';
let interfaceFingerprint = '';
let ruleFingerprint = '';
let noticeTimer = 0;
let dialogHandler = null;
let closed = false;
let connectionNotice = false;
let sessionExpired = false;
let failureCount = 0;
let lastSync = '';
let unresolvedAction = '';
let lockOutstanding = '';
const operations = {
  save:'正在保存并锁定网关', 'save-rules':'正在单独保存白名单并锁定网关', region:'正在切换地区策略',
  harden:'正在配置宿主机隔离', 'undo-host':'正在撤销宿主机隔离',
  start:'正在检查并开启网关', stop:'正在锁定网关', quit:'正在锁定并退出',
  audit:'正在检查宿主机', probe:'正在验证上游出口', kit:'正在生成部署包',
  refresh:'正在读取网卡', guest:'正在核对来宾回执', identify:'正在识别运行中的来宾', bind:'正在复核绑定对象',
  'clear-rule-history':'正在清空白名单历史',
  'select-profile':'正在切换档案', 'create-profile':'正在创建档案', 'recheck-data':'正在核验本机数据和原档案', checkup:'正在复核隔离、来宾和链路',
  'observer-kit':'正在生成应用识别包', 'revoke-observer':'正在撤销应用识别',
  'check-kit':'正在生成只读检查包', 'guest-test':'正在核实来宾报告'
};
const changesGateway = new Set(['save','save-rules','region','harden','undo-host','start','stop','quit']);
const deferPolling = new Set(['save','save-rules','stop','quit']);
const reopenHint = '请在宿主机重新打开 VMGate.exe，Linux 使用 start-linux.py。';
const stageNames = {firstHop:'第一跳', secondHop:'第二跳', exit:'出口核验', dns:'DNS 解析', targetTls:'目标 TLS', total:'总耗时'};
const actionNames = {allow:'放行', deny:'阻断', error:'故障', lock:'锁网', idle:'空闲回收', system:'系统'};

function showPage(moveFocus = false) {
  const requested = location.hash.slice(1);
  const selected = requested === 'domain-rules' ? 'route' : Object.hasOwn(pages, requested) ? requested : 'overview';
  const rulesOnly = requested === 'domain-rules';
  for (const key of Object.keys(pages)) $(key).hidden = key !== selected;
  for (const link of document.querySelectorAll('nav a[data-page]')) {
    if (link.dataset.page === (rulesOnly ? requested : selected)) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  $('route').classList.toggle('rules-only',rulesOnly);
  $('route-title').textContent = rulesOnly ? '域名白名单' : '出网链路';
  $('route-copy').textContent = rulesOnly ? '添加到草稿，核对后单独保存。保存会锁网，其他链路草稿会保留。'
    : '指定允许接入的来宾、宿主机入口和上游代理。';
  $('route-shortcut').href = rulesOnly ? '#route' : '#domain-rules';
  $('route-shortcut').firstElementChild.textContent = rulesOnly ? '查看完整出网链路' : '域名白名单';
  $('crumb').textContent = rulesOnly ? '域名白名单' : pages[selected];
  document.title = $('crumb').textContent + ' · VMGate';
  if (moveFocus) $('main').focus({preventScroll: true});
  if (moveFocus || rulesOnly) window.scrollTo(0, 0);
  $('config-form').noValidate = rulesOnly;
  if (state) controls();
  trafficPanel.sync();
  if (rulesOnly && focusReview) {
    focusReview = false;
    requestAnimationFrame(() => {
      if (location.hash !== '#domain-rules') return;
      const input = reviewedId
        ? [...$('rules-table').querySelectorAll('tr:not([hidden]) input')].find(n => n.value === reviewedId)
        : $('custom-domain');
      input?.focus();
    });
  }
}
function notice(message, kind = '', lasting = false, related = '') {
  connectionNotice = false;
  clearTimeout(noticeTimer);
  const node = $('notice');
  node.textContent = message;
  node.className = kind;
  node.hidden = !message;
  if (message && (kind === 'failure' || related)) {
    const target = setupPanel.forAction(related, message);
    if (!sessionExpired && !closed) node.append(setupPanel.link(target, message, related));
  }
  if (message && !lasting) noticeTimer = setTimeout(() => { node.hidden = true; }, 11000);
}
function savedConfig() {
  return state?.config || {};
}
function hasRevision() {
  return typeof state?.revision === 'string' && state.revision.length > 0;
}
function hasConflict() {
  return dirty && (draftRejected || formBase?.revision !== state?.revision);
}
function formConfig() {
  return dirty && formBase ? formBase.config : savedConfig();
}
function resetDraft() {
  dirty = false;
  draftRejected = false;
  formFingerprint = '';
  customRevision = '';
  $('custom-domain').value = '';
  $('rule-duration').value = '0';
  ruleHint();
}
// Compare field names only. Never insert values from credentials into a notice or log.
function changedFields(base, next) {
  const fields = [];
  for (const [key, label] of Object.entries({
    interfaceAlias:'隔离网卡', listenIp:'监听地址', listenPort:'监听端口',
    prefixLength:'子网前缀', guestIp:'来宾地址', blockRegions:'地区封锁'
  })) {
    if (base[key] !== next[key]) fields.push(label);
  }
  for (const [key, label] of [['upstream','上游'], ['secondHop','第二跳']]) {
    const old = base[key], current = next[key];
    if (!old || !current) {
      if (Boolean(old) !== Boolean(current)) fields.push(label + '开关');
      continue;
    }
    if (current.scheme==='mihomo') {
      if (old.scheme!=='mihomo' || current.node || current.nodeId) fields.push('独立内核节点（已隐藏）');
      continue;
    }
    for (const [name, title] of [['scheme','协议'], ['host','地址'], ['port','端口']]) {
      if (old[name] !== current[name]) fields.push(label + title);
    }
    if ((old.username || '') !== (current.username || '') || current.password || current.clearPassword ||
        ['usernameSet','passwordSet'].some(flag => Object.hasOwn(current, flag) && old[flag] !== current[flag])) {
      fields.push(label + '凭据（已隐藏）');
    }
  }
  const before = new Set(base.allowedRuleIds), after = new Set(next.allowedRuleIds);
  if (before.size !== after.size || [...before].some(id => !after.has(id))) fields.push('域名放行表');
  if (JSON.stringify(base.customRules || []) !== JSON.stringify(next.customRules || [])) fields.push('自定义白名单');
  return fields.join('、');
}
function renderConflict() {
  const conflict = hasConflict();
  $('config-conflict').hidden = !conflict;
  if (!conflict) return;
  const newer = hasRevision() && formBase.revision !== state.revision;
  const remote = changedFields(formBase.config, savedConfig());
  const local = changedFields(formBase.config, readForm());
  $('conflict-remote').textContent = !newer ? '等待获取新版配置。'
    : remote ? '其他页面已修改' + remote + '。' : '配置版本有变，未发现可见字段差异。凭据内容已隐藏。';
  $('conflict-local').textContent = local ? '本页草稿修改了' + local + '。' : '本页草稿与原配置相同。';
  $('reload-config').disabled = !connected || Boolean(pending) || !newer;
}
let checkingDomain = false;
let ruleScope = 'all', reviewedId = '', focusReview = false;
function resetRuleFilter() {
  reviewedId = '';
  ruleScope = 'all';
  $('rule-query').value = '';
}
let customRevision = '';
function readCustom() {
  return [...$('custom-rows').querySelectorAll('input')].map(row => {
    const item = {domain:row.value, enabled:row.checked};
    if (row.dataset.until) item.expiresAt = Number(row.dataset.until);
    // Expiry is enforced in the relay, not an implicit change to the saved draft.
    if (row.dataset.expiredChoice) item.enabled = row.dataset.expiredChoice === 'true';
    return item;
  });
}
function ruleHint(text = '只填写域名，不含协议、端口、路径和通配符。', error = false) {
  $('custom-hint').textContent = text;
  $('custom-hint').classList.toggle('invalid', error);
  $('custom-domain').setAttribute('aria-invalid', String(error));
}
function drawCustom(items) {
  const fragment = document.createDocumentFragment();
  for (const item of items) {
    const tr = elem('tr'), th = elem('th'), label = elem('label','rule-label');
    th.scope = 'row';
    const field = elem('input');
    field.type = 'checkbox';
    field.value = item.domain;
    field.checked = item.enabled;
    if (item.expiresAt) field.dataset.until = String(item.expiresAt);
    const name = elem('span');
    name.append(elem('code','',item.domain),elem('small','rule-life',item.expiresAt ? '临时' : '精确匹配'));
    label.append(field, name); th.append(label);
    const td = elem('td','rule-action');
    const remove = elem('button','remove-rule','移除');
    remove.type = 'button';
    remove.setAttribute('aria-label','移除 ' + item.domain);
    remove.addEventListener('click', () => {
      tr.remove();
      ruleHint('已从草稿移除 ' + item.domain + '。保存前可以撤销。');
      markDirty();
      $('custom-domain').focus();
    });
    td.append(remove);
    tr.append(th,elem('td','rule-port','443'),elem('td','rule-purpose','自定义'),elem('td','rule-ip','地区检查'),
      elem('td','rule-hits'),td);
    fragment.append(tr);
  }
  $('custom-rows').replaceChildren(fragment);
}
function syncCustom() {
  if (dirty || customRevision === state.revision) return;
  if (customRevision) {
    $('custom-domain').value = '';
    $('rule-duration').value = '0';
    ruleHint();
  }
  customRevision = state.revision;
  drawCustom(savedConfig().customRules || []);
}
function filterRules() {
  const q = $('rule-query').value.toLowerCase().trim();
  let seen = 0;
  for (const btn of $('rule-filter').children) btn.setAttribute('aria-pressed', String(btn.dataset.scope === ruleScope));
  for (const [id, scope] of [['custom-rows','custom'],['rule-rows','builtin']]) {
    for (const tr of $(id).rows) {
      const input = tr.querySelector('input');
      const show = (ruleScope === 'all' || ruleScope === scope || (ruleScope === 'temporary' && input.dataset.until)
        || (ruleScope === 'enabled' && input.checked))
        && (reviewedId ? input.value === reviewedId : !q || tr.querySelector('code').textContent.toLowerCase().includes(q)
          || tr.querySelector('.rule-purpose').textContent.toLowerCase().includes(q));
      tr.hidden = !show;
      if (show) seen++;
    }
  }
  $('rule-empty').hidden = seen > 0 || !ruleDataReady();
  $('rule-from-search').hidden = seen > 0 || !q.includes('.') || q.length > 255 || $('add-domain').disabled;
}
async function addCustom() {
  const input = $('custom-domain');
  const raw = input.value.trim();
  if (!connected || pending || checkingDomain || hasConflict() || !ruleDataReady()) return;
  if (!raw) { ruleHint('请先输入一个完整的公网域名。',true); input.focus(); return; }
  const revision = state.revision;
  const minutes = Number($('rule-duration').value);
  checkingDomain = true;
  controls();
  try {
    const reply = await request('check-rule',postOptions(minutes ? {domain:raw, minutes} : {domain:raw}),5000);
    const {domain,expiresAt} = await reply.json();
    if (!connected || pending || revision !== state.revision || hasConflict() || raw !== input.value.trim()
        || minutes !== Number($('rule-duration').value)) return;
    if (!domain || typeof domain !== 'string') throw new Error('未收到有效的域名检查结果。');
    if ((minutes && !rulePanel.validDeadline(expiresAt)) || (!minutes && expiresAt !== undefined))
      throw new Error('网关未确认所选时长，未添加。请同步状态后重试。');
    const existing = readCustom();
    const match = existing.find(row => row.domain === domain);
    if (match) {
      // A normalized duplicate has no pending edit. Never enable a disabled rule.
      input.value = '';
      resetRuleFilter();
      reviewedId = domain;
      $('rule-query').value = domain;
      filterRules();
      ruleHint(rulePanel.expired(match) ? '此临时规则已到期。如需重新放行，请先移除原条目再添加。'
        : domain + ' 已在白名单中，当前' + (match.enabled ? '已勾选' : '未勾选') + '。已定位原条目，未更改选择或时长。');
      input.focus();
      return;
    }
    if (existing.length >= state.customLimit) throw new Error('已达自定义域名数量上限。');
    drawCustom([{domain,enabled:true,...(minutes ? {expiresAt} : {})}, ...existing]);
    input.value = '';
    resetRuleFilter();
    ruleHint('已加入草稿。' + (minutes ? '有效至 ' + eventTime(expiresAt) + '。' : '') + '点击“核对白名单”，确认保存后生效。');
    markDirty();
    input.focus();
  } catch (err) {
    if (err instanceof SessionExpired) disconnected('', true);
    else if (revision === state?.revision) {
      ruleHint(err instanceof TypeError || err.name === 'AbortError' ? '未能校验域名，请稍后重试。' : err.message, true);
      input.focus();
    }
  } finally {
    checkingDomain = false;
    controls();
  }
}
function reviewHost(host) {
  if (!connected || pending || checkingDomain || hasConflict() || !ruleDataReady()) return;
  const staged = $('custom-domain').value.trim();
  if (staged && staged.toLowerCase() !== host.toLowerCase()) {
    location.hash = 'domain-rules';
    ruleHint('添加框内还有未处理的域名，请先加入草稿或清空。',true);
    requestAnimationFrame(() => $('custom-domain').focus());
    return;
  }
  const builtin = state.ruleCatalog.find(r => r.id === host ||
    (r.match === 'rotating12' && /^[0-9a-f]{12}\.w\.hcaptcha\.com$/.test(host)));
  const existing = readCustom().find(item => item.domain === host);
  reviewedId = builtin?.id || existing?.domain || '';
  focusReview = location.hash !== '#domain-rules';
  location.hash = 'domain-rules';
  ruleScope = 'all';
  $('rule-query').value = builtin?.domain || existing?.domain || '';
  $('custom-domain').value = builtin || existing ? '' : host;
  ruleHint(builtin || existing ? '此域名已有规则，请核对勾选状态。' : '已带入被阻断的目标。核对后再加入草稿。');
  filterRules();
  if (!focusReview) {
    const entry = reviewedId && $('rules-table').querySelector('tr:not([hidden]) input:not(:disabled)');
    (entry || $('custom-domain')).focus();
  }
}
function checkedRuleIds() {
  return Array.from($('rule-rows').querySelectorAll('input:checked'), input => input.value);
}
function ruleDataReady() {
  const catalog = state?.ruleCatalog;
  const saved = savedConfig().allowedRuleIds;
  const custom = savedConfig().customRules ?? [];
  return Array.isArray(custom) && custom.every(item => typeof item?.domain === 'string' && typeof item.enabled === 'boolean'
      && (item.expiresAt === undefined || rulePanel.validDeadline(item.expiresAt)))
    && Array.isArray(catalog) && Array.isArray(saved) && catalog.every(rule => rule &&
    typeof rule.id === 'string' && typeof rule.domain === 'string' && typeof rule.purpose === 'string' &&
    ['exact', 'rotating12'].includes(rule.match) && ['anthropic', 'regional'].includes(rule.ipPolicy) && rule.port === 443
  ) && saved.every(id => catalog.some(rule => rule.id === id));
}
function fillRules() {
  if (!ruleDataReady()) return;
  syncCustom();
  const catalog = state.ruleCatalog;
  const signature = JSON.stringify(catalog);
  const saved = new Set(savedConfig().allowedRuleIds);
  const rows = $('rule-rows');
  if (signature === ruleFingerprint) {
    if (!dirty) for (const input of rows.querySelectorAll('input')) input.checked = saved.has(input.value);
    return;
  }
  const draft = new Map(Array.from(rows.querySelectorAll('input'), input => [input.value, input.checked]));
  const fragment = document.createDocumentFragment();
  for (const rule of catalog) {
    const row = elem('tr');
    const host = elem('th');
    host.scope = 'row';
    const label = elem('label', 'rule-label');
    const input = elem('input');
    input.type = 'checkbox';
    input.value = rule.id;
    input.checked = dirty && draft.has(rule.id) ? draft.get(rule.id) : saved.has(rule.id);
    const name = elem('span');
    name.append(elem('code', '', rule.domain), elem('small', '', rule.match === 'rotating12'
      ? '轮换主机 · 前缀为 12 位小写十六进制字符' : '精确匹配'));
    label.append(input, name);
    host.append(label);
    const port = elem('td', 'rule-port', String(rule.port));
    const purpose = elem('td', 'rule-purpose', rule.purpose);
    const ip = elem('td', 'rule-ip', rule.ipPolicy === 'anthropic' ? '地区检查 + Anthropic 官方 IP 段' : '地区检查');
    row.append(host, port, purpose, ip, elem('td','rule-hits'), elem('td','rule-action builtin','内置'));
    fragment.append(row);
  }
  rows.replaceChildren(fragment);
  ruleFingerprint = signature;
}
let externalDual = false;
let pickedNode = null;
function usingKernel() { return $('up-source').value === 'mihomo'; }
function missingKernel() {
  return connected && savedConfig().upstream?.scheme === 'mihomo' && !state.kernel?.available;
}
function syncSource() {
  const managed = usingKernel(), saved = formConfig().upstream || {};
  const present = saved.scheme === 'mihomo';
  $('external-first').hidden = $('external-first').disabled = managed;
  $('managed-first').hidden = !managed;
  $('node-input').required = managed && !present && !pickedNode;
  $('chosen-node').textContent = pickedNode ? '已选 · ' + pickedNode.name : '导入、筛选与双跳测速';
  $('node-input').placeholder = pickedNode ? '已选节点，粘贴可替换' : present ? '留空保留原节点，粘贴可替换' : '粘贴节点链接或 JSON';
  $('hop-requirement').textContent = managed
    ? '独立内核仅连接这个固定出口。保存后强制开启地区封锁，任一跳失效即锁网。'
    : '开启地区封锁时，本机代理需要固定境外第二跳。使用固定境外公网 IP 的 HTTPS 上游可单跳连接。';
  const kernel = state?.kernel;
  const option = $('up-source').querySelector('[value="mihomo"]');
  option.disabled = !kernel?.available && !managed;
  option.textContent = kernel?.available ? '独立内核 · Mihomo' : '独立内核 · 需 Windows 完整包';
  $('kernel-warning').hidden = !missingKernel();
  $('kernel-state').textContent = !connected ? '控制服务未连接，内核状态未知。' : !kernel?.available ? '当前程序包无法启动独立 Mihomo。' :
    'Mihomo ' + kernel.version + (kernel.running ? ' · 运行中' : ' · 按需启动') +
    (present ? ' · ' + saved.nodeType.toUpperCase() + ' · ' + saved.host + ':' + saved.port : ' · 仅监听本机');
}
function readForm() {
  const node = $('node-input').value.trim();
  return {
    interfaceAlias: $('interface').value,
    listenIp: $('listen-ip').value.trim(),
    listenPort: Number($('listen-port').value),
    guestIp: $('guest-ip').value.trim(),
    prefixLength: Number($('prefix').value),
    upstream: usingKernel() ? (pickedNode ? {scheme:'mihomo',nodeId:pickedNode.id} : node ? {scheme:'mihomo', node} : {scheme:'mihomo', keepNode:true}) : {
      scheme: $('up-scheme').value, host: $('up-host').value.trim(), port: $('up-port').value ? Number($('up-port').value) : null,
      username: $('up-user').value, password: $('up-pass').value, clearPassword: $('clear-pass').checked
    },
    secondHop: $('hop-toggle').getAttribute('aria-checked') === 'true' ? {
      scheme:$('hop-scheme').value, host:$('hop-host').value.trim(), port:Number($('hop-port').value),
      username:$('hop-user').value, usernameSet:Boolean(formConfig().secondHop?.usernameSet),
      password:$('hop-pass').value, clearPassword:$('clear-hop-pass').checked
    } : null,
    blockRegions: usingKernel() || Boolean(formConfig().blockRegions),
    allowedRuleIds: checkedRuleIds(), customRules:readCustom()
  };
}
function editableFingerprint(config) {
  const upstream = config.upstream || {};
  const hop = config.secondHop;
  return JSON.stringify([config.interfaceAlias || '', config.listenIp || '', Number(config.listenPort), config.guestIp || '', config.prefixLength ?? 24, Array.isArray(config.allowedRuleIds) ? [...config.allowedRuleIds].sort() : [],
    (config.customRules || []).map(item => [item.domain, item.enabled, item.expiresAt]),
    upstream.scheme === 'mihomo' ? ['mihomo', upstream.node || '', upstream.nodeId || ''] :
      [upstream.scheme || 'http', upstream.host || '', Number(upstream.port), upstream.username || '', upstream.password || '', Boolean(upstream.clearPassword)],
    hop ? [hop.scheme, hop.host, Number(hop.port), hop.username || '', Boolean(hop.usernameSet),
      hop.password || '', Boolean(hop.clearPassword)] : null]);
}
function showHopFields(on) {
  $('hop-toggle').setAttribute('aria-checked', String(on));
  $('hop-fields').hidden = !on;
  $('hop-host').required = on;
  $('hop-port').required = on;
  const login = $('hop-scheme').value === 'http-basic';
  $('hop-auth-label').textContent = login ? '用户名和密码必填' : '可选';
  if (on && login) $('hop-auth').open = true;
  $('hop-hint').textContent = login ? '使用 HTTP CONNECT 和 Basic 认证。第一跳可见代理凭据，请只使用可信第一跳。'
    : $('hop-scheme').value === 'https' ? 'HTTPS 证书必须包含所填的公网 IP。'
    : 'HTTP 和 SOCKS5 的代理认证在第一跳内以明文传输，请使用可信的第一跳。';
}
function fillForm() {
  if (!dirty) formBase = {revision: state.revision, config: savedConfig()};
  const cfg = formConfig();
  if (!hasConflict()) fillRules();
  const up = cfg.upstream || {};
  const list = Array.isArray(state?.interfaces) ? state.interfaces : [];
  const aliases = new Map(list.filter(item => item?.alias).map(item => [item.alias, item]));
  if (cfg.interfaceAlias && !aliases.has(cfg.interfaceAlias)) aliases.set(cfg.interfaceAlias, {alias: cfg.interfaceAlias, ip: cfg.listenIp});
  if ($('interface').value && dirty && !aliases.has($('interface').value)) aliases.set($('interface').value, {alias: $('interface').value});
  const opts = Array.from(aliases, ([alias, obj]) => [alias, obj.ip || '', obj.hostOnly, obj.up]);
  const signature = JSON.stringify(opts);
  if (signature !== interfaceFingerprint) {
    const keep = dirty ? $('interface').value : cfg.interfaceAlias;
    const select = $('interface');
    select.replaceChildren(new Option('选择宿主机网卡', ''));
    for (const [alias, ip, hostOnly, up] of opts) {
      const suffix = hostOnly === false ? ' · 非隔离网卡' : up === false ? ' · 未连接' : '';
      const opt = new Option((ip ? alias + ' · ' + ip : alias) + suffix, alias);
      opt.disabled = hostOnly === false || up === false;
      select.add(opt);
    }
    select.value = keep || '';
    interfaceFingerprint = signature;
  }
  const fingerprint = editableFingerprint(cfg);
  if (!dirty && fingerprint !== formFingerprint) {
    $('interface').value = cfg.interfaceAlias || '';
    $('listen-ip').value = cfg.listenIp || '';
    $('listen-port').value = cfg.listenPort || '';
    $('guest-ip').value = cfg.guestIp || '';
    $('prefix').value = cfg.prefixLength ?? 24;
    const managed = up.scheme === 'mihomo';
    pickedNode = null;
    $('up-source').value = managed ? 'mihomo' : 'external';
    $('node-input').value = '';
    $('up-scheme').value = managed ? 'http' : (up.scheme || 'http');
    $('up-host').value = managed ? '127.0.0.1' : (up.host || '');
    $('up-port').value = managed ? '' : (up.port || '');
    $('up-user').value = up.username || '';
    $('up-pass').value = '';
    $('clear-pass').checked = false;
    const hop = cfg.secondHop || {};
    $('hop-scheme').value = hop.scheme || 'https';
    $('hop-host').value = hop.host || '';
    $('hop-port').value = hop.port || '443';
    $('hop-user').value = '';
    $('hop-pass').value = '';
    $('clear-hop-pass').checked = false;
    externalDual = Boolean(cfg.secondHop);
    showHopFields(externalDual);
    formFingerprint = fingerprint;
  }
  syncSource();
  $('up-pass').placeholder = up.passwordSet ? '留空以保留已存密码' : '未填写';
  $('clear-pass-row').hidden = !up.passwordSet;
  $('hop-user').placeholder = cfg.secondHop?.usernameSet ? '已保存，可填写新用户名' : '未填写';
  $('hop-pass').placeholder = cfg.secondHop?.passwordSet ? '留空以保留已存密码' : '未填写';
  $('clear-hop-pass-row').hidden = $('hop-scheme').value === 'http-basic' ||
    (!cfg.secondHop?.passwordSet && !cfg.secondHop?.usernameSet);
}
function ruleFields(cfg) {
  return {allowedRuleIds:cfg.allowedRuleIds || [], customRules:cfg.customRules || []};
}
function ruleKey(cfg) {
  return JSON.stringify([[...(cfg.allowedRuleIds || [])].sort(), cfg.customRules || []]);
}
function compareDraft() {
  const base = formConfig(), draft = readForm();
  const sameRules = {...draft,...ruleFields(base)};
  return {
    rules:ruleKey(base) !== ruleKey(draft),
    route:editableFingerprint(base) !== editableFingerprint(sameRules),
    routeFields:changedFields(base, sameRules),
    rebind:['interfaceAlias','listenIp','listenPort','prefixLength','guestIp'].some(k=>base[k] !== draft[k])
  };
}
function markDirty() {
  dirty = hasConflict() || editableFingerprint(readForm()) !== editableFingerprint(formConfig());
  controls();
}
function valid(value) {
  return value === true || value?.ok === true;
}
function failed(value) {
  if (!value || typeof value !== 'object') return false;
  if (value.pending === true || value.message === '尚未检查') return false;
  return value.ok === false && Boolean(value.message || value.checks?.length || value.error);
}
function statusOf(key) {
  const result = connected ? state?.verification?.[key] : undefined;
  if (key === 'upstream' && result?.ok && (!savedConfig().upstream?.port || missingKernel())) return undefined;
  return result;
}
function isOnline() { return connected && state?.status?.online === true; }
function gatewayPending() {
  return connected && (changesGateway.has(pending) || (!isOnline() && (state.status.running || Boolean(lockOutstanding))));
}
function serverBusy() { return connected && state?.status?.busy === true; }
function canStop() {
  return isOnline() || (connected && state?.status?.running === true) || Boolean(lockOutstanding) || ['start','stop','region','quit'].includes(pending)
    || (!pending && serverBusy());
}
function renderOperation() {
  const active = isOnline();
  const transition = changesGateway.has(pending);
  const description = operations[pending] || (serverBusy()
    ? state.status.reviewingLink ? '正在自动复核宿主隔离和出口' : '本地服务正在执行其他检查或操作' : '');
  const progress = $('operation-status');
  progress.hidden = !connected || !description;
  if (!progress.hidden) progress.textContent = description + (deferPolling.has(pending) ? '，请等待服务确认。' : '，页面会继续更新状态。');
  $('lock-alert').hidden = !connected || !lockOutstanding;
  $('retry-lock').disabled = !connected || pending === 'stop' || pending === 'quit';
  if (!$('lock-alert').hidden) {
    $('lock-explanation').textContent = active ? '锁定结果未确认。网关仍在线，请立即重试锁定。'
      : '上次锁定结果未确认。请等待服务核对入口状态，或重试锁定。';
  }
  const closing = connected && !active && (state?.status?.running || lockOutstanding);
  $('state-badge').dataset.state = !connected && !closed ? 'unknown' : transition ? 'pending'
    : active ? 'online' : closing || protectionIssue() || state?.lastLock?.level === 'error' ? 'error' : 'locked';
  $('state-badge').querySelector('b').textContent = closed ? '网关已锁定' : !connected ? '状态未知'
    : transition ? '正在确认' : active ? '网关在线' : closing ? '入口待确认' : '网关已锁定';
  $('route-summary').textContent = closed ? '网关已锁定。重新运行 VMGate 可打开控制台。'
    : !connected ? '等待本地控制服务确认当前链路和网关状态。'
    : transition ? description + '，请等待操作结果。'
    : state?.profileError ? '原档案未加载。网关保持锁定，已暂停配置写入。'
    : closing ? '尚未确认入口关闭。请核对状态或重试锁网。'
    : active ? '代理入口已打开，仅允许指定来宾使用此链路。' : '代理入口已关闭。完成检查并启用后，来宾才可出网。';
  $('deploy-progress').textContent = !connected ? '当前检查结果待确认'
    : transition ? description : active ? '网关在线' : protectionIssue() ? '数据待复核' : state?.diagnosticHold ? '来宾保护待复核'
    : state?.identity?.required && !state.identity.name ? '等待绑定来宾'
    : '已完成 ' + checks.filter(item => valid(statusOf(item.key))).length + ' 项检查，共 3 项';
}
function regionProblem() {
  if (!connected || !savedConfig().blockRegions) return '';
  const missing = [];
  if (state?.country?.ready !== true) missing.push('IP 地区库');
  if (state?.ruleSources?.domains?.ready !== true) missing.push('地区域名库');
  return missing.length ? missing.join('、') + '未就绪，已禁止启动。请恢复同版本数据文件后重新校验。' : '';
}
function protectionIssue() {
  return connected ? state?.profileError || regionProblem() : '';
}
function readiness() {
  return !state?.diagnosticHold && !state?.receiptReview && !state?.profiles?.error && (!state?.identity?.required || Boolean(state.identity.name))
    && connected && Boolean(savedConfig().upstream?.port) && !missingKernel() && !protectionIssue() && checks.every(item => valid(statusOf(item.key)));
}
let guestMode = '', guestModeKey = '';
function guestGuide() {
  const receipt = statusOf('guest');
  const build = connected && Number.isSafeInteger(state?.guestBuild) ? state.guestBuild : 0;
  const reported = receipt?.ok && Number.isSafeInteger(receipt.guestBuild) ? receipt.guestBuild : null;
  const profile = [state?.profiles?.current, state?.identity?.name, state?.config?.guestIp, build,
    receipt?.ok, receipt?.platform, reported].join('|');
  if (profile !== guestModeKey) {
    guestModeKey = profile;
    guestMode = receipt?.ok ? 'update' : 'first';
    if (connected) $('guest-platform').value = receipt?.platform === 'Linux' ? 'Linux' : 'Windows';
  }
  $('guest-build').textContent = build ? '当前部署包 G' + build : '部署包版本待核对';
  $('guest-version-note').textContent = !connected ? '服务未连接' : !receipt?.ok ? '还没有匹配的回执'
    : !reported ? '旧回执未记录版本，请在来宾核对' : '最近回执 G' + reported +
      (reported === build ? ' · 同版可重新配对' : reported > build ? ' · 请使用更新的部署包' : ' · 可以升级');
  for (const tab of document.querySelectorAll('[data-guest-mode]')) {
    const chosen = tab.dataset.guestMode === guestMode;
    tab.setAttribute('aria-pressed', String(chosen));
    $(tab.getAttribute('aria-controls')).hidden = !chosen;
  }
  for (const line of document.querySelectorAll('[data-guest-os]')) {
    line.hidden = line.dataset.guestOs !== $('guest-platform').value;
  }
  const removing = guestMode === 'remove';
  $('guest-receipt-info').hidden = removing;
  $('guest-kit-actions').hidden = $('kit-gate').hidden = removing;
  const knownMismatch = reported !== null && reported !== build;
  const locked = connected && state?.status?.online === false && state?.status?.running === false && !lockOutstanding;
  $('removal-kit').disabled = !build || !hasRevision() || !locked || Boolean(pending) || serverBusy() || dirty || knownMismatch;
  $('removal-note').textContent = !connected ? '请重新连接控制台。' : knownMismatch ? '回执与此包版本不一致，请用原部署包随附的卸载包。'
    : !locked ? '锁定网关后才能下载。' : dirty ? '请先保存或撤销未提交的更改。'
    : '仅用于当前档案和版本。改绑后请用原部署包内的卸载包。下载不会执行卸载。';
  if (reported > build && build) {
    $('kit').disabled = true;
    $('kit-gate').textContent = '来宾版本较新。请使用更新的主机程序，或按卸载与降级步骤处理。';
  }
}
$('guest-platform').addEventListener('change', guestGuide);
for (const tab of document.querySelectorAll('[data-guest-mode]')) {
  tab.addEventListener('click', () => {guestMode = tab.dataset.guestMode; guestGuide();});
}

function controls() {
  const busy = Boolean(pending) || serverBusy();
  const active = isOnline();
  const ok = connected && Boolean(state);
  const readOnly = ok && Boolean(state.profileError);
  const writable = ok && hasRevision() && !readOnly;
  const issue = protectionIssue();
  $('data-guard').hidden = !issue;
  $('data-guard-note').textContent = issue;
  $('recheck-data').textContent = readOnly ? '重新加载原档案' : '重新校验数据';
  $('recheck-data').hidden = Boolean(state?.profiles?.error);
  $('recheck-data').disabled = !issue || busy || dirty || active || Boolean(state?.status?.running) || !hasRevision();
  const conflict = hasConflict();
  renderConflict();
  renderOperation();
  const canStart = writable && readiness() && !dirty && !busy;
  const badge = $('control-state');
  badge.className = 'controller ' + (connected ? 'connected' : 'error');
  const connection = closed ? '控制台已退出' : connected ? '已连接本地服务' : sessionExpired ? '会话已过期'
    : failureCount >= 3 ? '本地服务失联' : failureCount ? '暂时失联' : '正在连接';
  badge.replaceChildren(elem('i', 'dot'), document.createTextNode(connection));
  const stop = canStop();
  for (const [id, label] of [['power', $('power-label')], ['deploy-power', $('deploy-power').lastElementChild]]) {
    $(id).disabled = !ok || (stop ? (!token || pending === 'stop' || pending === 'quit') : !canStart);
    $(id).className = 'button ' + (stop ? 'danger' : 'primary');
    label.textContent = closed ? '已退出' : !ok ? '网关状态待确认' : pending === 'stop' || pending === 'quit' ? '正在锁定…' : pending === 'start' ? '取消启动' : stop ? '立即锁网' : '验证并开启';
    $(id).title = !ok ? '请连接本地控制台' : stop ? '关闭网关及现有代理连接' : dirty ? '先保存或撤销链路编辑' : canStart ? '开启来宾出网' : '请先完成部署与检查';
  }
  const rulesReady = ruleDataReady();
  const custom = readCustom();
  const total = $('rule-rows').childElementCount + custom.length;
  const showRules = total > 0 && rulesReady;
  $('rules-table').hidden = !showRules;
  const count = showRules ? '已选 ' + (checkedRuleIds().length + custom.filter(row => row.enabled && !rulePanel.expired(row)).length) + ' / ' + total : '';
  if ($('rule-count').textContent !== count) $('rule-count').textContent = count;
  const ruleStatus = !connected ? (total ? '连接已断开，表中保留上次读取的规则和当前选择。' : '连接宿主机服务后可读取规则。')
    : !rulesReady ? '规则数据不完整，请确认控制台与宿主机服务版本一致。'
    : total ? '' : '当前版本未提供域名放行规则。';
  if ($('rules-status').textContent !== ruleStatus) $('rules-status').textContent = ruleStatus;
  $('rules-status').hidden = !ruleStatus;
  const onlyRules = location.hash === '#domain-rules';
  const diffs = dirty ? compareDraft() : {};
  const changed = onlyRules ? diffs.rules : dirty;
  const saveLabel = onlyRules || (diffs.rules && !diffs.route) ? '核对白名单' : '核对并保存';
  if ($('save-bottom').textContent !== saveLabel) {
    $('save-bottom').textContent = saveLabel;
    $('save').lastChild.textContent = saveLabel;
  }
  $('save-bottom').disabled = $('save').disabled = !writable || conflict || !rulesReady || !changed || busy;
  $('undo').disabled = !ok || (!changed && !conflict) || Boolean(pending) || (conflict && $('reload-config').disabled);
  $('undo').textContent = conflict ? '放弃草稿并载入新版' : onlyRules ? '撤销白名单编辑' : '撤销未保存编辑';
  $('hop-toggle').disabled = !writable || Boolean(pending) || usingKernel();
  $('refresh-ifaces').disabled = !ok || busy;
  $('quit').disabled = !ok || pending === 'quit';
  const strictKernel = savedConfig().upstream?.scheme === 'mihomo';
  $('region-toggle').disabled = !writable || busy || dirty || strictKernel;
  $('region-toggle').title = strictKernel ? '独立内核要求开启地区封锁' : dirty ? '请先保存或撤销链路编辑'
    : (savedConfig().blockRegions ? '关闭地区封锁' : '开启地区封锁') + (active ? '。将关闭现有连接，通过复核后自动恢复出网。' : '。网关将保持锁定。');
  for (const id of ['audit','harden','undo-host','kit','attest','probe']) {
    $(id).disabled = !ok || readOnly || busy || dirty || (['harden','undo-host'].includes(id) && !writable);
    $(id).title = dirty ? '请先保存或撤销链路编辑' : '';
  }
  if (missingKernel()) {
    $('probe').disabled = true;
    $('probe').title = '缺少独立内核。请换用 Windows x64 完整包，或手动选择外部代理。';
  } else if (ok && !savedConfig().upstream?.port) {
    $('probe').disabled = true;
    $('probe').title = '请先在出网链路填写并保存上游代理端口';
  }
  const hostReady = valid(statusOf('host'));
  $('kit').disabled = !ok || readOnly || busy || dirty || !hostReady;
  $('kit-gate').textContent = !ok ? '宿主隔离检查结果待确认。' : dirty ? '请先保存或撤销链路编辑，再检查宿主隔离。'
    : hostReady ? '导出时会再次检查宿主机隔离，确认专属网关端口受保护。'
      : '请先应用宿主机隔离规则并通过上一步检查，再下载来宾部署包。';
  guestGuide();
  if (readOnly) $('removal-kit').disabled = true;
  $('form-message').textContent = !ok ? '连接本地控制台后可核对和编辑当前配置。'
    : readOnly ? '档案未加载，表单仅显示默认值。请到网关总览恢复原档案。'
    : !writable ? '服务未提供配置版本。请重新打开新版 VMGate 控制台。'
    : conflict ? '配置有冲突，草稿已保留。请先核对页面顶部的变更。'
    : onlyRules && diffs.route ? '出网链路另有草稿。本页只保存白名单，保留链路编辑。'
    : onlyRules && diffs.rules ? '仅更新域名规则。保存后网关将锁定。'
    : diffs.rebind ? '网卡或地址有改动。保存会使原回执失效，请核对后再提交。'
    : dirty ? '有未保存的修改。保存链路后，网关将锁定并要求重新检查。' : '配置已同步。修改并保存后需重新检查链路。';
  $('deploy-progress-note').textContent = !ok ? '请在已连接的控制台核对网关状态。' : issue || (busy ? '请等待当前操作完成。' : dirty ? '先前往出网链路保存或撤销编辑。' : active ? '可以随时锁定网关并关闭已有连接。' : readiness() ? '当前可以开启代理入口。' : '完成各项检查后可以启用网关。');
  $('config-form').setAttribute('aria-busy', String(Boolean(pending)));
  for (const entry of $('config-form').querySelectorAll('input, select')) entry.disabled = Boolean(pending) || !writable;
  $('node-input').disabled ||= !usingKernel() || !state?.kernel?.available;
  $('open-library').disabled = !state?.kernel?.available || !connected || Boolean(pending) || !writable || conflict;
  // A background audit owns the write lock, but check-rule is stateless.
  // Keep the draft independent while preview and save still require an idle service.
  const canEdit = !pending && writable && !conflict && rulesReady;
  $('add-domain').disabled = !canEdit || checkingDomain || !state?.customLimit;
  $('add-domain').lastChild.textContent = checkingDomain ? '正在校验' : '加入草稿';
  $('custom-domain').readOnly = checkingDomain;
  if (checkingDomain) $('save').disabled = $('save-bottom').disabled = true;
  for (const button of $('custom-rows').querySelectorAll('button')) button.disabled = !canEdit;
  rulePanel.sync(canEdit,custom,diffs);
  filterRules();
  renderLabControls(writable, busy, active);
  changePanel.sync();
  diagnosticsPanel.sync(writable, busy);
  setupPanel.sync();
  trafficPanel.controls(writable, busy);
  trafficPanel.sync();
}
let profileKey = '';
function renderLabControls(writable, busy, active) {
  const ok = writable && !busy && !dirty && !state?.profiles?.error;
  const locked = ok && !active && !state?.status?.running;
  const hasProfile = Boolean(state?.profiles?.current);
  $('profile-select').disabled = !locked || !hasProfile;
  $('profile-switch').disabled = !locked || !hasProfile || !$('profile-select').value ||
    $('profile-select').value === state?.profiles?.current;
  $('profile-create').disabled = !locked || !hasProfile;
  $('identify').disabled = !locked || !hasProfile;
  $('bind').disabled = !locked || !state?.identity?.preview;
  for (const id of ['profile-lock','exam-stop']) {
    $(id).hidden = !connected || !canStop();
    $(id).disabled = !token || pending === 'stop' || pending === 'quit';
  }
  $('run-checkup').disabled = !ok || missingKernel() || !state?.metrics || Boolean(state?.identity?.required && !state.identity.name);
  const reportAllowed = ok && state?.checkup?.pending && state.checkup.online === active;
  $('get-check-kit').disabled = $('load-guest-test').disabled = !reportAllowed;
  $('guest-exam-note').textContent = !connected ? '连接本地控制台后再核对本轮报告。'
    : !state?.checkup?.pending ? '检查包只读取策略和测试结果，不会重配网络。'
    : pending === 'guest-test' ? '正在核对本轮来宾报告。'
    : busy ? '本地服务正在检查或处理其他操作。完成后可继续导入本轮报告。'
    : dirty ? '请先处理未保存的草稿，再核对本轮体检状态。'
    : '将检查包解压到对应的 Windows 来宾，运行 Windows-Check.cmd，再导入生成的 VMGate-Check 文件。';
  if (connected && state?.diagnosticHold) {
    $('attest').disabled = true;
    $('deploy-progress-note').textContent = '在锁网状态下重新体检并导入通过的来宾报告。';
  } else if (connected && state?.receiptReview) {
    $('deploy-progress-note').textContent = '请在来宾重新自检，并在此处导入新回执。';
  }
}
function examRow(root, label, status, yes='已通过', no='未通过', idle='待检查') {
  const row = elem('div','exam-line');
  row.append(elem('span','',label), elem('b','check-pill' + (status === true ? ' good' : status === false ? ' bad' : ''),
    status === true ? yes : status === false ? no : idle));
  if (status === false) row.append(setupPanel.link(setupPanel.forExam(label, root)));
  root.append(row);
}
function seconds(ms) { return Number.isFinite(ms) ? (ms / 1000).toFixed(2) + ' 秒' : '—'; }
function drawMetrics() {
  const metrics = connected ? state?.metrics : null;
  const samples = metrics?.samples || [];
  const last = samples.at(-1);
  $('metric-rate').textContent = metrics?.count ? metrics.passed + ' / ' + metrics.count : '—';
  $('metric-last').textContent = seconds(last?.ms?.total);
  $('metric-p95').textContent = seconds(metrics?.p95);
  $('metric-active').textContent = connected && Number.isInteger(state?.status?.active) ? String(state.status.active) : '—';
  const plot = $('timing-plot');
  const chart = document.createDocumentFragment();
  for (const point of samples) {
    const y = point.ms.total;
    const bar = elem('span', point.ok ? 'segment' : 'segment err');
    bar.style.height = Math.max(6, Math.min(100, (y || 0) / 180)) + '%';
    bar.title = [eventTime(point.time), point.ok ? '通过' : (stageNames[point.stage] || '探测') + '失败', seconds(y)].join(' · ');
    chart.append(bar);
  }
  if (!last) chart.append(elem('p','', connected ? '完成首次链路检查后显示趋势' : '正在等待控制台恢复'));
  plot.replaceChildren(chart);
  plot.setAttribute('aria-label', last ? '最近 ' + samples.length + ' 次探测，最近一次' +
    (last.ok ? '通过' : '失败') + '，耗时 ' + seconds(last.ms.total) : '暂无探测数据');
  const summary = last ? ['最近一次 ' + eventTime(last.time)] : [];
  if (last?.stage) summary.push((stageNames[last.stage] || '探测') + '失败');
  for (const field of ['firstHop','secondHop','exit','dns','targetTls']) {
    if (Number.isFinite(last?.ms[field])) summary.push(stageNames[field] + ' ' + seconds(last.ms[field]));
  }
  $('metric-summary').textContent = summary.length ? summary.join(' · ') + '。部分阶段同时进行。' : '最多显示 60 次探测，超时上限 18 秒。';
}
function renderLab() {
  const data = connected ? state : null;
  const profiles = data?.profiles, vm = data?.identity;
  const selected = profiles?.items?.find(item => item.id === profiles.current);
  const fingerprint = JSON.stringify(profiles || null);
  if (profileKey !== fingerprint) {
    const options = (profiles?.items || []).map(row => new Option(row.name, row.id));
    $('profile-select').replaceChildren(...options);
    if (profiles) $('profile-select').value = profiles.current;
    profileKey = fingerprint;
  }
  $('overview-mode').textContent = data?.config?.interfaceAlias ? '目标来宾　/　' + data.config.interfaceAlias : '目标来宾';
  $('overview-title').textContent = !data ? '来宾待确认' : vm?.name || selected?.name || (vm?.required ? '待绑定来宾' : '网关总览');
  $('identity-bar').hidden = !profiles;
  $('profile-name').textContent = selected?.name || '当前档案';
  $('bound-name').textContent = vm?.name || (!data ? '状态待确认' : vm?.required ? '等待绑定来宾' : '尚未绑定');
  $('machine-network').textContent = data ? [data.config.interfaceAlias, data.config.guestIp].join(' · ') : '连接本地控制台后核对网络';
  const proof = $('machine-proof');
  proof.replaceChildren();
  examRow(proof, '来宾部署回执', data?.verification?.guest?.ok, '已匹配快照','待导入');
  examRow(proof, '档案绑定', vm?.name ? true : null, '已保存', '', vm?.required ? '待绑定' : '未启用');
  examRow(proof, '运行身份复核', vm?.live ? true : vm?.error ? false : null, '在线匹配', '请核对', '开启时核验');
  examRow(proof, '连接来源网卡', vm?.peer ? true : null, '最近一次匹配', '', '等待接入');
  $('identity-summary').textContent = data?.diagnosticHold ? '来宾保护异常，需重新体检' : data?.receiptReview ? '请重新导入来宾部署回执' :
    (vm?.live ? '运行身份已核验' : vm?.name ? '已绑定，开网时复核' : vm?.required ? '待绑定来宾' : '查看档案');
  $('binding-reminder').hidden = !vm?.required || Boolean(vm?.name);
  $('profile-note').textContent = !connected ? '本地服务未连接。' : profiles?.error || vm?.error ||
    (dirty ? '请先保存或撤销未提交的链路编辑。' : data.status.running ?
      '锁网后可以切换档案、重新识别或绑定其他来宾。' :
      '确认虚拟机只连接当前仅主机网络。识别时只运行目标来宾，绑定前再次核对。');
  $('binding-actions').hidden = Boolean(data?.verification?.host?.adapterIdentity?.platform && !vm?.required);
  $('bind').hidden = $('candidate-hint').hidden = !vm?.preview;
  $('candidate-hint').classList.toggle('attention', Boolean(vm?.preview?.replacement));
  $('candidate-hint').textContent = vm?.preview ? '识别到 ' + vm.preview.name + '，使用 ' + vm.preview.device +
    '。请在两分钟内核对并确认。' + (vm.preview.replacement ? '当前身份与原绑定不同。换绑会令旧回执失效，需重新部署。' : '') : '';
  drawMetrics();
  const host = $('host-exam'), guest = $('guest-exam');
  host.replaceChildren(); guest.replaceChildren();
  const run = data?.checkup, report = data?.guestTest;
  const local = data?.verification;
  const phase = value => value?.ok === true ? true : value && failed(value) ? false : null;
  const countries = local?.upstream?.result?.exitCountry;
  examRow(host,'宿主机隔离', phase(local?.host));
  examRow(host,'来宾部署回执', local?.guest?.ok || null, '已匹配快照');
  examRow(host,'运行身份', vm?.live || run?.vmChecked ? true : vm?.error ? false : null, '已复核', '无法确认', vm?.required ? '待复核' : '未启用');
  examRow(host,'HTTPS 链路', phase(local?.upstream));
  examRow(host,'出口地区', countries && local?.upstream?.ok ? true : null, countries, '', data && !data.config.blockRegions ? '策略未启用' : '待核验');
  examRow(host,'地区封锁', data?.config?.blockRegions, '已开启', '已关闭');
  examRow(host,'断线保护', data?.diagnosticHold ? false : data ? true : null,
    isOnline() ? '周期复核中' : data?.status?.running ? '核验中' : '入口已关闭', '需复查');
  const g = report?.checks;
  examRow(guest,'单网卡与默认路由',g?.adapter);
  examRow(guest,'IPv4、IPv6 和 UDP 隔离',g?.boundary);
  examRow(guest,'DNS 配置',g?.dns);
  examRow(guest,'系统代理',g?.proxy);
  examRow(guest,report?.online === false ? '锁网后的代理请求' : '境外 HTTPS',g?.gateway,report?.online === false ? '连接失败，符合预期' : '已连通');
  for (const [code, label] of [['cn','中国大陆'],['hk','香港'],['mo','澳门']]) {
    examRow(guest,label + '测试',g?.[code], '已阻断', '未确认阻断',
      report && (!report.online || !report.regional) ? '本轮不适用' : '待检查');
  }
  const skew = report?.clockSkew ?? (local?.guest?.clockSkew === true ? true : null);
  examRow(guest,'来宾时钟', skew === null ? null : !skew, '未见明显偏差', '请校时');
  const note = $('exam-note');
  note.classList.toggle('attention', Boolean(data?.diagnosticHold || report?.passed === false));
  note.classList.toggle('caution', !data || Boolean(!data.diagnosticHold && (data.receiptReview || (report?.passed && report?.clockSkew))));
  note.textContent = !data ? '控制台未连接，无法核实当前保护状态。' :
    data.diagnosticHold ? '上次保护检查未通过。请修复后保持锁网，重新运行体检并导入通过的报告。' :
    data.receiptReview && !run?.pending ? '锁网体检已通过。请在来宾重新自检，然后到“部署与检查”导入新回执。' :
    report ? (report.passed ? '本轮已执行的项目通过。' : '本轮检查不完整或存在异常，网关已锁定。') +
      (report.clockSkew ? '来宾时间存在偏差，请校时后复查。' : '') + '报告导入于 ' + eventTime(report.importedAt) + '。' :
    vm?.required && !vm?.name ? '请先到“虚拟机档案”绑定本次检查的来宾。' :
    run?.pending ? '宿主和上游已通过。请在 ' + Math.ceil(run.seconds / 60) + ' 分钟内导入本轮来宾报告。' :
    run ? '上一轮报告窗口已过期，请重新运行体检。' :
    '先运行体检。锁网时可检查入口是否关闭，在线时可检查 HTTPS 和地区阻断。';
}
function renderMigration() {
  const plan = connected && state?.migration;
  const panel = $('migration');
  const items = $('migration-items');
  items.replaceChildren();
  panel.hidden = !plan || !(plan.items?.length || plan.pending || plan.warning || state.historyError);
  if (panel.hidden) return;
  const changes = {renamed:'原网卡已改名', recreated:'同名网卡标识已变', selection:'原接口与当前选择不同',
    network:'网络参数已变', same:'当前配置', unverified:'网卡待核对'};
  const owners = {managed:'VMGate', absent:'未发现', foreign:'其他归属', unknown:'归属待核对'};
  let review = Boolean(plan.pending || plan.warning || state.historyError);
  if (plan.pending) {
    const operation = plan.pending.action === 'harden' ? '配置' : '撤销';
    items.append(elem('p','review',plan.pending.alias + ' · ' + plan.pending.guest + ' 的' + operation + '结果待复核。请在相应配置下检查宿主机。'));
  }
  if (plan.warning || state.historyError) items.append(elem('p','review',plan.warning || state.historyError));
  for (const row of plan.items || []) {
    const warn = row.change !== 'same' || !row.ok || row.rules.some(rule => ['foreign','unknown'].includes(rule.owner));
    review ||= warn;
    const block = elem('div','migration-entry');
    const label = [changes[row.change],row.alias,row.guest + ' → ' + row.gateway + ':' + row.port].join(' · ');
    block.append(elem('strong',warn ? 'review' : '',label),
      elem('p','', '网卡 GUID ' + row.guid + ' · ' + eventTime(row.time) + (row.ok ? ' 检查通过' : ' 检查未通过')));
    for (const rule of row.rules) block.append(elem('code','',rule.name + ' · ' + owners[rule.owner]));
    items.append(block);
  }
  $('migration-title').textContent = review ? '宿主部署记录 · 有变更或待核对项' : '宿主部署记录 · 查看网卡和规则归属';
  panel.classList.toggle('review', review);
}
function renderCheckResults(key) {
  const result = $(key + '-result');
  result.replaceChildren();
  const value = statusOf(key);
  if (!value || typeof value !== 'object') return;
  const message = value.message || value.error;
  if (message && message !== '尚未检查') result.append(elem('p', failed(value) ? 'failed' : '', message));
  if (failed(value)) result.append(setupPanel.link(setupPanel.forCheck(key)));
  if (key === 'upstream') {
    const timings = value.timingsMs || value.result?.timingsMs || {};
    const stage = value.failedStage;
    if (Object.hasOwn(stageNames, stage)) result.append(elem('p','failed','失败阶段 · ' + stageNames[stage]));
    const list = elem('dl','probe-times');
    for (const [id, name] of Object.entries(stageNames)) {
      const ms = timings[id];
      if (!Number.isSafeInteger(ms) || ms < 0) continue;
      const item = elem('div', stage === id ? 'failed' : '');
      item.append(elem('dt','', name), elem('dd','', ms.toLocaleString('zh-CN') + ' ms'));
      list.append(item);
    }
    if (list.childElementCount) {
      result.append(list, elem('small','check-detail','各阶段可能重叠，总耗时按实际经过时间计算。'));
    }
  }
  const entries = Array.isArray(value.checks) ? value.checks : [];
  if (!entries.length) return;
  const list = elem('ul');
  for (const entry of entries) {
    if (typeof entry === 'string') list.append(elem('li', '', entry));
    else if (entry && typeof entry === 'object') {
      const names = {adapter:'隔离网卡与地址',ics:'Internet 连接共享',bridge:'网络桥接',nat:'重叠 NAT 网段',hns:'Hyper-V 管理网络',firewall:'防火墙配置',forwarding:'IPv4 / IPv6 转发',ready:'维护锁定状态'};
      const text = [entry.ok === true ? '通过' : entry.ok === false ? '未通过' : '', names[entry.id] || entry.label || entry.name || entry.title || entry.key, entry.message || entry.detail].filter(Boolean).join(' · ');
      if (text) {
        const li = elem('li', entry.ok === false ? 'failed' : '', text);
        if (entry.ok === false) li.append(setupPanel.link(setupPanel.forCheck(key, entry)));
        list.append(li);
      }
    }
  }
  if (list.childElementCount) result.append(list);
}
function eventKind(level) {
  switch (String(level || '').toLowerCase()) {
    case 'error': case 'fail': case 'failed': case 'deny': case 'blocked': return 'error';
    case 'warning': case 'warn': case 'block': return 'warn';
    case 'ok': case 'success': case 'allow': return 'success';
    default: return 'info';
  }
}
function eventTime(raw) {
  if (raw === undefined || raw === null || raw === '') return '';
  const stamp = typeof raw === 'number' && raw < 100000000000 ? raw * 1000 : raw;
  const date = new Date(stamp);
  if (Number.isNaN(date.valueOf())) return String(raw);
  return date.toLocaleString('zh-CN', {month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false});
}
function updateHealth() {
  const health = connected && state?.health;
  $('health-policy').hidden = !health;
  if (!health) return;
  const elapsed = Math.floor((performance.now() - healthReceivedAt) / 1000);
  for (const key of ['host', 'upstream']) {
    const result = health[key];
    const timestamp = result?.lastSuccessAt;
    const remaining = Number.isFinite(result?.remaining) ? Math.max(0, result.remaining - elapsed) : null;
    const details = timestamp ? '上次通过 ' + eventTime(timestamp) : '暂无通过记录';
    const expiry = remaining === null ? '' : remaining === 0 ? ' · 已到期' : ' · 剩余 ' + remaining + ' 秒';
    for (const node of document.querySelectorAll('[data-health="' + key + '"], [data-quick-health="' + key + '"]')) {
      const value = timestamp || remaining !== null || node.dataset.health ? details + expiry : '';
      if (node.textContent !== value) node.textContent = value;
      node.classList.toggle('due', remaining !== null && remaining <= health.interval);
    }
  }
}
function paintLog(container, entries, emptyMessage) {
  const rows = document.createDocumentFragment();
  for (const entry of entries) {
    const row = elem('div', 'log-row');
    const type = eventKind(entry.level);
    const icon = elem('span', 'log-dot ' + type);
    icon.title = {success:'成功',error:'错误',warn:'提醒',info:'信息'}[type];
    const action = Object.hasOwn(actionNames, entry.action) ? actionNames[entry.action] : '';
    const text = elem('span','log-text');
    if (action) text.append(elem('b','log-action', action));
    text.append(document.createTextNode(entry.message || ''));
    if (type === 'error' || entry.action === 'deny') text.append(setupPanel.link(setupPanel.logTarget(entry)));
    row.append(icon, text, elem('time','log-time',eventTime(entry.time)));
    rows.append(row);
  }
  if (!entries.length) rows.append(elem('p','empty',emptyMessage));
  container.replaceChildren(rows);
}
let logKey = '';
function renderLogs() {
  const lock = connected ? state?.lastLock : null;
  const fingerprint = JSON.stringify([connected,state?.revision,lock,state?.events,
    $('log-query').value,$('log-level').value,$('log-action').value]);
  if (fingerprint === logKey) return;
  logKey = fingerprint;
  const summary = $('last-lock');
  summary.hidden = !lock;
  if (lock) {
    const where = stageNames[lock.failedStage];
    summary.replaceChildren(elem('strong','','最近一次锁网'), elem('time','log-time',eventTime(lock.time)),
      elem('p','',(where ? where + ' · ' : '') + lock.message));
    if (lock.level === 'error') summary.append(setupPanel.link(setupPanel.logTarget(lock)));
  }
  const all = connected && Array.isArray(state?.events) ? [...state.events] : [];
  const sorted = all.map((event, index) => ({event, index, stamp: Date.parse(event.time) || (typeof event.time === 'number' ? event.time : 0)}))
    .sort((a, b) => b.stamp - a.stamp || a.index - b.index).map(item => item.event);
  paintLog($('recent-events'), sorted.slice(0, 3), '运行事件将在这里显示。');
  const needle = $('log-query').value.toLowerCase().trim();
  const level = $('log-level').value;
  const action = $('log-action').value;
  const filtered = sorted.filter(event => (!level || eventKind(event.level) === level)
    && (!action || (event.action || 'system') === action)
    && (!needle || String(event.message || '').toLowerCase().includes(needle)));
  paintLog($('all-events'),filtered,needle || level ? '没有匹配的记录。' : '暂无运行记录。');
}
function render() {
  const cfg = savedConfig(), up = cfg.upstream || {};
  document.querySelector('.flow').hidden = !connected || Boolean(state?.profileError);
  $('flow-guest').textContent = cfg.guestIp || '未指定';
  $('flow-listen').textContent = cfg.listenIp && cfg.listenPort ? cfg.listenIp + ':' + cfg.listenPort : '未配置';
  $('flow-upstream').textContent = up.host && up.port ? up.host + ':' + up.port : '未配置';
  $('flow-protocol').textContent = (up.scheme || 'HTTP').toUpperCase() + ' 代理';
  const hop = cfg.secondHop;
  document.querySelector('.flow').classList.toggle('with-hop',Boolean(hop));
  $('hop-wire').hidden = $('hop-node').hidden = !hop;
  $('flow-up-name').textContent = up.scheme === 'mihomo' ? 'Mihomo · ' + up.nodeType.toUpperCase() : hop ? '第一跳代理' : '上游出口';
  $('flow-hop-protocol').textContent = hop?.scheme === 'http-basic' ? 'HTTP 账号登录' : hop ? hop.scheme.toUpperCase() + ' 代理' : '第二跳';
  $('flow-hop').textContent = hop ? hop.host + ':' + hop.port : '—';
  $('region-toggle').setAttribute('aria-checked', String(Boolean(cfg.blockRegions)));
  $('region-toggle').hidden = !connected || Boolean(state?.profileError);
  const db = state?.country || {};
  const domains = state?.ruleSources?.domains || {};
  $('database-status').textContent = !connected ? '地区策略待确认' :
    (db.ready === true ? 'IP 地区库就绪' + (db.version ? ' · ' + db.version : '') : 'IP 地区库未就绪') +
    (domains.ready === true ? ' · 地区域名库就绪' : ' · 地区域名库未就绪');
  const dbVersion = /^(\d{4})-(0[1-9]|1[012])$/.exec(typeof db.version === 'string' ? db.version : '');
  const domainsVersion = /^v2fly-(\d{4})(0[1-9]|1[012])\d{8}(?:\+|$)/.exec(typeof domains.version === 'string' ? domains.version : '');
  const now = new Date();
  renderedMonth = utcMonth(now);
  const monthDelta = match => match ? (now.getUTCFullYear() - Number(match[1])) * 12 + now.getUTCMonth() + 1 - Number(match[2]) : 0;
  const dbStale = Boolean(connected && db.ready === true && monthDelta(dbVersion) >= 3);
  const domainsStale = Boolean(connected && domains.ready === true && monthDelta(domainsVersion) >= 3);
  const age = $('database-age');
  age.hidden = !(dbStale || domainsStale);
  const detail = dbStale && domainsStale
    ? '地区库和地区域名库均已超过两个自然月，部分归属或收录范围可能有变化。'
    : dbStale ? '地区库已超过两个自然月，部分归属可能有变化。'
    : '地区域名库已超过两个自然月，部分收录范围可能有变化。';
  const protection = protectionIssue() ? '，当前保护状态请以检查结果为准。'
    : !cfg.blockRegions ? '，地区封锁当前已关闭。'
    : isOnline() ? '，当前封锁规则继续生效。' : '，网关尚未启用。';
  age.textContent = age.hidden ? '' : detail + '请核对新版数据包' + protection;
  const probe = statusOf('upstream');
  $('exit-check-summary').textContent = probe?.message && probe.message !== '尚未检查'
    ? probe.message : connected ? '尚无出口验证结果。' : '当前出口待确认。';
  let count = 0;
  for (const check of checks) {
    const value = statusOf(check.key), pass = valid(value), bad = failed(value);
    if (pass) count++;
    const status = $(check.key + '-status');
    status.className = 'check-pill' + (pass ? ' good' : bad ? ' bad' : '');
    status.textContent = !connected ? '待确认' : pass ? check.done : bad ? '未通过' : check.waiting;
    renderCheckResults(check.key);
    if (connected && state.health && check.key !== 'guest') {
      const detail = elem('small','check-detail');
      detail.dataset.health = check.key;
      $(check.key + '-result').append(detail);
    }
  }
  if (connected && state.health) {
    const h = state.health;
    const fast = h.linkIntervalMs && h.heartbeat
      ? '在线时约每 ' + h.linkIntervalMs + ' 毫秒检查本机链路。出口核验通过约 ' + h.heartbeat +
        ' 秒后再次复核，会使用代理流量。' +
        (h.heartbeatValidFor ? '上次结果最多有效 ' + h.heartbeatValidFor + ' 秒。' : '') : '';
    $('health-policy').textContent = fast + '每 ' + h.interval + ' 秒启动宿主与上游完整复核。任一结果超过 ' + h.validFor + ' 秒未更新，网关自动锁定。';
  }
  updateHealth();
  $('checks-count').textContent = protectionIssue() ? '待复核' : (connected ? count : '—') + ' / 3';
  if (connected) fillForm();
  else {
    $('kernel-state').textContent = '控制服务未连接，内核状态未知。';
    $('kernel-warning').hidden = true;
  }
  renderLab(); renderMigration(); renderLogs(); controls();
}
let renderedMonth;
const utcMonth = date => date.getUTCFullYear() * 12 + date.getUTCMonth();
function renderKey(data) {
  // Countdown nodes have their own timer. Keep diagnostics, fingerprints,
  // revision checks, token changes and the emergency lock fully live.
  const h = data?.health;
  return JSON.stringify({...data, health:h && {...h, host:{...h.host, remaining:null},
    upstream:{...h.upstream, remaining:null}}});
}
function validSnapshot(data) {
  return data?.config && typeof data.status?.online === 'boolean' && typeof data.status.running === 'boolean';
}
function accept(data) {
  if (!validSnapshot(data)) throw new Error('本地服务返回了无效状态。');
  if (state && state.profiles?.current !== data.profiles?.current) {
    resetRuleFilter();
    focusReview = false;
    $('log-query').value = $('log-action').value = $('log-level').value = '';
  }
  const stable = connected && !pending && !lockOutstanding && !connectionNotice && !sessionExpired &&
    state && renderedMonth === utcMonth(new Date()) && renderKey(data) === renderKey(state);
  state = data;
  healthReceivedAt = performance.now();
  token = data.token || token;
  connected = true;
  sessionExpired = false;
  lastSync = eventTime(Date.now());
  failureCount = 0;
  unresolvedAction = '';
  if (connectionNotice) notice('');
  if (lockOutstanding && !pending && data.status.online === false && data.status.running === false && !serverBusy()) {
    const quitting = lockOutstanding === 'quit';
    lockOutstanding = '';
    notice(quitting ? '已确认网关锁定，控制服务仍在运行。请重新退出。' : '已确认网关处于锁定状态。',
      quitting ? 'warning' : '', quitting);
  }
  if (stable) updateHealth();
  else render();
}
async function request(path, options, ms = 45000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ms);
  try {
    const response = await fetch('/api/' + path, {...options, cache:'no-store', credentials:'same-origin', signal:controller.signal});
    if (response.status === 403) throw new SessionExpired();
    if (response.status === 409) throw new RevisionConflict();
    if (!response.ok) {
      const failure = new Error('请求失败（' + response.status + '）');
      try {
        const error = await response.json();
        failure.message = error.message || error.error || failure.message;
        failure.snapshot = error.state;
      } catch { /* no JSON response */ }
      throw failure;
    }
    return response;
  } finally { clearTimeout(timer); }
}
class SessionExpired extends Error {}
class RevisionConflict extends Error {}
function disconnected(message, expired = false) {
  connected = false;
  token = '';
  failureCount++;
  sessionExpired = sessionExpired || expired;
  if (message) unresolvedAction = message;
  const cause = sessionExpired ? '会话已过期，旧页面已停止请求。'
    : failureCount >= 3 ? '持续无法连接本地服务，页面会继续重试。' : '与本地服务暂时失联，正在重试。';
  const synced = lastSync ? '上次同步 ' + lastSync + '。' : '尚未完成首次同步。';
  notice((lockOutstanding ? '锁定结果未确认。' : unresolvedAction) + cause + synced + (sessionExpired || failureCount >= 3 ? reopenHint : ''), 'failure', true);
  connectionNotice = true;
  render();
}
async function refresh() {
  // Slow maintenance and checks must not freeze the last successful health snapshot.
  if (fetching || deferPolling.has(pending) || closed || sessionExpired) return;
  const issued = epoch;
  fetching = true;
  try {
    const response = await request('state', {}, 8000);
    const data = await response.json();
    if (issued === epoch) accept(data);
  } catch (error) {
    if (issued === epoch) disconnected('', error instanceof SessionExpired);
  } finally {
    fetching = false;
    if (refreshQueued) {
      refreshQueued = false;
      await refresh();
    }
  }
}
function postOptions(body) {
  return {method:'POST', headers:{'Content-Type':'application/json','X-VMGate-Token':token}, body:JSON.stringify(body)};
}
async function action(name, body = {}, fallback = '操作完成。', proof = '') {
  const locking = name === 'stop' || name === 'quit';
  if (!connected || !token || (!locking && pending)) return false;
  if (!locking && serverBusy()) {
    notice('本地服务正在处理其他操作，完成后请重试。', 'warning');
    return false;
  }
  const issued = ++epoch;
  pending = name;
  controls();
  try {
    const options = postOptions(body);
    if (proof) options.headers['X-VMGate-Review'] = proof;
    const res = await request(name, options, ['audit','harden','undo-host','kit','start','region','refresh','identify','bind','checkup'].includes(name) ? 180000 : 60000);
    if (issued !== epoch) return false;
    if (name === 'kit' || name === 'removal-kit' || name === 'check-kit' || name === 'observer-kit') {
      if (!(res.headers.get('content-type') || '').includes('zip')) throw new Error('服务未返回来宾部署压缩包。');
      const url = URL.createObjectURL(await res.blob());
      const link = elem('a');
      link.href = url; link.download = name === 'removal-kit' ? 'VMGate-Guest-Remove-G' + state.guestBuild + '.zip' : name === 'observer-kit' ? 'VMGate-Observer.zip' : name === 'check-kit' ? 'VMGate-Check.zip' : 'VMGate-Guest.zip'; document.body.append(link); link.click(); link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 30000);
      if (issued === epoch) notice(fallback);
    } else {
      const data = await res.json();
      if (issued !== epoch) return false;
      if (data.ok === false) throw new Error(data.message || data.error || '操作未完成。');
      // A successful quit shuts down the server. Other actions must return a readable state.
      if (data.ok !== true || (name !== 'quit' && !validSnapshot(data.state))) {
        if (locking) lockOutstanding = name;
        disconnected(locking ? '锁定结果未确认。' : '操作结果未确认。');
        return false;
      }
      if (locking) lockOutstanding = name === 'stop' && (data.state.status.online || data.state.status.running) ? 'stop' : '';
      if (name === 'quit') {
        closed=true; connected=false; token='';
        if (state?.status) state.status.online=false;
        render(); notice(data.message || '网关已锁定，控制台已退出。', '', true); return true;
      }
      if (name === 'save' && dirty && editableFingerprint(body) === editableFingerprint(readForm())) {
        resetDraft();
      }
      if (name === 'save-rules' && dirty) {
        // Only rebase onto the exact revision returned by our own operation.
        // Another tab can save or switch profile between the POST and the snapshot.
        const cfg = data.state?.config;
        if (cfg && data.savedRevision && data.savedRevision === data.state.revision &&
            data.state.profiles?.current === state.profiles?.current && ruleKey(body) === ruleKey(readForm())) {
          if (compareDraft().route) {
            formBase = {revision:data.savedRevision, config:cfg};
            customRevision = data.savedRevision;
            formFingerprint = '';
          } else resetDraft();
        } else draftRejected = true;
      }
      if (name === 'select-profile' || name === 'recheck-data' && state?.profileError) resetDraft();
      if (data.state && token && !sessionExpired) accept(data.state);
      if (name === 'guest-test' && data.state?.guestTest?.passed === false) {
        notice(data.message || '体检未通过，网关已锁定。请核对来宾保护。','failure',true,'checkup');
        return false;
      }
      if (name === 'guest-test' && data.state?.guestTest?.clockSkew) {
        notice(data.message || '来宾时间存在偏差，请校时后复查。','warning',true);
        return true;
      }
      if (name === 'start' && !isOnline()) {
        notice('未确认网关开启，请核对当前状态。','warning',true);
        return false;
      }
      if (connected && !lockOutstanding) notice(data.message || fallback);
    }
    return true;
  } catch (error) {
    if (issued === epoch) {
      if (locking) lockOutstanding = name;
      if (error instanceof RevisionConflict) {
        if ((name === 'save' || name === 'save-rules') && dirty) {
          draftRejected = true;
          renderConflict();
          $('config-conflict').scrollIntoView({block:'nearest'});
        } else {
          notice('其他页面已更新配置，本次操作未执行。请核对最新配置后再试。', 'warning', true);
        }
      } else if (error instanceof TypeError || error instanceof SessionExpired || error.name === 'AbortError' || (locking && !validSnapshot(error.snapshot))) {
        disconnected(locking ? '锁定结果未确认。' : '操作结果未确认。', error instanceof SessionExpired);
      } else {
        if (validSnapshot(error.snapshot) && token && !sessionExpired) accept(error.snapshot);
        notice(error.message || '操作失败。', 'failure', true, name);
      }
    }
    return false;
  } finally {
    if (issued === epoch) {
      // Ignore GETs issued mid-operation if their response arrives after the POST.
      epoch++;
      pending = '';
      controls();
      if (fetching) refreshQueued = true;
      else await refresh();
    }
  }
}
function confirmAction(title, text, steps, label, callback) {
  $('dialog-title').textContent = title;
  const body = $('dialog-body');
  body.replaceChildren(elem('p','',text));
  if (steps?.length) {
    const list = elem('ol');
    for (const step of steps) list.append(elem('li','',step));
    body.append(list);
  }
  dialogHandler = callback;
  $('dialog-confirm').textContent = label;
  $('confirm-dialog').returnValue = '';
  $('confirm-dialog').showModal();
  $('confirm-dialog').querySelector('.dialog-foot button[value="cancel"]').focus();
}
function submitForm() {
  if (!connected || pending || !dirty || !hasRevision() || hasConflict() || !ruleDataReady()) return;
  if (checkingDomain || serverBusy() || $('save').disabled) return;
  if ($('custom-domain').value.trim()) {
    ruleHint('输入框中的域名还未加入草稿。请先加入草稿或清空输入框。',true);
    $('custom-domain').focus();
    return;
  }
  const diff = compareDraft();
  const rulesOnly = location.hash === '#domain-rules';
  if (rulesOnly || !diff.route) {
    if (!diff.rules) return;
    changePanel.preview('save-rules',ruleFields(readForm()),diff.route ? diff.routeFields : '');
    return;
  }
  if (!$('config-form').reportValidity()) return;
  const cfg = readForm();
  if (usingKernel() && !state.kernel?.available) {
    notice('缺少匹配的独立内核。请使用 Windows x64 完整包或选择外部代理。','warning');
    $('up-source').focus();
    return;
  }
  if (cfg.secondHop?.scheme === 'http-basic') {
    const prior = formConfig().secondHop, next = cfg.secondHop;
    const retain = prior?.scheme === next.scheme && prior.host === next.host && prior.port === next.port;
    const needUser = !next.username && !(retain && prior.usernameSet);
    const needPass = !next.password && !(retain && prior.passwordSet && !next.username);
    if (needUser || needPass) {
      $('hop-auth').open = true;
      notice('HTTP 第二跳账号登录需要用户名和密码。更换地址或账号后请重新输入凭据。','warning');
      $(needUser ? 'hop-user' : 'hop-pass').focus();
      return;
    }
  }
  if (cfg.upstream.clearPassword && cfg.upstream.password) {
    notice('请输入新密码或选择移除已存密码。', 'warning');
    $('up-pass').focus();
    return;
  }
  if (cfg.secondHop?.clearPassword && (cfg.secondHop.username || cfg.secondHop.password)) {
    notice('请先取消移除身份验证，再填写新的第二跳凭据。', 'warning');
    $('clear-hop-pass').focus();
    return;
  }
  changePanel.preview('save',cfg);
}
function power() {
  if (canStop()) action('stop', {}, '网关已锁定。');
  else if (readiness() && !dirty && hasRevision()) action('start', {revision:state.startRevision ?? state.revision}, '网关已开启。');
}
setupPanel.bind();
rulePanel.bind();
changePanel.bind();
trafficPanel.bind();
diagnosticsPanel.bind();
decorate();
showPage();
window.addEventListener('hashchange', () => { showPage(true); setupPanel.afterNavigation(); });
for (const id of ['profile-lock','exam-stop']) $(id).addEventListener('click',() => action('stop'));
$('profile-select').addEventListener('change', controls);
$('profile-switch').addEventListener('click', () => {
  const id = $('profile-select').value, revision = state.revision;
  const label = state.profiles.items.find(item => item.id === id)?.name;
  if (label) confirmAction('切换到“' + label + '”', '将载入该档案的配置和回执，继续保持锁网。', [],
    '确认切换', () => action('select-profile', {id,revision}));
});
$('new-profile').addEventListener('submit',async event => {
  event.preventDefault();
  const values = {name:$('profile-label').value.trim(), guestIp:$('profile-address').value.trim(), revision:state.revision};
  if (await action('create-profile', values)) $('new-profile').reset();
});
$('identify').addEventListener('click', () => action('identify',{revision:state.revision}));
$('bind').addEventListener('click', () => {
  const preview = state.identity.preview, revision = state.revision;
  if (!preview) return;
  const prompt = preview.replacement ?
    '这台来宾与原绑定不符。换绑会令旧部署包和回执失效，需重新部署。要保留旧绑定，请取消并创建独立档案。' :
    '确认这台虚拟机与当前部署回执对应。';
  confirmAction('绑定“' + preview.name + '”', prompt, [preview.device, '来宾地址 ' + state.config.guestIp],
    preview.replacement ? '更换绑定并使旧回执失效' : '确认绑定', () => action('bind', {candidate:preview.token,revision}));
});
$('run-checkup').addEventListener('click', () => action('checkup',{revision:state.revision}));
$('get-check-kit').addEventListener('click', () => action('check-kit',{revision:state.revision},'已下载本轮只读来宾检查包。'));
$('load-guest-test').addEventListener('click', () => $('guest-test-file').click());
$('guest-test-file').addEventListener('change', async () => {
  const picker = $('guest-test-file'), file = picker.files[0], revision = state?.revision;
  picker.value = '';
  if (!file) return;
  if (file.size > 12288) return notice('请导入检查包生成的 JSON 小文件。','warning');
  try {
    const raw = JSON.parse(await file.text());
    if (!raw || raw.schema !== 1 || !/^[a-f0-9]{32}$/.test(raw.challenge)) throw new Error('invalid');
    // Do not send unrelated file fields to the local controller.
    const report = {};
    for (const key of ['schema','challenge','checkedAt','adapter','boundary','dns','proxy','gateway','cn','hk','mo']) report[key]=raw[key];
    await action('guest-test',{revision,report});
  } catch { notice('无法解析本轮来宾报告。请选择 VMGate-Check 生成的 JSON 文件。','warning'); }
});
$('power').addEventListener('click',power);
$('deploy-power').addEventListener('click',power);
$('retry-lock').addEventListener('click',() => action('stop', {}, '网关已锁定。'));
$('quit').addEventListener('click',() => confirmAction('锁定网关并退出程序', '现有代理连接将断开，来宾将保持断网。重新打开 VMGate 后可再次启用网关。', [], '断网并退出', () => action('quit')));
$('add-domain').addEventListener('click', addCustom);
$('custom-domain').addEventListener('keydown', e => {
  if (e.key === 'Enter' && !e.isComposing) { e.preventDefault(); addCustom(); }
});
$('custom-domain').addEventListener('input', () => ruleHint());
$('rule-query').addEventListener('input', () => { reviewedId = ''; filterRules(); });
$('rule-query').addEventListener('keydown',e => { if (e.key === 'Enter') e.preventDefault(); });
$('rule-filter').addEventListener('click',e => {
  const btn = e.target.closest('button');
  if (btn) { reviewedId = ''; ruleScope = btn.dataset.scope; filterRules(); }
});
function draftChanged(event) {
  if (!['custom-domain','rule-query','rule-duration'].includes(event.target.id)) markDirty();
}
$('config-form').addEventListener('input',draftChanged);
$('config-form').addEventListener('change',draftChanged);
$('config-form').addEventListener('submit',event => { event.preventDefault(); submitForm(); });
$('refresh-ifaces').addEventListener('click',() => action('refresh',{},'网卡列表已更新。'));
$('recheck-data').addEventListener('click', () => {
  if (connected && !$('recheck-data').disabled) action('recheck-data', {revision:state.revision});
});
$('open-library').onclick = () => {
  const rev = state.revision;
  VMGateNodes.open({auth:() => token, fixed:() => readForm().secondHop,
    lock:() => action('stop'), selected:pickedNode?.id,
    onConfigureFixed:() => {
      if (!connected || state.revision !== rev || !usingKernel() || pending) return;
      showHopFields(true);
      $('hop-host').focus();
    },
    choose:item => {
      if (!connected || state.revision !== rev || !usingKernel() || pending) throw Error('出网配置已变化，请重新打开节点库。');
      $('node-input').value = '';
      pickedNode = item;
      syncSource();
      markDirty();
    }});
};
$('node-input').addEventListener('input', () => { pickedNode = null; syncSource(); });
$('up-source').addEventListener('change', () => {
  pickedNode = null;
  syncSource();
  if (usingKernel()) {
    externalDual = $('hop-toggle').getAttribute('aria-checked') === 'true';
    showHopFields(true);
    $('node-input').disabled = false;
    $('node-input').focus();
  } else {
    $('node-input').value = '';
    showHopFields(externalDual);
  }
  markDirty();
});
$('hop-toggle').addEventListener('click',() => { showHopFields($('hop-toggle').getAttribute('aria-checked') !== 'true'); markDirty(); });
$('hop-scheme').addEventListener('change',() => {
  if ($('hop-scheme').value === 'http-basic') $('clear-hop-pass').checked = false;
  showHopFields(true);
  const old = formConfig().secondHop;
  $('clear-hop-pass-row').hidden = $('hop-scheme').value === 'http-basic' || !(old?.usernameSet || old?.passwordSet);
});
$('interface').addEventListener('change',() => {
  const iface = state?.interfaces?.find(obj => obj.alias === $('interface').value);
  if (iface?.ip) $('listen-ip').value = iface.ip;
  if (iface?.prefixLength) $('prefix').value = iface.prefixLength;
  markDirty();
});
function undoDraft() {
  const discard = () => {
    if (!connected || pending || (hasConflict() && $('reload-config').disabled)) return;
    resetDraft();
    fillForm();
    controls();
  };
  if (!hasConflict() && location.hash === '#domain-rules') {
    if (!connected || pending) return;
    const base = formConfig();
    drawCustom(base.customRules || []);
    for (const field of $('rule-rows').querySelectorAll('input')) field.checked = base.allowedRuleIds.includes(field.value);
    $('custom-domain').value = '';
    $('rule-duration').value = '0';
    ruleHint();
    resetRuleFilter();
    markDirty();
    return;
  }
  if (!hasConflict()) return discard();
  confirmAction('放弃本页草稿并载入新版？',
    '未保存的编辑和刚输入的凭据将清除。已保存的配置和网关运行状态保持不变。',
    [], '放弃并载入', discard);
}
$('undo').addEventListener('click', undoDraft);
$('reload-config').addEventListener('click', undoDraft);
$('region-toggle').addEventListener('click',() => {
  if (dirty || pending || !hasRevision()) return;
  if (isOnline()) notice('正在切换地区策略：现有连接将关闭，复核通过后恢复出网。');
  action('region',{enabled: !savedConfig().blockRegions, revision:state.revision},'地区策略已更新。');
});
$('audit').addEventListener('click',() => action('audit',{revision:state.revision},'宿主机检查已完成。'));
$('probe').addEventListener('click',() => action('probe',{revision:state.revision},'上游验证已完成。'));
$('kit').addEventListener('click',() => action('kit',{revision:state.revision},'已下载部署包，内含匹配的独立卸载包。请保留原包并导入本次回执。'));
$('removal-kit').addEventListener('click',() => action('removal-kit',{revision:state.revision},'已下载卸载包。请先断开虚拟网线，再在来宾中使用。'));
function confirmHostChange(name) {
  if (!connected || pending || dirty || !hasRevision()) return;
  const {revision, config} = state;
  const undo = name === 'undo-host';
  confirmAction(undo ? '撤销宿主机配置' : '配置宿主机隔离',
    undo ? '将锁定网关，并撤销 VMGate 对所选宿主机接口应用的设置。请确认其他来宾的联网安排。'
      : '将在宿主机为所选接口应用隔离设置。Linux 的规则覆盖整座网桥，请使用该来宾的专用网桥。请核对接口和地址，并保留本机控制台访问。',
    [config.interfaceAlias || '未指定接口','宿主入口 ' + (config.listenIp || '—') + ':' + (config.listenPort || '—'),
      '来宾 ' + (config.guestIp || '—') + '。这些设置可能影响同一网段内的其他来宾。'],
    undo ? '锁定并撤销' : '应用隔离设置',
    () => action(name, {revision}, undo ? '宿主机配置已撤销。' : '宿主机隔离已配置。'));
}
$('harden').addEventListener('click',() => confirmHostChange('harden'));
$('undo-host').addEventListener('click',() => confirmHostChange('undo-host'));
$('confirm-dialog').addEventListener('close',() => {
  const fn = dialogHandler;
  dialogHandler = null;
  changePanel.onClose();
  if ($('confirm-dialog').returnValue === 'confirm' && fn) fn();
});
let receiptRevision = null;
$('attest').addEventListener('click',() => {
  receiptRevision = state?.revision;
  $('receipt').click();
});
$('receipt').addEventListener('change',async () => {
  const file = $('receipt').files[0], revision = receiptRevision ?? state?.revision;
  receiptRevision = null;
  $('receipt').value = '';
  if (!file) return;
  try {
    if (file.size > 30000) throw new Error('回执过大，请选择来宾生成的 VMGate-Receipt.json。');
    const receipt = JSON.parse((await file.text()).replace(/^\uFEFF/,''));
    if (!receipt || Array.isArray(receipt) || typeof receipt !== 'object') throw new Error();
    await action('guest',{receipt,revision},'来宾回执已匹配。');
  } catch (error) { notice(error instanceof SyntaxError || !error.message ? '请选择来宾生成的有效 JSON 回执。' : error.message, 'failure', true,'guest'); }
});
$('log-query').addEventListener('input',renderLogs);
$('log-level').addEventListener('change',renderLogs);
$('log-action').addEventListener('change',renderLogs);
function syncVisible() {
  if (document.hidden || closed || sessionExpired || deferPolling.has(pending)) return;
  if (fetching) refreshQueued = true;
  else refresh();
}
document.addEventListener('visibilitychange', syncVisible);
window.addEventListener('focus', syncVisible);
window.addEventListener('pageshow', event => { if (event.persisted) syncVisible(); });
controls();
refresh();
setInterval(() => { if (!document.hidden) refresh(); }, 2000);
setInterval(() => { if (!document.hidden && connected) { updateHealth(); rulePanel.tick(); } }, 1000);
