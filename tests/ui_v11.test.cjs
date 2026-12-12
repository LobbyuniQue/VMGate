// node --test tests/ui_v11.test.cjs  (Playwright, Edge on Windows or Chromium elsewhere)
// All requests are fulfilled in memory. No VMGate process or local profile is used.
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const {chromium} = require('playwright');

const origin = 'http://vmgate.test';
const fixture = () => ({
  revision: 'rev-1', token: 'mock', status: {online: false, running:false, busy:false}, country: {ready:true},
  interfaces: [{alias:'VMnet1', ip:'192.168.163.1', prefixLength:24}],
  config: {
    interfaceAlias:'VMnet1', listenIp:'192.168.163.1', listenPort:18443, guestIp:'192.168.163.20',
    prefixLength:24, blockRegions:true, allowedRuleIds:['example'],
    upstream:{host:'127.0.0.1', scheme:'http', port:12450, username:'', passwordSet:false}, secondHop:null
  },
  ruleCatalog:[{id:'example',domain:'example.test',purpose:'Mock',match:'exact',ipPolicy:'regional',port:443}],
  verification:{host:{ok:true}, upstream:{ok:true}, guest:{ok:true, snapshot:true,
    checkedAt:'2026-12-12T09:10:00+08:00', message:'自检 09:10，导入 09:11。'}},
  health:{validFor:75,interval:20,host:{lastSuccessAt:'2026-12-12T09:12:10+08:00',remaining:65},
    upstream:{lastSuccessAt:'2026-12-12T09:12:12+08:00',remaining:18}}
});

let browser;
test.before(async () => {
  browser = await chromium.launch({headless:true, channel:process.platform === 'win32' ? 'msedge' : undefined});
});
test.after(async () => { await browser?.close(); });

async function mock(t) {
  const ctx = await browser.newContext({offline:true, serviceWorkers:'block', timezoneId:'Asia/Singapore'});
  const errors = [], requests = [], state = fixture();
  t.after(async () => { await ctx.close(); assert.deepEqual(errors, []); });
  await ctx.route('**/*', route => {
    const req = route.request(), url = new URL(req.url());
    if (url.origin !== origin) return route.abort();
    const file = new Map([['/', 'index.html'],['/style.css','style.css'],['/app.js','app.js']]).get(url.pathname);
    if (file) return route.fulfill({path:path.join(__dirname,'..','ui',file)});
    if (url.pathname === '/api/state') return route.fulfill({json:state});
    if (req.method() !== 'POST') return route.abort();
    const action = url.pathname.slice(5), body = req.postDataJSON();
    requests.push({action, revision:body.revision});
    const writes = ['save','import-hop','region'];
    if ([...writes,'start','harden','undo-host'].includes(action) && body.revision !== state.revision) {
      return route.fulfill({status:409,json:{message:'配置有冲突',state}});
    }
    if (action === 'save') {
      for (const key of ['listenPort','allowedRuleIds']) state.config[key] = body[key];
      state.config.upstream.username = body.upstream.username;
    } else if (action === 'region') state.config.blockRegions = body.enabled;
    if (writes.includes(action)) state.revision = 'rev-' + (requests.length + 1);
    if (action === 'start' || action === 'stop') state.status.running = state.status.online = action === 'start';
    return route.fulfill({json:{ok:true,state}});
  });
  async function open() {
    const page = await ctx.newPage();
    page.on('pageerror', err => errors.push(err.message));
    page.setDefaultTimeout(4000);
    // Trigger state polling manually to reproduce changes before or after a save.
    await page.addInitScript(() => {
      const interval = window.setInterval.bind(window);
      window.setInterval = (fn, ms) => ms === 5000 ? 0 : interval(fn, ms);
    });
    await page.goto(origin + '/#route');
    await page.waitForFunction(() => connected && !fetching);
    return page;
  }
  return {open, requests, state};
}
const idle = page => page.waitForFunction(() => !pending && !fetching);

test('host changes pin the original confirmation even when polling selects a new adapter', async t => {
  const {open, state, requests} = await mock(t);
  const page = await open();
  await page.click('nav a[href="#deploy"]');
  for (const action of ['harden','undo-host']) {
    const revision = state.revision;
    await page.click('#' + action);
    assert.ok((await page.innerText('#dialog-body')).includes(state.config.interfaceAlias));
    state.revision += '-new';
    state.config.interfaceAlias += '-new';
    await page.evaluate(() => refresh());
    await page.click('#dialog-confirm');
    await page.waitForFunction(() => !document.querySelector('#notice').hidden && !pending);
    assert.deepEqual(requests.at(-1), {action, revision});
    assert.match(await page.innerText('#notice'), /未执行/);
    await page.evaluate(() => notice(''));
  }
});

test('start uses the displayed configuration, stop and quit remain unversioned', async t => {
  const {open, state, requests} = await mock(t);
  const page = await open();
  await page.click('nav a[href="#overview"]');
  state.revision = 'other-tab';
  await page.click('#power');
  await idle(page);
  assert.deepEqual(requests.at(-1), {action:'start', revision:'rev-1'});
  assert.match(await page.innerText('#notice'), /未执行/);
  assert.equal(state.status.online, false);
  await page.click('#power');
  await idle(page);
  assert.equal(state.status.online, true);
  await page.click('#power');
  await idle(page);
  assert.deepEqual(requests.at(-1), {action:'stop', revision:undefined});
  await page.click('#quit');
  await page.click('#dialog-confirm');
  await page.waitForFunction(() => closed);
  assert.deepEqual(requests.at(-1), {action:'quit', revision:undefined});
});

test('slow maintenance keeps state polling live without a stale online indicator', async t => {
  const {open, state} = await mock(t);
  state.status.online = state.status.running = true;
  const page = await open();
  let complete;
  const deferred = new Promise(resolve => { complete = resolve; });
  await page.route('**/api/harden', async route => {
    state.status = {online:false,running:false,busy:true};
    await deferred;
    state.status.busy = false;
    await route.fulfill({json:{ok:true,state}});
  });
  try {
    await page.click('nav a[href="#deploy"]');
    await page.click('#harden');
    const posted = page.waitForRequest('**/api/harden');
    await page.click('#dialog-confirm');
    await posted;
    await page.click('nav a[href="#overview"]');
    assert.doesNotMatch(await page.innerText('#state-badge'), /在线/);
    assert.match(await page.innerText('#operation-status'), /隔离/);
    state.health.host.remaining = 7;
    await page.evaluate(() => refresh());
    assert.match(await page.innerText('#overview-checks'), /剩余 [67] 秒/);
    assert.equal(await page.isDisabled('#region-toggle'), true);
  } finally {
    complete();
    await idle(page);
  }
  assert.match(await page.innerText('#state-badge'), /已锁定/);
  assert.equal(await page.isVisible('#operation-status'), false);
});

test('a remote check blocks other actions but still allows an emergency stop', async t => {
  const {open, state, requests} = await mock(t);
  state.status = {online:true, running:true, busy:true};
  const page = await open();
  await page.click('nav a[href="#deploy"]');
  assert.equal(await page.isDisabled('#harden'), true);
  assert.equal(await page.isDisabled('#probe'), true);
  assert.equal(await page.isEnabled('#deploy-power'), true);
  await page.click('#deploy-power');
  await idle(page);
  assert.deepEqual(requests.at(-1), {action:'stop', revision:undefined});
});

test('a lost stop stays visible while still online and can be retried', async t => {
  const {open, state} = await mock(t);
  state.status.online = state.status.running = true;
  const page = await open();
  await page.click('nav a[href="#overview"]');
  await page.route('**/api/stop', route => route.abort(), {times:1});
  await page.click('#power');
  await idle(page);
  await page.evaluate(() => refresh());
  assert.match(await page.innerText('#state-badge'), /在线/);
  assert.ok(await page.isVisible('#lock-alert'));
  assert.match(await page.innerText('#lock-alert'), /仍在线/);
  await page.click('#retry-lock');
  await idle(page);
  assert.equal(await page.isVisible('#lock-alert'), false);
  assert.match(await page.innerText('#state-badge'), /已锁定/);
});

test('after a lost stop response, distinguish a locked gateway from an unconfirmed stop', async t => {
  const {open, state} = await mock(t);
  state.status.online = state.status.running = true;
  const page = await open();
  await page.click('nav a[href="#overview"]');
  await page.route('**/api/stop', route => {
    state.status.running = state.status.online = false;
    return route.abort();
  });
  await page.click('#power');
  await idle(page);
  assert.match(await page.innerText('#notice'), /已确认.*锁定/);
  assert.equal(await page.isVisible('#lock-alert'), false);
});

test('a delayed online poll cannot undo an acknowledged stop on screen', async t => {
  const {open, state} = await mock(t);
  state.status.online = state.status.running = true;
  const page = await open();
  await page.click('nav a[href="#overview"]');
  const stale = structuredClone(state);
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  await page.route('**/api/state', async route => {
    await gate;
    await route.fulfill({json:stale});
  }, {times:1});
  try {
    const started = page.waitForRequest('**/api/state');
    await page.evaluate(() => { void refresh(); });
    await started;
    await page.click('#power');
    await page.waitForFunction(() => !pending && !isOnline());
    await page.evaluate(() => {
      window.onlineAfterLock = false;
      const badge = document.querySelector('#state-badge');
      new MutationObserver(() => {
        if (badge.textContent.includes('在线')) window.onlineAfterLock = true;
      }).observe(badge, {childList:true,subtree:true});
    });
  } finally { release(); }
  await idle(page);
  assert.equal(await page.evaluate(() => window.onlineAfterLock), false);
  assert.match(await page.innerText('#state-badge'), /已锁定/);
});

test('lost quit response does not turn a locked but live service into a confirmed exit', async t => {
  const {open} = await mock(t);
  const page = await open();
  await page.route('**/api/quit', route => route.abort());
  await page.click('#quit');
  await page.click('#dialog-confirm');
  await page.waitForFunction(() => !pending && document.querySelector('#notice').textContent.includes('仍在运行'));
  assert.equal(await page.isEnabled('#quit'), true);
  assert.doesNotMatch(await page.innerText('#control-state'), /已退出/);
});

test('migration preview labels old ownership without offering deletion on a renamed adapter', async t => {
  const {open, state, requests} = await mock(t);
  state.migration = {items:[{alias:'VMnet1', guest:'192.168.163.20', gateway:'192.168.163.1', port:18443,
    change:'renamed', guid:'a-change', ok:false, rules:[{name:'VMGate-old-TCP',owner:'foreign'}]}]};
  const page = await open();
  await page.click('nav a[href="#deploy"]');
  await page.click('#migration-title');
  assert.match(await page.innerText('#migration-items'), /原网卡已改名.*VMGate-old-TCP.*其他归属/s);
  assert.equal(await page.locator('#migration button').count(), 0);
  await page.evaluate(() => disconnected());
  assert.equal(await page.isVisible('#migration'), false);
  assert.deepEqual(requests, []);
});

test('a dropped connection retries, a 403 terminates the old session, both hide stale checks', async t => {
  const {open, state} = await mock(t);
  state.status.online = true;
  const page = await open();
  await page.click('nav a[href="#overview"]');
  await page.route('**/api/state', r => r.abort());
  await page.evaluate(() => refresh());
  assert.match(await page.innerText('#control-state'), /暂时失联/);
  assert.match(await page.innerText('#notice'), /上次同步/);
  assert.doesNotMatch(await page.innerText('#state-badge'), /在线|已锁定/);
  assert.equal(await page.isEnabled('#power'), false);
  await page.evaluate(async () => { await refresh(); await refresh(); });
  assert.match(await page.innerText('#notice'), /VMGate.exe/);
  await page.unroute('**/api/state');
  await page.evaluate(() => refresh());
  assert.match(await page.innerText('#state-badge'), /在线/);
  assert.equal(await page.isVisible('#notice'), false);
  let rejected = 0;
  await page.route('**/api/state', r => { rejected++; return r.fulfill({status:403}); });
  await page.evaluate(async () => { await refresh(); await refresh(); });
  assert.equal(rejected, 1);
  assert.match(await page.innerText('#control-state'), /会话已过期/);
  assert.match(await page.innerText('#notice'), /VMGate.exe/);
  assert.doesNotMatch(await page.innerText('#overview-checks'), /已匹配|已通过/);
  assert.equal(await page.isEnabled('#power'), false);
});

test('filters separate actions and severity, last lock survives and stage timings are visible', async t => {
  const {open, state} = await mock(t);
  state.events = [
    {action:'allow',level:'success',message:'allowed.test'},
    {action:'deny',level:'warning',message:'denied.test'},
    {action:'system',level:'warning',message:'maintenance'}
  ];
  state.lastLock = {action:'lock', time:'2026-12-12T09:11:00+08:00', message:'过期锁定'};
  state.verification.upstream = {ok:false, message:'探测失败', failedStage:'dns', timingsMs:{dns:422,total:875}};
  const page = await open();
  await page.click('nav a[href="#deploy"]');
  assert.match(await page.innerText('#upstream-result'), /DNS.*422.*875/s);
  await page.click('nav a[href="#activity"]');
  await page.selectOption('#log-action','deny');
  assert.match(await page.innerText('#all-events'), /denied.test/);
  assert.doesNotMatch(await page.innerText('#all-events'), /maintenance|allowed.test/);
  await page.selectOption('#log-level','success');
  assert.match(await page.innerText('#all-events'), /没有匹配/);
  assert.match(await page.innerText('#last-lock'), /过期锁定/);
  await page.selectOption('#log-action','');
  assert.match(await page.innerText('#all-events'), /allowed.test/);
  assert.equal(await page.locator('#all-events .log-row').count(), 1);
  await page.setViewportSize({width:390,height:850});
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true);
});

test('polling preserves an old draft and never re-enables a revoked rule', async t => {
  const {open, requests, state} = await mock(t);
  const a = await open(), b = await open();
  await a.fill('#listen-port', '18777');
  await a.click('details.auth:first-of-type summary');
  await a.fill('#up-pass', 'mock-private-password');
  await b.uncheck('#rule-rows input');
  await b.click('details.auth:first-of-type summary');
  await b.fill('#up-user', 'mock-private-username');
  await b.click('#save');
  await idle(b);
  assert.deepEqual(requests, [{action:'save', revision:'rev-1'}]);
  await a.evaluate(() => refresh());
  const message = await a.innerText('#config-conflict');
  assert.match(message, /域名放行表/);
  assert.match(message, /监听端口/);
  assert.match(message, /上游凭据/);
  assert.doesNotMatch(message, /mock-private/);
  assert.equal(await a.inputValue('#listen-port'), '18777');
  assert.equal(await a.inputValue('#up-pass'), 'mock-private-password');
  assert.ok(await a.isChecked('#rule-rows input'));
  assert.ok(await a.isDisabled('#save-bottom'));
  await a.press('#listen-port','Enter');
  assert.equal(requests.length, 1);
  await a.click('#reload-config');
  await a.keyboard.press('Escape');
  assert.equal(await a.inputValue('#listen-port'), '18777');
  await a.click('#reload-config');
  await a.click('#dialog-confirm');
  await a.waitForSelector('#config-conflict', {state:'hidden'});
  assert.equal(await a.isChecked('#rule-rows input'), false);
  assert.equal(await a.inputValue('#up-pass'), '');
  await a.fill('#listen-port', '18778');
  await a.click('#save');
  await idle(a);
  assert.deepEqual(requests.at(-1), {action:'save', revision:'rev-2'});
  assert.deepEqual(state.config.allowedRuleIds, []);
});

test('a 409 just before refresh keeps the draft and locks further saves', async t => {
  const {open, requests, state} = await mock(t);
  const page = await open();
  await page.fill('#listen-port', '18777');
  state.config.upstream.port = 12345;
  state.revision = 'newer';
  await page.click('#save');
  await idle(page);
  assert.deepEqual(requests, [{action:'save', revision:'rev-1'}]);
  assert.match(await page.innerText('#conflict-remote'), /上游端口/);
  assert.equal(await page.inputValue('#listen-port'), '18777');
  assert.ok(await page.isDisabled('#save'));
  assert.ok(await page.isEnabled('#reload-config'));
  await page.setViewportSize({width:375, height:820});
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
});

test('region and second-hop writes pin the version shown at the time of intent', async t => {
  const {open, requests, state} = await mock(t);
  const page = await open();
  await page.click('nav a[href="#overview"]');
  await page.click('#region-toggle');
  await idle(page);
  await page.click('nav a[href="#route"]');
  await page.click('#import-hop');
  state.revision = 'other-tab';
  await page.evaluate(() => refresh());
  await page.click('#dialog-confirm');
  await page.waitForFunction(() => document.querySelector('#notice').textContent.includes('未执行'));
  assert.deepEqual(requests, [{action:'region', revision:'rev-1'}, {action:'import-hop',revision:'rev-2'}]);
});

test('health is timestamped and clears when disconnected, guest receipt is a snapshot', async t => {
  const {open, state} = await mock(t);
  const page = await open();
  await page.click('nav a[href="#overview"]');
  assert.match(await page.innerText('#health-policy'), /20 秒.*75 秒/);
  assert.match(await page.innerText('#overview-checks'), /09:12:10.*剩余/);
  assert.match(await page.innerText('#overview-checks'), /部署时的状态/);
  state.verification.guest.clockSkew = true;
  await page.evaluate(() => refresh());
  assert.match(await page.innerText('#overview-checks'), /来宾时钟可能偏快/);
  state.verification.guest.clockSkew = false;
  await page.evaluate(() => refresh());
  assert.doesNotMatch(await page.innerText('#overview-checks'), /来宾时钟可能偏快/);
  await page.click('nav a[href="#deploy"]');
  assert.match(await page.innerText('#guest-result'), /09:11/);
  assert.match(await page.innerText('#upstream-result'), /09:12:12/);
  state.health.host.remaining = 0;
  state.health.upstream = {remaining:null, lastSuccessAt:null};
  await page.evaluate(() => refresh());
  assert.match(await page.innerText('#host-result'), /已到期/);
  assert.match(await page.innerText('#upstream-result'), /暂无通过记录/);
  await page.evaluate(() => disconnected());
  assert.equal(await page.locator('[data-health]').count(), 0);
  assert.equal(await page.isVisible('#health-policy'), false);
});
