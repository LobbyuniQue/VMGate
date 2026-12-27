// node --test tests/ui_v11.test.cjs  (Playwright, Edge on Windows or Chromium elsewhere)
// All requests are fulfilled in memory. No VMGate process or local profile is used.
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const {chromium} = require('playwright');

const origin = 'http://vmgate.test';
const fixture = () => ({
  revision: 'rev-1', token: 'mock', status: {online: false, running:false, busy:false}, country: {ready:true},
  ruleSources:{domains:{ready:true}},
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
  const errors = [], requests = [], bodies = [], state = fixture();
  const traffic = {session:'sample',observer:true,rows:[],samples:Array(60).fill(0)};
  const previews = [], versions = [], proofs = [];
  state.ruleHistory = {limit:10,count:0,invalid:false};
  state.customLimit = 64;
  state.config.customRules = [];
  t.after(async () => { await ctx.close(); assert.deepEqual(errors, []); });
  await ctx.route('**/*', route => {
    const req = route.request(), url = new URL(req.url());
    if (url.origin !== origin) return route.abort();
    const file = new Map([['/', 'index.html'],['/style.css','style.css'],['/nodes.css','nodes.css'],['/nodes.js','nodes.js'],['/app.js','app.js'],['/setup.js','setup.js'],['/traffic.js','traffic.js'],['/diagnose.js','diagnose.js'],['/changes.js','changes.js'],['/rules.js','rules.js']]).get(url.pathname);
    if (file) return route.fulfill({path:path.join(__dirname,'..','ui',file)});
    if (url.pathname === '/api/state') return route.fulfill({json:state});
    if (url.pathname === '/api/connections') return route.fulfill({json:{revision:state.revision,online:state.status.online,traffic}});
    if (req.method() !== 'POST') return route.abort();
    const action = url.pathname.slice(5), body = req.postDataJSON();
    if (action === 'check-rule') {
      if (body.domain.includes('*')) return route.fulfill({status:400,json:{message:'只填写精确域名'}});
      const checked = {domain:body.domain.toLowerCase().replace(/\.$/,'')};
      if ([15,60].includes(body.minutes)) checked.expiresAt = Math.floor(Date.now()/1000) + body.minutes*60;
      return route.fulfill({json:checked});
    }
    if (action === 'preview' || action === 'rule-history') {
      if (body.revision !== state.revision) return route.fulfill({status:409,json:{message:'版本冲突'}});
      if (action === 'rule-history') return route.fulfill({json:{revision:state.revision,items:versions}});
      previews.push(body);
      const cfg = body.draft;
      const rebind = body.target === 'save' && cfg.listenPort !== state.config.listenPort;
      const rows = rebind ? [{kind:'network',label:'监听端口',before:String(state.config.listenPort),after:String(cfg.listenPort)}]
        : [{kind:'custom',label:'docs.example.org',before:'启用',after:'停用'}];
      return route.fulfill({json:{target:body.target,rows,rebind,activeRules:cfg.allowedRuleIds.length,revision:state.revision,
        temporaryRules:cfg.customRules.filter(r => r.expiresAt && r.enabled).length,
        blockRegions:true,adjustedPrefix:null,proof:'a'.repeat(88)}});
    }
    if (action === 'save' || action === 'save-rules') {
      proofs.push(req.headers()['x-vmgate-review']);
      if (proofs.at(-1) !== 'a'.repeat(88)) return route.fulfill({status:400,json:{message:'未核对'}});
    }
    requests.push({action, revision:body.revision});
    bodies.push(body);
    if (action==='removal-kit') return route.fulfill({contentType:'application/zip',body:'test only'});
    const writes = ['save','save-rules','region','clear-rule-history'];
    if ([...writes,'start','harden','undo-host','bind','identify','create-profile','select-profile',
         'checkup','check-kit','guest-test'].includes(action) &&
         body.revision !== (action === 'start' ? state.startRevision ?? state.revision : state.revision)) {
      return route.fulfill({status:409,json:{message:'配置有冲突',state}});
    }
    if (action === 'clear-rule-history') {
      versions.length=state.ruleHistory.count=0;
    } else if (action === 'save-rules') {
      state.config.customRules = body.customRules;
      state.config.allowedRuleIds = body.allowedRuleIds;
      state.status.running = state.status.online = false;
    } else if (action === 'save') {
      for (const key of ['listenPort','allowedRuleIds','customRules']) state.config[key] = body[key];
      if (body.upstream.scheme === 'mihomo') {
        state.config.upstream = {scheme:'mihomo', nodeType:'trojan', host:'1.1.1.1', port:443, username:''};
        state.config.blockRegions=body.blockRegions;
        state.config.secondHop = {...body.secondHop, username:undefined, password:undefined};
      } else state.config.upstream.username = body.upstream.username;
    } else if (action === 'region') state.config.blockRegions = body.enabled;
    if (writes.includes(action)) state.revision = 'rev-' + (requests.length + 1);
    if (action === 'start' || action === 'stop') state.status.running = state.status.online = action === 'start';
    return route.fulfill({json:{ok:true,state,savedRevision:action==='save-rules' ? state.revision : undefined}});
  });
  async function open(fixedTime) {
    const page = await ctx.newPage();
    page.on('pageerror', err => errors.push(err.message));
    page.setDefaultTimeout(4000);
    if (fixedTime) await page.clock.setFixedTime(new Date(fixedTime));
    // Trigger state polling manually to reproduce changes before or after a save.
    await page.addInitScript(() => {
      const interval = window.setInterval.bind(window);
      window.setInterval = (fn, ms) => ms === 2000 ? 0 : interval(fn, ms);
    });
    await page.goto(origin + '/#route');
    await page.waitForFunction(() => connected && !fetching);
    return page;
  }
  return {open, requests, bodies, state, traffic, previews, versions, proofs};
}
// Native dialog.close() queues a close event. Wait until its callback has
// actually dispatched the POST before interpreting an idle page as success.
const idle = page => page.waitForFunction(() => !dialogHandler && !pending && !fetching);

test('Mihomo G6 can select, save, keep and discard a managed node without plaintext in the preview', async t=>{
  const {open, state, previews, bodies} = await mock(t);
  state.kernel = {available:true, version:'v1.19.35', running:false};
  state.config.blockRegions=false;
  const p=await open();
  await p.setViewportSize({width:1440,height:940});
  assert.equal(await p.inputValue('#up-source'),'external');
  await p.selectOption('#up-source','mihomo');
  await p.selectOption('#up-source','external');
  assert.equal(await p.getAttribute('#hop-toggle','aria-checked'),'false');
  assert.equal(await p.inputValue('#up-port'),'12450');
  await p.selectOption('#up-source','mihomo');
  assert(await p.isHidden('#external-first'));
  assert(await p.isVisible('#hop-fields') && await p.isDisabled('#hop-toggle'));
  assert.equal(await p.getAttribute('#node-input','type'),'password');
  const node='trojan://sample-key@1.1.1.1:443?sni=example.org';
  await p.fill('#node-input',node);
  await p.selectOption('#hop-scheme','socks5');
  await p.fill('#hop-host','8.8.8.8');
  await p.fill('#hop-port','1080');
  await p.evaluate(()=>window.scrollTo(0,0));
  if(process.env.VMGATE_SHOTS) await p.screenshot({path:path.join(process.env.VMGATE_SHOTS,'G6.png'),fullPage:true});
  await p.click('#save');
  await p.locator('#confirm-dialog[open]').waitFor();
  assert.deepEqual(previews[0].draft.upstream,{scheme:'mihomo',node});
  assert.equal(previews[0].draft.blockRegions,true);
  assert.doesNotMatch(await p.innerText('#confirm-dialog'),/sample-key/);
  await p.click('#dialog-confirm');
  await idle(p);
  assert.equal(bodies[0].upstream.node,node);
  assert(await p.isDisabled('#region-toggle'));
  assert.equal(await p.inputValue('#node-input'),'');
  assert.match(await p.innerText('#kernel-state'),/TROJAN/);
  await p.fill('#hop-port','1081');
  await p.click('#save');
  await p.locator('#confirm-dialog[open]').waitFor();
  assert.deepEqual(previews[1].draft.upstream,{scheme:'mihomo',keepNode:true});
  await p.keyboard.press('Escape');
  await p.fill('#node-input',node);
  await p.selectOption('#up-source','external');
  assert.equal(await p.inputValue('#node-input'),'');
  assert(await p.isEnabled('#up-host') && await p.isEnabled('#hop-toggle'));
  await p.setViewportSize({width:375,height:766});
  await p.selectOption('#up-source','mihomo');
  assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
});

test('Mihomo G6 lightweight package keeps its external settings editable',async t=>{
  const {open,state}=await mock(t);
  state.kernel={available:false,version:'v1.19.35'};
  const p=await open();
  assert(await p.locator('#up-source option[value=mihomo]').isDisabled());
  assert.equal(await p.inputValue('#up-source'),'external');
  assert(await p.isEnabled('#up-host') && await p.isEnabled('#up-port'));
});

function labFixture(state) {
  state.profiles = {current:'default', items:[{id:'default',name:'原有配置'},{id:'other',name:'开发环境'}]};
  state.identity = {required:true,name:'测试来宾',live:false,peer:false,preview:null};
  state.metrics = {count:60, passed:59, p95:5800,
    samples:Array.from({length:60}, (_,n) => ({ok:n!==15, time:'2026-12-12T09:12:12+08:00',
      ms:{total:3200+(n*773)%2450,firstHop:44,secondHop:1656,dns:1267,exit:2390,targetTls:1802}}))};
  state.status.active = 0;
  state.verification.upstream.result = {exitCountry:'US'};
}

test('a surviving listener keeps the emergency lock available', async t => {
  const {open,state,requests} = await mock(t);
  labFixture(state);
  state.status.running = true;
  state.status.online = false;
  const p = await open();
  await p.click('nav a[href="#overview"]');
  assert.match(await p.innerText('#state-badge'),/待确认/);
  assert.equal((await p.innerText('#power')).trim(),'立即锁网');
  await p.click('#power');
  await idle(p);
  assert.equal(requests.at(-1).action,'stop');
  assert.equal(state.status.running,false);
});

test('binding replacement warns about re-deployment; cancel preserves the original pairing', async t => {
  const {open,state,requests} = await mock(t);
  labFixture(state);
  state.identity.preview = {name:'第二台虚拟机',device:'VMnet1',token:'new',replacement:true};
  const p = await open();
  await p.click('nav a[href="#profiles"]');
  assert.match(await p.innerText('#candidate-hint'),/旧回执失效/);
  await p.click('#bind');
  assert.match(await p.innerText('#dialog-body'),/重新部署/);
  await p.keyboard.press('Escape');
  assert.equal(requests.length,0);
  state.diagnosticHold = true;
  await p.evaluate(() => refresh());
  await p.click('nav a[href="#deploy"]');
  assert.ok(await p.isDisabled('#attest'));
  state.diagnosticHold = false;
  state.receiptReview = true;
  await p.evaluate(() => refresh());
  assert.ok(await p.isEnabled('#attest'));
  assert.ok(await p.isDisabled('#deploy-power'));
  assert.match(await p.innerText('#deploy-progress-note'),/回执/);
});
test('new VMware deployment waits for a binding and confirms the displayed candidate only', async t => {
  const {open, state, bodies} = await mock(t);
  labFixture(state);
  state.identity.name = '';
  state.identity.preview = {name:'Example <vm>',device:'VMnet1',token:'seen'};
  const p = await open();
  await p.click('nav a[href="#deploy"]');
  assert.ok(await p.isDisabled('#deploy-power'));
  await p.click('#binding-reminder');
  await p.click('#bind');
  assert.match(await p.innerText('#dialog-title'), /Example <vm>/);
  state.identity.preview = {name:'Replacement',device:'VMnet1',token:'changed'};
  await p.evaluate(() => refresh());
  await Promise.all([p.waitForResponse(origin + '/api/bind'),p.click('#dialog-confirm')]);
  await idle(p);
  assert.equal(bodies.at(-1).candidate, 'seen');
  assert.equal(bodies.at(-1).revision, 'rev-1');
});

test('switching needs a locked gateway and cannot silently select another profile', async t => {
  const {open, state, requests, bodies} = await mock(t);
  labFixture(state);
  state.status.running = state.status.online = true;
  const p = await open();
  await p.click('nav a[href="#profiles"]');
  for (const field of ['profile-create','profile-select','profile-switch','identify']) {
    assert.ok(await p.isDisabled('#'+field),field);
  }
  await p.click('#profile-lock');
  await idle(p);
  assert.equal(requests.at(-1).action, 'stop');
  await p.selectOption('#profile-select','other');
  await p.evaluate(() => refresh());
  assert.equal(await p.inputValue('#profile-select'), 'other');
  await p.click('#profile-switch');
  state.revision = 'newer';
  await p.evaluate(() => refresh());
  await Promise.all([p.waitForResponse(origin + '/api/select-profile'),p.click('#dialog-confirm')]);
  await idle(p);
  assert.deepEqual(requests.at(-1), {action:'select-profile',revision:'rev-1'});
  assert.equal(bodies.at(-1).id,'other');
  assert.match(await p.innerText('#notice'), /未执行/);
});

test('create-profile sends only a new name and guest IP, with no draft leakage', async t => {
  const {open, state, bodies} = await mock(t);
  labFixture(state);
  const p = await open();
  await p.click('nav a[href="#profiles"]');
  await p.click('.profile-add summary');
  await p.fill('#profile-label', '  其他虚拟机  ');
  await p.fill('#profile-address','192.168.163.38');
  await p.click('#profile-create');
  await idle(p);
  assert.deepEqual(bodies.at(-1), {name:'其他虚拟机',guestIp:'192.168.163.38',revision:'rev-1'});
  await p.click('nav a[href="#route"]');
  await p.click('.form-card .auth summary');
  await p.fill('#up-user', 'draft-example');
  await p.click('nav a[href="#profiles"]');
  assert.ok(await p.isDisabled('#profile-create'));
  assert.ok(await p.isDisabled('#identify'));
  await p.click('nav a[href="#health"]');
  assert.ok(await p.isDisabled('#run-checkup'));
});

test('checkup reports never submit unrelated fields, an unsuccessful report is visibly a failure', async t => {
  const {open, state, requests, bodies} = await mock(t);
  labFixture(state);
  const p = await open();
  await p.click('nav a[href="#health"]');
  assert.ok(await p.isDisabled('#get-check-kit'));
  state.checkup={pending:true, online:false, seconds:590, vmChecked:true};
  await p.click('#run-checkup');
  await idle(p);
  assert.ok(await p.isEnabled('#load-guest-test'));
  assert.equal(requests.at(-1).action, 'checkup');
  state.status.busy=true;
  await p.evaluate(()=>refresh());
  assert.ok(await p.isDisabled('#load-guest-test'));
  assert.match(await p.innerText('#guest-exam-note'),/可继续导入本轮报告/);
  state.status.busy=false;
  await p.evaluate(()=>refresh());
  assert.ok(await p.isEnabled('#load-guest-test'));
  assert.match(await p.innerText('#guest-exam-note'),/Windows-Check/);
  const file = report => ({name:'sample.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(report))});
  await p.setInputFiles('#guest-test-file', file({schema:1,challenge:'wrong',email:'unrelated'}));
  await p.waitForFunction(() => document.getElementById('notice').textContent.includes('无法解析'));
  assert.equal(requests.length, 1);
  state.diagnosticHold = true;
  state.checkup = null;
  state.guestTest={passed:false,online:false,checks:{boundary:false},importedAt:new Date().toISOString()};
  await p.setInputFiles('#guest-test-file',file({schema:1,challenge:'a'.repeat(32),boundary:false,email:'unrelated'}));
  await p.waitForFunction(() => !pending && document.getElementById('exam-note').classList.contains('attention'));
  assert.deepEqual(bodies.at(-1).report,{schema:1,challenge:'a'.repeat(32),boundary:false});
  assert.match(await p.getAttribute('#notice','class'), /failure/);
  assert.ok(await p.isDisabled('#load-guest-test'));
  await p.click('nav a[href="#overview"]');
  assert.ok(await p.isDisabled('#power'));
});

test('on disconnect no stale positive checks, binding or metrics are presented', async t => {
  const {open, state} = await mock(t);
  labFixture(state);
  const p = await open();
  await p.click('nav a[href="#health"]');
  assert.equal(await p.innerText('#metric-rate'),'59 / 60');
  assert.equal(await p.innerText('#metric-p95'),'5.80 秒');
  assert.equal(await p.locator('.segment.err').count(),1);
  await p.evaluate(() => disconnected());
  assert.equal(await p.innerText('#metric-rate'),'—');
  assert.equal(await p.locator('.segment, .exam-items .good').count(),0);
  assert.ok(await p.isDisabled('#run-checkup'));
  assert.ok(await p.isHidden('#identity-bar'));
  assert.ok(await p.isDisabled('#bind'));
});

test('six navigation entries and new pages fit desktop and narrow screens with long profile names', async t => {
  const {open, state} = await mock(t);
  labFixture(state);
  state.identity.name = 'W'.repeat(72);
  state.profiles.items[0].name = 'A'.repeat(48);
  state.status.running = state.status.online = true;
  const p = await open();
  for (const width of [1340, 820, 651, 410, 320]) {
    await p.setViewportSize({width,height:800});
    for (const tab of ['profiles','health','overview']) {
      await p.click('nav a[href="#'+tab+'"]');
      await p.waitForSelector('#'+tab+':visible');
      const span = await p.evaluate(() => [document.body.scrollWidth,document.documentElement.clientWidth]);
      assert.ok(span[0]<=span[1],tab+' width '+width+' '+span);
    }
  }
});

test('health and binding summaries represent the same selected guest, including clock warnings', async t => {
  const {open, state} = await mock(t);
  labFixture(state);
  state.identity.live = state.identity.peer = state.status.running = state.status.online = true;
  state.status.active = 2;
  state.guestTest = {passed:true,online:true,regional:true,clockSkew:true,importedAt:'2026-12-12T09:13:14+08:00',
    checks:{adapter:true,boundary:true,dns:true,proxy:true,gateway:true,cn:true,hk:true,mo:true}};
  const p = await open();
  for (const width of [1320,390]) {
    await p.setViewportSize({width,height:900});
    for (const tab of ['profiles','health']) {
      await p.click('nav a[href="#'+tab+'"]');
      await p.waitForSelector('#'+tab+':visible');
      if (process.env.VMGATE_PREVIEWS) {
        await p.screenshot({path:path.join(process.env.VMGATE_PREVIEWS,tab+'-'+width+'.png'),fullPage:true});
      }
    }
  }
  assert.match(await p.innerText('#exam-note'), /校时/);
  assert.match(await p.innerText('#guest-exam'), /已阻断/);
  assert.match(await p.innerText('#host-exam'), /US/);
  assert.ok(await p.isEnabled('#exam-stop'));
  assert.equal(await p.innerText('#metric-active'),'2');
});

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
  state.startRevision = 'rev-1.0';
  const page = await open();
  await page.click('nav a[href="#overview"]');
  state.startRevision = 'rev-1.1';  // Stop in another tab leaves the configuration untouched.
  await page.click('#power');
  await idle(page);
  assert.deepEqual(requests.at(-1), {action:'start', revision:'rev-1.0'});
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
  await a.click('#network-advanced > summary');
  await a.fill('#listen-port','18777');
  await a.click('details.auth:first-of-type summary');
  await a.fill('#up-pass', 'mock-private-password');
  await b.uncheck('#rule-rows input');
  await b.click('details.auth:first-of-type summary');
  await b.fill('#up-user', 'mock-private-username');
  await b.click('#save');
  await b.click('#dialog-confirm');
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
  await a.click('#dialog-confirm');
  await idle(a);
  assert.deepEqual(requests.at(-1), {action:'save', revision:'rev-2'});
  assert.deepEqual(state.config.allowedRuleIds, []);
});

test('a 409 just before refresh keeps the draft and locks further saves', async t => {
  const {open, requests, state} = await mock(t);
  const page = await open();
  await page.click('#network-advanced > summary');
  await page.fill('#listen-port','18777');
  await page.click('#save');
  await page.waitForSelector('#confirm-dialog[open]');
  state.config.upstream.port = 12345;
  state.revision = 'newer';
  await page.click('#dialog-confirm');
  await idle(page);
  assert.deepEqual(requests, [{action:'save', revision:'rev-1'}]);
  assert.match(await page.innerText('#conflict-remote'), /上游端口/);
  assert.equal(await page.inputValue('#listen-port'), '18777');
  assert.ok(await page.isDisabled('#save'));
  assert.ok(await page.isEnabled('#reload-config'));
  await page.setViewportSize({width:375, height:820});
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
});

test('an unset proxy port stays locked and guided setup focuses the empty field', async t => {
  const {open, state, requests} = await mock(t);
  state.config.upstream.port = null;
  const page = await open();
  assert.equal(await page.locator('#preset, #import-hop').count(),0);
  await page.click('nav a[href="#overview"]');
  await page.click('#relay-detail > summary');
  assert.equal(await page.innerText('#flow-upstream'), '未配置');
  assert.ok(await page.isDisabled('#power'));
  assert.equal(await page.innerText('#checks-count'), '2 / 3');
  assert.ok(await page.isDisabled('#quick-probe'));
  assert.match(await page.innerText('#quick-upstream-hint'),/代理端口/);
  await page.click('#quick-route');
  await page.waitForFunction(() => document.activeElement.id === 'up-port');
  assert.equal(await page.inputValue('#up-port'),'');
  assert.equal(await page.inputValue('#up-host'),'127.0.0.1');
  assert.deepEqual(requests,[]);
});

test('region and second-hop writes pin the version shown at the time of intent', async t => {
  const {open, requests, state} = await mock(t);
  const page = await open();
  await page.click('nav a[href="#overview"]');
  await page.click('#region-toggle');
  await idle(page);
  await page.click('nav a[href="#route"]');
  await page.click('#hop-toggle');
  await page.fill('#hop-host', '8.8.4.4');
  await page.click('#save');
  await page.waitForSelector('#confirm-dialog[open]');
  state.revision = 'other-tab';
  // Simulate an intervening write before the next poll. The review must still pin rev-2.
  await page.click('#dialog-confirm');
  await idle(page);
  assert.ok(await page.isVisible('#config-conflict'));
  assert.equal(await page.inputValue('#hop-host'),'8.8.4.4');
  assert.deepEqual(requests, [{action:'region', revision:'rev-1'}, {action:'save',revision:'rev-2'}]);
});

test('health is timestamped and clears when disconnected, guest receipt is a snapshot', async t => {
  const {open, state} = await mock(t);
  Object.assign(state.health,{linkIntervalMs:50, heartbeat:2, heartbeatValidFor:5});
  const page = await open();
  await page.click('nav a[href="#overview"]');
  assert.ok(await page.isHidden('#health-policy'));
  await page.click('#relay-detail > summary');
  assert.match(await page.innerText('#health-policy'), /50 毫秒.*2 秒.*5 秒.*20 秒.*75 秒/);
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

function monitorFixture(state, traffic) {
  labFixture(state);
  state.status.running = state.status.online = state.observerIssued = true;
  state.identity.name = '网络测试';
  state.status.connectionSession = traffic.session;
  state.config.customRules = [{domain:'docs.example.com',enabled:true},{domain:'app.example.net',enabled:false}];
  state.ruleCatalog = [
    ['claude.ai','Claude 登录和聊天界面'], ['api.anthropic.com','Claude API 请求'],
    ['assets-proxy.anthropic.com','Claude 客户端资源'], ['s-cdn.anthropic.com','静态资源'],
    ['js.hcaptcha.com','加载验证脚本'], ['api.hcaptcha.com','验证接口']
  ].map(([domain,purpose],i) => ({id:domain,domain,purpose,match:'exact',port:443,ipPolicy:i<3?'anthropic':'regional'}));
  state.config.allowedRuleIds = state.ruleCatalog.map(r=>r.id);
  traffic.samples = Array.from({length:60},(_,i) => i%13<5?i%8:1+i%2);
  const now = Date.parse('2026-12-12T15:42:00+08:00');
  const hosts = ['docs.example.com','cdn.example.net','files.example.org','blocked.example.cn','assets.example.org','download.example.net'];
  traffic.rows = hosts.map((host,i) => ({
    id:10-i,sourcePort:49000+i,host,port:443,app:['msedge.exe','curl.exe','Code.exe',null,null,'msedge.exe'][i],
    pid:[2236,6116,7824,null,null,2236][i],startedAt:now-i*2600,uploaded:9130,downloaded:4131313,durationMs:2000,
    state:['active','active','connecting','blocked','blocked','closed'][i],rule:i===0?host:null,canSuggest:i===4,
    reason:i===4?'严格地区策略无法核对加密的 TLS 主机名（ECH），已阻断':i===3?'目标域名属于已封锁地区 CN/HK/MO':'',
    firstByteMs:i<2?23:null, ip:['192.0.2.2','2001:db8::8',null,null,null,'203.0.113.24'][i],connectMs:[183.7,371.2,null,null,null,98][i]
  }));
}

test('unified whitelist validates without writing, filters, remembers disabled entries and requires explicit save', async t => {
  const {open,state,requests,traffic} = await mock(t);
  monitorFixture(state,traffic);
  const p = await open();
  await p.click('nav a[href="#domain-rules"]');
  await p.fill('#custom-domain','*.example.org');
  await p.click('#add-domain');
  await p.waitForSelector('#custom-hint.invalid');
  await p.fill('#custom-domain','DOCS.EXAMPLE.COM.');
  await p.press('#custom-domain','Enter');
  await p.waitForFunction(() => document.querySelector('#custom-hint').textContent.includes('已在'));
  assert.equal(await p.inputValue('#custom-domain'),'');
  assert.equal(await p.inputValue('#rule-query'),'docs.example.com');
  assert.equal(await p.locator('#custom-rows tr:visible').count(),1);
  await p.fill('#custom-domain','API.Example.COM.');
  await p.click('#add-domain');
  await p.waitForSelector('#custom-rows input[value="api.example.com"]');
  await p.click('#rule-filter [data-scope="custom"]');
  assert.equal(await p.locator('#rule-rows tr:visible').count(),0);
  assert.equal(await p.locator('#custom-rows tr:visible').count(),3);
  await p.uncheck('#custom-rows input[value="docs.example.com"]');
  await p.click('#custom-rows [aria-label="移除 app.example.net"]');
  await p.fill('#rule-query','api');
  await p.evaluate(() => refresh());
  assert.equal(requests.length,0);
  assert.equal(await p.locator('#custom-rows tr:visible').count(),1);
  await p.click('#save');
  await p.click('#dialog-confirm');
  await idle(p);
  assert.deepEqual(state.config.customRules,[{domain:'api.example.com',enabled:true},{domain:'docs.example.com',enabled:false}]);
  assert.equal(state.config.allowedRuleIds.length,6);
  await p.click('#custom-rows .remove-rule:visible');
  await p.click('#undo');
  assert.equal(await p.locator('#custom-rows tr').count(),2);
});

test('custom rule draft survives a second tab revision and cannot overwrite it', async t => {
  const {open,state,traffic} = await mock(t);
  monitorFixture(state,traffic);
  const p = await open();
  await p.click('nav a[href="#domain-rules"]');
  await p.uncheck('#custom-rows input[value="docs.example.com"]');
  state.revision = 'different'; state.config.customRules = [];
  await p.evaluate(() => refresh());
  assert.ok(await p.isDisabled('#save'));
  assert.ok(await p.isVisible('#config-conflict'));
  assert.ok(await p.isDisabled('#add-domain'));
  assert.equal(await p.locator('#custom-rows tr').count(),2);
  await p.click('#reload-config');
  await p.click('#dialog-confirm');
  await p.waitForSelector('#custom-rows tr',{state:'detached'});
});

test('traffic filtering, sorting, paused updates and an explicit handoff for ECH only', async t => {
  const {open,state,requests,traffic} = await mock(t);
  monitorFixture(state,traffic);
  const p = await open();
  await p.click('nav a[href="#monitor"]');
  await p.waitForSelector('#watch-rows .watch-row');
  assert.equal(await p.textContent('#watch-ms'),'184 ms');
  assert.equal(await p.textContent('#watch-open'),'3');
  assert.equal(await p.textContent('#watch-blocked'),'2');
  await p.selectOption('#watch-process','msedge.exe');
  assert.equal(await p.locator('.watch-row').count(),2);
  await p.locator('.watch-row .row-toggle').first().click();
  assert.match(await p.locator('.watch-detail:visible').textContent(),/23 ms/);
  await p.selectOption('#watch-process','');
  await p.click('#sort-ms');
  assert.match(await p.locator('.watch-row').first().textContent(),/curl\.exe/);
  for (const q of ['6116','2001:db8::8','cdn.example.net','curl.exe']) {
    await p.fill('#watch-query',q);
    assert.equal(await p.locator('.watch-row').count(),1);
  }
  await p.fill('#watch-query','');
  await p.click('#pause-watch');
  traffic.rows.shift();
  await p.waitForTimeout(1100);
  assert.equal(await p.locator('.watch-row').count(),6);
  await p.click('#pause-watch');
  await p.waitForFunction(() => document.querySelectorAll('.watch-row').length === 5);
  await p.click('#watch-filter [data-scope="blocked"]');
  await p.click('.row-toggle[aria-label*="blocked.example.cn"]');
  assert.equal(await p.locator('.watch-review:visible').count(),0);
  await p.click('.row-toggle[aria-label*="assets.example.org"]');
  await p.click('.watch-review:visible');
  await p.waitForSelector('#custom-domain:visible');
  assert.equal(await p.inputValue('#custom-domain'),'assets.example.org');
  assert.ok(await p.isDisabled('#save'));
  assert.equal(requests.length,0);
});

test('lock or guest change purges a paused view, labels are untrusted text', async t => {
  const {open,state,traffic} = await mock(t);
  monitorFixture(state,traffic);
  traffic.rows[0].app = '<img src=x onerror="bad()">.exe';
  const p = await open();
  await p.click('nav a[href="#monitor"]');
  await p.waitForSelector('.watch-row');
  assert.equal(await p.locator('.watch-row img').count(),0);
  await p.click('#pause-watch');
  await p.click('#watch-lock');
  await idle(p);
  assert.equal(await p.locator('.watch-row').count(),0);
  assert.equal(await p.textContent('#watch-open'),'—');
  assert.ok(await p.isDisabled('#pause-watch'));
  assert.equal(await p.textContent('#empty-title'),'网关已锁定');
});

test('monitor and unified whitelist have usable compact and wide layouts', async t => {
  const {open,state,traffic} = await mock(t);
  monitorFixture(state,traffic);
  const p = await open();
  for (const tab of ['monitor','domain-rules']) {
    await p.click('nav a[href="#'+tab+'"]');
    await p.waitForSelector(tab === 'monitor'?'.watch-row':'#custom-rows tr');
    for (const width of [1350,1024,821,768,650,390,320]) {
      await p.setViewportSize({width,height:880});
      const span = await p.evaluate(() => [document.body.scrollWidth,document.documentElement.clientWidth]);
      assert.ok(span[0]<=span[1],tab+' width '+width+' '+span);
      if (process.env.VMGATE_PREVIEW_DIR && [1350,821,390,320].includes(width)) {
        await p.screenshot({path:path.join(process.env.VMGATE_PREVIEW_DIR,tab+'-'+width+'.png'),fullPage:true});
      }
    }
  }
});

test('RC4 rules-only save excludes hidden network edits and leaves the route draft intact', async t => {
  const {open,state,traffic,requests,bodies}=await mock(t);
  monitorFixture(state,traffic);
  const p=await open();
  await p.click('#network-advanced > summary');
  await p.fill('#listen-port','18555');
  await p.click('details.auth:first-of-type summary');
  await p.fill('#up-pass','fake-private-draft');
  await p.click('nav a[href="#domain-rules"]');
  assert.ok(await p.isDisabled('#save'));
  await p.uncheck('#custom-rows input[value="docs.example.com"]');
  await p.click('#save');
  await p.waitForSelector('#confirm-dialog[open]');
  assert.match(await p.innerText('#dialog-body'),/监听端口/);
  assert.doesNotMatch(await p.innerText('#dialog-body'),/fake-private/);
  await p.keyboard.press('Escape');
  assert.equal(requests.length,0);
  await p.click('#save-bottom');
  await p.click('#dialog-confirm');
  await idle(p);
  assert.equal(requests.length,1);
  assert.equal(requests[0].action,'save-rules');
  assert.deepEqual(Object.keys(bodies[0]).sort(),['allowedRuleIds','customRules','revision']);
  assert.equal(state.config.customRules[0].enabled,false);
  assert.equal(state.config.listenPort,18443);
  assert.ok(await p.isDisabled('#save'));
  await p.click('nav a[href="#route"]');
  assert.equal(await p.inputValue('#listen-port'),'18555');
  assert.equal(await p.inputValue('#up-pass'),'fake-private-draft');
  assert.ok(await p.isEnabled('#save'));
  await p.click('#save');
  await p.waitForSelector('#confirm-dialog[open]');
  assert.match(await p.innerText('#dialog-body'),/回执/);
  await p.keyboard.press('Escape');
  await p.click('#undo');
  assert.equal(await p.inputValue('#listen-port'),'18443');
  assert.equal(await p.isChecked('#custom-rows input[value="docs.example.com"]'),false);
});

test('RC4 invalid hidden port does not stop a rules-only save and a stale revision cannot overwrite', async t=>{
  const {open,state,traffic,requests}=await mock(t);
  monitorFixture(state,traffic);
  const p=await open();
  await p.click('#network-advanced > summary');
  await p.fill('#listen-port','');
  await p.click('nav a[href="#domain-rules"]');
  await p.uncheck('#rule-rows input[value="claude.ai"]');
  await p.click('#save');
  await p.waitForSelector('#confirm-dialog[open]');
  state.revision='remote';
  await p.click('#dialog-confirm');
  await idle(p);
  assert.equal(requests[0].action,'save-rules');
  assert.equal(state.config.allowedRuleIds.includes('claude.ai'),true);
  assert.ok(await p.isVisible('#config-conflict'));
  assert.equal(await p.inputValue('#listen-port'),'');
});

test('RC4 exact whitelist review never picks a matching subdomain, filters reset for a new profile', async t=>{
  const {open,state,traffic,requests}=await mock(t);
  monitorFixture(state,traffic);
  const target='assets.example.org';
  state.config.customRules=[{domain:'www.'+target,enabled:true},{domain:target,enabled:false}];
  const p=await open();
  await p.click('nav a[href="#monitor"]');
  await p.waitForSelector('.watch-row');
  await p.click('#watch-filter [data-scope=blocked]');
  await p.fill('#watch-query',target);
  await p.locator('.watch-row').filter({hasText:target}).locator('.row-toggle').click();
  await p.click('.watch-review:visible');
  await p.waitForSelector('#custom-domain:visible');
  await p.waitForFunction(h=>document.activeElement?.value===h,target);
  assert.equal(await p.locator('#custom-rows tr:visible').count(),1);
  assert.ok(!await p.isChecked('#custom-rows input[value="'+target+'"]'));
  assert.equal(requests.length,0);
  state.profiles.current='other';
  state.identity.name='next';
  state.status.connectionSession=traffic.session='new';
  state.revision='new';
  traffic.rows=traffic.rows.slice(0,2);
  await p.evaluate(()=>refresh());
  assert.equal(await p.inputValue('#rule-query'),'');
  await p.click('nav a[href="#monitor"]');
  await p.waitForSelector('.watch-row');
  assert.equal(await p.inputValue('#watch-query'),'');
  assert.equal(await p.locator('.watch-row').count(),2);
  assert.equal(await p.locator('#watch-filter [aria-pressed=true]').getAttribute('data-scope'),'all');
});

test('RC4 diagnoses the selected failure separately from the probe and filters failed events', async t=>{
  const {open,state,traffic,requests}=await mock(t);
  monitorFixture(state,traffic);
  state.events=[
    {action:'deny',level:'warning',message:'地区阻断 · example.cn',stage:'policy',time:'2026-12-12T15:40:00+08:00'},
    {action:'error',level:'error',message:'代理连接失败 · sample.example.org',stage:'secondHop',time:'2026-12-12T15:39:59+08:00'}
  ];
  state.config.secondHop={scheme:'socks5',host:'192.0.2.3',port:1080};
  state.verification.upstream={ok:false,failedStage:'dns',message:'解析失败',timingsMs:{total:2000,firstHop:51,dns:2000}};
  traffic.rows[0]={...traffic.rows[0],ip:null,rule:null,state:'error',stage:'secondHop',reason:'上游错误'};
  const p=await open();
  await p.click('nav [href="#monitor"]');
  await p.click('#watch-filter [data-scope=error]');
  await p.click('.watch-row .row-toggle');
  await p.click('.watch-diagnose');
  await p.waitForSelector('#diagnose:visible');
  assert.match(await p.innerText('#fault-selection'),/第二跳/);
  assert.match(await p.innerText('#fault-selection'),/docs\.example\.com/);
  assert.match(await p.innerText('#fault-probe'),/DNS/);
  assert.ok(await p.isVisible('#fault-probe [data-phase="dns"][data-result="failed"]'));
  assert.equal(requests.length,0);
  await p.click('#fault-list button');
  assert.match(await p.innerText('#fault-selection'),/example.cn/);
  assert.doesNotMatch(await p.innerText('#fault-selection'),/docs\.example\.com/);
  for(const width of [1350,820,390,320]){
    await p.setViewportSize({width,height:850});
    assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    if(process.env.VMGATE_PREVIEW_DIR) await p.screenshot({
      path:path.join(process.env.VMGATE_PREVIEW_DIR,'diagnose-'+width+'.png'),fullPage:true
    });
  }
  await p.click('#fault-retry');
  await idle(p);
  assert.deepEqual(requests,[{action:'probe',revision:'rev-1'}]);
  await p.click('nav a[href="#activity"]');
  await p.selectOption('#log-action','error');
  assert.match(await p.innerText('#all-events'),/sample\.example\.org/);
  assert.doesNotMatch(await p.innerText('#all-events'),/example\.cn/);
});

test('RC4 diagnostics discard a selected flow on lock, profile switch and disconnect', async t=>{
  const {open,state,traffic,requests}=await mock(t);
  monitorFixture(state,traffic);
  state.events=[{action:'error',level:'error',time:1720000000,stage:'firstHop',message:'<svg onload=bad()> 旧事件'}];
  const p=await open();
  await p.click('nav a[href="#monitor"]');
  await p.locator('.watch-row').filter({hasText:'blocked.example.cn'}).locator('.row-toggle').click();
  await p.click('.watch-diagnose');
  await p.waitForSelector('#diagnose:visible');
  assert.match(await p.innerText('#fault-selection'),/blocked\.example\.cn/);
  const lock=p.waitForResponse(origin + '/api/stop');
  await p.click('#fault-lock');
  await lock;
  await idle(p);
  assert.doesNotMatch(await p.innerText('#fault-selection'),/blocked\.example\.cn/);
  assert.ok(await p.isDisabled('#fault-lock'));
  assert.match(await p.innerText('#fault-selection'),/<svg onload=bad/);
  assert.equal(await p.locator('#fault-selection svg,#fault-list svg').count(),0);
  state.profiles.current='next';
  state.revision='next-rev';
  state.status.connectionSession=null;
  state.events=[{action:'deny',level:'warning',time:1720000041,stage:'policy',message:'另一档案'}];
  state.verification.upstream={ok:false,message:'尚未检查'};
  await p.evaluate(()=>refresh());
  assert.doesNotMatch(await p.innerText('#diagnose'),/旧事件/);
  assert.match(await p.innerText('#fault-list'),/另一档案/);
  assert.equal(await p.locator('#fault-probe [data-result="passed"]').count(),0);
  await p.evaluate(()=>disconnected(''));
  assert.ok(await p.isDisabled('#fault-retry'));
  assert.doesNotMatch(await p.innerText('#diagnose'),/另一档案|旧事件/);
  assert.deepEqual(requests.map(r=>r.action),['stop']);
});

test('RC4 old data warning and draft do not initiate network probes', async t=>{
  const {open,state,traffic,requests}=await mock(t);
  monitorFixture(state,traffic);
  state.country.version='2000-01';
  const p=await open();
  await p.click('nav a[href="#overview"]');
  assert.match(await p.innerText('#database-age'),/自然月/);
  assert.ok(await p.isVisible('#database-age'));
  state.country.version='unavailable';
  await p.evaluate(()=>refresh());
  assert.ok(await p.isHidden('#database-age'));
  await p.click('nav a[href="#route"]');
  await p.fill('#up-port','12451');
  await p.click('nav a[href="#diagnose"]');
  assert.ok(await p.isDisabled('#fault-retry'));
  assert.match(await p.innerText('#fault-test-help'),/草稿/);
  assert.ok(await p.isEnabled('#fault-lock'));
  assert.deepEqual(requests,[]);
});

test('RC4 a concurrent revision returned with a rules save cannot rebase a draft onto another tab', async t=>{
  const {open,state,traffic,requests}=await mock(t);
  monitorFixture(state,traffic);
  const p=await open();
  await p.click('#network-advanced > summary');
  await p.fill('#listen-port','18555');
  await p.click('nav a[href="#domain-rules"]');
  await p.uncheck('#custom-rows input[value="docs.example.com"]');
  await p.route(origin + '/api/save-rules',route=>{
    state.revision='changed-after-save';
    state.config.upstream.port=3456;
    return route.fulfill({json:{ok:true,savedRevision:'local-version',state}});
  });
  await p.click('#save');
  await p.click('#dialog-confirm');
  await idle(p);
  assert.ok(await p.isVisible('#config-conflict'));
  assert.equal(await p.inputValue('#listen-port'),'18555');
  assert.ok(await p.isDisabled('#save-bottom'));
  await p.click('nav a[href="#route"]');
  assert.ok(await p.isDisabled('#save'));
  assert.deepEqual(requests,[]);
});

async function previewRc5(p,name,widths=[1360,820,390,320]) {
  for (const width of widths) {
    await p.setViewportSize({width,height:width>820?960:840});
    await p.evaluate(()=>document.fonts.ready);
    const overflow=await p.evaluate(()=>document.documentElement.scrollWidth-innerWidth);
    assert.ok(overflow<=1,name+' overflows at '+width+' by '+overflow);
    if (process.env.VMGATE_PREVIEW_DIR)
      await p.screenshot({path:path.join(process.env.VMGATE_PREVIEW_DIR,name+'-'+width+'.png'),fullPage:true});
  }
}

test('duplicate at the custom rule limit preserves a disabled entry and another pending edit', async t=>{
  const {open,state,requests,traffic,bodies}=await mock(t);
  monitorFixture(state,traffic);
  state.customLimit=2;
  const p=await open();
  await p.click('nav a[href="#domain-rules"]');
  await p.uncheck('#custom-rows input[value="docs.example.com"]');
  await p.fill('#custom-domain','DOCS.Example.com.');
  await p.click('#add-domain');
  await p.waitForFunction(()=>document.querySelector('#custom-hint').textContent.includes('未勾选'));
  assert.equal(await p.inputValue('#custom-domain'),'');
  assert.equal(await p.locator('#custom-rows input:checked[value="docs.example.com"]').count(),0);
  assert.equal(requests.length,0);
  await p.click('#save');
  await p.click('#dialog-confirm');
  await idle(p);
  assert.deepEqual(requests.map(r=>r.action),['save-rules']);
  assert.equal(bodies[0].customRules.find(r=>r.domain==='docs.example.com').enabled,false);
});

test('Guest guide does not keep the previous profile removal tab on identical networks', async t=>{
  const {open,state}=await mock(t);
  labFixture(state);
  state.guestBuild=3;
  state.status.online=state.status.running=false;
  Object.assign(state.verification.guest,{ok:true,guestBuild:3,platform:'Windows'});
  const p=await open();
  await p.click('nav a[href="#deploy"]');
  await p.click('[data-guest-mode=remove]');
  await p.selectOption('#guest-platform','Linux');
  state.profiles.current='other';
  await p.evaluate(()=>refresh());
  assert.ok(await p.isVisible('#guest-update'));
  assert.ok(await p.isHidden('#guest-remove'));
  assert.equal(await p.inputValue('#guest-platform'),'Windows');
  state.verification.guest.platform='Linux';
  await p.evaluate(()=>refresh());
  assert.equal(await p.inputValue('#guest-platform'),'Linux');
});

test('RC5 matches separate removal kits, rejects downgrade and hides unavailable actions', async t=>{
  const {open,state,requests}=await mock(t);
  labFixture(state);
  state.guestBuild=3;
  state.status.online=state.status.running=false;
  state.verification.guest.guestBuild=3;
  const p=await open();
  await p.click('nav a[href="#deploy"]');
  await p.waitForSelector('#guest-update:visible');
  assert.match(await p.innerText('#guest-version-note'),/G3/);
  assert.match(await p.innerText('#guest-update'),/Windows-Setup/);
  assert.doesNotMatch(await p.innerText('#guest-update'),/linux-setup/);
  await p.selectOption('#guest-platform','Linux');
  assert.match(await p.innerText('#guest-update'),/linux-setup/);
  assert.doesNotMatch(await p.innerText('#guest-update'),/Windows-Setup/);
  await p.evaluate(()=>refresh());
  assert.equal(await p.inputValue('#guest-platform'),'Linux');
  await p.selectOption('#guest-platform','Windows');
  await previewRc5(p,'guest-guide');
  await p.click('[data-guest-mode=remove]');
  assert.ok(await p.isHidden('#guest-kit-actions'));
  assert.equal(await p.isDisabled('#removal-kit'),false);
  await previewRc5(p,'uninstall',[1360,390,320]);
  const download=p.waitForEvent('download');
  await p.click('#removal-kit');
  assert.equal((await download).suggestedFilename(),'VMGate-Guest-Remove-G3.zip');
  await idle(p);
  assert.deepEqual(requests.map(r=>r.action),['removal-kit']);
  state.status.running=true;
  await p.evaluate(()=>refresh());
  assert.equal(await p.isDisabled('#removal-kit'),true);
  state.status.running=false;state.verification.guest.guestBuild=4;
  await p.evaluate(()=>refresh());
  assert.equal(await p.isDisabled('#kit'),true);
  await p.click('[data-guest-mode=remove]');
  assert.equal(await p.isDisabled('#removal-kit'),true);
  assert.match(await p.innerText('#removal-note'),/原部署包/);
  assert.deepEqual(requests.map(r=>r.action),['removal-kit']);
});

test('RC5 config comparison cancels stale reviews, never puts a password into displayed changes', async t=>{
  const {open,state,requests,previews,proofs}=await mock(t);
  const p=await open();
  await p.click('#network-advanced > summary');
  await p.fill('#listen-port','18922');
  await p.click('details.auth:first-of-type summary');
  await p.fill('#up-pass','fixture-pass-never-shown');
  await p.click('#save');
  await p.waitForSelector('#confirm-dialog.change-review[open]');
  assert.equal(previews.length,1);
  assert.equal(previews[0].target,'save');
  assert.equal(requests.length,0);
  assert.match(await p.innerText('#dialog-body'),/18922/);
  assert.doesNotMatch(await p.innerText('#confirm-dialog'),/fixture-pass-never-shown/);
  await previewRc5(p,'review',[1360,390,320]);
  state.revision='changed-elsewhere';
  await p.evaluate(()=>refresh());
  await p.waitForSelector('#confirm-dialog',{state:'hidden'});
  assert.equal(proofs.length,0);
  assert.equal(requests.length,0);
  assert.equal(await p.inputValue('#listen-port'),'18922');
});

function historyFixture(state,versions) {
  versions.push({allowedRuleIds:[],customRules:[{domain:'history.example.com',enabled:true}],
    replacedAt:'2026-12-12T11:40:00Z', rows:[{label:'history.example.com',kind:'custom',before:'无',after:'启用'}]});
  state.ruleHistory.count=versions.length;
}

test('RC5 history loads only as draft and commits only explicitly reviewed rules',async t=>{
  const {open,state,requests,previews,versions,bodies,proofs}=await mock(t);
  historyFixture(state,versions);
  const p=await open();
  await p.fill('#up-port','12467');
  await p.click('nav a[href="#domain-rules"]');
  await p.click('#rule-history summary');
  await p.waitForSelector('#history-load:enabled');
  await previewRc5(p,'history',[1360,390,320]);
  await p.click('#history-load');
  assert.equal(requests.length,0);
  assert.deepEqual(state.config.customRules,[]);
  assert.equal(await p.locator('#custom-rows input[value="history.example.com"]').count(),1);
  await p.click('#save');
  await p.waitForSelector('#confirm-dialog[open]');
  assert.deepEqual(Object.keys(previews[0].draft).sort(),['allowedRuleIds','customRules']);
  await p.click('#dialog-confirm');
  await idle(p);
  assert.deepEqual(requests.map(r=>r.action),['save-rules']);
  assert.equal(proofs[0],'a'.repeat(88));
  assert.deepEqual(bodies[0].customRules,versions[0].customRules);
  assert.equal(state.config.upstream.port,12450);
  await p.click('nav a[href="#route"]');
  assert.equal(await p.inputValue('#up-port'),'12467');
});

test('RC5 clearing inactive history keeps current rules and requires a locked guest',async t=>{
  const {open,state,requests,versions}=await mock(t);
  historyFixture(state,versions);
  state.status.online=state.status.running=true;
  const p=await open();
  await p.click('nav a[href="#domain-rules"]');
  await p.click('#rule-history summary');
  await p.waitForSelector('#history-clear:visible');
  assert.ok(await p.isDisabled('#history-clear'));
  state.status.online=state.status.running=false;
  await p.evaluate(()=>refresh());
  await p.click('#history-clear');
  await p.click('#dialog-confirm');
  await idle(p);
  assert.deepEqual(requests.map(r=>r.action),['clear-rule-history']);
  assert.equal(versions.length,0);
  assert.deepEqual(state.config.allowedRuleIds,['example']);
  assert.deepEqual(state.config.customRules,[]);
});

test('RC5 app and host groups preserve port identity, unknown apps and latency samples',async t=>{
  const {open,state,traffic,requests}=await mock(t);
  monitorFixture(state,traffic);
  traffic.rows[3].attribution='pending';
  traffic.rows.push({...traffic.rows[0],id:55,port:8443,connectMs:null,app:'MSEDGE.EXE',state:'error',reason:'测试异常'});
  const p=await open();
  await p.click('nav a[href="#monitor"]');
  await p.waitForSelector('#watch-rows .watch-row');
  await p.click('[data-mode=app]');
  assert.equal(await p.locator('.group-row').count(),5);
  assert.match(await p.innerText('#group-rows'),/识别中/);
  assert.match(await p.innerText('#group-rows'),/未识别/);
  await p.selectOption('#group-order','latency');
  assert.match(await p.locator('.group-row').first().innerText(),/curl\.exe/);
  const edge=p.locator('.group-row').filter({hasText:/msedge.exe/i});
  assert.match(await edge.innerText(),/141 ms/);
  await previewRc5(p,'applications');
  await edge.click();
  assert.equal(await p.locator('.watch-row').count(),3);
  await p.click('#group-return');
  await p.click('[data-mode=host]');
  assert.equal(await p.locator('.group-row').count(),7);
  await p.fill('#watch-query','docs.example.com');
  assert.equal(await p.locator('.group-row').count(),2);
  await p.locator('.group-row').filter({hasText:':8443'}).click();
  assert.equal(await p.locator('.watch-row').count(),1);
  await p.click('#group-return');
  await p.fill('#watch-query','');
  await previewRc5(p,'targets',[1360,390]);
  state.status.running=state.status.online=false;
  await p.evaluate(()=>refresh());
  await p.waitForSelector('#group-rows .group-row',{state:'detached'});
  assert.equal(await p.innerText('#group-origin'),'');
  assert.equal(requests.length,0);
});

test('v1.3.1 the three setup steps can be operated on the overview without a settings detour', async t => {
  const {open,state,requests}=await mock(t);
  state.verification={host:{ok:false,message:'尚未检查'},guest:{ok:false,message:'尚未检查'},upstream:{ok:false,message:'尚未检查'}};
  const p=await open();
  await p.setViewportSize({width:1280,height:720});
  await p.click('nav [href="#overview"]');
  await p.waitForSelector('#overview');
  assert.equal(await p.locator('#overview [data-step]').count(),3);
  for (const id of ['quick-audit','quick-harden','quick-kit','quick-attest','quick-probe','quick-route']) {
    const action=p.locator('#overview #'+id);
    assert.ok(await action.isVisible(),id);
    const box=await action.boundingBox();
    assert.ok(box.y+box.height<=720, id+' must be above the fold');
  }
  assert.ok(await p.isDisabled('#quick-kit'));
  assert.ok(await p.isDisabled('#power'));
  await p.click('#quick-audit'); await idle(p);
  assert.deepEqual(requests.map(x=>x.action),['audit']);
  await p.click('#quick-harden');await p.waitForSelector('#confirm-dialog[open]');
  await p.click('#confirm-dialog button[value=cancel]');await idle(p);
  assert.deepEqual(requests.map(x=>x.action),['audit']);
  state.verification.host={ok:true};await p.evaluate(()=>refresh());
  assert.ok(await p.isEnabled('#quick-kit'));
  const [chooser]=await Promise.all([p.waitForEvent('filechooser'), p.click('#quick-attest')]);
  await chooser.setFiles({name:'VMGate-Receipt.json',mimeType:'application/json',buffer:Buffer.from('{"schema":1}')});
  await p.waitForFunction(()=>!pending && !fetching && !document.getElementById('notice').hidden);
  await p.click('#quick-probe');await idle(p);
  assert.deepEqual(requests.map(x=>x.action),['audit','guest','probe']);
  assert.ok(await p.isVisible('#overview'));
});

test('v1.3.1 a failed check takes the user to its control without writing anything', async t => {
  const {open,state,requests}=await mock(t);
  state.verification.host={ok:false,message:'宿主隔离未通过',checks:[{id:'adapter',ok:false,label:'隔离网卡与地址'}]};
  state.verification.upstream={ok:false,failedStage:'firstHop',message:'第一跳未连接'};
  const p=await open();
  await p.click('nav [href="#overview"]');
  await p.waitForSelector('#overview');
  assert.equal(await p.locator('#overview [data-step="host"] [data-help]').count()>=1,true);
  await p.locator('#overview [data-step="host"] [data-help]').first().click();
  await p.waitForFunction(()=>location.hash==='#route' && document.activeElement.id==='interface');
  await p.click('nav [href="#overview"]');
  await p.locator('#overview [data-step="upstream"] [data-help]').first().click();
  await p.waitForFunction(()=>location.hash==='#route' && document.activeElement.id==='up-host');
  assert.deepEqual(requests,[]);
});

test('v1.3.1 repeated unchanged polling leaves the active setup button and hidden histories intact', async t=>{
  const {open,state}=await mock(t);
  labFixture(state);
  state.events=Array.from({length:100},(_,i)=>({action:'system',level:'info',message:'sample '+i,time:'2026-12-12T09:12:10+08:00'}));
  const p=await open();
  await p.click('nav [href="#overview"]'); await p.waitForSelector('#overview');
  const metrics=await p.evaluate(async()=>{
    const observer=new MutationObserver(()=>{});
    let modifications=0, hidden=0;
    observer.observe(document.querySelector('main'), {childList:true,subtree:true});
    let start=performance.now();
    for(let i=0;i<15;i++){
      accept(structuredClone(state));
      for(const m of observer.takeRecords()){
        modifications+=m.addedNodes.length;
        if(m.target.closest?.('#all-events, #metric-chart, #rules-table')) hidden+=m.addedNodes.length;
      }
    }
    const elapsed=performance.now()-start;
    observer.disconnect();
    return {hidden,modifications,elapsed:Math.round(elapsed*100)/100};
  });
  console.log('Repaint budget before/after '+JSON.stringify(metrics));
  assert.equal(metrics.hidden,0);
  assert.ok(metrics.modifications<500);
});

test('v1.3.1 notice maps an MSI path change to isolation and a port conflict expands advanced settings', async t => {
  const {open,state,requests}=await mock(t);
  const p=await open();
  await p.click('nav a[href="#overview"]');
  let count=0;
  await p.route('**/api/audit',async route=>{
    count++;
    state.verification.host={ok:false,message:'隔离检查未通过',checks:[{id:'ruleGateway',ok:false}]};
    await route.fulfill({status:400,json:{message:'宿主检查失败',state}});
  });
  await p.click('#quick-audit');await p.waitForSelector('#notice.failure .repair-link');
  await idle(p);
  assert.match(await p.innerText('#quick-host-hint'),/程序.*端口/);
  state.verification.host.checks[0].reason='programMismatch';
  await p.evaluate(()=>refresh());
  assert.match(await p.innerText('#quick-host-hint'),/安装位置.*断开虚拟网线/);
  await p.click('#notice.failure .repair-link');
  await p.waitForFunction(()=>location.hash==='#deploy' && document.activeElement.id==='harden');
  assert.ok(!await p.isVisible('dialog[open]'));
  assert.equal(count,1);
  state.verification.host.checks[0]={id:'listener',ok:false};
  await p.evaluate(()=>refresh());
  await p.click('nav [href="#overview"]');await p.click('#quick-host-hint');
  await p.waitForFunction(()=>location.hash==='#route' && document.activeElement.id==='listen-port');
  assert.ok(await p.isVisible('#listen-port'));
  assert.deepEqual(requests,[]);
});

test('v1.3.1 protection holds and loss of connection always supersede the overview shortcuts', async t => {
  const {open,state,requests}=await mock(t);
  labFixture(state); state.diagnosticHold=true;
  const p=await open();
  await p.click('nav [href="#overview"]');
  assert.ok(await p.isDisabled('#power'));
  assert.ok(await p.isDisabled('#quick-attest'));
  await p.click('#setup-issue');
  await p.waitForFunction(()=>location.hash==='#health' && document.activeElement.id==='run-checkup');
  state.diagnosticHold=false;state.receiptReview=true;
  await p.evaluate(()=>refresh());
  await p.click('nav [href="#overview"]');await p.click('#setup-issue');
  await p.waitForFunction(()=>location.hash==='#deploy' && document.activeElement.id==='attest');
  await p.click('nav [href="#overview"]');await p.evaluate(()=>disconnected());
  for (const id of ['quick-kit','quick-attest','quick-audit','quick-probe','quick-harden','power']) assert.ok(await p.isDisabled('#'+id),id);
  assert.doesNotMatch(await p.innerText('#overview-checks'),/已通过|已匹配|剩余/);
  assert.deepEqual(requests,[]);
});

test('v1.3.1 global lock is reachable from settings and does not submit an edited draft',async t=>{
  const {open,state,requests}=await mock(t);
  state.status.running=state.status.online=true;
  const p=await open();
  await p.setViewportSize({width:390,height:720});
  await p.fill('#up-host','127.0.0.2');
  await p.evaluate(()=>window.scrollTo(0,document.body.scrollHeight));
  const lock=p.locator('#global-lock');
  await lock.waitFor({state:'visible'});
  assert.ok((await lock.boundingBox()).y<80);
  await lock.click();await idle(p);
  assert.deepEqual(requests.map(x=>x.action),['stop']);
  assert.equal(await p.inputValue('#up-host'),'127.0.0.2');
  assert.ok(await lock.isHidden());
});

test('v1.3.1 recent error and diagnostics focus the intended hop and never enable it themselves', async t => {
  const {open,state,requests}=await mock(t);
  state.events=[{action:'error',level:'error',stage:'secondHop',message:'验证失败',time:'2026-12-12T09:12:10+08:00'}];
  const p=await open();
  await p.click('nav [href="#overview"]');
  await p.click('#recent-events .repair-link');
  await p.waitForFunction(()=>document.activeElement.id==='hop-toggle');
  assert.equal(await p.getAttribute('#hop-toggle','aria-checked'),'false');
  state.config.secondHop={scheme:'socks5',host:'203.0.113.9',port:1050};
  state.revision='rev-2';
  await p.evaluate(()=>refresh());
  await p.click('nav [href="#diagnose"]');
  await p.click('#fault-selection .repair-link');
  await p.waitForFunction(()=>document.activeElement.id==='hop-host');
  assert.deepEqual(requests,[]);
});

test('v1.3.1 a local listener problem leads to its exact field even under the upstream gate', async t => {
  const {open,state,requests}=await mock(t);
  state.verification.upstream={ok:false,failedStage:'firstHop',message:'宿主监听地址已失效，请检查隔离网卡。'};
  const p=await open();
  await p.click('nav [href="#overview"]');
  await p.click('#quick-upstream-hint');
  await p.waitForFunction(()=>location.hash==='#route' && document.activeElement.id==='listen-ip');
  state.verification.upstream.message='本机上游代理已停止监听，请先启动代理并核对端口。';
  await p.evaluate(()=>refresh());
  await p.click('nav [href="#overview"]');
  await p.click('#quick-upstream-hint');
  await p.waitForFunction(()=>location.hash==='#route' && document.activeElement.id==='up-port');
  assert.deepEqual(requests,[]);
});

function ruleFixture(state, traffic) {
  monitorFixture(state, traffic);
  state.guestBuild = 5;
  state.temporaryMinutes = [15,60];
  state.country = {ready:true,version:'2026-12',records:711243};
  state.ruleSources = {domains:{ready:true,ruleCount:6857,version:'测试资料'},ingressCount:2,
    domainSha256:'1'.repeat(64),countryCsvSha256:'2'.repeat(64)};
  const lastAt = Date.now() - 10000;
  state.ruleActivity = {
    hits:{'docs.example.com':{count:9,lastAt},'claude.ai':{count:4,lastAt}},
    denied:[{domain:'one.google.com',count:12,lastAt},{domain:'cdn.example.net',count:3,lastAt}]
  };
}

test('v1.3-rc.1 keeps draft edits during automatic review, resyncs safely, then requires confirmation', async t => {
  const {open,state,traffic,requests,previews}=await mock(t);
  ruleFixture(state,traffic);
  state.status.busy=state.status.reviewingLink=true;
  const p=await open();
  await p.click('nav a[href="#domain-rules"]');
  assert.match(await p.innerText('#rule-feedback-text'),/可以编辑草稿/);
  assert.equal(await p.isEnabled('#global-lock'),true);
  await p.fill('#custom-domain','one.google.com');
  await p.click('#add-domain');
  await p.waitForSelector('#custom-rows input[value="one.google.com"]');
  assert.ok(await p.isDisabled('#save'));
  await p.uncheck('#rule-rows input[value="claude.ai"]');
  await p.click('#custom-rows [aria-label="移除 app.example.net"]');
  await p.evaluate(()=>submitForm());
  assert.deepEqual([previews,requests],[[],[]]);
  if (process.env.VMGATE_PREVIEW_DIR) await p.screenshot({path:path.join(process.env.VMGATE_PREVIEW_DIR,'review.png'),fullPage:true});
  state.status.busy=state.status.reviewingLink=false;
  await p.click('#rule-refresh');
  await p.waitForSelector('#save:enabled');
  assert.equal(await p.isChecked('#rule-rows input[value="claude.ai"]'),false);
  assert.equal(await p.locator('#custom-rows tr').count(),2);
  await p.click('#save');
  await p.waitForSelector('#confirm-dialog[open]');
  assert.equal(previews[0].target,'save-rules');
  assert.deepEqual(previews[0].draft.customRules[0],{domain:'one.google.com',enabled:true});
  assert.deepEqual(requests,[]);
  await p.keyboard.press('Escape');
  await idle(p);
  assert.equal(await p.isEnabled('#save'),true);
  state.status.busy=true;
  await p.evaluate(()=>refresh());
  state.status.busy=false;
  await p.evaluate(()=>window.dispatchEvent(new Event('focus')));
  await p.waitForSelector('#save:enabled');
  assert.deepEqual(requests,[]);
});

test('v1.3-rc.1 recent ECH denial can be reviewed without granting and temporary deadlines survive a rules-only save', async t=>{
  const {open,state,traffic,requests,bodies,previews}=await mock(t);
  ruleFixture(state,traffic);
  const p=await open();
  await p.click('nav a[href="#domain-rules"]');
  await p.click('#recent-ech summary');
  await p.click('#denied-list [aria-label="带入核对 one.google.com"]');
  assert.equal(await p.inputValue('#custom-domain'),'one.google.com');
  assert.equal(await p.isEnabled('#save'),false);
  await p.selectOption('#rule-duration','15');
  assert.ok(await p.isVisible('#rule-timing'));
  await p.press('#custom-domain','Enter');
  await p.waitForSelector('#custom-rows input[data-until]');
  await p.click('#rule-filter [data-scope="temporary"]');
  assert.equal(await p.locator('#custom-rows tr:visible').count(),1);
  assert.match(await p.innerText('#custom-rows tr:visible'),/临时至/);
  await p.click('#save');
  await p.waitForSelector('#confirm-dialog[open]');
  const grant=previews[0].draft.customRules[0];
  assert.ok(Math.abs(grant.expiresAt - Date.now()/1000 - 900)<15);
  assert.match(await p.innerText('#dialog-body'),/临时规则/);
  assert.deepEqual(requests,[]);
  await p.click('#dialog-confirm');
  await idle(p);
  assert.equal(bodies[0].customRules[0].expiresAt,grant.expiresAt);
  assert.equal(state.config.blockRegions,true);
  assert.equal(state.status.online,false);
  assert.ok(await p.isVisible('#rule-return'));
  assert.equal(await p.locator('#denied-list button').count(),0);
  state.expiredRules=['one.google.com'];
  await p.evaluate(()=>refresh());
  const field=p.locator('#custom-rows input[value="one.google.com"]');
  assert.ok(await field.isDisabled());
  assert.equal(await field.isChecked(),false);
  assert.match(await p.innerText('#custom-rows'),/已到期/);
  assert.equal(await p.evaluate(()=>dirty),false);
  await p.click('#custom-rows [aria-label="移除 one.google.com"]');
  assert.equal(await p.isEnabled('#save'),true);
});

test('v1.3-rc.1 search is separate from add and unconfirmed deadlines never become permanent',async t=>{
  const {open,state,traffic,requests,previews}=await mock(t);
  ruleFixture(state,traffic);
  const p=await open();
  await p.click('nav a[href="#domain-rules"]');
  await p.fill('#rule-query','one.google.com');
  assert.equal(await p.inputValue('#custom-domain'),'');
  await p.click('#rule-from-search');
  await p.selectOption('#rule-duration','60');
  await p.route('**/api/check-rule',r=>r.fulfill({json:{domain:'one.google.com'}}));
  await p.click('#add-domain');
  await p.waitForSelector('#custom-hint.invalid');
  assert.match(await p.innerText('#custom-hint'),/未确认所选时长/);
  assert.equal(await p.inputValue('#custom-domain'),'one.google.com');
  assert.equal(await p.locator('#custom-rows tr').count(),2);
  assert.deepEqual([requests,previews],[[],[]]);
});

test('v1.3-rc.1 shows actual rule hits, no sensitive data after loss, and supports narrow screens',async t=>{
  const {open,state,traffic,requests}=await mock(t);
  ruleFixture(state,traffic);
  const p=await open();
  await p.click('nav a[href="#domain-rules"]');
  await p.click('#recent-ech summary');
  await p.click('#rule-sources summary');
  assert.match(await p.innerText('#source-list'),/6,857/);
  assert.match(await p.innerText('#rule-rows tr:first-child .rule-hits'),/4 次/);
  assert.match(await p.innerText('#custom-rows tr:first-child .rule-hits'),/9 次/);
  await p.locator('#denied-list button').first().click();
  await p.selectOption('#rule-duration','60');
  await p.click('#add-domain');
  await p.waitForSelector('#custom-rows input[data-until]');
  for (const width of [1350,1024,821,768,701,650,600,390,320]) {
    await p.setViewportSize({width,height:880});
    const sizes=await p.evaluate(()=>[document.documentElement.scrollWidth,document.documentElement.clientWidth]);
    assert.equal(sizes[0],sizes[1],'width '+width+' '+sizes);
    if (process.env.VMGATE_PREVIEW_DIR && [1350,821,390,320].includes(width)) {
      await p.evaluate(()=>window.scrollTo(0,0));
      await p.screenshot({path:path.join(process.env.VMGATE_PREVIEW_DIR,'whitelist-'+width+'.png')});
    }
  }
  await p.evaluate(()=>disconnected());
  assert.equal(await p.locator('#denied-list button').count(),0);
  assert.equal(await p.locator('.has-hit').count(),0);
  assert.equal(await p.locator('#custom-rows input[data-until]').count(),1);
  assert.ok(await p.isDisabled('#add-domain'));
  assert.deepEqual(requests,[]);
});

test('v1.3-rc.1 expiry invalidates an open review and cleanup edits the draft only', async t=>{
  const {open,state,traffic,requests}=await mock(t);
  ruleFixture(state,traffic);
  const p=await open();
  await p.click('nav [href="#domain-rules"]');
  await p.selectOption('#rule-duration','15');
  await p.fill('#custom-domain','one.google.com');
  await p.click('#add-domain');
  await p.waitForSelector('#custom-rows input[data-until]');
  await p.click('#save');
  await p.waitForSelector('#confirm-dialog[open]');
  await p.evaluate(()=>{
    const now=Date.now();
    Date.now=()=>now+901000;
    rulePanel.tick();
  });
  await idle(p);
  assert.equal(await p.isVisible('#confirm-dialog'),false);
  assert.equal(await p.isDisabled('#save'),true);
  assert.match(await p.innerText('#rule-feedback-text'),/已到期/);
  await p.click('#clear-expired');
  assert.equal(await p.locator('#custom-rows tr').count(),2);
  assert.equal(await p.evaluate(()=>dirty),false);
  assert.deepEqual(requests,[]);
});

test('v1.3-rc.1 heartbeat timeouts navigate to the probe and second-hop auth navigates to its own credentials',async t=>{
  const {open,state,requests}=await mock(t);
  state.config.secondHop={scheme:'socks5',host:'192.0.2.15',port:1080,usernameSet:true,passwordSet:true};
  state.verification.upstream={ok:false,heartbeatFailure:'timeout',failedStage:'exit',message:'出口心跳超时，已锁网。'};
  state.events=[{...state.verification.upstream,action:'lock',level:'error',time:'2026-12-12T09:12:10+08:00'}];
  const p=await open();
  await p.click('nav [href="#overview"]');
  await p.click('#quick-upstream-hint');
  await p.waitForFunction(()=>location.hash==='#deploy' && document.activeElement.id==='probe');
  await p.click('nav [href="#overview"]');
  await p.click('#recent-events .repair-link');
  await p.waitForFunction(()=>location.hash==='#deploy' && document.activeElement.id==='probe');
  state.verification.upstream={ok:false,heartbeatFailure:'auth',failedStage:'secondHop',message:'代理拒绝认证，已锁网。'};
  state.events=[{...state.verification.upstream,action:'lock',level:'error',time:'2026-12-12T09:12:11+08:00'}];
  await p.evaluate(()=>refresh());
  await p.click('nav [href="#overview"]');
  await p.click('#quick-upstream-hint');
  await p.waitForFunction(()=>location.hash==='#route' && document.activeElement.id==='hop-user');
  await p.click('nav [href="#overview"]');
  await p.click('#recent-events .repair-link');
  await p.waitForFunction(()=>location.hash==='#route' && document.activeElement.id==='hop-user');
  state.verification.upstream={ok:false,failureCode:'auth',failedStage:'firstHop',message:'第一跳代理认证未通过。'};
  state.events=[{...state.verification.upstream,action:'lock',level:'error',time:'2026-12-12T09:12:12+08:00'}];
  await p.evaluate(()=>refresh());
  await p.click('nav [href="#overview"]');
  await p.click('#quick-upstream-hint');
  await p.waitForFunction(()=>location.hash==='#route' && document.activeElement.id==='up-user');
  await p.click('nav [href="#overview"]');
  await p.click('#recent-events .repair-link');
  await p.waitForFunction(()=>location.hash==='#route' && document.activeElement.id==='up-user');
  assert.deepEqual(requests,[]);
});

test('S1-03 v2fly expiry reminder matches UTC month boundaries, wording, readiness guards and keeps integrity brief unchanged', async t => {
  const {open, state, traffic, requests} = await mock(t);
  ruleFixture(state, traffic);
  state.country = {ready: true, version: '2026-12', records: 711243};
  state.ruleSources.domains = {ready: true, ok: true, version: 'v2fly-20261210040053+cn-hk-mo-1', ruleCount: 6857};
  const p = await open('2027-02-28T23:59:59Z');
  await p.click('nav [href="#overview"]');
  assert.ok(await p.isHidden('#database-age'));

  await p.clock.setFixedTime(new Date('2027-03-01T00:00:00Z'));
  await p.evaluate(() => refresh());
  assert.ok(await p.isVisible('#database-age'), 'unchanged snapshot still rolls over at UTC month boundary');
  state.country = {ready: true, version: '2027-02', records: 711243};
  await p.evaluate(() => refresh());
  assert.ok(await p.isVisible('#database-age'));
  assert.equal(await p.innerText('#database-age'), '地区域名库已超过两个自然月，部分收录范围可能有变化。请核对新版数据包，当前封锁规则继续生效。');
  await p.click('nav [href="#domain-rules"]');
  assert.equal(await p.innerText('#sources-brief'), '校验通过');

  await p.click('nav [href="#overview"]');
  state.country = {ready: true, version: '2026-12', records: 711243};
  await p.evaluate(() => refresh());
  assert.ok(await p.isVisible('#database-age'));
  assert.equal(await p.innerText('#database-age'), '地区库和地区域名库均已超过两个自然月，部分归属或收录范围可能有变化。请核对新版数据包，当前封锁规则继续生效。');
  await p.click('nav [href="#domain-rules"]');
  assert.equal(await p.innerText('#sources-brief'), '校验通过');

  await p.click('nav [href="#overview"]');
  state.ruleSources.domains = {ready: true, ok: true, version: 'v2fly-20270210040053+cn-hk-mo-1', ruleCount: 6857};
  await p.evaluate(() => refresh());
  assert.ok(await p.isVisible('#database-age'));
  assert.equal(await p.innerText('#database-age'), '地区库已超过两个自然月，部分归属可能有变化。请核对新版数据包，当前封锁规则继续生效。');

  state.country = {ready: false, version: '2026-12', records: 0};
  state.ruleSources.domains = {ready: true, ok: true, version: 'v2fly-20261210040053+cn-hk-mo-1', ruleCount: 6857};
  await p.evaluate(() => refresh());
  assert.ok(await p.isVisible('#database-age'));
  assert.match(await p.innerText('#database-age'), /地区域名库已超过两个自然月/);
  assert.doesNotMatch(await p.innerText('#database-age'), /继续生效/);
  assert.match(await p.innerText('#data-guard'), /IP 地区库/);

  state.country = {ready: true, version: '2027-02', records: 711243};
  state.ruleSources.domains = {ready: false, ok: false, version: 'v2fly-20261210040053+cn-hk-mo-1', ruleCount: 6857};
  await p.evaluate(() => refresh());
  assert.ok(await p.isHidden('#database-age'));

  for (const badVersion of ['测试资料', 'v2fly-20261301000000+cn', 'v2fly-20261210040053extra', null]) {
    state.ruleSources.domains = {ready: true, ok: true, version: badVersion, ruleCount: 6857};
    await p.evaluate(() => refresh());
    assert.ok(await p.isHidden('#database-age'));
  }

  state.country = {ready: true, version: '2026-12', records: 711243};
  state.ruleSources.domains = {ready: true, ok: true, version: 'v2fly-20261210040053+cn-hk-mo-1', ruleCount: 6857};
  await p.evaluate(() => refresh());
  assert.ok(await p.isVisible('#database-age'));
  await p.evaluate(() => disconnected());
  assert.ok(await p.isHidden('#database-age'));
  assert.deepEqual(requests, []);
});

test('RC2 blocks missing domain state and offers a scoped data recheck', async t => {
  const {open,state,requests}=await mock(t);
  const p=await open('2027-03-01T00:00:00Z');
  await p.click('nav [href="#overview"]');
  assert.ok(await p.isEnabled('#power'));
  for (const value of [undefined,{domains:{ready:false}}]) {
    state.ruleSources=value;
    await p.evaluate(() => refresh());
    assert.ok(await p.isDisabled('#power'));
    assert.match(await p.innerText('#data-guard-note'),/地区域名库/);
    assert.doesNotMatch(await p.innerText('#checks-count'),/3\s*\/\s*3/);
  }
  state.ruleSources={domains:{ready:true,version:'v2fly-20261210040053+cn-hk-mo-1'}};
  state.config.blockRegions=false;
  await p.evaluate(() => refresh());
  assert.match(await p.innerText('#database-age'),/已关闭/);
  assert.doesNotMatch(await p.innerText('#database-age'),/继续生效/);
  state.profileError='原档案无法读取，已禁止覆盖。';
  await p.evaluate(() => refresh());
  assert.ok(await p.isDisabled('#power'));
  assert.ok(await p.isDisabled('#save'));
  assert.ok(await p.isDisabled('#up-host'));
  assert.ok(await p.isDisabled('#quick-audit'));
  assert.ok(await p.isHidden('#region-toggle'));
  assert.ok(await p.isVisible('#recheck-data'));
  state.profileError='';
  await p.click('#recheck-data');
  await idle(p);
  assert.deepEqual(requests,[{action:'recheck-data',revision:'rev-1'}]);
  assert.ok(await p.isHidden('#data-guard'));
  assert.ok(await p.isEnabled('#power'));
  assert.ok(await p.isEnabled('#up-host'));
});

test('RC2 HTTP proxy login opens credentials and validates before review', async t => {
  const {open,previews,requests}=await mock(t);
  const p=await open();
  p.setDefaultTimeout(5000);
  await p.click('#hop-toggle');
  await p.selectOption('#hop-scheme','http-basic');
  assert.ok(await p.isVisible('#hop-user'));
  assert.ok(await p.isVisible('#hop-pass'));
  assert.equal(await p.getAttribute('#hop-pass','type'),'password');
  await p.fill('#hop-host','8.8.4.4');
  await p.fill('#hop-port','1080');
  await p.click('#save');
  assert.equal(await p.evaluate(()=>document.activeElement.id),'hop-user');
  await p.fill('#hop-user','fake-user');
  await p.click('#save');
  assert.equal(await p.evaluate(()=>document.activeElement.id),'hop-pass');
  assert.equal(previews.length,0);
  await p.fill('#hop-pass','fake-secret');
  await p.click('#save');
  await p.waitForSelector('#confirm-dialog[open]');
  assert.equal(previews[0].draft.secondHop.scheme,'http-basic');
  assert.doesNotMatch(await p.innerText('#dialog-body'),/fake-user|fake-secret/);
  assert.deepEqual(requests,[]);
});

const {matrix,checkLayout}=require('./ui_layout.cjs');

async function goTo(page,name) {
  await page.click('nav [href="#'+name+'"]');
  await page.waitForSelector('#'+name+':visible');
}
async function followWithKeyboard(page,selector,target) {
  await page.focus(selector);
  await page.keyboard.press('Enter');
  await page.waitForFunction(css=>document.activeElement.matches(css),target);
  const visible=await page.evaluate(()=>{
    const node=document.activeElement;
    const r=node.getBoundingClientRect();
    return getComputedStyle(node).outlineStyle!=='none' &&
      r.top>=document.querySelector('.topbar').getBoundingClientRect().bottom &&
      r.bottom<=innerHeight+1;
  });
  assert(visible,'Focused control must be visible and outlined: '+target);
}

test('G6 overview and diagnosis at four sizes, one-click lock, keyboard-first hop, receipt and region guidance',async t=>{
  const {open,state,traffic,requests}=await mock(t);
  monitorFixture(state,traffic);
  state.identity.name='网络测试 · Windows 11';
  state.identity.live=true;
  state.health.linkActive=state.health.heartbeatActive=true;
  state.config.secondHop={scheme:'socks5',host:'192.0.2.3',port:1080};
  state.verification.upstream.result.exitCountry='SG';
  state.events=[
    {action:'deny',level:'warning',message:'目标域名属于已封锁地区 · blocked.example.cn',stage:'policy',time:'2026-12-12T09:12:45+08:00'},
    {action:'error',level:'error',message:'上游代理未响应 · files.example.org',stage:'secondHop',time:'2026-12-12T09:12:21+08:00'}
  ];
  const p=await open('2026-12-12T09:12:48+08:00');
  await goTo(p,'overview');
  const shell=['.shell','.sidebar','nav','.topbar','main'];
  const overview=[...shell,'#overview','.gateway-sheet','.gateway-facts','#overview-checks','.protection-panel'];
  const diagnose=[...shell,'#diagnose','.fault-trace','.fault-grid','.fault-case','.fault-log','#fault-list'];
  const actions=['#power','#quick-audit','#quick-harden','#quick-kit','#quick-attest','#quick-route','#quick-probe','#region-toggle','#relay-detail summary'];
  await matrix(p,'g6-overview',overview,actions);
  assert.match(await p.innerText('#overview-title'),/Windows 11/);
  assert.equal(await p.innerText('#overview-protection'),'实时监测');
  assert.equal(await p.innerText('#overview-policy'),'已开启');
  await p.focus('#power');
  await p.keyboard.press('Enter');
  await p.waitForFunction(()=>!pending && !fetching && !isOnline());
  assert.equal(state.status.running,false);
  assert.deepEqual(requests.map(item=>item.action),['stop']);

  state.verification.upstream={ok:false,failedStage:'firstHop',failureCode:'timeout',message:'第一跳连接超时，未能建立代理连接。',timingsMs:{firstHop:3500,total:3520}};
  await p.evaluate(()=>refresh());
  await goTo(p,'diagnose');
  const repairs=['#fault-lock','#fault-retry','#fault-probe .repair-link','#fault-selection .repair-link'];
  await matrix(p,'g6-diagnosis',diagnose,repairs);
  await p.setViewportSize({width:320,height:640});
  await followWithKeyboard(p,'#fault-probe .repair-link','#up-host');
  await goTo(p,'diagnose');
  await followWithKeyboard(p,'#fault-selection .repair-link','#relay-detail summary');
  assert(await p.isVisible('#database-status'));
  assert.equal(await p.getAttribute('#region-toggle','aria-checked'),'true');
  state.identity.name='VMGate-Windows-11-'.repeat(10);
  state.events[0].message='目标域名已拒绝 · '+'repeated.'.repeat(22)+'example.cn';
  state.verification.guest={ok:false,message:'来宾回执无效，请重新导入。'};
  state.verification.upstream.message='第一跳超时 · '+'very-long-proxy-name'.repeat(12);
  await p.evaluate(()=>refresh());
  for(const width of [320,650,651,820,821,1050]) {
    await p.setViewportSize({width,height:640});
    await checkLayout(p,[...overview,'.route-diagram','.flow'],['#power','#quick-attest','#quick-probe']);
  }
  await p.setViewportSize({width:320,height:640});
  await followWithKeyboard(p,'[data-step=guest] [data-help]','#attest');
  await goTo(p,'diagnose');
  await checkLayout(p,diagnose,repairs);
  assert.deepEqual(requests.map(item=>item.action),['stop']);
});

test('G6 follows the three setup actions to a manual start, checks protection, rules and the live connection, then locks once',async t=>{
  const {open,state,traffic,requests}=await mock(t);
  monitorFixture(state,traffic);
  state.status.online=state.status.running=false;
  state.verification={host:{ok:false},guest:{ok:false},upstream:{ok:false}};
  const p=await open();
  const calls=[];
  for (const [action,step] of [['audit','host'],['guest','guest'],['probe','upstream']]) {
    await p.route('**/api/'+action,route=>{
      calls.push(action);
      state.verification[step]={ok:true};
      return route.fulfill({json:{ok:true,state}});
    });
  }
  await p.route('**/api/kit',route=>{
    calls.push('kit');
    return route.fulfill({contentType:'application/zip',body:'G6 mock deployment'});
  });
  await p.setViewportSize({width:390,height:800});
  await goTo(p,'overview');
  assert(await p.isDisabled('#power'));
  await p.click('#quick-audit');await idle(p);
  const [download]=await Promise.all([p.waitForEvent('download'),p.click('#quick-kit')]);
  assert.equal(download.suggestedFilename(),'VMGate-Guest.zip');
  await idle(p);
  const [picker]=await Promise.all([p.waitForEvent('filechooser'),p.click('#quick-attest')]);
  await picker.setFiles({name:'VMGate-Receipt.json',mimeType:'application/json',buffer:Buffer.from('{"schema":1}')});
  await p.waitForFunction(()=>!pending && !fetching && state.verification.guest.ok);
  assert(await p.isDisabled('#power'));
  await p.click('#quick-probe');await idle(p);
  assert.deepEqual(calls,['audit','kit','guest','probe']);
  assert.equal(await p.locator('#overview [data-phase=done]').count(),3);
  assert(!state.status.online);
  await p.click('#power');await idle(p);
  assert(state.status.online);
  assert.equal(await p.innerText('#overview-policy'),'已开启');
  await goTo(p,'domain-rules');
  await p.waitForSelector('#custom-rows tr');
  assert.match(await p.innerText('#custom-rows'),/docs\.example\.com/);
  await goTo(p,'monitor');
  await p.waitForSelector('.watch-row');
  assert.match(await p.innerText('#watch-rows'),/blocked\.example\.cn/);
  await p.click('#watch-lock');await idle(p);
  assert(!state.status.online);
  assert.deepEqual(requests.map(item=>item.action),['start','stop']);
});

test('G6 Lite keeps an existing managed route locked while a user edits an external draft and cancels',async t=>{
  const {open,state,requests}=await mock(t);
  labFixture(state);
  state.kernel={available:false};
  state.config.upstream={scheme:'mihomo',host:'192.0.2.1',nodeType:'trojan',port:443,username:''};
  state.config.secondHop={scheme:'socks5',host:'192.0.2.3',port:1080};
  const source=structuredClone(state.config);
  const p=await open();
  await p.setViewportSize({width:320,height:640});
  await goTo(p,'overview');
  for (const id of ['power','quick-probe']) assert(await p.isDisabled('#'+id),id);
  assert.match(await p.innerText('#setup-issue'),/完整包.*外部代理/);
  await followWithKeyboard(p,'#setup-issue','#up-source');
  assert.equal(await p.inputValue('#up-source'),'mihomo');
  assert(await p.isVisible('#kernel-warning'));
  assert(await p.isDisabled('#open-library'));
  await p.selectOption('#up-source','external');
  await p.fill('#up-port','8080');
  assert.equal(await p.inputValue('#hop-host'),'192.0.2.3');
  assert.equal(await p.inputValue('#hop-port'),'1080');
  assert(await p.isEnabled('#up-host') && await p.isEnabled('#save'));
  await p.evaluate(()=>refresh());
  assert.equal(await p.inputValue('#up-source'),'external');
  await checkLayout(p,['main','#route','.route-grid','.hop-card'],['#up-source','#up-port','#undo']);
  await p.click('#undo');
  assert.equal(await p.inputValue('#up-source'),'mihomo');
  await goTo(p,'diagnose');
  assert(await p.isDisabled('#fault-retry'));
  assert.match(await p.innerText('#fault-test-help'),/完整包/);
  assert.deepEqual(state.config,source);
  assert.deepEqual(requests,[]);
});

test('G6 malformed acknowledgments never claim a successful lock or start, recovery reads fresh status',async t=>{
  const {open,state,traffic,requests}=await mock(t);
  monitorFixture(state,traffic);
  const p=await open();
  await p.setViewportSize({width:320,height:640});
  await goTo(p,'overview');
  let stops=0;
  await p.route('**/api/stop',route=>{
    stops++;
    return route.fulfill({json:{ok:true,message:'网关已锁定。'}});
  });
  await p.route('**/api/state',r=>r.abort());
  await p.click('#power');await idle(p);
  assert.equal(stops,1);
  const unknown=async()=>{
    assert.equal(await p.innerText('#state-badge'),'状态未知');
    assert.equal(await p.innerText('#overview-protection'),'待确认');
    assert(await p.isDisabled('#power'));
    assert.doesNotMatch(await p.innerText('main'),/网关在线|已锁定|已开启|已匹配|已通过|已连接本地服务/);
    await checkLayout(p,['.shell','.topbar','main','#overview','.gateway-facts'],['#power']);
  };
  await unknown();
  await p.unroute('**/api/state');
  state.status.online=false;
  await p.evaluate(()=>refresh());
  assert.match(await p.innerText('#state-badge'),/待确认/);
  await goTo(p,'monitor');
  assert.doesNotMatch(await p.innerText('#monitor'),/网关已锁定/);
  await goTo(p,'diagnose');
  assert.match(await p.innerText('#fault-scope'),/待确认/);
  await goTo(p,'overview');
  await p.unroute('**/api/stop');
  await p.click('#power');await idle(p);
  assert.equal(await p.innerText('#state-badge'),'网关已锁定');
  assert.deepEqual(requests.map(item=>item.action),['stop']);
  await p.route('**/api/start',r=>r.fulfill({json:{ok:true,state,message:'网关已开启。'}}));
  await p.click('#power');await idle(p);
  assert.equal(await p.innerText('#state-badge'),'网关已锁定');
  assert.match(await p.innerText('#notice'),/未确认网关开启/);
  await p.unroute('**/api/start');
  await p.route('**/api/start',r=>r.fulfill({json:{ok:true,message:'网关已开启。'}}));
  await p.route('**/api/state',r=>r.fulfill({json:{...state,status:{}}}));
  await p.click('#power');await idle(p);
  await unknown();
  await p.unroute('**/api/state');
  state.status.online=state.status.running=true;
  await p.evaluate(()=>refresh());
  assert.equal(await p.innerText('#state-badge'),'网关在线');
  assert.equal((await p.innerText('#power')).trim(),'立即锁网');
});
