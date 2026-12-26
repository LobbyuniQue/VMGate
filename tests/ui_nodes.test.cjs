// Windows full package only. Use a private tmpdir, the real loopback UI and synthetic profiles.
'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const fs = require('node:fs');
const path = require('node:path');
const {spawn} = require('node:child_process');
const {createInterface} = require('node:readline');
const {once} = require('node:events');
const python = process.env.VMGATE_TEST_PYTHON;
const enabled = process.platform === 'win32' && python && fs.existsSync(python);
const shots = process.env.VMGATE_SHOTS;
const opts = {skip:!enabled, timeout:95000};
const url = 'https://provider.example.org/get?key=SECRET_PROVIDER';
const raw = [
  'trojan://PRIVATE_NODE@1.1.1.1:443?security=tls&sni=example.org#Sydney%2001',
  'socks5://demo:PRIVATE_NODE@9.9.9.9:1080#Seattle',
  'http://94.140.14.14:1082#Nicosia',
  'https://76.76.2.0:1083?sni=example.org#Toronto',
  'hy2://PRIVATE_NODE@80.80.80.80:443?sni=example.org#Serravalle',
  'trojan://PRIVATE_NODE@edge.example.org:443#Domain',
  'http://114.114.114.114:8080#blocked',
  'http://127.0.0.1:1080#private',
  'http://94.140.14.14:1082#duplicated'
].join('\n');

async function start(t, native, draft={}) {
  const base = fs.mkdtempSync(path.join(process.env.TEMP,'vmgate-picker-'));
  const child = spawn(python,['-B','-X','utf8',...(native?['-m','experimental.agentless','--pipe']:
    [path.join(__dirname,'smoke_nodes.py')])],{windowsHide:true, stdio:['pipe','pipe','pipe'],
    env:{...process.env, LOCALAPPDATA:base, APPDATA:base, TMP:base, TEMP:base}});
  const exited = once(child, 'exit');
  const line = createInterface({input:child.stdout})[Symbol.asyncIterator]();
  let errors = '';
  child.stderr.on('data',chunk=>{errors+=chunk.toString();});
  t.after(async()=>{
    if (child.exitCode===null) {
      child.stdin.end();
      const timer = setTimeout(()=>child.kill(), 2500);
      await exited; clearTimeout(timer);
    }
    // The enclosing workspace owns this isolated temporary profile.
    assert.equal(errors.includes('Traceback'),false,errors.slice(-900));
  });
  async function read() {
    const r=await line.next();
    assert(!r.done,'Test service stopped '+errors.slice(-900));
    return JSON.parse(r.value);
  }
  if (native) child.stdin.write(JSON.stringify({action:'nodes',node:null,nodeId:null,fixed:null,...draft})+'\n');
  const panel=await read();
  return {panel,read,child,exited};
}

async function pageFor(t, entry) {
  assert(entry?.startsWith('http://127.0.0.1:'));
  const browser=await chromium.launch({channel:'msedge',headless:true,args:['--disable-background-networking']});
  t.after(()=>browser.close());
  const page=await browser.newPage({viewport:{width:1280,height:890},serviceWorkers:'block'});
  const errors=[], leaks=[];
  t.after(()=>{assert.deepEqual(errors,[]);assert.deepEqual(leaks,[]);});
  page.on('pageerror',e=>errors.push(e.message));
  page.on('response',async r=>{
    if(new URL(r.url()).pathname.startsWith('/api/')) {
      const body=await r.text().catch(()=>null);
      if (body && /PRIVATE_NODE|PRIVATE_RELAY|SECRET_PROVIDER/.test(body)) leaks.push(new URL(r.url()).pathname);
    }
  });
  await page.route('**/*',r=>new URL(r.request().url()).hostname==='127.0.0.1'?r.continue():r.abort());
  page.setDefaultTimeout(8500);
  await page.goto(entry);
  return page;
}
const idle = p=>p.locator('#n-dialog[aria-busy="false"]').waitFor();
const shot = async(p,name)=>{
  if(shots) await p.screenshot({path:path.join(shots,name+'.png')});
};
const press=(p,name)=>p.getByRole('button',{name,exact:true}).click();
async function prepare(p,requiresTrust=false) {
  await p.click('#n-prepare');
  if(requiresTrust) await press(p,'信任并继续');
  await idle(p);
  assert(await p.isVisible('#n-confirm'), await p.innerText('#n-status'));
}
async function accept(p) {
  await press(p,'确认导入');await idle(p);
  assert(await p.isVisible('#n-nodes'), await p.innerText('#n-status'));
}
async function noOverflow(p,width,height) {
  await p.setViewportSize({width,height});
  const bad=await p.locator('#n-dialog,#n-content,.n-filters,.n-row,.n-foot,.n-head,.n-nav,.n-actions,.n-form,.n-trust,.n-peers').evaluateAll(
    all=>all.filter(e=>e.clientWidth && e.scrollWidth>e.clientWidth+1).map(e=>[e.id||e.className,e.clientWidth,e.scrollWidth]));
  assert.deepEqual(bad,[],'Horizontal overflow at '+width+'px '+JSON.stringify(bad));
}
async function checkRelayDraft(p,host) {
  const original=await p.inputValue(host);
  await p.fill(host,'');
  await p.click('#open-library');await idle(p);
  assert(await p.isDisabled('#n-test'));
  assert.deepEqual(await p.locator('.n-ms').allInnerTexts(),Array(10).fill('已失效'));
  await press(p,'填写第二跳');
  await p.waitForFunction(selector=>document.activeElement===document.querySelector(selector),host);
  assert.equal(await p.inputValue(host),'');
  await p.fill(host,original);
  await p.click('#open-library');await idle(p);
  assert.match(await p.innerText('#n-rows'),/128 ms/);
}
test('RC4 packaged G6/G7 shared node library, protected previews, filters, tests and immutable save',opts,async t=>{
  const {panel,child,read,exited}=await start(t,false);
  const p=await pageFor(t,panel.g6+'#route');
  let stage='opening';
  try {
    await p.waitForFunction(()=>typeof connected!=='undefined' && connected);
    if(!await p.isVisible('#up-source')) await p.goto(new URL('/#route',p.url()).href);
    await p.selectOption('#up-source','mihomo');
    await p.click('#open-library'); await idle(p);
    assert.match(await p.innerText('#n-nodes'),/还没有节点/);
    await shot(p,'RC4-Empty');
    stage='text';
    await p.click('#n-add');
    await p.fill('#n-name','本地示例');
    await p.fill('#n-text',raw);
    await noOverflow(p,390,800);
    await noOverflow(p,1280,890);
    await shot(p,'RC4-Import');
    await prepare(p);
    assert.match(await p.innerText('#n-confirm'),/地区限制 1/);
    assert.match(await p.innerText('#n-confirm'),/重复 1/);
    await p.click('#n-confirm summary');
    assert.match(await p.innerText('#n-confirm details'),/1 条/);
    assert.doesNotMatch(await p.innerText('#n-confirm details'),/127\.0\.0\.1|PRIVATE_NODE/);
    await shot(p,'RC4-Confirm');
    await accept(p);
    assert.equal(await p.locator('.n-row').count(),6);
    stage='filter';
    await p.click('[aria-label="收藏 Sydney 01"]'); await idle(p);
    await p.click('#n-stars'); assert.equal(await p.locator('.n-row').count(),1);
    await p.click('#n-stars');
    await p.click('[aria-label="管理 Sydney 01"]');
    await p.fill('#n-confirm input','Sydney · 常用');
    await press(p,'保存名称');await idle(p);
    await p.selectOption('#n-country','AU');
    assert.equal(await p.locator('.n-row').count(),1);
    await p.selectOption('#n-country','');
    await p.selectOption('#n-protocol','http');
    assert.equal(await p.locator('.n-row').count(),1);
    await p.selectOption('#n-protocol','');
    await p.fill('#n-search','Toronto');
    assert.equal(await p.locator('.n-row').count(),1);
    await p.fill('#n-search','');
    stage='file';
    await p.click('#n-add');await p.click('#n-mode-file');
    await p.fill('#n-name','文件导入');
    await p.setInputFiles('#n-file',{name:'bad.txt',mimeType:'text/plain',buffer:Buffer.from([255,251])});
    await p.click('#n-prepare');await idle(p);
    assert.match(await p.innerText('#n-status'),/UTF-8/);
    await p.setInputFiles('#n-file',{name:'local.yml',mimeType:'text/yaml',
      buffer:Buffer.from('proxies:\n  - {name: Amsterdam, type: hy2, server: 8.8.4.4, port: 1443, password: PRIVATE_NODE, sni: cert.example.org, skip-cert-verify: true}\n  - {name: "官方网站", type: http, server: 9.9.9.9, port: 8888}\n')});
    assert(!await p.isChecked('#n-verify'));
    await p.click('#n-prepare');await idle(p);
    assert.match(await p.innerText('#n-status'),/证书/);
    await p.check('#n-verify');
    await noOverflow(p,320,640);await noOverflow(p,1280,890);
    await prepare(p);
    assert.match(await p.innerText('#n-confirm'),/公告 1/);
    assert.match(await p.innerText('#n-confirm'),/1 条已改用强制验签/);
    await shot(p,'RC4-Verify');await accept(p);
    stage='plain addresses';
    await p.click('#n-add');await p.selectOption('#n-format','socks5');
    assert(!await p.isVisible('#n-verify'));
    assert(!await p.isChecked('#n-verify'));
    await p.fill('#n-text','node.example.org:1080:demo:PRIVATE_NODE\nother.example.org:2080');
    await prepare(p);await accept(p);
    assert.equal(await p.locator('.n-row').count(),2);
    assert(await p.isVisible('#n-resolve'));
    await noOverflow(p,320,640);await noOverflow(p,1280,890);
    await p.click('#n-resolve');
    assert.match(await p.innerText('.n-trust'),/127\.0\.0\.1:12450/);
    await press(p,'信任并继续');await idle(p);
    assert.equal(await p.locator('.n-address select').count(),2);
    await shot(p,'RC4-G6-Addresses');
    await press(p,'确认地址 2 条');await idle(p);
    assert.match(await p.innerText('#n-status'),/共 2 条/);
    assert.equal(await p.locator('#n-rows .n-item small').allInnerTexts().then(t=>t.join(',')),'9.9.9.9:1080,9.9.9.9:2080');
    assert(!await p.isVisible('#n-resolve'));
    stage='remote';
    await p.click('#n-add');await p.click('#n-mode-url');
    assert(!await p.isVisible('#n-format-box'));
    await p.fill('#n-name','示例订阅');
    await p.fill('#n-url','http://example.org/blocked');
    await p.click('#n-prepare');await idle(p);
    assert.match(await p.innerText('#n-status'),/HTTPS/);
    await p.fill('#n-url',url);
    await prepare(p,true);await accept(p);
    await p.click('#n-tab-sources');
    await shot(p,'RC4-Sources');
    await press(p,'更新订阅');await press(p,'信任并继续');await idle(p);
    await press(p,'确认更新');await idle(p);
    await p.selectOption('#n-source','');
    assert.equal(await p.locator('.n-row').count(),10);
    stage='resolve';
    await press(p,'解析域名');await press(p,'信任并继续');await idle(p);
    await press(p,'确认地址 1 条');await idle(p);
    assert.match(await p.innerText('#n-status'),/核对解析/);
    stage='cancel';
    let attempts=0;
    p.on('request',req=>{
      if(req.url().endsWith('/api/nodes') && req.postDataJSON()?.op==='test-batch') attempts++;
    });
    await p.click('#n-test');
    await p.locator('.n-trust[open]').waitFor();
    assert.equal(await p.locator('.n-peers .n-sample').count(),10);
    await noOverflow(p,320,640);await noOverflow(p,1280,890);await shot(p,'RC4-G6-Trust');
    await p.locator('.n-trust button').first().click();
    assert.equal(attempts,0);
    await p.click('#n-test');
    await press(p,'信任并继续');
    await p.click('#n-cancel');
    await idle(p);
    assert.match(await p.innerText('#n-status'),/已停止/);
    assert.equal(attempts,1);
    assert.equal(await p.locator('#n-rows button.n-ms').count(),0);
    assert.equal(await p.locator('.n-row').count(),10);
    stage='test';
    await p.click('[aria-label="测速 Sydney · 常用"]');await press(p,'信任并继续');await idle(p);
    assert.match(await p.innerText('#n-status'),/1 \/ 1/);
    assert.match(await p.innerText('#n-rows'),/128 ms/);
    await p.click('#n-test');await press(p,'信任并继续');
    await p.locator('#n-dialog[aria-busy="false"]').waitFor({timeout:20000});
    assert.match(await p.innerText('#n-status'),/9 \/ 10/);
    await p.selectOption('#n-sort','ms');
    const results=await p.locator('.n-ms').allInnerTexts();
    assert.match(results.pop(),/DNS 查询失败/);
    const latencies=results.map(text=>parseInt(text,10));
    assert.equal(latencies[0],92);
    assert.equal(latencies[latencies.length-1],167);
    assert.deepEqual(latencies,[...latencies].sort((a,b)=>a-b));
    await noOverflow(p,1280,890);await shot(p,'RC4-G6-Library');
    await noOverflow(p,820,720);await noOverflow(p,390,790);await shot(p,'RC4-Mobile');
    await noOverflow(p,320,640);await noOverflow(p,1280,890);
    stage='diagnose';
    await p.locator('.n-ms.n-failed').click();
    assert.match(await p.innerText('#n-confirm'),/受保护的 DNS/);
    assert.match(await p.innerText('#n-confirm'),/检查双跳/);
    await shot(p,'RC4-G6-Diagnostic');
    await press(p,'返回节点');
    stage='relay-draft-g6';
    await p.click('#n-close');
    await p.fill('#hop-port','1081');
    await p.click('#open-library');await idle(p);
    assert(await p.isEnabled('#n-test'));
    assert.deepEqual(await p.locator('.n-ms').allInnerTexts(),Array(10).fill('已失效'));
    await shot(p,'RC4-Stale');
    await p.click('#n-close');
    await p.fill('#hop-port','1080');
    await checkRelayDraft(p,'#hop-host');
    stage='select-g6';
    await p.click('[aria-label="选用 Sydney · 常用"]');
    await press(p,'信任并继续');
    await p.locator('#n-dialog').waitFor({state:'detached'});
    assert.match(await p.innerText('#chosen-node'),/Sydney/);
    await p.click('#save');await p.locator('#confirm-dialog[open]').waitFor();
    assert.doesNotMatch(await p.innerText('#confirm-dialog'),/PRIVATE_NODE|PRIVATE_RELAY/);
    await p.click('#dialog-confirm');
    await p.waitForFunction(()=>document.getElementById('kernel-state').textContent.includes('TROJAN'));
    stage='g7';
    await p.goto(panel.g7);
    await p.click('#hops');await p.selectOption('#first-scheme','mihomo');
    await checkRelayDraft(p,'#second-host');
    assert.equal(await p.locator('.n-row').count(),10);
    await p.click('#n-stars');
    await p.click('#n-test');await p.locator('.n-trust[open]').waitFor();
    await press(p,'信任并继续');await idle(p);
    assert.match(await p.innerText('#n-status'),/1 \/ 1/);
    await shot(p,'RC4-G7-Picker');
    await p.click('[aria-label="选用 Sydney · 常用"]');
    await press(p,'信任并继续');
    await p.locator('#n-dialog').waitFor({state:'detached'});
    await shot(p,'RC4-G7-Chosen');
    await p.click('#saveOnly');
    await p.locator('#proxyPanel').waitFor({state:'hidden'});
    child.stdin.end('verify\n');
    assert.deepEqual(await read(),{verified:true});
    assert.equal((await exited)[0],0);
  } catch(e) {
    await shot(p,'RC4-Diagnostic');
    console.log('Failed stage',stage,await p.locator('#n-status').allTextContents());
    throw e;
  }
});

test('RC4 real agentless --pipe picker, private library, narrow API and selection return',opts,async t=>{
  const {panel,read,exited}=await start(t,true);
  assert.equal(panel.phase,'library');
  const p=await pageFor(t,panel.entry);
  await idle(p);
  assert.equal(await p.evaluate(async()=> (await fetch('/api/connections')).status),404);
  await p.click('#n-add');
  await p.fill('#n-text',Buffer.from(raw).toString('base64url'));
  await prepare(p);await accept(p);
  assert(await p.isDisabled('#n-test'));
  assert.match(await p.innerText('#n-guide'),/第二跳/);
  await shot(p,'RC4-Agentless');
  await p.click('[aria-label="选用 Sydney 01"]');
  const selection=await read();
  assert.equal(selection.phase,'selected');
  assert.equal(selection.name,'Sydney 01');
  assert.match(selection.id,/^[0-9a-f]{32}$/);
  assert.equal((await exited)[0],0);
  assert.doesNotMatch(JSON.stringify(selection),/PRIVATE_NODE/);
});

test('RC4 agentless release the native picker on page close',opts,async t=>{
  const {panel,read,exited}=await start(t,true,{node:raw.split('\n')[0],
    fixed:{scheme:'socks5',host:'8.8.8.8',port:1080,username:'relay',password:'PRIVATE_RELAY'}});
  const p=await pageFor(t,panel.entry);
  await idle(p);
  assert.equal(await p.inputValue('#n-via'),'saved');
  let requests=0;
  await p.route('**/api/nodes',r=>{
    if(r.request().postDataJSON()?.op==='prepare') {requests++;return r.abort();}
    return r.continue();
  });
  await p.click('#n-add');await p.click('#n-mode-url');await p.fill('#n-url',url);
  await p.click('#n-prepare');
  assert.match(await p.innerText('.n-trust'),/1\.1\.1\.1:443/);
  await p.locator('.n-trust button').first().click();
  assert.equal(requests,0);
  await p.goto('about:blank');
  assert.equal((await read()).phase,'closed');
  assert.equal((await exited)[0],0);
});
