// VMGATE_PORTABLE points at a verified VMGate-Windows-x64 directory.
// The real packaged server uses a new, disposable profile. No guest listener,
// external website, proxy, system browser profile, or machine inventory is used.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const {createInterface} = require('node:readline');
const fs = require('node:fs');
const path = require('node:path');

const root = process.env.VMGATE_PORTABLE;
const serve = `
import json, sys, tempfile, threading
from pathlib import Path
import app
from controller import Controller

assert Path(app.__file__).resolve().parent == Path.cwd() / "app"
with tempfile.TemporaryDirectory(prefix="vmgate-rules-") as temp:
    ctrl = Controller(Path(temp), background=False)
    assert not ctrl.config_path.exists()
    ctrl.operation.acquire()
    ctrl.reviewing_link = True
    try:
        with app.LocalPanel(ctrl) as panel:
            server = threading.Thread(target=panel.serve_forever, daemon=True)
            server.start()
            try:
                print(panel.entry, flush=True)
                if sys.stdin.readline().strip() != "resume":
                    sys.exit(2)
                ctrl.reviewing_link = False
                ctrl.operation.release()
                print("ready", flush=True)
                if sys.stdin.readline().strip() != "check":
                    sys.exit(3)
                assert not ctrl.engine.status()["running"] and not ctrl.online
                assert ctrl.config["blockRegions"]
                assert len(ctrl.config["customRules"]) == 2
                assert "one.google.com" not in ctrl.config_path.read_text("utf-8")
                assert "fixture-pass" not in ctrl.config_path.read_text("utf-8")
                assert "fixture-user" not in ctrl.config_path.read_text("utf-8")
            finally:
                panel.shutdown()
                server.join(timeout=3)
    finally:
        if ctrl.reviewing_link:
            ctrl.reviewing_link = False
            ctrl.operation.release()
        ctrl.close()

    reopened = Controller(Path(temp), background=False)
    try:
        assert reopened.config["customRules"] == [{"domain":"static.example.com","enabled":True}]
        assert reopened.config["upstream"]["port"] == 8888
        assert reopened.config["secondHop"]["scheme"] == "http-basic"
        assert reopened.config["secondHop"]["username"] == "fixture-user"
        assert reopened.config["secondHop"]["password"] == "fixture-pass"
        assert not reopened.engine.status()["running"] and reopened.config["blockRegions"]
        assert "one.google.com" not in json.dumps(reopened.rule_history)
        print("verified", flush=True)
    finally:
        reopened.close()
`;

test('packaged Edge console edits while busy, saves with a locked gate and reloads only permanent items',
  {skip:!root, timeout:45000}, async t => {
  const {chromium} = require('playwright');
  const python = path.resolve(root, 'runtime', 'python.exe');
  assert.ok(fs.statSync(python).isFile());
  const child = spawn(python, ['-B','-X','utf8','-u','-c',serve], {
    cwd:root, stdio:['pipe','pipe','inherit'], windowsHide:true
  });
  const exited = once(child,'exit');
  const lines = createInterface({input:child.stdout})[Symbol.asyncIterator]();
  async function nextLine() {
    const {done,value} = await lines.next();
    assert.ok(!done,'Packaged control process exited early');
    return value;
  }
  t.after(async () => {
    if (child.exitCode !== null) return;
    child.stdin.end();
    const guard=setTimeout(() => child.kill(),5000);
    try { await exited; } finally { clearTimeout(guard); }
  });
  const entry = new URL(await nextLine());
  assert.ok(entry.protocol==='http:' && entry.hostname==='127.0.0.1' && entry.pathname==='/open');
  const browser = await chromium.launch({headless:true,channel:'msedge'});
  t.after(()=>browser.close());
  const context = await browser.newContext({viewport:{width:1440,height:990},serviceWorkers:'block'});
  const allowed = new Set(['/api/check-rule','/api/preview','/api/save-rules','/api/save']);
  const posted=[], refused=[], failures=[];
  await context.route('**/*',route => {
    const request=route.request(), url=new URL(request.url());
    const post=request.method()==='POST';
    if (url.origin!==entry.origin || (post ? !allowed.has(url.pathname) : request.method()!=='GET')) {
      refused.push(request.method());
      return route.abort();
    }
    if (post) posted.push(url.pathname);
    return route.continue();
  });
  const page=await context.newPage();
  page.setDefaultTimeout(6500);
  page.on('pageerror',error=>failures.push(error.name));
  try { await page.goto(entry.href); } catch { assert.fail('Failed to open isolated control page'); }
  const shots=process.env.VMGATE_PREVIEW_DIR;
  const shot=async name=>{
    if (!shots) return;
    await page.screenshot({path:path.join(shots,name+'.png'),animations:'disabled'});
  };
  await page.click('nav a[href="#domain-rules"]');
  await page.waitForFunction(()=>document.querySelector('#rule-feedback-text').textContent.includes('自动复核'));
  const header=page.locator('.topbar .version');
  const builtVersion=fs.readFileSync(path.join(root,'README.md'),'utf8').split('\n')[0].match(/v\d+\.\d+(?:\.\d+|-rc\.\d+)?/);
  assert.ok(builtVersion);
  assert.equal(await header.textContent(),builtVersion[0]);
  if (builtVersion[0].includes('-rc.')) {
    const family=builtVersion[0].split('-')[0];
    const base=(await header.getAttribute('title')||'').match(/基于 (v\d+\.\d+)(?:\.\d+)?/);
    assert.equal(base?.[1],family);
    assert.ok((await header.getAttribute('aria-label')).includes(base[0]));
  }
  assert.equal(await page.innerText('#sources-brief'),'校验通过');
  assert.equal(await page.locator('#rule-rows input').count(),10);
  await page.selectOption('#rule-duration','15');
  await page.fill('#custom-domain','ONE.Google.COM.');
  await page.press('#custom-domain','Enter');
  const timed=page.locator('#custom-rows input[data-until]');
  await timed.waitFor();
  const until=Number(await timed.getAttribute('data-until'));
  assert.ok(Math.abs(until-Date.now()/1000-900)<15);
  assert.equal(await timed.inputValue(),'one.google.com');
  assert.ok(await page.isDisabled('#save'));
  await shot('01-busy-draft');
  await page.click('nav a[href="#overview"]');
  await page.click('nav a[href="#domain-rules"]');
  assert.equal(await timed.inputValue(),'one.google.com');
  child.stdin.write('resume\n');
  assert.equal(await nextLine(),'ready');
  await page.click('#rule-refresh');
  await page.waitForSelector('#save:enabled');
  await page.selectOption('#rule-duration','0');
  await page.fill('#custom-domain','static.example.com');
  await page.click('#add-domain');
  await page.waitForFunction(()=>document.querySelectorAll('#custom-rows tr').length===2);
  await page.click('#save');
  await page.waitForSelector('#confirm-dialog[open]');
  assert.match(await page.innerText('#dialog-body'),/临时规则/);
  assert.deepEqual(posted,['/api/check-rule','/api/check-rule','/api/preview']);
  await shot('02-confirm');
  await page.click('#dialog-confirm');
  await page.waitForSelector('#rule-return:visible');
  assert.ok(await page.isDisabled('#save'));
  assert.equal(Number(await timed.getAttribute('data-until')),until);
  await page.evaluate(()=>window.scrollTo(0,0));
  await shot('03-saved-locked');
  await page.reload();
  await page.waitForSelector('#rule-return:visible');
  assert.equal(await timed.inputValue(),'one.google.com');
  assert.equal(Number(await timed.getAttribute('data-until')),until);
  assert.equal(await page.locator('#custom-rows tr').count(),2);
  assert.equal(await page.locator('#rule-rows input:checked').count(),0);
  assert.deepEqual(posted,['/api/check-rule','/api/check-rule','/api/preview','/api/save-rules']);
  await page.click('nav a[href="#overview"]');
  assert.ok(await page.isDisabled('#quick-probe'));
  await page.click('#relay-detail > summary');
  assert.equal(await page.innerText('#flow-upstream'),'未配置');
  await page.click('#quick-route');
  await page.waitForFunction(() => document.activeElement.id === 'up-port');
  assert.equal(await page.inputValue('#up-port'),'');
  assert.equal(await page.locator('#preset, #import-hop').count(),0);
  await shot('04-first-hop');
  await page.fill('#up-port','8888');
  await page.click('#hop-toggle');
  await page.selectOption('#hop-scheme','http-basic');
  await page.fill('#hop-host','8.8.4.4');
  await page.fill('#hop-port','1080');
  await page.locator('#hop-fields').evaluate(node=>node.scrollIntoView({block:'center'}));
  await shot('04-http-login');
  await page.fill('#hop-user','fixture-user');
  await page.fill('#hop-pass','fixture-pass');
  await page.click('#save');
  await page.waitForSelector('#confirm-dialog[open]');
  assert.match(await page.innerText('#dialog-body'), /HTTP 账号登录/);
  assert.doesNotMatch(await page.innerText('#dialog-body'),/fixture-pass|fixture-user/);
  await page.click('#dialog-confirm');
  await page.waitForFunction(()=>!pending && !dirty && state.config.secondHop?.passwordSet);
  assert.deepEqual(posted.slice(4),['/api/preview','/api/save']);
  assert.equal(await page.inputValue('#hop-pass'),'');
  assert.equal(await page.inputValue('#hop-user'),'');
  await page.click('nav a[href="#overview"]');
  await shot('05-locked-overview');
  assert.deepEqual(refused,[]);
  assert.deepEqual(failures,[]);
  await context.close();
  child.stdin.end('check\n');
  assert.equal(await nextLine(),'verified');
  assert.equal((await exited)[0],0);
});
