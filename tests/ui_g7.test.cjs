// node --test tests/ui_g7.test.cjs — all API requests and network endpoints are simulated.
const {test}=require('node:test');
const assert=require('node:assert/strict');
const path=require('node:path');
const {chromium}=require('playwright');

function locked(failedStage,heartbeatFailure) {
  const message='测试连接未通过，已锁网。';
  const upstream={ok:false,message,failedStage,heartbeatFailure,timingsMs:{secondHop:18010}};
  return {
    mode:'web-dns-v1', token:'test', revision:'config',startRevision:'current',
    vm:'Guest', guest:'192.168.99.2', gateway:'192.168.99.1', remaining:240,
    proxy:{upstream:{scheme:'http',host:'127.0.0.1',port:8888,hasAuth:false},
      secondHop:{scheme:'socks5',host:'192.0.2.1',port:1080,hasAuth:true}},second:true,
    status:{online:false,running:false,busy:false},health:{},
    modeSwitch:{selected:'transparent',active:null,paired:true,canSwitch:true,paused:false},
    verification:{host:{ok:true},guest:{ok:true},upstream},
    events:[],lastLock:{message,failedStage,level:'error',action:'lock'}
  };
}

// Manual checks report failureCode, while the watchdog uses heartbeatFailure.
function manualFailure(stage) {
  const s=locked(stage);
  s.verification.upstream.failureCode='auth';
  s.lastLock={...s.lastLock,failureCode:'auth',message:'上游出口检查失败，已锁定。'+s.lastLock.message};
  return s;
}

let browser;
test.before(async()=>{
  browser=await chromium.launch({headless:true,channel:process.platform==='win32'?'msedge':undefined});
});
test.after(async()=>browser?.close());

async function panel(t,read,post,setup=false){
  const page=await browser.newPage({serviceWorkers:'block'});
  t.after(()=>page.close());
  page.setDefaultTimeout(6000);
  const errors=[];
  t.after(()=>assert.deepEqual(errors,[]));
  page.on('pageerror',e=>errors.push(e.message));
  await page.route('**/*',async route=>{
    const r=route.request(),u=new URL(r.url());
    if(u.origin!=='http://vmgate.test')return route.abort();
    const name=setup && setup()?'g7-setup':'g7';
    const file=new Map([['/',name+'.html'],['/'+name+'.js',name+'.js'],['/g7.css','g7.css'],['/nodes.css','nodes.css'],['/nodes.js','nodes.js']]).get(u.pathname);
    if(file)return route.fulfill({path:path.join(__dirname,'..','ui',file)});
    if(u.pathname==='/api/state'){
      const state=await read();
      return state ? route.fulfill({json:state}) : route.abort();
    }
    if(r.method()==='POST'){
      assert.equal(r.headers()['x-vmgate-token'],'test');
      const response=await post(u.pathname,r.postDataJSON());
      return response ? route.fulfill(response) : route.abort();
    }
    return route.fulfill({status:404});
  });
  await page.goto('http://vmgate.test/');
  return page;
}

test('Mihomo G7 switches between sources and keeps the second hop with no hidden credentials',async t=>{
  const state=locked(),posts=[];
  state.kernel={available:true,version:'v1.19.35'};
  state.lastLock=null;
  state.proxy.secondHop.host='8.8.8.8';
  state.verification.upstream={ok:true};
  const page=await panel(t,()=>state,(action,body)=>{
    posts.push(body);
    state.revision+='-v';
    state.proxy.upstream={scheme:'mihomo',host:'1.1.1.1',port:443,nodeType:'trojan',hasAuth:true};
    return {json:{ok:true,message:'已保存',state}};
  });
  await page.setViewportSize({width:1280,height:860});
  await page.click('#hops');
  await page.selectOption('#first-scheme','mihomo');
  assert(await page.isVisible('#first-node') && await page.isHidden('#first-host'));
  assert.equal(await page.getAttribute('#first-node','type'),'password');
  assert.equal(await page.locator('#second-scheme option[value=mihomo]').count(),0);
  const node='trojan://example-key@1.1.1.1:443?sni=example.org';
  await page.fill('#first-node',node);
  if(process.env.VMGATE_SHOTS) await page.screenshot({path:path.join(process.env.VMGATE_SHOTS,'G7.png')});
  await page.click('#saveOnly');
  await page.locator('#proxyPanel').waitFor({state:'hidden'});
  assert.deepEqual(posts[0].proxy.upstream,{scheme:'mihomo',node});
  assert.equal(posts[0].proxy.secondHop.auth,'keep');
  await page.click('#hops');
  assert.equal(await page.inputValue('#first-node'),'');
  await page.click('#single');
  assert.equal(await page.inputValue('#first-scheme'),'https');
  assert(await page.isHidden('#first-node'));
  await page.click('#double');
  assert.equal(await page.inputValue('#first-scheme'),'mihomo');
  await page.setViewportSize({width:375,height:766});
  assert(await page.locator('#proxyPanel').evaluate(e=>e.scrollWidth<=e.clientWidth));
  await page.click('#saveTest');
  await page.locator('#proxyPanel').waitFor({state:'hidden'});
  assert.deepEqual(posts[1].proxy.upstream,{scheme:'mihomo',keepNode:true});
});

test('Mihomo G7 lightweight package keeps its external settings editable',async t=>{
  const state=locked();
  state.kernel={available:false};
  const page=await panel(t,()=>state,()=>assert.fail('no writes expected'));
  await page.click('#hops');
  assert(await page.locator('#first-scheme option[value=mihomo]').isDisabled());
  assert(await page.isEnabled('#first-host') && await page.isEnabled('#first-port'));
});

test('G7 displays the current heartbeat limits while online and clears them on lock',async t=>{
  let s=locked('firstHop','timeout');
  s.lastLock=null;
  s.verification.upstream={ok:true};
  Object.assign(s.status,{online:true,running:true,active:1,pulses:2,pulseAfterDueMs:940,
    pulseMs:2690,dnsReused:1,exitCountry:'SG'});
  Object.assign(s.modeSwitch,{active:'transparent',helperActive:true,canPause:true});
  s.health={linkIntervalMs:50,heartbeat:2,heartbeatValidFor:5};
  const page=await panel(t,()=>s,()=>assert.fail('no action expected'));
  await page.waitForFunction(()=>document.querySelector('#guard').textContent.includes('50 ms'));
  assert.match(await page.innerText('#guard'),/50 ms.*2 秒.*5 秒/);
  assert.match(await page.innerText('#active'),/940 ms.*2690 ms/);
  await page.setViewportSize({width:375,height:760});
  assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  s=locked('firstHop','timeout');
  await page.reload();
  await page.locator('#notice button').waitFor();
  assert.doesNotMatch(await page.innerText('#guard'),/50 ms|5 秒/);
  await page.click('#notice button');
  assert.equal(await page.evaluate(()=>document.activeElement.id),'first-host');
});

test('G7 reports the failed step and opens only the matching controls',async t=>{
  let state=locked('secondHop','timeout');
  const posts=[];
  const page=await panel(t,()=>state,(action,body)=>{
    posts.push([action,body.revision]);
    state=manualFailure(action==='/api/start'?'firstHop':'secondHop');
    return {status:400,json:{ok:false,message:state.verification.upstream.message,state}};
  });
  const jump=page.locator('#notice button');
  const focus=()=>page.evaluate(()=>document.activeElement.id);
  await jump.waitFor();
  assert.match(await page.innerText('#notice'),/第二跳 · 18\.01 秒/);
  for(const width of [1280,375]){
    await page.setViewportSize({width,height:740});
    await jump.click();
    assert.equal(await focus(),'second-host');
    assert.equal(await page.inputValue('#second-password'),'');
    assert(await page.locator('#second-host').evaluate(e=>{
      const r=e.getBoundingClientRect();
      return r.top>0 && r.bottom<innerHeight && document.documentElement.scrollWidth<=innerWidth;
    }));
    await page.keyboard.press('Escape');
  }
  assert.deepEqual(posts,[]);
  await page.click('#quickStart');
  await page.waitForFunction(()=>document.querySelector('#notice')?.textContent.includes('第一跳'));
  await page.click('#setupProxy');
  assert.equal(await focus(),'first-auth');
  await page.keyboard.press('Escape');
  assert.deepEqual(posts,[['/api/start','current']]);
  await page.click('[data-action=probe]');
  await page.waitForFunction(()=>document.querySelector('#notice')?.textContent.includes('第二跳'));
  await jump.click();
  assert.equal(await focus(),'second-auth');
  assert.equal(await page.inputValue('#second-auth'),'keep');
  await page.keyboard.press('Escape');
  state=locked('secondHop','auth');
  await page.reload();
  await jump.click();
  assert.equal(await focus(),'second-auth');
  await page.keyboard.press('Escape');
  state=locked('guest');
  await page.reload();
  await jump.click();
  assert(await page.locator('#helperPanel').isVisible());
  assert(!await page.locator('#proxyPanel').isVisible());
  await page.keyboard.press('Escape');
  state=locked('firstHop');
  state.verification.host={ok:false,checks:[{ok:false,label:'专用入口',reason:'programMismatch'}]};
  await page.evaluate(()=>refresh());
  assert.match(await page.innerText('#hostHint'),/安装位置.*断开虚拟网线.*配置并检查/);
  state=locked('ingress');
  state.verification.host.checks=[{ok:true,label:'专用接口'}];
  await page.evaluate(()=>refresh());
  assert.equal(await page.innerText('#hostBadge'),'上次通过');
  assert.match(await page.innerText('#hostHint'),/53、80、443/);
  for(const link of [jump,page.locator('#setupProxy')]){
    await link.click();
    assert(await page.locator('#checks').isVisible());
    assert(await page.locator('[data-action=audit]').evaluate(b=>document.activeElement===b));
    assert(!await page.locator('dialog[open]').count());
    await page.locator('details').first().locator('summary').click();
  }
  assert.deepEqual(posts,[['/api/start','current'],['/api/probe','config']]);
  state=locked('unknown');
  await page.reload();
  await page.locator('#quickStart').waitFor();
  assert.equal(await jump.count(),0);
  assert(!await page.locator('#setupProxy').isVisible());
  state=locked();
  state.remaining=0;
  state.verification.guest.ok=false;
  state.verification.upstream={ok:true,message:'上一次出口验证成功'};
  state.lastLock={message:'回执已到期，已断网。',action:'lock',level:'warning',lockReason:'receiptExpired'};
  for(const width of [1280,375]){
    await page.setViewportSize({width,height:740});
    await page.reload();
    await page.locator('#showReceiptSteps').click();
    assert.equal(await page.innerText('#upstreamBadge'),'上次通过');
    assert.match(await page.innerText('#guestHint'),/Check \/ export/);
    assert(await page.locator('#receiptHelp[open] summary').evaluate(e=>{
      const r=e.getBoundingClientRect();
      return document.activeElement===e && r.top>0 && r.bottom<innerHeight &&
        document.documentElement.scrollWidth<=innerWidth;
    }));
    assert(await page.locator('#upload').isEnabled());
    assert(await page.locator('[data-action=start]').isDisabled());
    assert(await page.locator('#quickStart').isHidden());
  }
  // A receipt accepted in another tab clears the obsolete recovery link.
  state.verification.guest.ok=true;
  state.remaining=180;
  await page.locator('#quickStart').waitFor();
  assert.equal(await jump.count(),0);
  await page.reload();
  await page.locator('#quickStart').waitFor();
  assert(await page.locator('#notice').isHidden());
  assert.deepEqual(posts,[['/api/start','current'],['/api/probe','config']]);
});

test('G7 uses current checks to replace stale lock notices and receipt links',async t=>{
  let state=manualFailure('secondHop');
  state.verification.upstream={ok:true,message:'上游已重新通过'};
  const page=await panel(t,()=>state,()=>assert.fail('read-only check'));
  const poll=()=>page.evaluate(()=>refresh());
  await page.locator('#quickStart').waitFor();
  assert(await page.isHidden('#notice'),'a successful recheck supersedes lastLock');
  state=manualFailure('secondHop');
  await poll();
  assert.match(await page.innerText('#notice'),/第二跳/);
  state=locked('firstHop','auth');
  await poll();
  assert.match(await page.innerText('#notice'),/第一跳/);
  await page.click('#notice button');
  assert.equal(await page.evaluate(()=>document.activeElement.id),'first-auth');
  await page.keyboard.press('Escape');
  state.verification.upstream={ok:false,message:'尚未检查'};
  await poll();
  assert(await page.isHidden('#notice'));
  state.events=[{...state.lastLock,time:'2026-12-15T01:02:03'}];
  state.lastLock=null;
  await page.reload();
  await page.locator('#quickStart').waitFor();
  assert(await page.isHidden('#notice'),'no fallback to historical events for explicit null');
  // Admission may close before the expiry worker publishes its lock reason.
  state.status.running=true;
  state.verification.guest.ok=false;
  await poll();
  assert(await page.isHidden('#quickStart'));
  state.status.running=false;
  state.lastLock={level:'warning',message:'回执已到期。',action:'lock',lockReason:'receiptExpired'};
  await poll();
  assert(await page.isEnabled('#showReceiptSteps'));
  state.status.busy=true;
  await poll();
  assert(await page.isDisabled('#showReceiptSteps'));
  state.status.busy=false;
  state.verification.guest.ok=true;
  await poll();
  assert(await page.isHidden('#notice'));
  state=locked('firstHop','auth');
  await poll();
  const restored=state;
  state=null;
  await poll();
  assert(await page.isHidden('#setupProxy'));
  assert.equal(await page.locator('#notice button').count(),0);
  assert(await page.isEnabled('#stop'));
  state=restored;
  await poll();
  assert(await page.isEnabled('#notice button'));
});

for(const lost of [false,true])test('G7 stop releases the editor before a '+(lost?'lost':'late')+' save response',async t=>{
  const state=locked();
  state.lastLock=null;
  const posts=[];
  let endSave,endStop;
  const saving=new Promise(resolve=>{endSave=resolve;});
  const stopping=new Promise(resolve=>{endStop=resolve;});
  const page=await panel(t,()=>state,async action=>{
    posts.push(action);
    await (action==='/api/save'?saving:stopping);
    if(action==='/api/save' && lost)return null;
    return {json:{ok:true,message:action==='/api/save'?'旧保存响应':'已断网',state}};
  });
  await page.click('#hops');
  await page.fill('#first-port','8080');
  const saveRequest=page.waitForRequest('**/api/save');
  await page.click('#saveOnly');
  await saveRequest;
  await page.locator('#proxyLock').waitFor();
  const stopRequest=page.waitForRequest('**/api/stop');
  await page.locator('#proxyLock').evaluate(b=>{b.click();b.click();});
  await stopRequest;
  endStop();
  await page.waitForFunction(()=>document.querySelector('#notice').textContent==='已断网');
  await page.locator('#proxyLock').waitFor({state:'hidden'});
  assert.deepEqual(posts,['/api/save','/api/stop']);
  assert(await page.locator('.close-proxy').first().isEnabled());
  assert.equal(await page.inputValue('#first-port'),'8080');
  const response=lost ? page.waitForEvent('requestfailed',r=>r.url().endsWith('/api/save')) :
    page.waitForResponse('**/api/save').then(r=>r.finished());
  endSave();
  await response;
  await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>resolve())));
  assert(await page.isVisible('#proxyPanel'));
  assert(await page.isHidden('#proxyAlert'));
  assert.doesNotMatch(await page.innerText('#notice'),/旧保存响应/);
});

test('G7 checks the current session when a background tab becomes visible',async t=>{
  const state=locked('firstHop','auth');
  let waiting;
  const page=await panel(t,async()=>{await waiting;return state;},()=>assert.fail('no stale POST'));
  await page.locator('#quickStart').waitFor();
  let release;
  waiting=new Promise(resolve=>{release=resolve;});
  await page.evaluate(()=>document.dispatchEvent(new Event('visibilitychange')));
  assert(await page.isHidden('#quickStart'));
  assert(await page.isDisabled('[data-action=start]'));
  assert(await page.isDisabled('#setupProxy'));
  assert(await page.isDisabled('#notice button'));
  assert(await page.isDisabled('#modeProxy'));
  assert(await page.isEnabled('#stop'));
  state.startRevision='fresh';
  state.lastLock=null;
  state.verification.upstream={ok:true,message:'已通过'};
  state.status.busy=true;
  release();
  await page.locator('#notice').waitFor({state:'hidden'});
  assert(await page.isDisabled('[data-action=start]'));
  state.status.busy=false;
  await page.locator('#quickStart').waitFor();
  assert(await page.isEnabled('[data-action=start]'));
});

test('G7 pairing wizard resyncs without dropping edits or quitting the paired controller',async t=>{
  let state={mode:'g7-setup',token:'test',revision:'setup',busy:false,
    detected:{name:'Guest',gateway:'192.168.99.1',prefix:24,suggestedIp:'192.168.99.2'}};
  let waiting;
  const page=await panel(t,async()=>{await waiting;return state;},()=>assert.fail('unexpected action'),
    ()=>state.mode==='g7-setup');
  await page.fill('#guestIp','192.168.99.10');
  const resume=()=>page.evaluate(()=>document.dispatchEvent(new Event('visibilitychange')));
  await resume();
  await page.waitForFunction(()=>!document.querySelector('#confirmGuest').disabled);
  assert.equal(await page.inputValue('#guestIp'),'192.168.99.10');
  let release;
  waiting=new Promise(resolve=>{release=resolve;});
  await resume();
  assert(await page.isDisabled('#confirmGuest'));
  assert(await page.isDisabled('#quit'));
  state=locked('firstHop','timeout');
  release();
  await page.locator('#quickStart').waitFor();
  assert.equal(await page.locator('#quit').count(),0);
});
