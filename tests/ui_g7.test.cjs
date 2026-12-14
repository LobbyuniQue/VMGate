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

test('G7 reports the failed step and opens only the matching controls',async t=>{
  const browser=await chromium.launch({headless:true,channel:process.platform==='win32'?'msedge':undefined});
  t.after(()=>browser.close());
  const page=await browser.newPage();
  page.setDefaultTimeout(6000);
  let state=locked('secondHop','timeout');
  const errors=[],posts=[];
  page.on('pageerror',e=>errors.push(e.message));
  await page.route('**/*',route=>{
    const r=route.request(),u=new URL(r.url());
    if(u.origin!=='http://vmgate.test')return route.abort();
    const file=new Map([['/','g7.html'],['/g7.js','g7.js'],['/g7.css','g7.css']]).get(u.pathname);
    if(file)return route.fulfill({path:path.join(__dirname,'..','ui',file)});
    if(u.pathname==='/api/state')return route.fulfill({json:state});
    if(r.method()==='POST'){
      posts.push([u.pathname,r.postDataJSON().revision]);
      state=locked('firstHop','auth');
      return route.fulfill({status:400,json:{ok:false,message:state.verification.upstream.message,state}});
    }
    return route.fulfill({status:404});
  });
  const jump=page.locator('#notice button');
  const focus=()=>page.evaluate(()=>document.activeElement.id);
  await page.goto('http://vmgate.test/');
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
  state=locked('guest');
  await page.reload();
  await jump.click();
  assert(await page.locator('#helperPanel').isVisible());
  assert(!await page.locator('#proxyPanel').isVisible());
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
  assert.deepEqual(posts,[['/api/start','current']]);
  assert.deepEqual(errors,[]);
});
