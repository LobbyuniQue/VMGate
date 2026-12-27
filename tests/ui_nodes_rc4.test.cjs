// Synthetic UI contracts. Every browser request is intercepted, including loopback.
'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const path=require('node:path');
const fs=require('node:fs');
const {chromium}=require('playwright');
const origin='http://127.0.0.1:19840';
const shots=process.env.VMGATE_SHOTS;
const ui=path.join(__dirname,'..','ui');
const fixed={scheme:'socks5',host:'198.51.100.2',port:1080,username:'relay',password:'PRIVATE_RELAY'};
const stamp=1770012345;
let browser;
test.before(async()=>{
  browser=await chromium.launch({channel:process.platform==='win32'?'msedge':undefined,headless:true,
    args:['--disable-background-networking','--disable-component-update','--disable-sync']});
});
test.after(async()=>browser?.close());
function sample(i,extra={}) {
  return {id:String(i).padStart(32,'0'),name:'东京 '+String(i).padStart(2,'0'),type:'trojan',
    address:'192.0.2.'+i,port:443,country:'JP',last:null,lastSuccess:null,favorite:false,...extra};
}
const idle=p=>p.locator('#n-dialog[aria-busy="false"]').waitFor();
const press=(p,name)=>p.getByRole('button',{name,exact:true}).click();
const trust=p=>press(p,'信任并继续');
const shot=async(p,name)=>{
  if(shots) await p.screenshot({path:path.join(shots,'RC4-'+name+'.png')});
};
async function size(p,width,height) {
  await p.setViewportSize({width,height});
  const bad=await p.locator('#n-dialog,#n-content,#n-start,.n-filters,.n-actions,.n-batch-tools,.n-row,.n-guide,.n-foot,.n-head,.n-nav,.n-form,.n-trust,.n-peers,.n-address,.n-meter,.n-end')
    .evaluateAll(items=>items.filter(e=>e.clientWidth && e.scrollWidth>e.clientWidth+1)
      .map(e=>[e.id||e.className,e.clientWidth,e.scrollWidth]));
  assert.deepEqual(bad,[],'Overflow at '+width+'px '+JSON.stringify(bad));
}
async function sizes(p,tag) {
  await size(p,320,640);
  await size(p,390,800); await shot(p,tag+'-phone');
  await size(p,690,735);
  await size(p,820,720);
  await size(p,1280,890);await shot(p,tag);
}
async function panel(t,{nodes=[],options={},native=false,style='style.css',reply}={}) {
  const p=await browser.newPage({viewport:{width:1280,height:890},serviceWorkers:'block'});
  p.setDefaultTimeout(5200);
  const errors=[], calls=[];
  const state={nodes,token:'synthetic-token',revision:'synthetic-revision',sources:[],online:false,
    fixedReady:true,fixedRisk:true,saved:false,savedRisk:false,...options};
  p.on('pageerror',e=>errors.push(e.message));
  t.after(async()=>{await p.close();assert.deepEqual(errors,[]);});
  await p.route('**/*',async route=>{
    const req=route.request(),u=new URL(req.url());
    if(u.origin!==origin) {errors.push('Unexpected network request');return route.abort();}
    if(u.pathname==='/') {
      if(native) return route.fulfill({path:path.join(ui,'nodes.html')});
      return route.fulfill({contentType:'text/html; charset=utf-8',
        body:'<!doctype html><html lang="zh-CN"><meta charset="utf-8"><link rel="stylesheet" href="/'+style+'"><link rel="stylesheet" href="/nodes.css"><script src="/nodes.js" defer></script><body></body></html>'});
    }
    if(['/style.css','/g7.css','/nodes.js','/nodes.css'].includes(u.pathname)) return route.fulfill({path:path.join(ui,u.pathname.slice(1))});
    if(u.pathname==='/api/state') return route.fulfill({json:{fixed:state.fixedReady,fixedRisk:state.fixedRisk,token:'auth'}});
    if(u.pathname!=='/api/nodes' || req.method()!=='POST') return route.fulfill({status:404});
    const body=req.postDataJSON();
    if(req.headers()['x-vmgate-token']!=='auth') errors.push('Missing session header');
    if(native && Object.hasOwn(body,'fixed')) errors.push('Unexpected native fixed relay');
    calls.push(body);
    if(body.op==='list') return route.fulfill({json:state});
    if(body.op==='close' || body.op==='discard') return route.fulfill({json:{ok:true}});
    const answer=await reply?.(body,state);
    if(!answer) errors.push('Unexpected operation '+body.op);
    return route.fulfill({json:answer || {ok:false,message:'测试契约未匹配'}});
  });
  await p.goto(origin);
  if(!native) await p.evaluate(hop=>{
    window.draft=hop;
    VMGateNodes.open({auth:()=>'auth',fixed:()=>window.draft,lock:()=>{window.locked=true;},
      choose:n=>{window.selected=n.id;},onConfigureFixed:()=>{window.configuring=true;}});
  },state.fixedReady?fixed:null);
  await idle(p);
  return {p,calls,state};
}

test('RC4 initial guidance, incomplete relay, URL barrier and keyboard control',async t=>{
  const {p,calls}=await panel(t,{options:{fixedReady:false,fixedRisk:false}});
  await sizes(p,'start');
  assert.match(await p.innerText('#n-start'),/公网 IPv4/);
  await p.click('#n-add');
  await p.click('#n-mode-url');
  await p.click('#n-advanced summary');
  assert(await p.isVisible('#n-verify-help'));
  assert.match(await p.innerText('#n-verify-help'),/Clash、Base64 和 sing-box/);
  assert(!await p.isChecked('#n-verify'));
  await p.check('#n-verify');
  assert(await p.isChecked('#n-verify'));
  await p.uncheck('#n-verify');
  await p.fill('#n-url','https://provider.invalid/token=PRIVATE_URL');
  assert(await p.isDisabled('#n-prepare'));
  assert.match(await p.innerText('#n-guide'),/第二跳/);
  await sizes(p,'no-route');
  assert(await p.locator('#n-prepare').evaluate(el=>el.getBoundingClientRect().bottom <=
    document.getElementById('n-content').getBoundingClientRect().bottom));
  await press(p,'本地导入');
  assert.equal(await p.inputValue('#n-url'),'');
  assert(await p.isEnabled('#n-prepare'));
  await p.keyboard.press('Escape');
  assert(await p.isVisible('#n-start'));
  await press(p,'填写第二跳');
  assert.equal(await p.evaluate(()=>window.configuring),true);
  assert.deepEqual(calls,[{op:'list',fixed:null}]);
});

test('RC4 import previews use only known count categories and clear the original payload',async t=>{
  const {p,calls}=await panel(t,{reply:body=>{
    if(body.op==='prepare') return {proposal:'one-use',preview:{
      name:'示例来源',source:'src',accepted:1,added:1,pending:0,removed:0,examples:[sample(1)],
      skipped:{invalid:7},invalidReasons:{protocol:1,endpoint:1,transport:1,tls:1,extension:1,other:2,PRIVATE_KEY:'PRIVATE_URL'}
    }};
  }});
  await p.click('#n-add');await p.fill('#n-text','PRIVATE_NODE');
  await p.click('#n-prepare');await idle(p);
  assert.equal(await p.inputValue('#n-text'),'');
  await p.click('#n-confirm summary');
  const text=await p.innerText('#n-confirm');
  for(const reason of ['协议不支持','地址或端口无效','传输方式不支持','证书或 TLS 设置不兼容','扩展选项不支持','其他格式问题 2 条']) assert(text.includes(reason));
  assert.doesNotMatch(text,/PRIVATE_|protocol|extension|endpoint/);
  await sizes(p,'invalid');
  await p.keyboard.press('Escape');
  await p.click('#n-refresh');await idle(p);
  assert.equal(calls.filter(c=>c.op==='discard').length,1);
  assert.equal(calls.filter(c=>c.op==='confirm').length,0);
});

test('RC4 cross-page selection, explicit trust on each batch, progress, cancellation and stale scores',async t=>{
  const nodes=Array.from({length:115},(_,i)=>sample(i+1));
  nodes[2].stale=true;
  nodes[3].name='示例'.repeat(30);
  nodes[3].type='hysteria2';
  const success={ok:true,ms:45,at:stamp,total:255,exit:'DE',timingsMs:{firstHop:0,secondHop:104,exit:23,dns:50,targetTls:45,total:255}};
  let release,first=true;
  const {p,calls}=await panel(t,{nodes,style:'g7.css',reply:async(body,state)=>{
    if(body.op==='progress') return {total:2,done:1,success:1,failed:0,active:[nodes[12].id]};
    if(body.op==='cancel') {state.token='new-token';release();return {ok:true};}
    if(body.op==='test-batch') {
      if(first) {
        first=false;
        await new Promise(resolve=>{release=resolve;});
        return {...state,nodes:[],progress:{total:2,success:2}};
      }
      const ids=new Set(body.ids);
      for(const n of nodes) if(ids.has(n.id)) Object.assign(n,{last:success,lastSuccess:stamp,stale:false});
      return {...state,progress:{total:ids.size,done:ids.size,failed:0,success:ids.size,active:[]}};
    }
    if(body.op==='select') return {selected:nodes[0]};
  }});
  assert.deepEqual(calls[0].fixed,fixed);
  assert.match(await p.innerText('#n-batch-hint'),/失效/);
  await size(p,390,800);
  assert(await p.isHidden('#n-result'));
  await p.click('#n-toggle-filters');
  await p.selectOption('#n-result','stale');
  assert.equal(await p.locator('.n-row').count(),1);
  assert.match(await p.innerText('#n-toggle-filters'),/筛选 1/);
  await p.selectOption('#n-result','');
  await p.click('#n-toggle-filters');
  await size(p,1280,890);
  await p.press('[aria-label="勾选 东京 01"]','Space');
  await p.click('#n-next');
  await p.check('[aria-label="勾选 东京 13"]');
  assert.equal(await p.inputValue('#n-scope'),'checked');
  await p.click('#n-test');
  assert.equal(await p.locator('.n-peers .n-sample').count(),2);
  await p.keyboard.press('Escape');
  assert.equal(calls.length,1);
  await p.click('#n-test');await trust(p);
  await p.waitForFunction(()=>document.querySelector('#n-progress').value===1);
  assert.match(await p.innerText('#n-status'),/1 \/ 2/);
  assert(await p.locator('.n-testing').count());
  await sizes(p,'progress');
  await p.click('#n-cancel');await idle(p);
  assert.match(await p.innerText('#n-status'),/已停止/);
  assert.equal(await p.locator('.n-row').count(),12);
  assert.deepEqual(calls.find(c=>c.op==='test-batch').ids,[nodes[0].id,nodes[12].id]);
  assert.equal(calls.filter(c=>c.op==='cancel').length,1);
  await p.click('#n-test');await trust(p);await idle(p);
  assert.match(await p.innerText('#n-status'),/2 \/ 2/);
  assert.equal(calls.filter(c=>c.op==='test-batch')[1].token,'new-token');
  await p.click('#n-clear');
  await p.selectOption('#n-scope','untested');
  assert.match(await p.innerText('#n-test'),/100/);
  await p.click('#n-test');
  assert.equal(await p.locator('.n-peers .n-sample').count(),100);
  await sizes(p,'trust');await trust(p);await idle(p);
  assert.match(await p.innerText('#n-status'),/100 \/ 100/);
  assert.match(await p.innerText('#n-test'),/13/);
  const batches=calls.filter(c=>c.op==='test-batch');
  assert.equal(batches.length,3);
  assert(batches.every(c=>c.trusted && c.fixed.port===fixed.port));
  assert(!batches[2].ids.includes(nodes[0].id));
  assert(batches[2].ids.includes(nodes[2].id));
  await p.selectOption('#n-result','passed');await p.selectOption('#n-scope','page');
  await sizes(p,'library');
  await p.click('[aria-label="选用 东京 01"]');
  assert.equal(calls.filter(c=>c.op==='select').length,0);
  await trust(p);
  await p.waitForFunction(()=>window.selected);
  assert.equal(await p.evaluate(()=>window.selected),nodes[0].id);
});

test('RC4 checked candidate review, rejected addresses, scoped relay consent and failed source update',async t=>{
  const nodes=[sample(1),...Array.from({length:3},(_,i)=>sample(i+2,{address:'',country:'',domain:true}))];
  const source={id:'src',name:'手动更新示例',members:nodes.map(n=>n.id),remote:true,updated:stamp};
  const {p,calls}=await panel(t,{nodes,options:{sources:[source],fixedRisk:false,saved:true,savedRisk:true,
    savedPeer:{name:'已保存入口',type:'http',address:'127.0.0.1',port:8080}},
    reply:(body,state)=>{
      if(body.op==='resolve-preview') return {proposal:'candidate',groups:[
        {ids:[nodes[1].id,nodes[2].id],candidates:[{address:'192.0.2.80',country:'JP'},{address:'192.0.2.81',country:'US'}]},
        {ids:[nodes[3].id],candidates:[],reason:'入口解析到香港（HK），已按地区规则拒绝整组。'}]};
      if(body.op==='confirm') {
        nodes[1]=sample(2,{domain:true,address:body.choices[0].address,country:'US'});
        return state;
      }
      if(body.op==='update') return {ok:false,message:'订阅下载失败，旧库已保留。'};
    }});
  await p.click('#n-resolve');
  assert.match(await p.innerText('.n-trust'),/本机代理.*上游/);
  await trust(p);await idle(p);
  assert.match(await p.innerText('#n-confirm'),/香港（HK）.*拒绝整组/);
  assert.equal(await p.locator('#n-confirm select').count(),2);
  await p.locator('#n-confirm select').first().selectOption('192.0.2.81');
  await p.locator('#n-confirm select').nth(1).selectOption('');
  await sizes(p,'candidates');
  assert(!calls.some(c=>c.op==='confirm'));
  await press(p,'确认地址 1 条');await idle(p);
  assert.deepEqual(calls.find(c=>c.op==='confirm').choices,[{id:nodes[1].id,address:'192.0.2.81'}]);
  assert.match(await p.innerText('#n-rows'),/192\.0\.2\.81/);
  assert.equal(calls.find(c=>c.op==='resolve-preview').trusted,true);
  await p.selectOption('#n-via',nodes[0].id);
  await p.click('#n-tab-sources');await press(p,'更新订阅');await idle(p);
  assert.match(await p.innerText('#n-status'),/旧库已保留/);
  assert.equal(calls.find(c=>c.op==='update').trusted,false);
  await p.click('#n-tab-nodes');
  assert.equal(await p.locator('.n-row').count(),4);
  await p.click('#n-resolve');await idle(p);
  await p.keyboard.press('Escape');
  await p.click('#n-refresh');await idle(p);
  assert.equal(calls.filter(c=>c.op==='discard').length,1);
  assert.equal(calls.filter(c=>c.op==='confirm').length,1);
});

test('RC4 scoped batch report works when filters hide the finished rows and groups shared IP failures',async t=>{
  const previous=sample(9,{last:{ok:true,at:stamp,ms:12345}});
  const nodes=[previous,...[1,2,3].map(i=>sample(i,{address:'192.0.2.3',port:9000+i}))];
  const {p,calls}=await panel(t,{nodes,options:{fixedRisk:false},reply:(body,state)=>{
    if(body.op==='progress') return {total:0};
    if(body.op!=='test-batch') return;
    for(const n of nodes) if(body.ids.includes(n.id)) n.last={at:stamp,ok:false,failedStage:'firstHop',
        failureCode:'timeout',transport:'tcpTls',routeHint:'tunnel',reason:'入口节点超时',timingsMs:{total:5000},raw:'PRIVATE_HEADER'};
    return {...state,progress:{success:0,total:body.ids.length}};
  }});
  await p.selectOption('#n-result','untested');
  await p.click('#n-test');await idle(p);
  assert.equal(await p.locator('.n-row').count(),0);
  await press(p,'查看本批');
  assert.match(await p.innerText('#n-confirm'),/同一个入口 IP/);
  assert.match(await p.innerText('#n-confirm'),/3 条第一跳失败/);
  assert.equal(await p.locator('#n-confirm .n-source-row').count(),1);
  await sizes(p,'summary');
  await p.locator('#n-confirm .n-source-row button').click();
  assert.match(await p.innerText('#n-confirm'),/无法确认第二跳是否过期/);
  await press(p,'返回本批');
  const [download]=await Promise.all([p.waitForEvent('download'),press(p,'导出本批脱敏报告')]);
  const text=fs.readFileSync(await download.path(),'utf8');
  assert.doesNotMatch(text,/192\.0\.2\.|198\.51\.100|\b900[123]\b|PRIVATE_|\b12345\b|东京|synthetic|入口节点/);
  const data=JSON.parse(text);
  assert.equal(data.distinctAddresses,1);
  assert(data.results.every(r=>r.at===stamp && r.ok===false && r.ms===null));
  assert.deepEqual(data.results.map(r=>r.failureCode),['timeout','timeout','timeout']);
  await press(p,'返回节点');
  assert(await p.isHidden('#n-review'));
  assert.equal(calls.filter(c=>c.op!=='list' && c.op!=='test-batch' && c.op!=='progress').length,0);
});

test('RC4 mixed batch review links to the quickest sample without selecting a node',async t=>{
  const nodes=[
    sample(1,{name:'东京 · 示例 A',type:'trojan',favorite:true}),
    sample(2,{name:'洛杉矶 · 示例 B',country:'US',type:'hysteria2'}),
    sample(3,{name:'法兰克福 · 示例 C',country:'DE',type:'vless'}),
    sample(4,{name:'巴黎 · 示例 D',country:'FR',type:'ss'}),
    sample(5,{name:'新加坡 · 示例 E',country:'SG',type:'tuic'})
  ];
  const source={id:'example',name:'演示订阅',members:nodes.map(n=>n.id),remote:true,updated:stamp};
  const {p,calls}=await panel(t,{nodes,options:{fixedRisk:false,saved:true,sources:[source]},reply:(body,state)=>{
    if(body.op==='progress') return {total:0};
    if(body.op!=='test-batch') return;
    const times=[132,206,271,null,null];
    for(const [i,n] of nodes.entries()) n.last=times[i]?
      {ok:true,ms:times[i],total:times[i]+346,at:stamp}:
      {ok:false,reason:'入口节点超时',failureCode:'timeout',failedStage:'firstHop',at:stamp,routeHint:'tunnel'};
    return {...state,progress:{success:3,total:5}};
  }});
  await p.selectOption('#n-source','example');
  await p.selectOption('#n-sort','ms');
  await p.click('#n-test');await idle(p);
  await size(p,1180,874);
  await p.mouse.move(2,2);
  if(shots) await p.locator('#n-dialog').screenshot({path:path.join(shots,'RC4-demo.png')});
  await press(p,'查看本批');
  assert.match(await p.innerText('#n-confirm'),/本批最快 · 132 ms/);
  assert.match(await p.innerText('#n-confirm'),/入口节点超时 · 2 条/);
  assert.doesNotMatch(await p.innerText('#n-confirm'),/共用同一个/);
  await p.locator('#n-confirm .n-source-row button').first().click();
  assert.match(await p.innerText('#n-confirm'),/东京 · 示例 A/);
  assert(!calls.some(c=>c.op==='select'));
  await press(p,'返回本批');
  await p.click('#n-refresh');await idle(p);
  assert(await p.isHidden('#n-review'));
});

test('RC4 agentless diagnostics show stage limits and export only safe fields',async t=>{
  const n=sample(1,{name:'示例节点 01',lastSuccess:stamp-60,
    last:{ok:false,reason:'第二跳拒绝认证',at:stamp,failedStage:'secondHop',failureCode:'auth',transport:'tcpTls',
      routeHint:'tunnel',total:236,extra:'PRIVATE_DEBUG',timingsMs:{firstHop:0,firstReady:201,relayReply:9,
        relayAuth:24,total:236,raw:'PRIVATE_HEADER',unexpected:45321}}});
  const {p}=await panel(t,{nodes:[n,sample(2,{name:'示例 <img src=x> 02'})],native:true});
  assert.equal(await p.locator('#n-rows img').count(),0);
  await p.locator('button.n-ms').click();
  assert.match(await p.innerText('#n-confirm'),/最后成功/);
  assert.match(await p.innerText('#n-confirm'),/重新填写账号/);
  assert.match(await p.innerText('#n-confirm'),/可能受宿主 TUN 影响/);
  assert.doesNotMatch(await p.innerText('#n-confirm'),/第二跳 · 第二跳/);
  await size(p,320,640);
  assert(await p.locator('.n-remedies').evaluate(el=>el.getBoundingClientRect().bottom<=document.getElementById('n-content').getBoundingClientRect().bottom));
  await shot(p,'repair-phone');
  await p.click('.n-measurements summary');
  assert.match(await p.innerText('#n-confirm'),/201 ms/);
  assert.match(await p.innerText('#n-confirm'),/未知/);
  await sizes(p,'diagnostic');
  const [download]=await Promise.all([p.waitForEvent('download'),press(p,'导出脱敏报告')]);
  const data=fs.readFileSync(await download.path(),'utf8');
  assert.doesNotMatch(data,/192\.0\.2\.|PRIVATE_|45321|src=x|示例|synthetic|拒绝认证/);
  const report=JSON.parse(data);
  assert.deepEqual(report.timingsMs,{firstHop:0,total:236,firstReady:201,relayReply:9,relayAuth:24});
  assert.equal(report.routeHint,'tunnel');
  assert.equal(report.failureCode,'auth');
  assert(!Object.hasOwn(report,'certificateIssue'));
  await press(p,'返回节点');
  assert(await p.locator('button.n-ms').evaluate(e=>document.activeElement===e));
});

test('RC4 certificate evidence stays scoped to first hop and only documented issue codes export',async t=>{
  const cases=[['name','名称不匹配'],['authority','签发机构不可信'],['validity','有效期异常'],['PRIVATE_ERROR','系统时间']];
  const nodes=cases.map(([certificateIssue],i)=>sample(i+1,{last:{
    ok:false,reason:'入口证书未通过',at:stamp,failedStage:'firstHop',failureCode:'certificate',certificateIssue
  }}));
  const {p}=await panel(t,{nodes});
  for(const [i,[code,hint]] of cases.entries()) {
    await p.locator('button.n-ms').nth(i).click();
    const info=await p.innerText('#n-confirm');
    assert(info.includes(hint) && info.includes('证书校验'));
    assert(!info.includes('PRIVATE_ERROR'));
    const [download]=await Promise.all([p.waitForEvent('download'),press(p,'导出脱敏报告')]);
    const report=JSON.parse(fs.readFileSync(await download.path(),'utf8'));
    assert.equal(report.certificateIssue,code==='PRIVATE_ERROR'?undefined:code);
    await press(p,'返回节点');
  }
});

test('RC5 entry observations are scoped to the local TCP stack and export only public codes',async t=>{
  const nodes=['tcpConnected','PRIVATE_RAW'].map((entrySignal,i)=>sample(i+1,{last:{
    ok:false,reason:'入口节点超时',at:stamp,failedStage:'firstHop',failureCode:'timeout',
    entrySignal,timingsMs:{entryTcp:32,PRIVATE_TIMING:34567},transport:'tcpTls',routeHint:'tunnel'
  }}));
  const {p}=await panel(t,{nodes});
  for(const i of [0,1]){
    await p.locator('button.n-ms').nth(i).click();
    const info=await p.innerText('#n-confirm');
    assert.equal(info.includes('宿主已观测到 TCP 建连'),i===0);
    assert.equal(info.includes('远端入口仍未确认'),i===0);
    assert.equal(info.includes('直连、经代理还是被拦截'),i===0);
    assert.doesNotMatch(info,/PRIVATE_|34567/);
    const [download]=await Promise.all([p.waitForEvent('download'),press(p,'导出脱敏报告')]);
    const report=JSON.parse(fs.readFileSync(await download.path(),'utf8'));
    assert.equal(report.entrySignal,i===0?'tcpConnected':undefined);
    assert.deepEqual(report.timingsMs,{entryTcp:32});
    if(i===0)await sizes(p,'rc5-entry-observed');
    await press(p,'返回节点');
  }
});

test('RC4 online state prevents network actions and leaves immediate lock available',async t=>{
  const {p,calls}=await panel(t,{nodes:[sample(1)],options:{online:true}});
  await size(p,320,640);
  assert(await p.isDisabled('#n-test'));
  assert(await p.isDisabled('[aria-label="选用 东京 01"]'));
  assert.match(await p.innerText('#n-guide'),/锁定/);
  await p.click('#n-lock');
  assert(await p.evaluate(()=>window.locked));
  assert.equal(calls.length,1);
});

const {matrix,checkLayout}=require('./ui_layout.cjs');

test('Shared library at four sizes, keyboard inspection, selective entry signals and no automatic changes',async t=>{
  const signals=[
    ['dialTimeout','入口拨号超时'],['tcpPending','尚未确认 TCP 建立'],['tcpConnected','宿主已观测到 TCP 建连'],
    ['quicTimeout','QUIC 建链超时'],['notObserved','未观测到入口事件'],['adapterReady','已观测到出站就绪'],
    ['PRIVATE_RAW','']
  ];
  const rows=[
    sample(1,{name:'东京 · 示例 A',favorite:true,last:{ok:true,ms:124,exit:'SG',total:380,at:stamp}}),
    sample(2,{name:'法兰克福 · 示例 B',country:'DE',type:'vless',last:{ok:true,ms:165,exit:'SG',total:495,at:stamp}}),
    sample(3,{name:'新加坡 · 示例 C',country:'SG',type:'hysteria2',last:{ok:false,reason:'第一跳超时',failedStage:'firstHop',failureCode:'timeout',entrySignal:'quicTimeout',at:stamp}}),
    sample(4,{name:'巴黎 · 示例 D',country:'FR',type:'ss'}),
    sample(5,{name:'洛杉矶 · 示例 E',country:'US',type:'tuic'}),
    sample(6,{name:'域名节点 · 示例 F',country:'',address:'',domain:true}),
  ];
  const sources=[{name:'模拟来源',id:'sample',members:rows.map(n=>n.id),remote:true,updated:stamp}];
  const {p,calls,state}=await panel(t,{native:true,nodes:rows,options:{sources,fixedRisk:false,saved:true}});
  const panels=['#n-dialog','.n-head','.n-nav','.n-content','.n-actions','.n-filters','.n-row','.n-foot'];
  await matrix(p,'nodes',panels,['#n-add','#n-close','#n-search','#n-test','#n-resolve','[aria-label="选用 东京 · 示例 A"]','#n-via']);
  state.nodes=signals.map(([entrySignal],i)=>sample(i+1,{
    name:i===0?'Long-Node-'.repeat(12):'演示 '+i,
    last:{ok:false,reason:'第一跳超时',failedStage:'firstHop',failureCode:'timeout',transport:'tcp',at:stamp,
      entrySignal,timingsMs:{entryTcp:37,PRIVATE_RAW:88888}}}));
  await p.click('#n-refresh');
  await idle(p);
  await p.setViewportSize({width:320,height:640});
  await checkLayout(p,panels,['#n-test','#n-toggle-filters']);
  for(const [i,[signal,label]] of signals.entries()){
    await p.locator('button.n-ms').nth(i).focus();
    await p.keyboard.press('Enter');
    assert((await p.innerText('#n-confirm')).includes(label));
    await p.click('.n-measurements summary');
    assert.match(await p.innerText('#n-confirm'),/入口 TCP 建连观测上限[\s\S]*37 ms/);
    assert.doesNotMatch(await p.innerText('#n-confirm'),/PRIVATE_RAW|88888/);
    await checkLayout(p,['#n-dialog','#n-content','#n-confirm','.n-meter'],['.n-measurements summary']);
    const [download]=await Promise.all([p.waitForEvent('download'),press(p,'导出脱敏报告')]);
    const data=fs.readFileSync(await download.path(),'utf8');
    assert.doesNotMatch(data,/192\.0\.2\.|PRIVATE_RAW|88888|Long-Node|演示/);
    const report=JSON.parse(data);
    assert.equal(report.entrySignal,label?signal:undefined);
    assert.deepEqual(report.timingsMs,{entryTcp:37});
    await press(p,'返回节点');
    assert(await p.locator('button.n-ms').nth(i).evaluate(node=>document.activeElement===node));
  }
  await p.click('#n-close');
  assert.match(await p.innerText('#n-return'),/关闭网页不会锁网/);
  assert(!calls.some(c=>c.op==='select'));
});

test('Library migration requires an offline preview, explicit consent and fresh checks after import',async t=>{
  let outcome='success';
  const migration={added:1,duplicates:2,sources:1,conflicts:1,clearedPins:1,skipped:3};
  const {p,calls,state}=await panel(t,{native:true,options:{migrateAvailable:true},reply:(body,s)=>{
    if(body.op==='migrate-preview') {
      assert.deepEqual(Object.keys(body).sort(),['op','revision','token']);
      return {proposal:'preview-only',migration:outcome==='repeat'?{...migration,added:0,sources:0,clearedPins:0}:migration};
    }
    if(body.op==='confirm') {
      assert.equal(body.proposal,'preview-only');
      if(outcome==='failure') return {ok:false,message:'写入失败，请重新核对。'};
      s.nodes=[sample(1,{country:'',address:'',domain:true})];
      s.sources=[{id:'migrated',name:'已导入的来源',members:[s.nodes[0].id],remote:false,updated:stamp}];
      return s;
    }
  }});
  await p.setViewportSize({width:320,height:640});
  await press(p,'从预览版导入');await idle(p);
  assert.match(await p.innerText('#n-confirm'),/重复条目[\s\S]*不迁移测速成绩[\s\S]*冲突来源[\s\S]*重新解析/);
  assert.equal(await p.evaluate(()=>document.activeElement.tagName),'H3');
  assert.equal(await p.locator('#n-confirm dd').count(),6);
  await checkLayout(p,['#n-confirm','.n-meter'],['#n-confirm .n-primary']);
  await press(p,'取消');
  await p.click('#n-refresh');await idle(p);
  assert.deepEqual(calls.map(r=>r.op),['list','migrate-preview','discard','list']);
  assert.equal(state.nodes.length,0);
  await p.click('#n-tab-sources');
  await p.locator('#n-migrate').evaluate(b=>{b.click();b.click();});
  await idle(p);
  await p.locator('#n-confirm .n-primary').evaluate(b=>{b.click();b.click();});
  await idle(p);
  assert.equal(calls.filter(c=>c.op==='migrate-preview').length,2);
  assert.equal(calls.filter(c=>c.op==='confirm').length,1);
  assert.match(await p.innerText('#n-status'),/重新核对地址/);
  assert(await p.isVisible('#n-resolve'));
  assert.equal(await p.locator('button.n-ms').count(),0);
  const before=structuredClone(state);
  outcome='repeat';
  await p.click('#n-tab-sources');
  await press(p,'从预览版导入');await idle(p);
  assert.match(await p.innerText('#n-confirm'),/没有可新增/);
  assert.equal(await p.locator('#n-confirm .n-primary').count(),0);
  await press(p,'返回');
  outcome='failure';
  await press(p,'从预览版导入');await idle(p);
  await press(p,'确认导入');await idle(p);
  assert.match(await p.innerText('#n-status'),/写入失败/);
  assert.deepEqual(state,before);
  assert(!calls.some(c=>c.op==='select'));
  assert(await p.isHidden('#n-confirm'));
  state.online=true;
  await p.click('#n-refresh');await idle(p);
  await p.click('#n-tab-sources');
  assert(await p.isHidden('#n-migrate'));
  state.online=false;
  state.migrateAvailable=false;
  await p.click('#n-refresh');await idle(p);
  assert(await p.isHidden('#n-migrate'));
});

test('Synthetic library workflow from empty import through resolve, cancellation and reselect',async t=>{
  let unblock;
  const pending=sample(1,{name:'示例入口',address:'',country:'',domain:true});
  const {p,calls}=await panel(t,{options:{saved:true,fixedRisk:false},reply:async(body,s)=>{
    switch(body.op){
      case 'prepare': return {proposal:'batch',preview:{source:'one',name:'本地导入',skipped:{},accepted:1,added:1,pending:1,removed:0,examples:[pending]}};
      case 'confirm':
        if(body.proposal==='batch'){
          s.nodes=[pending];s.sources=[{id:'one',name:'导入来源',remote:false,members:[pending.id],updated:stamp}];
        }else{
          assert.equal(body.proposal,'candidate');
          assert.deepEqual(body.choices,[{id:pending.id,address:'192.0.2.80'}]);
          Object.assign(pending,{address:'192.0.2.80',country:'JP'});
        }
        return s;
      case 'resolve-preview': return {proposal:'candidate',groups:[{ids:[pending.id],candidates:[{address:'192.0.2.80',country:'JP'}]}]};
      case 'progress': return {total:1,done:0,success:0,failed:0,active:[pending.id]};
      case 'test-batch':
        if(!unblock) {
          await new Promise(resolve=>{unblock=resolve;});
          return {...s,nodes:[{...pending,last:{ok:true,ms:9999,at:stamp}}],progress:{total:1,success:1}};
        }
        pending.last={ok:true,at:stamp,ms:88,exit:'SG'};
        return {...s,progress:{total:1,success:1}};
      case 'cancel':unblock();return {ok:true};
      case 'select':return {selected:pending};
    }
  }});
  assert(await p.isVisible('#n-start'));
  await press(p,'订阅链接');
  assert.equal(await p.inputValue('#n-via'),'saved');
  await p.fill('#n-url','https://example.invalid/nodes');
  await p.locator('#n-prepare').evaluate(b=>{b.click();b.click();});
  await idle(p);
  await press(p,'确认导入');await idle(p);
  await p.click('#n-resolve');await idle(p);
  await press(p,'确认地址 1 条');await idle(p);
  await p.locator('#n-test').evaluate(b=>{b.click();b.click();});
  await p.locator('.n-testing').waitFor();
  assert(await p.isVisible('#n-progress') && await p.isDisabled('#n-refresh'));
  await p.click('#n-cancel');await idle(p);
  assert.match(await p.innerText('#n-status'),/已停止/);
  assert.equal(await p.locator('button.n-ms').count(),0);
  await p.click('#n-test');await idle(p);
  assert.match(await p.innerText('#n-rows'),/88 ms/);
  await p.locator('[aria-label="选用 示例入口"]').evaluate(b=>{b.click();b.click();});
  await p.waitForFunction(()=>window.selected);
  assert.equal(await p.evaluate(()=>window.selected),pending.id);
  assert.deepEqual(await p.evaluate(()=>window.draft),fixed);
  assert.deepEqual(calls.map(r=>r.op).filter(op=>op!=='progress'),
    ['list','prepare','confirm','resolve-preview','confirm','test-batch','cancel','list','test-batch','select']);
  for(const body of calls.filter(r=>r.op==='test-batch')) assert.deepEqual(body.fixed,fixed);
});
