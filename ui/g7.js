'use strict';
const el = id => document.getElementById(id);
const put = (id, value) => { if(el(id).textContent!==value)el(id).textContent=value; };
let state, pending = '', connected = false, token, closed = false, serial = 0;
let targetMode, targetPause, refreshTimer, noticeTimer, syncing=false;
const modeNames={transparent:'透明网关',proxy:'系统代理'};
const kits={'switch-kit':'VMGate-G7-Switch.zip','g7-kit':'VMGate-Guest-G7.zip'};
const starting=()=>pending==='start' || pending==='switch-mode';
const stopping=()=>pending==='stop' || pending==='quit';
const needsProxy=()=>!!state?.proxy && state.proxy.upstream?.port==null;
const missingKernel=()=>state?.proxy?.upstream?.scheme==='mihomo' && !state.kernel?.available;
const receiptValid=()=>state?.verification.guest.ok && state.remaining>0;
const validSnapshot=s=>s?.mode==='web-dns-v1' && typeof s.status?.online==='boolean' &&
  typeof s.status.running==='boolean' && s.verification?.host && s.verification.guest &&
  s.verification.upstream && Array.isArray(s.events);
let draft = null;
const labels = {harden:'正在配置并核查宿主隔离',audit:'正在检查 VMnet1',start:'正在复核隔离、来宾和真实出口',probe:'正在探测真实出口',guest:'正在核对回执',stop:'正在锁网',quit:'正在退出','undo-host':'正在撤销 G7 规则'};
function upstreamIssue(s) {
  const check=s?.verification?.upstream;
  if(!check || check.ok || s.status.online || s.status.running || !s.proxy)return null;
  const stage=check.failedStage;
  let label, field, button='检查代理设置';
  switch(stage){
    case 'firstHop': label=s.second?'第一跳':'单跳代理'; field='first'; button='检查'+label; break;
    case 'secondHop':
      if(!s.proxy.secondHop)return null;
      label='第二跳';field='second';button='检查第二跳';break;
    case 'guest': label='来宾切换助手';button='查看助手';break;
    case 'ingress': label='宿主监听';button='查看宿主隔离';break;
    case 'exit': label='出口复核';break;
    case 'dns': label='加密 DNS';break;
    case 'targetTls': label='目标 HTTPS';break;
    default:return null;
  }
  const elapsed=check.timingsMs?.[stage];
  const timing=Number.isSafeInteger(elapsed)&&elapsed>0?' · '+(elapsed/1000).toFixed(2)+' 秒':'';
  return {stage,field,button,text:label+timing+'　'+check.message};
}
function openIssue(stage) {
  const issue=upstreamIssue(state);
  if(!connected || closed || pending || syncing || !issue || issue.stage!==stage)return;
  if(stage==='guest')return openHelper();
  if(stage==='ingress'){
    const details=el('checks').closest('details');
    const audit=document.querySelector('[data-action=audit]');
    details.open=true;
    audit.focus({preventScroll:true});
    audit.scrollIntoView({block:'center'});
    return;
  }
  openProxy();
  if(panel.open && issue.field){
    const auth=el(issue.field+'-auth');
    const {failureCode,heartbeatFailure}=state.verification.upstream;
    const denied=failureCode==='auth' || heartbeatFailure==='auth';
    const input=issue.field==='first' && draft.first.scheme.value==='mihomo' ? el('first-node') :
      denied && !auth.disabled ? auth : el(issue.field+'-host');
    input.focus({preventScroll:true});
    input.scrollIntoView({block:'center'});
  }
}
function canGuideReceipt() {
  const v=state?.verification;
  return connected && !closed && !pending && !syncing && !state?.modeSwitch?.busy && !state?.status.busy && !state?.status.online &&
    !state?.status.running && v?.host.ok && !v.guest.ok;
}
// lastLock is history. The current check may already have succeeded or been
// cleared by another tab. The relay can also stop before expiry is logged.
function lockNotice(s) {
  if(!s || s.status.online || s.status.running)return null;
  const reason='lastLock' in s ? s.lastLock : s.events.find(e=>e.action==='lock');
  if(!reason || !['warning','error'].includes(reason.level))return null;
  const {guest,upstream}=s.verification;
  const expired=reason.lockReason==='receiptExpired';
  if(expired && guest.ok)return null;
  if(reason.failedStage && (upstream.ok || upstream.failedStage!==reason.failedStage))return null;
  return {time:reason.time,message:reason.message,stage:reason.failedStage,expired};
}
function notice(message, bad=false, stage=null, guideReceipt=false) {
  clearTimeout(noticeTimer);
  el('notice').hidden = !message;
  el('notice').className = bad ? 'bad' : '';
  const issue=bad && stage ? upstreamIssue(state) : null;
  if(issue && issue.stage===stage){
    const button=document.createElement('button');
    button.type='button';
    if(stage==='ingress')button.setAttribute('aria-controls','checks');
    else button.setAttribute('aria-haspopup','dialog');
    button.textContent=issue.button+'　›';
    button.onclick=()=>openIssue(stage);
    el('notice').replaceChildren(issue.text,button);
  }else if(guideReceipt && !stage && !state.verification.guest.ok){
    const button=document.createElement('button');
    button.type='button';
    button.id='showReceiptSteps';
    button.setAttribute('aria-controls','receiptHelp');
    button.textContent='查看回执步骤　›';
    button.onclick=()=>{
      if(!canGuideReceipt())return;
      const help=el('receiptHelp');
      help.open=true;
      help.querySelector('summary').focus({preventScroll:true});
      help.scrollIntoView({block:'center'});
    };
    el('notice').replaceChildren(message,button);
  }else el('notice').textContent=message;
  if(message && !bad && !pending)noticeTimer=setTimeout(()=>notice(''),6000);
}
function modeControls() {
  const m=state?.modeSwitch;
  const known=connected && !closed && !!m;
  const running=state?.status.online || state?.status.running;
  const busy=!known || syncing || !!pending || m.busy;
  const helperNeeded=!m?.paired || (running && !m.helperActive);
  for(const b of document.querySelectorAll('[data-mode]')){
    const selected=b.dataset.mode===(targetMode || m?.selected);
    const guide=b.id==='modeProxy' && helperNeeded;
    b.setAttribute('aria-pressed',String(known && selected));
    b.disabled=busy || m.paused || (!guide && (!m.canSwitch || selected));
  }
  el('switchKit').disabled=busy || running || state.status.busy;
  el('helperLock').hidden=known && !running && !m.busy && !starting();
  el('helperLock').disabled=!token || closed || pending==='stop';
  put('helperStatus',!known?'状态未知':m.helperActive?'已连接':!m.paired?'去配置':running?'未连接':'开启时核验');
  put('helperHint',!known?'请先连接宿主控制台。':m.paused?'来宾已暂停。切换模式前请先恢复出网或点「立即锁网」。':
    m.helperActive?'助手已连接，可以在线切换模式。':
    m.paired?'已生成配对信息。请在来宾启动助手，开启网关时会核验连接。':
    '透明网关可独立使用。系统代理需要先在来宾运行助手。');
}
function connectionView() {
  if(!state)return;
  const {status:s,modeSwitch:m,health:h}=state;
  const known=connected && !closed && !syncing;
  const applying=pending==='pause-traffic';
  const changing=starting() || stopping() || applying || m?.busy;
  const selected=targetMode || m?.selected;
  const confirmed=!m || (m.active===m.selected && (m.active==='transparent' || (m.active==='proxy' && m.paired && m.helperActive)));
  const ready=known && s.online && s.running && !changing && confirmed && receiptValid() && !missingKernel();
  const paused=ready && m?.paused;
  const live=ready && !paused;
  const waiting=known && !ready && (changing || s.online || s.running);
  const supported=known && typeof m?.paused==='boolean' && typeof m.canPause==='boolean';
  el('pauseTraffic').hidden=!supported || !(live || (applying && targetPause));
  el('resumeTraffic').hidden=!supported || !(paused || (applying && !targetPause));
  el('pauseTraffic').disabled=!live || syncing || !!pending || !m?.canPause;
  el('resumeTraffic').disabled=!paused || syncing || !!pending || !m?.canPause || !state.verification.guest.ok || state.remaining<=0;
  el('modePicker').hidden=el('helperOpen').hidden=!m;
  el('modeStatus').hidden=!known || !m;
  el('status').dataset.state=!known && !closed?'unknown':live?'online':paused?'paused':waiting?'waiting':'locked';
  el('shield').hidden=!known;
  put('status',closed?'网关已锁定':!known?'网关状态未知':stopping()?'正在断网':
    applying?(targetPause?'正在暂停':'正在恢复'):pending==='switch-mode'?'正在切换':
    paused?'来宾已暂停':live?'网关在线':waiting?'正在核验':'网关已锁定');
  if(m) {
    put('modeStatus',(live?'使用中 · ':paused?'保留模式 · ':waiting?'待确认 · ':'已选 · ')+modeNames[selected]);
    put('modeHint',!known?'等待控制台连接':stopping()?'正在关闭连接。':paused?'暂停期间无法切换模式。':m.phase || (live?'在线切换会先关闭旧连接。':
      selected==='proxy'?'开启时由助手设置来宾系统代理。':'来宾无需开启系统代理。'));
  }
  put('exit',live?s.exitCountry:paused?'已暂停':waiting || (!known && !closed)?'待确认':'未出网');
  put('active',paused?'来宾连接已关闭　·　出口心跳通过 '+s.pulses+' 次':
    live?'心跳通过 '+s.pulses+' 次'+(s.pulses?'（上次复核 '+s.pulseAfterDueMs+' ms，含准备共 '+s.pulseMs+' ms）':'')+'　·　DNS 连接复用 '+s.dnsReused+' 次　·　活动连接 '+s.active:
    waiting || (!known && !closed)?'状态待确认':'已断网');
  const v=state.verification;
  put('guard',closed?'来宾已断网。':paused?'来宾已暂停 · 出口仍在复核，回执到期自动锁网。':
    live ? '本机约每 '+h.linkIntervalMs+' ms 检查　·　出口通过 '+h.heartbeat+' 秒后复核'+
      (h.heartbeatValidFor?'，有效期最长 '+h.heartbeatValidFor+' 秒':'')+'　·　失效即锁网' :
    !known && !closed?'请核实宿主机服务状态，必要时断开虚拟网线。':
    stopping()?'正在关闭来宾连接。':applying?(targetPause?'正在清空来宾连接和授权。':'正在核验当前会话。'):
    waiting?'正在确认来宾接入状态，请稍候。':
    !v.host.ok?'先完成第 1 步，检查宿主隔离。':!receiptValid()?'请在第 2 步导入有效的 G7 回执。':
    missingKernel()?'缺少独立内核。请换用 Windows x64 完整包，或手动选择外部代理。原配置已保留。':
    needsProxy()?'请在第 3 步设置上游代理。':'开启前将再次核验隔离、来宾身份和出口。');
}
function guideNext(busy,online) {
  const available=connected && !closed && !syncing;
  const v=state?.verification;
  const checks=['host','guest','upstream'];
  const passed=key=>key==='guest'?receiptValid():key==='upstream'?v[key].ok && !missingKernel():v[key].ok;
  const next=available && !online ? checks.find(key=>!passed(key)) : null;
  for(const step of document.querySelectorAll('[data-check]')){
    if(step.dataset.check===next)step.setAttribute('aria-current','step');
    else step.removeAttribute('aria-current');
  }
  put('taskCount',available?checks.filter(passed).length+' / 3':'— / 3');
  put('taskTitle',available && online?'网关检查':'搭建网关');
  const target=next==='host'?'host':next==='guest'?'guest':available && !online && (needsProxy() || missingKernel())?'proxy':null;
  const button=el('nextStep');
  button.hidden=!target;
  button.disabled=busy;
  if(!target)return;
  put('nextStep',{host:'检查宿主隔离',guest:'核对回执',proxy:'设置上游代理'}[target]);
  button.onclick=()=>{
    if(target==='proxy')return openProxy();
    const control=target==='host' ? document.querySelector('[data-action=harden]') : el('upload');
    control.focus({preventScroll:true});
    control.closest('article').scrollIntoView({block:'center'});
  };
}
function controls() {
  const v = state?.verification, online = state?.status.online || state?.status.running;
  const busy = !!pending || syncing || !connected || state?.status.busy || state?.modeSwitch?.busy;
  for (const b of document.querySelectorAll('[data-action]')) {
    const key = b.dataset.action;
    const verify=key==='start' || key==='probe';
    if(verify)b.hidden=needsProxy();
    b.disabled = busy || (online && key !== 'quit') || (key==='g7-kit' && !v?.host.ok) ||
      (verify && (needsProxy() || missingKernel() || !v?.host.ok || !receiptValid()));
  }
  el('upload').disabled = busy || online || !v?.host.ok;
  el('stop').disabled = !token || closed || pending==='stop';
  el('quickStart').hidden=busy || online || needsProxy() || missingKernel() || !v?.host.ok || !receiptValid();
  const issue=connected && !closed ? upstreamIssue(state) : null;
  const setup=el('setupProxy');
  setup.hidden=!connected || (!needsProxy() && !missingKernel() && !issue);
  setup.classList.toggle('secondary',!!issue);
  if(issue?.stage==='ingress'){
    setup.removeAttribute('aria-haspopup');
    setup.setAttribute('aria-controls','checks');
  }else{
    setup.setAttribute('aria-haspopup','dialog');
    setup.removeAttribute('aria-controls');
  }
  put('setupProxy',issue?.button || '设置上游代理');
  const fix=el('notice').querySelector('button');
  if(fix)fix.disabled=fix.id==='showReceiptSteps' ? !canGuideReceipt() : !issue || busy;
  modeControls();
  connectionView();
  guideNext(busy,online);
  for(const b of document.querySelectorAll('.proxy-open'))
    b.disabled = !connected || !state?.proxy || closed || syncing || (b.id==='setupProxy' && busy);
  if (draft) proxyControls();
}
function render(s,reconnect=false) {
  const wasLive = state?.status.online;
  const old=state;
  state=s;
  const v=s.verification, live=s.status.online;
  if(!pending){
    const reason=lockNotice(s);
    const changed=reconnect || JSON.stringify(reason)!==JSON.stringify(lockNotice(old));
    if(changed && reason)notice(reason.message,true,reason.stage,reason.expired);
    else if(wasLive && !live && !s.status.running)notice('网关已锁定，请重新核对链路状态。',true);
    else if(changed || (live && (!wasLive || old?.modeSwitch?.paused!==s.modeSwitch?.paused)) ||
            (v.guest.ok && el('showReceiptSteps')))notice('');
  }
  put('vm',s.vm); put('guest',s.guest); put('gateway',s.gateway);
  el('hops').querySelector('strong').textContent = needsProxy()?'待设置':missingKernel()?'缺少独立内核':s.proxy?.upstream?.scheme==='mihomo'
    ? (s.kernel?.running ? 'Mihomo 双跳 · 运行中' : 'Mihomo 双跳') : s.second ? '双跳代理' : '单跳代理';
  put('link','●　控制台已连接');
  el('link').dataset.connected='true';
  const issue=upstreamIssue(s);
  const ingress=issue?.stage==='ingress';
  for (const key of ['host','guest','upstream']) {
    const past=(key==='upstream' && !live && !receiptValid()) || (key==='host' && ingress);
    const blocked=key==='upstream' && (missingKernel() || issue);
    const pass=v[key].ok && (key!=='guest' || receiptValid());
    put(key+'Badge',blocked?'需处理':pass?(past?'上次通过':'已通过'):'待验证');
    el(key+'Badge').className = blocked?'bad':pass && !past?'pass':'';
  }
  const hostIssue=v.host.checks?.find(item=>item.ok===false);
  put('hostHint',!v.host.ok && hostIssue?.reason==='programMismatch'?
    '当前安装位置与防火墙规则不符。请断开虚拟网线，退出旧版后点「配置并检查」。':
    ingress?'请核查宿主 53、80、443 端口占用及隔离详情，确认后重新检查。':
    v.host.ok?'VMnet1 隔离和 G7 专用入站规则已通过检查。':'已有 G7 规则请点「重新检查」。首次配置前请断开虚拟网线。');
  const left=s.remaining>0?'剩余 '+Math.floor(s.remaining/60)+' 分 '+s.remaining%60+' 秒':'将在 1 秒内到期';
  put('guestHint',v.guest.ok?'G7 已配对，回执'+left+'。到期自动锁网。':
    s.modeSwitch?.paired?'锁网后等 G7Switch 还原系统代理。在来宾点 Check / export，再导入新回执。':
    '首次部署请离线安装，无需助手。已有 G7 点击 Check / export，再导入新回执。');
  put('upstreamHint',missingKernel()?'此链路需要独立 Mihomo。请换用 Windows x64 完整包，或手动选择外部代理。':
    needsProxy()?'先设置单跳或双跳代理。两种接入方式共用这条链路。':
    issue?.text || (v.upstream.ok||v.upstream.failedStage?v.upstream.message:'按已保存的链路检查出口，验证失败时保持断网。'));
  if(reconnect || JSON.stringify(old?.verification.host.checks)!==JSON.stringify(v.host.checks))
  el('checks').replaceChildren(...(v.host.checks||[]).map(item=>{
    const li=document.createElement('li');
    li.textContent=(item.ok?'✓ ':'× ')+item.label+(item.ok?'':' · '+item.detail);
    if(!item.ok)li.className='bad';
    return li;
  }));
  put('eventCount',Math.min(s.events.length,10)+' 条');
  el('emptyEvents').hidden=!!s.events.length;
  if(reconnect || JSON.stringify(old?.events)!==JSON.stringify(s.events))
  el('events').replaceChildren(...s.events.slice(0,10).map(item=>{
    const li=document.createElement('li'), t=document.createElement('time');
    t.textContent=item.time.slice(11,19);
    li.append(t,item.message);
    if(['error','warning'].includes(item.level))li.className='bad';
    return li;
  }));
  controls();
}
function disconnected(){
  syncing=false;
  connected=false;
  put('link','●　控制台未连接');
  el('link').dataset.connected='false';
  put('status','网关状态未知');
  el('status').dataset.state='unknown';
  el('hops').querySelector('strong').textContent='待确认';
  el('events').replaceChildren();
  put('eventCount','—');
  el('checks').replaceChildren();
  el('emptyEvents').hidden=el('shield').hidden=true;
  el('kitNotice').hidden=true;
  notice('');
  for(const k of ['host','guest','upstream']){
    put(k+'Badge','待确认');el(k+'Badge').className='';put(k+'Hint','等待服务重新连接。');
  }
  controls();
}
async function refresh() {
  if (closed) return;
  const before=serial;
  try {
    const response=await fetch('/api/state',{cache:'no-store',signal:AbortSignal.timeout(4500)});
    const s=await response.json();
    if (closed) return;
    if(!response.ok || !validSnapshot(s) || !s.token)throw Error();
    if(before===serial){
      const reconnect=!connected;
      token=s.token;connected=true;syncing=false;render(s,reconnect);
      if(location.hash==='#proxy' && !draft && s.proxy)openProxy();
    }
  } catch {
    if(before!==serial || closed)return;
    disconnected();
  } finally {
    if(!closed && before===serial) nextRefresh(starting() || pending==='pause-traffic' || state?.modeSwitch?.busy ? 350 : 1250);
  }
}
function nextRefresh(delay=0) {
  clearTimeout(refreshTimer);
  refreshTimer=setTimeout(refresh,delay);
}
async function action(key, extra={}) {
  if(!token || closed || pending==='stop' || (key!=='stop' && (pending || syncing || !connected)))return;
  if(key==='harden'||key==='undo-host'){
    if(!confirm('请确认已断开测试机虚拟网线。只操作这台来宾的 G7 宿主防火墙规则，继续吗？'))return;
    extra.disconnected=true;
  }
  const revision=key==='start' ? state.startRevision ?? state.revision : state.revision;
  const n=++serial;
  syncing=false;
  pending=key;
  targetMode=extra.mode;
  targetPause=extra.paused;
  controls();
  // The status heading already announces pause/resume. Avoid moving the button.
  notice(key==='pause-traffic'?'':(key==='save'?'正在保存代理设置':key==='switch-mode'?'正在切换至'+modeNames[targetMode]:
    key==='switch-kit'?'正在生成专用助手包':key==='g7-kit'?'正在生成 G7 来宾包':labels[key])+'…');
  nextRefresh(250);
  try {
    const r=await fetch('/api/'+key,{method:'POST',headers:{'Content-Type':'application/json','X-VMGate-Token':token},
      body:JSON.stringify({revision,...extra}),signal:AbortSignal.timeout(key==='stop'?10000:120000)});
    if(kits[key] && r.ok && r.headers.get('content-type')?.split(';')[0]==='application/zip'){
      const file=await r.blob();
      if(n!==serial)return;
      const a=document.createElement('a');
      a.href=URL.createObjectURL(file);
      a.download=kits[key];
      a.click();
      setTimeout(()=>URL.revokeObjectURL(a.href),30000);
      const message=key==='g7-kit'?'G7 来宾包已生成，请离线传入对应来宾，按第 2 步说明安装。':'助手包已生成，请检查下载并传入对应来宾。';
      if(key==='switch-kit')syncing=true;
      notice(message);
      return {ok:true,message};
    }
    const result=await r.json();
    if(n!==serial)return;
    if(result.state){
      if(!validSnapshot(result.state))throw Error();
      const reconnect=!connected;
      connected=true;render(result.state,reconnect);
    }else if(['stop','start','switch-mode','pause-traffic'].includes(key))throw Error();
    if(key==='stop' && result.ok && (result.state.status.online || result.state.status.running)){
      notice('锁网结果未确认，入口仍在运行。请立即重试锁网。',true);
      return {ok:false,message:'入口仍在运行，请立即重试锁网。'};
    }
    const check=result.state?.verification?.upstream;
    const verify=['start','probe'].includes(key);
    const stage=verify && check?.message===result.message ? check?.failedStage : null;
    const receipt=(verify || key==='guest') && result.state && !result.state.verification.guest.ok;
    if(!result.ok || key!=='pause-traffic')notice(result.message,!result.ok,stage,receipt);
    if(result.ok&&key==='quit'){closed=true;connected=false;put('status','网关已锁定');put('link','服务已退出');put('exit','未出网');}
    return result;
  } catch {
    if(n!==serial)return;
    disconnected();notice('操作未确认，请核对服务和网关状态。',true);
    return null;
  }
  finally {
    if(n===serial){
      // Ignore polls started during this action, including an old switch
      // response that arrives after the emergency stop has won.
      serial++;
      pending='';targetMode=targetPause=null;
      if(!el('notice').hidden && !el('notice').classList.contains('bad'))notice(el('notice').textContent);
      controls();nextRefresh();
    }
  }
}
el('stop').onclick=()=>action('stop');
el('quickStart').onclick=()=>action('start');
// A tab returning to the foreground must first read the current session.
function syncTraffic(){
  if(document.hidden || closed || !state || pending)return;
  serial++;
  syncing=true;
  controls();
  nextRefresh();
}
document.addEventListener('visibilitychange',syncTraffic);
window.addEventListener('pageshow',e=>{if(e.persisted)syncTraffic();});
for(const [id,paused] of [['pauseTraffic',true],['resumeTraffic',false]]){
  el(id).onclick=()=>{
    const m=state?.modeSwitch;
    if(!el(id).disabled && m?.canPause && m.paused===!paused)
      action('pause-traffic',{revision:state.revision,paused});
  };
}
const helper=el('helperPanel');
function openHelper(){
  el('kitNotice').hidden=true;
  helper.showModal();
}
el('helperOpen').onclick=openHelper;
el('helperClose').onclick=()=>helper.close();
for (const b of document.querySelectorAll('[data-mode]')) b.onclick=()=>{
  const m=state.modeSwitch, mode=b.dataset.mode;
  if(mode==='proxy' && (!m.paired || (state.status.online && !m.helperActive)))return openHelper();
  if(!m.paused && m.canSwitch && mode!==m.selected)action('switch-mode',{mode});
};
for(const [id,key] of [['helperLock','stop'],['switchKit','switch-kit']]){
  el(id).onclick=async()=>{
    el('kitNotice').hidden=true;
    const result=await action(key);
    if(!helper.open || result===undefined)return;
    put('kitNotice',result?.message || '操作未确认，请检查控制台。');
    el('kitNotice').className=result?.ok?'':'bad';
    el('kitNotice').hidden=false;
  };
}
for(const b of document.querySelectorAll('[data-action]'))b.onclick=()=>action(b.dataset.action);
el('upload').onclick=()=>el('file').click();
el('file').onchange=async e=>{
  const f=e.target.files[0];e.target.value='';
  if(!f)return;
  try{if(f.size>16000)throw Error();await action('guest',{receipt:JSON.parse(await f.text())});}
  catch{notice('请选择来宾刚导出的 VMGate-Receipt.json。',true);}
};

const panel = el('proxyPanel');
const showProxyError = message => {
  put('proxyAlert', message);
  el('proxyAlert').hidden = !message;
  if (message) el('proxyAlert').scrollIntoView({block:'nearest'});
};

function makeHop(second, saved) {
  const box = el('hopTemplate').content.firstElementChild.cloneNode(true);
  const fields = {};
  for(const field of box.querySelectorAll('[data-key]')) {
    const key = field.dataset.key;
    field.id = (second ? 'second-' : 'first-') + key;
    fields[key] = field;
  }
  const {scheme, host, port, auth, username, password} = fields;
  const nodeBox = box.querySelector('.node-entry');
  const node = nodeBox.querySelector('input');
  const savedNode = !second && saved?.scheme==='mihomo';
  let picked = null;
  const entry = document.createElement('div');
  entry.className = 'n-entry';
  const library = document.createElement('button'), chosen = document.createElement('span');
  library.className = 'n-open';
  library.type = 'button';
  library.textContent = '节点库与订阅';
  chosen.setAttribute('role','status');
  if(!second) {
    for (const item of Array.from(scheme.options).slice(2)) item.remove();
    const option = new Option(state.kernel?.available ? 'Mihomo · 独立内核' : 'Mihomo · 需完整包','mihomo');
    option.disabled = !state.kernel?.available && !savedNode;
    scheme.add(option);
    node.id = 'first-node';
    library.id = 'open-library';
    entry.append(library, chosen);
    nodeBox.before(entry);
    node.oninput = () => { picked = null; };
    library.onclick = () => {
      const active = draft;
      VMGateNodes.open({auth:() => token, fixed:() => active.second.read(), selected:picked?.id,
        onConfigureFixed:() => {
          if (connected && draft === active && state.revision === active.revision && !pending)
            el('second-host').focus();
        },
        lock:() => action('stop'), choose:item => {
          if (!connected || draft!==active || state.revision!==draft.revision || pending || scheme.value!=='mihomo')
            throw Error('代理设置已变化，请重新打开节点库。');
          node.value = '';
          picked = item;
          showProxyError('');
          renderDraft();
        }});
    };
    node.placeholder = savedNode ? '留空保留已保存的节点' : '粘贴节点链接或 JSON';
  }
  scheme.value = saved?.scheme || (second ? 'socks5' : 'http');
  host.value = savedNode ? '127.0.0.1' : saved?.host || '';
  port.value = savedNode ? '' : saved?.port || '';
  auth.querySelector('[value=keep]').hidden = savedNode || !saved?.hasAuth;
  auth.value = !savedNode && saved?.hasAuth ? 'keep' : 'none';
  const note = box.querySelector('.auth-note');
  const address = () => host.value.trim().toLowerCase();
  function sync(two) {
    const single = !two && !second;
    box.hidden = box.disabled = second && !two;
    box.querySelector('legend').textContent = second ? '第二跳 · 固定出口' : single ? '单跳 · 固定出口' : '第一跳 · 宿主代理';
    box.querySelector('.address-label').textContent = second || single ? '固定公网 IP' : '代理地址';
    host.placeholder = second || single ? '填写境外公网 IP' : '例如 127.0.0.1';
    box.querySelector('.hop-note').textContent = second || single
      ? (scheme.value==='https' ? 'HTTPS 证书须包含所填的境外公网 IP。' : '仅接受可核验地区的境外公网 IP。')
      : '使用宿主机的 CONNECT 或 Mixed 端口。';
    const managed = !second && two && scheme.value==='mihomo';
    nodeBox.hidden = node.disabled = !managed;
    entry.hidden = !managed;
    library.disabled = !state.kernel?.available;
    node.required = managed && !savedNode && !picked;
    if (!managed) { node.value = ''; picked = null; }
    chosen.textContent = picked ? '已选 · ' + picked.name : '导入、筛选与双跳测速';
    for (const input of [host, port, auth]) {
      input.disabled = managed;
      input.closest('label').hidden = managed;
    }
    box.querySelector('.proxy-pair').classList.toggle('managed', managed);
    if (managed) {
      box.querySelector('legend').textContent = '第一跳 · 独立内核';
      box.querySelector('.hop-note').textContent = state.kernel?.available ?
        'Mihomo ' + state.kernel.version + (savedNode ? ' · '+saved.nodeType.toUpperCase()+' · '+saved.host+':'+saved.port : ' · 按需启动') :
        '此程序包没有内核组件，请使用 Windows x64 完整包。';
      box.querySelector('.auth-fields').hidden = username.disabled = password.disabled = true;
      note.textContent = '单条链接或 JSON 须使用公网 IPv4。域名节点与订阅请从节点库导入。';
      return;
    }
    const changed = saved && (saved.host !== address() || saved.port !== Number(port.value) || saved.scheme !== scheme.value);
    const basic = scheme.value === 'http-basic';
    auth.querySelector('[value=none]').disabled = basic;
    if(basic && auth.value==='none') auth.value='replace';
    const editing = auth.value === 'replace';
    box.querySelector('.auth-fields').hidden = !editing;
    username.disabled = password.disabled = !editing;
    let hint = '';
    if(auth.value==='keep' && changed) hint=basic ? '代理已更改，请重新填写登录凭据。' : '代理已更改。请重新填写凭据或选择无需认证。';
    else if(savedNode) hint='保存后将替换已保存的独立内核节点。';
    else if(auth.value==='none' && saved?.hasAuth) hint='保存后将移除此跳的账号和密码。';
    else if(editing && scheme.value!=='https') hint='此协议本身不加密认证信息，请确认代理链路可信。';
    note.textContent=hint;
    auth.setCustomValidity(auth.value==='keep' && changed ? hint : '');
    host.setCustomValidity(address() ? '' : '请填写代理地址。');
    port.setCustomValidity(Number(port.value)>=1 && Number(port.value)<=65535 ? '' : '端口范围为 1 至 65535。');
  }
  function read() {
    if (!second && scheme.value==='mihomo') {
      if (picked) return {scheme:'mihomo',nodeId:picked.id};
      return node.value.trim() ? {scheme:'mihomo',node:node.value.trim()} : {scheme:'mihomo',keepNode:true};
    }
    const value = {scheme:scheme.value, host:address(), port:Number(port.value), auth:auth.value};
    if (auth.value==='replace') Object.assign(value,{username:username.value,password:password.value});
    return value;
  }
  return {box, scheme, sync, read};
}

function renderDraft() {
  const {first, second, two} = draft;
  first.sync(two);second.sync(two);
  el('proxyFields').classList.toggle('single', !two);
  el('single').setAttribute('aria-pressed', String(!two));
  el('double').setAttribute('aria-pressed', String(two));
  const label = hop => hop.scheme.selectedOptions[0].textContent;
  put('proxyPath', '宿主网关 → '+label(first)+(two?' → '+label(second):'')+' → 互联网');
  proxyControls();
}

function setMode(two) {
  if(two !== draft.two) {
    const first = draft.first.scheme;
    if(!two) draft.doubleScheme=first.value;
    first.value=two ? draft.doubleScheme : 'https';
    const host=el('first-host');
    if(draft.initial && !el('first-port').value && host.value===(two?'':'127.0.0.1'))host.value=two?'127.0.0.1':'';
  }
  draft.first.scheme.disabled=!two;
  draft.two=two;
  showProxyError('');
  renderDraft();
}

function proxyControls() {
  const changed = state.revision!==draft.revision;
  const live = state.status.online || state.status.running;
  const saving=pending==='save';
  const busy = pending || syncing || state.status.busy || state.modeSwitch?.busy;
  const unavailable = !state.kernel?.available && draft.first.scheme.value==='mihomo';
  el('missingKernel').hidden=!missingKernel();
  const blocked = !connected || closed || changed || live || busy || unavailable;
  const fresh = receiptValid();
  el('proxyLock').hidden=!live && !starting() && !state.modeSwitch?.busy && !saving && connected;
  el('proxyLock').disabled=!token || closed || pending==='stop';
  el('saveOnly').disabled=blocked;
  el('saveTest').disabled=blocked || !fresh;
  el('saveOnly').classList.toggle('secondary',fresh);
  for(const b of panel.querySelectorAll('.close-proxy, .modes button'))b.disabled=saving;
  el('proxyFields').inert=saving;
  put('proxyState',!connected || closed ? '控制台未连接，暂时无法保存。' :
    saving ? (draft.testing ? '正在检查隔离和出口，测试通过后保存…' : '正在保存，请稍候…') :
    changed ? '配置已在其他页面更改。请关闭并重新打开。' :
    unavailable ? '请换用完整包，或手动选择外部代理协议。' :
    live ? (state.modeSwitch?.paused?'来宾已暂停。保存前请先点「立即锁网」。':'在线可编辑。请先锁网，再保存。') :
    busy ? '正在检查，请稍候…' :
    !fresh ? '可先保存。测试前请导入有效回执。' : '网关已锁定，测试不会开启出网。');
}

function openProxy() {
  if(draft || helper.open || !connected || !state?.proxy || pending==='save' || syncing)return;
  const {upstream, secondHop} = state.proxy;
  draft={revision:state.revision,first:makeHop(false,upstream),second:makeHop(true,secondHop),
         initial:needsProxy(),two:!!secondHop || needsProxy(),doubleScheme:upstream?.scheme || 'http'};
  el('proxyFields').replaceChildren(draft.first.box,draft.second.box);
  setMode(draft.two);
  proxyControls();
  panel.showModal();
  panel.querySelector('.proxy-body').scrollTop=0;
}
function closeProxy() {
  if(location.hash==='#proxy') history.replaceState(null,'',location.pathname);
  panel.close();
  el('proxyFields').replaceChildren();
  draft=null;
}
for(const b of document.querySelectorAll('.proxy-open')) b.onclick=openProxy;
el('setupProxy').onclick=()=>{
  const issue=upstreamIssue(state);
  if(issue)openIssue(issue.stage);
  else openProxy();
};
for(const b of document.querySelectorAll('.close-proxy')) b.onclick=()=>{if(pending!=='save')closeProxy();};
panel.oncancel=e=>{e.preventDefault();if(pending!=='save')closeProxy();};
window.addEventListener('hashchange',()=>{if(location.hash==='#proxy')openProxy();});
el('single').onclick=()=>setMode(false);
el('double').onclick=()=>setMode(true);
el('proxyFields').oninput=()=>{showProxyError('');renderDraft();};
el('proxyLock').onclick=async()=>{
  const current=draft;
  const result=await action('stop');
  if(current && draft===current && !result?.ok)showProxyError(result?.message || '断网未确认，请检查控制台。');
};
el('proxyForm').onsubmit=async event=>{
  event.preventDefault();
  if(!draft || el('saveOnly').disabled || pending)return;
  const test=event.submitter===el('saveTest');
  if(test && el('saveTest').disabled)return;
  if(draft.first.scheme.value==='mihomo' && !state.kernel?.available) {
    showProxyError('请使用 Windows x64 完整包，或切回外部代理。');
    draft.first.scheme.focus();
    return;
  }
  const proxy={upstream:draft.first.read(),secondHop:draft.two?draft.second.read():null};
  if(state.proxy.secondHop && !proxy.secondHop &&
     !confirm('切换为单跳会删除第二跳地址和已保存的凭据，确定保存吗？'))return;
  draft.testing=test;
  showProxyError('');
  const result=await action('save',{revision:draft.revision,proxy,testFirst:test});
  // A lock superseded this request. It may finish after another editor opens.
  if(result===undefined)return;
  if(!result?.ok || !result.state){
    showProxyError(result?.message || '未确认保存结果，请核对最新配置。');
    return;
  }
  closeProxy();
  window.scrollTo(0,0);
  notice(result.message+(result.state.verification.host.ok && result.state.verification.guest.ok
    ? '点击「验证并开启」后出网。' : '请先完成首页的宿主检查和回执核验。'));
};
controls();refresh();
