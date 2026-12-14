'use strict';
const el = id => document.getElementById(id);
const put = (id, value) => { el(id).textContent = value; };
let state, pending = false, connected = false, token, closed = false, serial = 0;
const labels = {harden:'正在配置并核查宿主隔离',audit:'正在检查 VMnet1',start:'正在复核隔离、来宾和真实出口',probe:'正在探测真实出口',guest:'正在核对回执',stop:'正在锁网',quit:'正在退出','undo-host':'正在撤销 G7 规则'};
function notice(message, bad=false) {
  el('notice').hidden = !message;
  el('notice').className = bad ? 'bad' : '';
  put('notice', message);
}
function controls() {
  const v = state?.verification, online = state?.status.online;
  const busy = pending || !connected || state?.status.busy;
  for (const b of document.querySelectorAll('[data-action]')) {
    const key = b.dataset.action;
    b.disabled = busy || (online && key !== 'quit') ||
      (['start','probe'].includes(key) && !(v?.host.ok && v?.guest.ok));
  }
  el('upload').disabled = busy || online || !v?.host.ok;
  el('stop').disabled = !token || closed;
}
function render(s) {
  const wasLive = state?.status.online;
  state=s;
  const v=s.verification, live=s.status.online, h=s.health;
  if (wasLive && !live && !pending) {
    const reason=s.events.find(e=>e.action==='lock' && ['warning','error'].includes(e.level));
    notice(reason?.message||'网关已锁定，请重新核对链路状态。',true);
  }
  put('vm',s.vm); put('guest',s.guest); put('gateway',s.gateway);
  el('hops').firstElementChild.textContent = s.second ? '双跳代理' : '单跳代理';
  put('link','●　控制台已连接');
  put('status',live?'网关在线':'网关已锁定');
  put('exit',live?s.status.exitCountry:'未出网');
  put('active',live?'心跳通过 '+s.status.pulses+' 次'+(s.status.pulses?'（上次复核 '+s.status.pulseAfterDueMs+' ms，含准备共 '+s.status.pulseMs+' ms）':'')+'　·　DNS 连接复用 '+s.status.dnsReused+' 次　·　活动连接 '+s.status.active:'已断网');
  put('guard',live ? '本地链路每 '+h.linkIntervalMs+' ms 检查　·　出口每 '+h.heartbeat+' 秒复核　·　身份或链路失效即锁网' : '仅允许 DNS、HTTP 和 HTTPS　·　网关锁定后无法出网');
  for (const key of ['host','guest','upstream']) {
    put(key+'Badge',v[key].ok?'已通过':'待验证');
    el(key+'Badge').className = v[key].ok?'pass':'';
  }
  put('hostHint',v.host.ok?'VMnet1 隔离和 G7 专用入站规则已通过检查。':'断开虚拟网线后，配置专用入站规则。');
  put('guestHint',v.guest.ok?'G7 已配对，回执剩余 '+Math.floor(s.remaining/60)+' 分 '+s.remaining%60+' 秒。到期自动锁网。':'仅接回 VMnet1，在来宾点击 Check / export，再导入新回执。');
  put('upstreamHint',v.upstream.ok||v.upstream.failedStage?v.upstream.message:'按已保存的链路检查出口，验证失败时保持断网。');
  el('checks').replaceChildren(...(v.host.checks||[]).map(item=>{
    const li=document.createElement('li');
    li.textContent=(item.ok?'✓ ':'× ')+item.label+(item.ok?'':' · '+item.detail);
    if(!item.ok)li.className='bad';
    return li;
  }));
  el('events').replaceChildren(...s.events.slice(0,10).map(item=>{
    const li=document.createElement('li'), t=document.createElement('time');
    t.textContent=item.time.slice(11,19);
    li.append(t,item.message);
    if(['error','warning'].includes(item.level))li.className='bad';
    return li;
  }));
  controls();
}
async function refresh() {
  if (closed) return;
  try {
    const before=serial;
    const response=await fetch('/api/state',{cache:'no-store',signal:AbortSignal.timeout(4500)});
    const s=await response.json();
    if (closed) return;
    if(!response.ok || s.mode!=='web-dns-v1')throw Error();
    if(before===serial){token=s.token;connected=true;render(s);}
  } catch {
    connected=false;put('link','●　控制台未连接');put('status','网关状态未知');put('exit','待确认');
    put('guard','请核实宿主机服务状态，必要时断开虚拟网线。');
    put('active','状态未知');
    for(const k of ['host','guest','upstream']){put(k+'Badge','待确认');el(k+'Badge').className='';put(k+'Hint','等待服务重新连接。');}
    controls();
  }
  if(!closed)setTimeout(refresh,1250);
}
async function action(key, extra={}) {
  if(key==='harden'||key==='undo-host'){
    if(!confirm('请确认已断开测试机虚拟网线。只操作这台来宾的 G7 宿主防火墙规则，继续吗？'))return;
    extra.disconnected=true;
  }
  const n=++serial;
  pending=true;controls();notice(labels[key]+'…');
  try {
    const r=await fetch('/api/'+key,{method:'POST',headers:{'Content-Type':'application/json','X-VMGate-Token':token},body:JSON.stringify({revision:state.revision,...extra})});
    const result=await r.json();
    if(n!==serial)return;
    if(result.state)render(result.state);
    notice(result.message,!result.ok);
    if(result.ok&&key==='quit'){closed=true;connected=false;put('status','网关已锁定');put('link','服务已退出');put('exit','未出网');}
  } catch {if(n===serial)notice('操作未确认，请核对服务和网关状态。',true);}
  finally {if(n===serial){pending=false;controls();}}
}
el('stop').onclick=()=>action('stop');
for(const b of document.querySelectorAll('[data-action]'))b.onclick=()=>action(b.dataset.action);
el('upload').onclick=()=>el('file').click();
el('file').onchange=async e=>{
  const f=e.target.files[0];e.target.value='';
  if(!f)return;
  try{if(f.size>16000)throw Error();await action('guest',{receipt:JSON.parse(await f.text())});}
  catch{notice('请选择来宾刚导出的 VMGate-Receipt.json。',true);}
};
controls();refresh();
