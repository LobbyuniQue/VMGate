'use strict';
const el=id=>document.getElementById(id);
const ip=el('guestIp'),form=el('enroll');
let state,token,timer,reading=false,posting=false,closed=false;

function notice(message,bad=false){
  el('notice').className=bad?'bad':'';
  el('notice').hidden=!message;
  el('notice').textContent=message || '';
}
function controls(busy){
  el('detect').disabled=el('quit').disabled=busy;
  el('confirmGuest').disabled=ip.disabled=busy || form.hidden;
  el('detect').textContent=form.hidden?'识别虚拟机':'重新识别';
}
function render(s){
  if(s.mode==='web-dns-v1'){
    closed=true;
    return location.reload();
  }
  if(s.mode!=='g7-setup' || !(s.token || token))throw Error();
  const d=s.detected;
  if(d){
    el('vm').textContent=d.name;
    el('gateway').textContent=d.gateway+' / '+d.prefix;
    if(form.hidden || JSON.stringify(d)!==JSON.stringify(state?.detected)){
      ip.value=d.suggestedIp || '';
      ip.setCustomValidity('');
    }
  }
  state=s;
  token=s.token || token;
  form.hidden=!d;
  el('link').textContent='●　控制台已连接';
  el('link').dataset.connected='true';
  controls(s.busy);
  notice(s.message);
  if(s.busy)timer=setTimeout(refresh,900);
}
function retry(){
  controls(true);
  el('link').textContent='●　控制台未连接';
  el('link').dataset.connected='false';
  notice('尚未确认当前状态，正在重新连接。请保持虚拟网线断开。',true);
  timer=setTimeout(refresh,2500);
}
async function refresh(){
  if(reading || closed)return;
  reading=true;
  controls(true);
  clearTimeout(timer);
  timer=null;
  try{
    const r=await fetch('/api/state',{cache:'no-store',signal:AbortSignal.timeout(6500)});
    if(!r.ok)throw Error();
    render(await r.json());
  }catch{retry();}
  finally{reading=false;}
}
async function send(key,extra={}){
  if(!state || reading || posting || closed || state.busy)return;
  posting=true;
  clearTimeout(timer);
  timer=null;
  const detect=key==='detect-g7';
  if(detect)form.hidden=true;
  controls(true);
  notice(key==='quit'?'正在退出…':detect?'正在识别 VMware 虚拟机和 VMnet1…':'正在核验虚拟机并创建 G7 配置…');
  try{
    const r=await fetch('/api/'+key,{method:'POST',signal:AbortSignal.timeout(90000),
      headers:{'Content-Type':'application/json','X-VMGate-Token':token},
      body:JSON.stringify({revision:state.revision,...extra})});
    const result=await r.json();
    if(r.ok && result.ok && key==='quit'){
      closed=true;
      el('link').textContent='服务已退出';
      form.hidden=true;
      return notice('已锁定并退出，可以关闭此页。');
    }
    if(key==='enroll-g7' && r.ok && result.ok){
      closed=true;
      return location.reload();
    }
    if(result.state || result.mode)render(result.state || result);
    else await refresh();
    if(detect && r.ok && result.ok && !form.hidden && !ip.disabled)ip.focus();
    if(!closed && (!r.ok || !result.ok)){
      if(detect){form.hidden=true;controls(state.busy || !!timer);}
      notice(result.message || '未能完成，请检查虚拟机及 VMnet1 后重试。',true);
    }
  }catch{retry();}
  finally{posting=false;}
}
function ipv4(text){
  const parts=text.split('.');
  if(parts.length!==4 || parts.some(n=>!/^(0|[1-9][0-9]{0,2})$/.test(n) || Number(n)>255))return null;
  return parts.reduce((v,n)=>v*256+Number(n),0);
}
el('detect').onclick=()=>send('detect-g7');
el('quit').onclick=()=>send('quit');
ip.oninput=()=>ip.setCustomValidity('');
form.onsubmit=e=>{
  e.preventDefault();
  if(el('confirmGuest').disabled)return;
  const guestIp=ip.value.trim(),value=ipv4(guestIp);
  const {gateway,prefix}=state.detected;
  const host=ipv4(gateway),size=2**(32-prefix),base=Math.floor(host/size)*size;
  const error=value===null?'请输入有效的 IPv4 地址。':value===host?'请使用与宿主不同的地址。':
    value<=base || value>=base+size-1?'请使用 VMnet1 子网内有效的来宾地址。':'';
  ip.setCustomValidity(error);
  if(ip.reportValidity())send('enroll-g7',{guestIp});
};
// Another tab may have finished pairing while this wizard was in the background.
function syncSetup(){
  if(!document.hidden && !posting)refresh();
}
document.addEventListener('visibilitychange',syncSetup);
window.addEventListener('pageshow',e=>{if(e.persisted)syncSetup();});
refresh();
