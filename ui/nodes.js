/* Shared full-package first hop picker. All dynamic text is inserted via textContent. */
'use strict';
window.VMGateNodes = (() => {
  const pageSize = 12, batchSize = 100;
  const regions = new Intl.DisplayNames(['zh-CN'], {type:'region'});
  const region = cc => /^[A-Z]{2}$/.test(cc) ? regions.of(cc) + ' · ' + cc : '待解析';
  const time = ts => new Date(ts * 1000).toLocaleString('zh-CN', {hour12:false});
  const stages = {firstHop:'本机内核接入',secondHop:'第二跳',exit:'出口核验',dns:'受保护的 DNS',targetTls:'目标 HTTPS'};
  const relayStages = {entryTcp:'入口 TCP 建连观测上限',relayGreeting:'中继握手（含远端建链）',relayTls:'中继 TLS',relayAuth:'中继认证',relayConnect:'中继连接目标',
    firstReady:'首条隧道出站就绪（约）',relayReply:'首条隧道握手应答（约）'};
  const transports = {tcp:'TCP',tcpTls:'TCP / TLS',quic:'QUIC'};
  const routeHints = {tunnel:'隧道',virtual:'虚拟网卡',ethernet:'以太网',wifi:'Wi-Fi',other:'其他',unknown:'未识别'};
  const entrySignals = {
    dialTimeout:'入口拨号超时',tcpPending:'已请求连接，尚未确认 TCP 建立',tcpConnected:'宿主已观测到 TCP 建连',quicTimeout:'QUIC 建链超时',
    notObserved:'未观测到入口事件',adapterReady:'已观测到出站就绪'
  };
  const certificateIssues = {
    name:'证书名称不匹配。核对节点的证书域名和 SNI，向提供方获取匹配的配置后重试。',
    authority:'证书签发机构不可信。请提供方核对完整证书链，并使用受信任的证书。',
    validity:'证书有效期异常。核对系统时间，联系提供方检查证书生效和到期时间。'
  };
  const reasonCodes = new Set(['auth','certificate','timeout','refused','unreachable','tls','quic','tcp','kernel',
    'relayGreeting','relayProtocol','relayAuthReply','relayConnect','relayTarget','network','policy','unverified']);
  const protocolNames = new Set(['ss','vmess','vless','trojan','hysteria2','tuic','socks5','http','https']);
  const formatReasons = {protocol:'协议不支持',endpoint:'地址或端口无效',transport:'传输方式不支持',
    tls:'证书或 TLS 设置不兼容',extension:'扩展选项不支持',other:'其他格式问题'};
  const milliseconds = n => Number.isFinite(n) && n>=0;
  const known = (table,key) => typeof key==='string' && Object.hasOwn(table,key);
  const certificateIssue = last => last.failedStage==='firstHop' && last.failureCode==='certificate' &&
    known(certificateIssues,last.certificateIssue) ? last.certificateIssue : undefined;
  function failureTitle(last) {
    const label=last.failedStage==='firstHop'?'第一跳':known(stages,last.failedStage)?stages[last.failedStage]:'双跳验证';
    return last.reason?.includes(label)?last.reason:label+' · '+(last.reason || '未通过核验');
  }
  const localTcpOnly = last => last.failedStage==='firstHop' && last.failureCode==='timeout' &&
    last.routeHint==='tunnel' && last.entrySignal==='tcpConnected';
  function repair(last) {
    const {failedStage:stage,failureCode:code}=last;
    if(code==='policy') return '核对地区规则、节点地址和本机地区库。换用符合策略的节点。';
    if(localTcpOnly(last))
      return '本机 TCP 已连接，远端入口仍未确认。请在宿主代理的连接记录中核对该入口是直连、经代理还是被拦截。';
    if(stage==='firstHop' && code==='timeout') return '入口建链超时。先核对宿主选路和第一跳可达性，再用不同入口 IP 交叉测试。此结果无法确认第二跳是否过期。';
    if(code==='auth') return stage==='secondHop'?'在固定第二跳中重新填写账号、密码和认证方式，再测试。':'向提供方核实第一跳凭据与有效期，更新来源后再测。';
    if(certificateIssue(last)) return certificateIssues[last.certificateIssue]+'请保留证书校验。';
    if(code==='certificate'||code==='tls') return '核对系统时间、证书域名和服务端证书。证书校验通过后再测。';
    if(code==='relayProtocol') return '核对第二跳使用的 HTTP、HTTPS 或 SOCKS5 协议与端口。';
    if(code==='quic') return '核对第一跳的 UDP 可用性与服务端配置，也可换用支持 TCP 的节点。';
    if(code==='kernel') return '检查完整包内的独立内核是否可用，再重新打开节点库。';
    return ({
      firstHop:'核对第一跳的协议、地址、端口和有效期，域名节点可重新解析。',
      secondHop:'核对固定第二跳的地址、端口、协议和认证。换一个可信第一跳交叉测试。',
      exit:'核对固定第二跳的出口地区和稳定性。出口核验通过后再使用。',
      dns:'检查双跳能否访问受保护的 DNS 服务。可换一个可信入口重新测试。',
      targetTls:'核对系统时间及目标 HTTPS 可达性，保留证书校验后重试。'
    })[stage] || '核对固定第二跳和第一跳，再单独测试此节点。';
  }
  // Positive allowlist only. No raw API response, user strings or endpoint identifiers.
  function diagnosticData(node) {
    const {last}=node, timingsMs={};
    for(const key of [...Object.keys(stages),...Object.keys(relayStages),'total']) {
      const ms=last.timingsMs?.[key];
      if(milliseconds(ms)) timingsMs[key]=ms;
    }
    return {
      schema:'vmgate-node-diagnostic-1',ok:last.ok===true,
      protocol:protocolNames.has(node.type)?node.type:null,
      transport:known(transports,last.transport)?last.transport:null,
      routeHint:known(routeHints,last.routeHint)?last.routeHint:'unknown',
      entrySignal:known(entrySignals,last.entrySignal)?last.entrySignal:undefined,
      failedStage:known(stages,last.failedStage)?last.failedStage:null,
      failureCode:reasonCodes.has(last.failureCode)?last.failureCode:null,
      certificateIssue:certificateIssue(last),
      at:Number.isSafeInteger(last.at)?last.at:null,
      lastSuccess:Number.isSafeInteger(node.lastSuccess)?node.lastSuccess:null,
      ms:milliseconds(last.ms)?last.ms:null,total:milliseconds(last.total)?last.total:null,timingsMs
    };
  }
  function downloadReport(report,filename) {
    const link=tag('a');
    link.href=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:'application/json'}));
    link.download=filename;
    link.click();
    setTimeout(()=>URL.revokeObjectURL(link.href),1000);
  }
  function tag(name, cls, value) {
    const el = document.createElement(name);
    if (cls) el.className = cls;
    if (value !== undefined) el.textContent = value;
    return el;
  }
  function button(text, run, kind='', desc='') {
    const el = tag('button', kind, text);
    el.type = 'button';
    if (desc) { el.title = desc; el.setAttribute('aria-label', desc); }
    el.onclick = run;
    return el;
  }
  const icon = paths => '<svg width="20" height="20" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round">' + paths + '</svg>';
  const lock = icon('<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 1 1 8 0v3M12 14v3"/>');
  const logo = icon('<rect x="3" y="3" width="18" height="7" rx="2"/><rect x="3" y="14" width="18" height="7" rx="2"/><path d="M7 6.5h.1M7 17.5h.1M12 6.5h5M12 17.5h5"/>');
  const plus = icon('<path d="M12 5v14m-7-7h14"/>');
  const closeIcon = icon('<path d="M6 6l12 12M18 6L6 18"/>');
  const searchIcon = icon('<circle cx="10" cy="10" r="6.5"/><path d="M15 15l5 5"/>');
  const speed = icon('<path d="M3 18a10 10 0 1 1 18 0M12 14l4-5M4 11l2 1M10 5l.5 2"/><circle cx="12" cy="15" r="1.5"/>');
  // A discard may still be finishing when the picker is closed and reopened.
  let discarding;
  function open(opts) {
    if (document.getElementById('n-dialog')) return;
    let state, busy=false, liveRequest=false, serial=0, view='nodes', mode='text', focusAfter, via='', page=0;
    let current=[], visible=[], pending, inFlight, onlyStars=false;
    const checked=new Set();
    const dialog = tag('dialog','n-panel');
    dialog.id = 'n-dialog';
    dialog.setAttribute('aria-labelledby','n-heading');
    dialog.innerHTML=`
      <div class="n-head">
        <div class="n-logo">`+(opts.native?'<span class="vm-mark" aria-hidden="true"><i></i><i></i><i></i></span>':logo)+`</div>
        <div class="n-title"><h2 id="n-heading" tabindex="-1" autofocus>节点库</h2><span>独立 Mihomo · 只更换第一跳，保留固定第二跳</span></div>
        <button type="button" id="n-lock" class="n-danger" hidden>立即锁网</button>
        <button type="button" id="n-add" class="n-primary">`+plus+`导入节点</button>
        <button type="button" id="n-close" aria-label="关闭节点库" title="关闭节点库" class="n-flat">`+closeIcon+`</button>
      </div>
      <div class="n-nav">
        <button type="button" id="n-tab-nodes">节点</button>
        <button type="button" id="n-tab-sources">订阅与来源</button>
        <button type="button" id="n-refresh" class="n-flat">刷新列表</button>
      </div>
      <div id="n-info" class="n-message" hidden>
        <div><span id="n-status" role="status" aria-live="polite"></span><progress id="n-progress" aria-label="本批进度" hidden></progress></div>
        <button type="button" id="n-review" hidden>查看本批</button>
        <button type="button" id="n-cancel" hidden>停止</button>
      </div>
      <div id="n-content" class="n-content">
        <div id="n-guide" class="n-guide" hidden></div>
        <div id="n-nodes">
          <div id="n-start" hidden></div>
          <div id="n-list" hidden>
          <div class="n-filters">
            <label class="n-search">`+searchIcon+`<input id="n-search" type="search" aria-label="搜索节点" placeholder="名称、IP 或地区" autocomplete="off" spellcheck="false"></label>
            <button id="n-toggle-filters" type="button" aria-controls="n-criteria" aria-expanded="false">筛选</button>
            <div id="n-criteria">
              <select id="n-source" aria-label="筛选来源"></select>
              <select id="n-country" aria-label="筛选地区"></select>
              <select id="n-protocol" aria-label="筛选协议"></select>
              <select id="n-result" aria-label="筛选状态">
                <option value="">全部状态</option><option value="pending">待解析</option><option value="untested">未测速</option>
                <option value="passed">测速通过</option><option value="failed">测速失败</option><option value="stale">成绩失效</option>
              </select>
            </div>
            <button id="n-stars" type="button" aria-pressed="false">☆ 收藏</button>
          </div>
          <div class="n-actions">
            <label class="n-check"><input id="n-all" type="checkbox" aria-label="勾选本页">勾选本页</label>
            <span id="n-count"></span>
            <select id="n-sort" aria-label="排序">
              <option value="">导入顺序</option><option value="ms">延迟优先</option>
              <option value="last">最近成功</option><option value="name">按名称</option>
            </select>
            <button type="button" id="n-clear" class="n-flat" hidden>清空勾选</button>
            <div class="n-batch-tools">
              <select id="n-scope" aria-label="批量操作范围">
                <option value="page">本页</option><option value="checked">勾选项</option><option value="untested">未测速</option>
              </select>
              <button type="button" id="n-resolve" class="n-secondary" hidden>解析域名</button>
              <button type="button" id="n-test" class="n-secondary">`+speed+`<span id="n-test-label">测速</span></button>
            </div>
          </div>
          <p id="n-batch-hint" class="n-help" hidden></p>
          <div class="n-columns" aria-hidden="true"><span></span><span>名称与地址</span><span>入口地区</span><span>协议</span><span>双跳 HTTPS</span><span>操作</span></div>
          <div id="n-rows" aria-label="节点列表"></div>
          <div id="n-pages" class="n-actions" hidden><button type="button" id="n-prev">上一页</button><span id="n-page"></span><button type="button" id="n-next">下一页</button></div>
          </div>
        </div>
        <div id="n-sources" hidden>
          <div id="n-migration" hidden>
            <div><b>预览版节点库</b><p class="n-help">只读取当前账户的预览版节点。先核对差异，再决定是否导入。</p></div>
            <button id="n-migrate" type="button" class="n-secondary">从预览版导入</button>
          </div>
          <p class="n-help">在线订阅仅在你点击更新时下载。更新和移除来源都不会替换已保存的出网链路。</p>
          <div id="n-groups"></div>
        </div>
        <div id="n-import" class="n-form" hidden>
          <h3>导入节点</h3>
          <div class="n-switch"><button type="button" id="n-mode-text">粘贴内容</button><button type="button" id="n-mode-file">本地文件</button><button type="button" id="n-mode-url">订阅链接</button></div>
          <div class="n-source-fields"><label>来源名称<input id="n-name" maxlength="64" placeholder="例如，备用线路" autocomplete="off"></label>
          <label id="n-format-box">内容格式<select id="n-format">
            <option value="auto">自动识别链接或配置文件</option>
            <option value="socks5">SOCKS5 地址清单</option>
            <option value="http">HTTP 地址清单</option>
            <option value="https">HTTPS 地址清单</option>
          </select></label></div>
          <label id="n-url-box" hidden>HTTPS 订阅地址<input id="n-url" type="password" placeholder="https://…" autocomplete="new-password" maxlength="4096" spellcheck="false"></label>
          <label id="n-file-box" hidden>选择配置文件<input type="file" id="n-file" accept=".yaml,.yml,.json,.txt,.conf"></label>
          <label id="n-text-box">分享链接或配置内容<textarea id="n-text" class="n-mask" rows="5" placeholder="每行一条分享链接，也可以粘贴 Base64、Clash YAML 或 JSON" spellcheck="false" autocomplete="off" maxlength="524288"></textarea></label>
          <label id="n-show-box"><input id="n-show" type="checkbox">显示粘贴内容</label>
          <p class="n-help" id="n-mode-help"></p>
          <details id="n-advanced"><summary>支持的格式与证书选项</summary>
          <label id="n-verify-box"><input id="n-verify" type="checkbox" aria-describedby="n-verify-help">改用强制验签</label>
          <p id="n-verify-help" class="n-help">适用于 Clash、Base64 和 sing-box 订阅中的 Trojan、Hysteria2。连接时必须通过证书校验，失败即阻断。</p>
          <p>支持 SS、VMess、VLESS、Trojan、Hysteria2、TUIC v5、SOCKS5、HTTP 和 HTTPS。纯地址清单请先指定协议。每次最多 512 KiB、1,000 条。</p>
          <p>仅提取节点，忽略分流和监听设置。域名需经双跳解析。拒绝插件、配置引用和关闭验签。</p></details>
          <div class="n-end"><button type="button" id="n-back">取消</button><button type="button" id="n-prepare" class="n-primary">检查并预览</button></div>
        </div>
        <div id="n-confirm" class="n-form" hidden></div>
      </div>
      <div class="n-foot"><div class="n-policy">`+lock+`<div><span id="n-policy"></span><span class="n-close-note">关闭节点库不会锁网。</span></div></div>
        <label id="n-via-box">订阅与解析入口<select id="n-via" aria-label="订阅与解析入口" aria-describedby="n-policy"></select></label></div>`;
    document.body.append(dialog);
    const el = id => dialog.querySelector('#n-'+id);
    const auth = () => opts.auth();
    const native = Boolean(opts.native);
    const ready = () => state && !state.online;
    const canMigrate = () => state?.migrateAvailable===true && state.online===false;
    const fixed = () => {
      if (native) return {};
      const hop=opts.fixed();
      return {fixed:hop?.host && hop.port>0 && hop.port<=65535 ? hop : null};
    };
    const routeReady = () => state?.fixedReady ?? (native ? opts.fixedReady : Boolean(fixed().fixed));
    const fixedAdvice = () => state?.fixedReason || '请先' + (native?'返回免 Guest 窗口':'返回链路设置') + '填写固定第二跳。';
    function routeAdvice() {
      if(state.online) return '请先锁定网关，再联网、测速或选用节点。';
      if(via==='saved' && state.saved) return '';
      if(!routeReady()) return fixedAdvice();
      if(!via) return state.nodes.some(n=>n.country) ? '请选择一个可信的第一跳作为订阅与解析入口。' :
        '没有可用双跳。请从文件或文本导入可信的公网 IPv4 第一跳。';
      return '';
    }
    // Consent is scoped to this exact list and action. The backend rechecks
    // endpoint IDs, relay risk, the configuration generation and library version.
    function confirmPeers(rows, saved, proceed) {
      if(busy || dialog.querySelector('.n-trust[open]')) return;
      const risk=saved ? state.savedRisk : state.fixedRisk;
      if(!risk) return proceed(false);
      const peers=saved ? [state.savedPeer || opts.draft] : rows;
      if(!peers.length || peers.some(n=>!n?.address)) {
        report('无法核对第一跳地址。请刷新列表并重新选择可信入口。',true);
        return;
      }
      const box=tag('dialog','n-trust');
      box.setAttribute('aria-labelledby','n-trust-title');
      box.setAttribute('aria-describedby','n-trust-risk');
      const heading=tag('h3','','确认第一跳可信');
      heading.id='n-trust-title';
      const warning=tag('p','n-warn','固定第二跳的认证未加密。下列第一跳可能看到第二跳的账号和密码。请核对每个入口，或改用支持证书验证的 HTTPS 第二跳。');
      warning.id='n-trust-risk';
      box.append(heading,warning);
      if(saved && /^(127\.|::1$)/.test(peers[0].address)) {
        box.append(tag('p','n-help','本机代理可能将请求交给它当前选用的上游。请同时核对实际的上游提供方。'));
      }
      const list=tag('div','n-peers');
      list.tabIndex=0;
      for(const n of peers) {
        const line=tag('div','n-sample');
        line.append(tag('bdi','',n.name),tag('span','',n.type.toUpperCase()+' · '+n.address+':'+n.port));
        list.append(line);
      }
      const end=tag('div','n-end');
      const back=button('取消',()=>box.close());
      back.autofocus=true;
      end.append(back,button('信任并继续',()=>{
        if(!box.open) return;
        box.close();
        proceed(true);
      },'n-primary'));
      box.append(list,tag('p','n-help','仅本次信任以上 '+peers.length+' 个入口。'+(peers.length>1?'如有不信任的节点，请取消后重新勾选。':'')),end);
      box.onclose=()=>box.remove();
      dialog.append(box);box.showModal();
    }
    function withGateway(proceed) {
      const reason=routeAdvice();
      if(reason) {report(reason,true);return;}
      const peer=state.nodes.find(n=>n.id===via);
      confirmPeers([peer],via==='saved',trusted=>proceed({
        via, trusted, ...(via==='saved'?{}:fixed())
      }));
    }
    const viewOps = new Set(['list','confirm','favorite','rename','remove','remove-source']);
    async function post(op, body={}, keepalive=false) {
      const r = await fetch('/api/nodes', {method:'POST',cache:'no-store',keepalive,
        headers:{'Content-Type':'application/json','X-VMGate-Token':auth()},
        body:JSON.stringify({token:state?.token, revision:state?.revision,op,...(viewOps.has(op)?fixed():{}),...body})});
      if (r.status===413) throw Error('文件过大。单次导入最多 512 KiB。');
      const value = await r.json().catch(()=>null);
      if (!r.ok || !value || value.ok===false) throw Error(value?.message || '请从 VMGate 重新打开节点库。');
      return value;
    }
    function report(message='', fail=false) {
      el('review').hidden=true;
      el('review').onclick=null;
      el('info').hidden = !message;
      el('info').classList.toggle('n-error', fail);
      el('status').textContent = message;
      el('cancel').hidden = !liveRequest;
    }
    function controls() {
      el('content').inert = busy;
      for (const id of ['tab-nodes','tab-sources','refresh','add']) el(id).disabled = busy || (!state && id!=='refresh');
      el('via').disabled = busy || !state || state.online || Boolean(pending) || (!state.saved && !routeReady());
      el('cancel').hidden = !liveRequest;
      el('close').disabled=busy && !liveRequest;
      dialog.setAttribute('aria-busy', String(busy));
    }
    function progress(kind, data) {
      const {done,total,success,failed,active=[]}=data;
      const bar=el('progress');
      bar.hidden=!total;
      bar.max=total || 1;
      bar.value=done || 0;
      const running=new Set(active);
      for(const row of el('rows').children) row.classList.toggle('n-testing',running.has(row.dataset.id));
      if(total) report(kind+' '+done+' / '+total+' · 通过 '+success+' · 失败 '+failed+
        (kind==='双跳测速'?'。停止将丢弃本批未提交的成绩。':'。核对后才会保存地址。'));
    }
    async function run(task, message='', network=false) {
      if (busy || !dialog.open) return;
      const stamp=++serial;
      const currentTask=()=>stamp===serial && dialog.open;
      busy=true; liveRequest=network;
      controls(); report(message);
      const call = async (...args) => {
        if (!currentTask()) throw Error('已停止。');
        inFlight=post(...args);
        const result=await inFlight;
        if (!currentTask()) throw Error('已停止。');
        return result;
      };
      const batch = async (op,payload) => {
        const kind=op==='test-batch'?'双跳测速':'双跳解析';
        let polling=true, timer;
        async function poll() {
          if(!polling || !currentTask()) return;
          try {
            const data=await post('progress');
            if(polling && currentTask() && data.total) progress(kind,data);
          } catch {
            if(polling && currentTask()) report('暂时无法读取进度，正在等待本批结果。仍可停止。');
          }
          if(polling && currentTask()) timer=setTimeout(poll,500);
        }
        progress(kind,{total:payload.ids.length,done:0,success:0,failed:0});
        timer=setTimeout(poll,500);
        try {return await call(op,payload);}
        finally {polling=false;clearTimeout(timer);}
      };
      try {
        if(discarding) await discarding;
        if(currentTask()) await task(call,batch);
      }
      catch (err) {
        if(currentTask()) {
          if(view==='import' && err.message.includes('证书')) el('advanced').open=true;
          report(err instanceof TypeError ? '本机服务未连接。请刷新列表重试。' : err.message,true);
        }
      }
      finally {
        if (currentTask()) {
          busy=liveRequest=false;
          progress('',{});
          controls();
          if (focusAfter) {focusAfter.focus(); focusAfter=null;}
        }
      }
    }
    async function cancel() {
      if(!liveRequest) return;
      const stamp=++serial;
      liveRequest=false;
      controls();
      report('正在停止…');
      try {
        // Cancellation may return before the old request has fully unwound.
        const [cancelled]=await Promise.allSettled([post('cancel'),inFlight]);
        if (stamp!==serial || !dialog.open) return;
        if(cancelled.status==='rejected') throw cancelled.reason;
        const data=await post('list');
        if (stamp!==serial || !dialog.open) return;
        apply(data);
        report('本次操作已停止，未切换节点。未提交的结果已丢弃。');
      } catch { if(stamp===serial) report('停止结果未确认。请刷新列表核对本机服务状态。', true); }
      finally {
        if(stamp===serial) {busy=false;progress('',{});controls();}
      }
    }
    function clearInput() {
      for (const id of ['text','url','file','name']) el(id).value='';
      el('format').value='auto';
      el('show').checked=el('verify').checked=el('advanced').open=false;
      el('text').classList.add('n-mask');
    }
    function discard() {
      if (pending) discarding=post('discard',{proposal:pending}).catch(()=>{
        // The one-use server proposal expires independently. Never submit it again.
        if(dialog.open && !busy) report('预览已关闭。本机未确认清除，请刷新列表。',true);
      });
      pending=null;
    }
    function leaving() {
      clearInput();
      if(native || liveRequest) post(native?'close':'cancel',{},true).catch(()=>{});
      else if(pending) post('discard',{proposal:pending},true).catch(()=>{});
    }
    window.addEventListener('pagehide',leaving,{once:true});
    function close(selected=false) {
      if (!dialog.open) return;
      if(!native && liveRequest) {cancel().then(()=>close());return;}
      window.removeEventListener('pagehide',leaving);
      ++serial;
      if(!native) discard();
      clearInput();
      dialog.close();
      dialog.remove();
      if(native) {
        if(!selected) post('close').catch(()=>{});
        document.getElementById('n-return').textContent = selected ? '第一跳已选好。请返回免 Guest 窗口确认固定第二跳，重新验证并开启。' :
          '节点库已关闭。关闭网页不会锁网，请返回免 Guest 窗口核对网关状态。';
      }
    }
    function filters(select, values, label) {
      const old = select.value;
      select.replaceChildren(new Option(label, ''));
      for (const [value,name] of values) select.add(new Option(name, value));
      if(values.some(([v])=>v===old)) select.value=old;
    }
    function apply(data) {
      const initial=!state;
      state=data;
      const list=data.nodes;
      const choices = list.filter(n=>n.country).map(n=>[n.id,n.name+' · '+n.type.toUpperCase()+' · '+n.address+':'+n.port]);
      if(data.saved) choices.unshift(['saved',native?'当前双跳':'已保存的严格双跳']);
      filters(el('via'), choices, choices.length?'请选择可信入口':'暂无可用入口');
      if (initial) via=data.saved?'saved':choices.find(([id])=>id===opts.selected)?.[0] || '';
      else if(!choices.some(([id])=>id===via)) via='';
      el('via').value=via;
      filters(el('source'), data.sources.map(g=>[g.id,g.name]), '全部来源');
      const regions=[...new Set(list.map(n=>n.country || 'pending'))].sort();
      filters(el('country'), regions.map(v=>[v,v==='pending'?'待解析':region(v)]), '全部地区');
      filters(el('protocol'), [...new Set(list.map(n=>n.type))].sort().map(v=>[v,v.toUpperCase()]), '全部协议');
      el('tab-nodes').textContent='节点 '+list.length;
      el('tab-sources').textContent='订阅与来源 '+data.sources.length;
      el('lock').hidden=!data.online || !opts.lock;
      draw();
    }
    function configureFixed() {
      close();
      opts.onConfigureFixed?.();
    }
    function guide() {
      const panel=el('guide'), reason=routeAdvice();
      const importing=view==='import';
      const needRoute=view==='sources' ? state.sources.some(g=>g.remote) :
        importing ? mode==='url' : view==='nodes' && state.nodes.some(n=>!n.country);
      const needFixed=!routeReady() && view==='nodes' && state.nodes.length>0;
      panel.hidden=true;
      panel.replaceChildren();
      if(view!=='confirm' && (state.online || (needRoute && reason) || needFixed)) {
        panel.hidden=false;
        const text=tag('div');
        text.append(tag('b','',state.online?'请先确认锁网':needRoute && reason?'订阅与域名解析暂不可用':'测速需要固定第二跳'));
        text.append(tag('p','n-help',state.online || needRoute && reason ? reason : fixedAdvice()));
        panel.append(text);
        if(!state.online && !routeReady()) {
          if(!importing) panel.append(button(native?'返回免 Guest':'填写第二跳',configureFixed));
        } else if(!state.online && !via && state.nodes.some(n=>n.country)) {
          panel.append(button('选择入口',()=>el('via').focus()));
        }
        if(!state.online && importing) panel.append(button('本地导入',()=>modeTo('file')));
      }
      el('policy').textContent=state.online?'锁定后可联网、测速或选用第一跳。':
        !reason?(via==='saved'?'沿用已保存双跳':'所选入口 + 固定第二跳')+' · 订阅和解析均不直连。':
        !routeReady()?'固定第二跳未就绪 · 可以离线导入。':
        state.nodes.some(n=>n.country)?'下载订阅或解析域名前，请选择可信入口。':'暂无入口 · 可离线导入公网 IPv4 节点。';
      const unavailable=state.savedReason;
      el('policy').title=unavailable || '';
      if(importing) el('prepare').disabled=mode==='url' && Boolean(reason);
    }
    function startGuide() {
      const panel=el('start');
      panel.replaceChildren();
      panel.append(tag('h3','','还没有节点'),tag('p','n-help','在这里挑选第一跳。导入和测速都不会改变已保存的出网链路。'));
      const steps=tag('div','n-steps');
      const routes=routeAdvice();
      const lines=[
        ['导入第一批节点',routes?'只有订阅链接时，请先配置已验证的双跳。也可以从本地导入可信的境外公网 IPv4 节点。':'可通过已保存的双跳下载 HTTPS 订阅，也可以粘贴内容或导入文件。'],
        ['核对入口和地址',routes?'固定第二跳和可信入口就绪后，才能下载订阅或解析域名。':'需要解析域名时，先通过双跳查询，再核对并保存候选地址。'],
        ['测速并选用',native?'核对中继信任，选用后返回免 Guest 窗口验证并开启。':'核对中继信任，测试双跳耗时。选用后回到链路设置保存。']
      ];
      lines.forEach(([title,hint],i)=>{
        const row=tag('div'),text=tag('div');
        text.append(tag('b','',title),tag('p','n-help',hint));
        row.append(tag('span','',i+1),text);
        steps.append(row);
      });
      const actions=tag('div','n-start-actions');
      actions.append(button('粘贴内容',()=>add('text'),'n-primary'),button('导入文件',()=>add('file')));
      actions.append(button('订阅链接',()=>add('url')));
      if(!routeReady() && !state.online && !native) actions.append(button('填写第二跳',configureFixed));
      if(canMigrate()) actions.append(button('从预览版导入',previewMigration,'n-secondary'));
      panel.append(steps,actions);
      if(routes && !state.online && state.savedReason) panel.append(tag('p','n-help',state.savedReason));
    }
    function show(tab) {
      if (tab!=='confirm') {discard();el('confirm').replaceChildren();}
      if (tab!=='import') clearInput();
      view=tab;
      report();
      for (const v of ['nodes','sources','confirm','import']) el(v).hidden=v!==tab;
      for (const v of ['nodes','sources']) el('tab-'+v).setAttribute('aria-pressed', String(v===tab));
      el('add').hidden=tab==='import';
      el('content').scrollTop=0;
      if (state) draw();
      controls();
    }
    function refresh() {
      run(async call=>{
        apply(await call('list'));
        if(view==='import') {report('列表已刷新。');return;}
        show(view==='sources'?'sources':'nodes');
      }, '正在读取本机节点库…');
    }
    function modeTo(next) {
      mode=next;
      for(const m of ['text','file','url']) {
        el(m+'-box').hidden=m!==mode;
        el('mode-'+m).setAttribute('aria-pressed',String(m===mode));
        if(m!==mode) el(m).value='';
      }
      el('show-box').hidden=mode!=='text';
      el('format-box').hidden=mode==='url';
      el('show').checked=false;
      el('text').classList.add('n-mask');
      report();guide();
      formatHelp();
    }
    function formatHelp() {
      const auto=el('format').value==='auto';
      el('verify-box').hidden=el('verify-help').hidden=!auto && mode!=='url';
      el('text').placeholder=auto?'每行一条分享链接，也可以粘贴 Base64、Clash YAML 或 sing-box JSON':
        '每行一条，例如 203.0.113.1:1080 或 用户名:密码@地址:端口';
      el('mode-help').textContent=mode==='url'?
        '仅经选定的双跳下载。订阅链接加密保存，只在你点击更新时重新下载。':
        auto?'在本机解析，不发起网络连接。凭据随节点库加密保存，不会覆盖当前链路。':
        '每行填写 地址:端口、用户名:密码@地址:端口 或 地址:端口:用户名:密码。仅在本机解析，凭据加密保存。';
    }
    function add(initial='text') {
      show('import');
      modeTo(initial);
      el('verify').checked=false;
      let i=state.sources.length+1;
      while(state.sources.some(s=>s.name==='线路 '+i)) i++;
      el('name').value='线路 '+i;
      el(initial).focus();
    }
    function previewMigration() {
      if(!canMigrate())return;
      const back=view;
      run(async call=>{
        const {migration:m,proposal}=await call('migrate-preview');
        const labels={added:'新增节点',duplicates:'已有节点',sources:'新增来源',conflicts:'冲突来源',clearedPins:'需重新解析',skipped:'其他跳过'};
        if(!m || Object.keys(labels).some(key=>!Number.isSafeInteger(m[key]) || m[key]<0))
          throw Error('预览数据不完整。请刷新列表后重试。');
        pending=proposal;
        const panel=confirmBox('核对预览版节点');
        const counts=tag('dl','n-meter n-summary');
        for(const [key,label] of Object.entries(labels)) {
          const cell=tag('div');
          cell.append(tag('dt','',label),tag('dd','',String(m[key])));
          counts.append(cell);
        }
        panel.append(counts,tag('p','n-help','保留预览版原库、当前库中的同名和重复条目以及已保存的链路。不会自动选用节点，也不迁移测速成绩。'));
          if(m.conflicts)panel.append(tag('p','n-warn','同名来源或同一订阅链接的内容不同，跳过预览版中的冲突来源。请保留当前来源，按需手动更新。'));
        if(m.clearedPins)panel.append(tag('p','n-help','域名地址需重新解析。请核对候选地址和地区后，重新进行双跳测速。'));
        if((!m.added && !m.sources) || !proposal){
          panel.append(tag('p','n-help',!m.added && !m.sources?'当前没有可新增的条目。节点库未改变。':'本次预览无法提交。请刷新列表后重试。'));
          focusAfter=button('返回',()=>{show(back);el('tab-'+back).focus();});
          panel.append(focusAfter);
          return;
        }
        finishBox(panel,'确认导入',async finish=>{
          try {
            const next=await finish('confirm',{proposal:pending});
            pending=null;
            apply(next);
            resetFilters();
            show('nodes');
            report('已从预览版导入 '+m.added+' 个新节点、'+m.sources+' 个来源。请重新核对地址、测速并选用。原链路未改变。');
            focusAfter=el('tab-nodes');
          } catch(error) {
            // A lost response must never lead to a second write with the old proposal.
            show(back);
            focusAfter=el('refresh');
            throw error;
          }
        },back);
        // Start at the diff, especially when the confirmation is below the fold.
        focusAfter=panel.querySelector('h3');
        focusAfter.tabIndex=-1;
      },'正在本机核对预览版节点库…');
    }
    function prepare(source,route) {
      const remote = Boolean(source) || mode==='url';
      if(remote && !source && !/^https:\/\//i.test(el('url').value.trim())) {
        report('请填写以 HTTPS 开头的订阅地址。',true);el('url').focus();return;
      }
      if(remote && !route) return withGateway(gateway=>prepare(source,gateway));
      run(async call=>{
        let payload;
        if (source) payload={id:source.id,...route};
        else {
          const name=el('name').value.trim();
          if (!name) throw Error('请填写来源名称。');
          if (remote) payload={name,url:el('url').value.trim(),...route};
          else {
            let content = el('text').value;
            if(mode==='file') {
              const file=el('file').files[0];
              if(!file) throw Error('请选择一个本地文件。');
              if(file.size>524288) throw Error('文件过大。单次导入最多 512 KiB。');
              try {content=new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer());}
              catch {throw Error('无法读取文件。请确认文件可用，并使用 UTF-8 文本格式。');}
            }
            if(!content.trim()) throw Error('请先粘贴节点或订阅内容。');
            if(new Blob([content]).size>524288) throw Error('内容过大。单次导入最多 512 KiB。');
            payload={name,text:content,format:el('format').value};
          }
        }
        if(!source && !el('verify-box').hidden && el('verify').checked) payload.forceVerify=true;
        const res=await call(source?'update':'prepare',payload);
        pending=res.proposal;
        const p=res.preview;
        const panel=confirmBox(source?'核对订阅更新':'核对导入结果',p.name);
        const counts=tag('div','n-summary');
        for(const [metric,name] of [[p.added,'新增'],[p.accepted-p.added,'复用'],[p.pending,'待解析'],[p.removed,'移除']]) {
          const cell=tag('div'); cell.append(tag('strong','',metric),tag('span','',name));counts.append(cell);
        }
        panel.append(counts);
        const skipped=[['notice','公告'],['insecure','跳过证书校验'],['blocked','地区限制'],['invalid','格式不支持'],['duplicate','重复']]
          .filter(([key])=>p.skipped[key]).map(([key,title])=>title+' '+p.skipped[key]);
        if(skipped.length) panel.append(tag('p','n-warn','已跳过 · '+skipped.join('，')));
        if(p.skipped.invalid && p.invalidReasons) {
          const reasons=Object.entries(formatReasons).flatMap(([key,label])=>{
            const count=p.invalidReasons[key];
            return Number.isSafeInteger(count) && count>0 ? [label+' '+count+' 条'] : [];
          });
          if(reasons.length) {
            const details=tag('details');
            details.append(tag('summary','','查看不支持的格式'),tag('p','',reasons.join('，')));
            panel.append(details);
          }
        }
        if(p.verifiedOnUse) panel.append(tag('p','n-help',p.verifiedOnUse+' 条已改用强制验签。请先测速，证书无效的节点无法出网。'));
        for(const n of p.examples) panel.append(tag('div','n-sample', n.name+'  ·  '+n.type.toUpperCase()+'  ·  '+region(n.country)));
        panel.append(tag('p','n-help','共 '+p.accepted+' 条。确认后仅更新加密节点库，已保存的链路保持原样。'));
        finishBox(panel,source?'确认更新':'确认导入',async finish=>{
          const next=await finish('confirm',{proposal:pending});
          pending=null;apply(next);resetFilters();el('source').value=p.source;
          show('nodes');report('已保存 '+p.accepted+' 条节点。'+(p.pending?'请核对 '+p.pending+' 条域名的解析地址。':'可先测速，再选用第一跳。'));
        },source?'sources':'nodes');
      },remote?'正在验证固定双跳并下载订阅…':'正在本机检查格式和地区…',remote);
    }
    function confirmBox(title, name) {
      show('confirm');
      const panel=el('confirm');
      panel.replaceChildren(tag('h3','',title));
      if(name) panel.append(tag('b','n-item-name',name));
      return panel;
    }
    function finishBox(panel, label, commit, back='nodes', danger=false) {
      const end=tag('div','n-end');
      const yes=button(label,()=>run(commit,'正在写入节点库…'), danger?'n-danger':'n-primary');
      end.append(button('取消',()=>show(back)),yes);
      panel.append(end);
      focusAfter=danger?end.firstChild:yes;
      if(!busy) {focusAfter.focus();focusAfter=null;}
      return yes;
    }
    function edit(item, group=false) {
      const panel=confirmBox(group?'移除来源':'管理节点',item.name);
      if(!group) {
        const line=tag('label','', '节点名称');
        const input=tag('input');input.maxLength=64;input.value=item.name;input.autocomplete='off';
        line.append(input);panel.append(line);
        const actions=tag('div','n-end');
        actions.append(button('移除节点',()=>{
          const box=confirmBox('移除节点',item.name);
          box.append(tag('p','n-help','将从所有来源移除此节点。手动更新可能再次导入。当前链路保持原样。'));
          finishBox(box,'确认移除',async call=>{
            apply(await call('remove',{id:item.id}));show('nodes');report('节点已移除。');
          },'nodes',true);
        },'n-remove'));
        if(item.domain && item.country) actions.append(button('重新解析',()=>resolve(item),'n-secondary'));
        panel.append(actions);
        finishBox(panel,'保存名称',async call=>{
          apply(await call('rename',{id:item.id,value:input.value.trim()}));
          show('nodes');report('名称已保存。');
        });
        input.focus();input.select();
        input.onkeydown=e=>{if(e.key==='Enter' && !e.isComposing)panel.querySelector('.n-primary').click();};
      } else {
        panel.append(tag('p','n-help','将移除来源及其专属节点。其他来源共用的节点与已保存的出网链路会保留。'));
        finishBox(panel,'确认移除',async call=>{
          apply(await call('remove-source',{id:item.id}));show('sources');report('来源已移除。');
        },'sources',true);
      }
    }
    function resolve(rows) {
      if(!Array.isArray(rows)) rows=[rows];
      const targets=rows.slice(0,batchSize);
      if(!targets.length) return;
      withGateway(route=>run(async (_,batch)=>{
        const {proposal,groups}=await batch('resolve-preview',{ids:targets.map(n=>n.id),...route});
        pending=proposal;
        const panel=confirmBox('核对解析地址');
        panel.append(tag('p','n-help','每个域名只查询一次。请核对地址和地区，或选择跳过。已固定的地址发生变化后，需要重新测速并选用。'));
        const options=[];
        const answers=new Map();
        for(const group of groups) for(const id of group.ids) answers.set(id,group);
        for(const n of targets) {
          const answer=answers.get(n.id);
          const line=tag('div','n-address');
          const info=tag('div','n-item');
          info.append(tag('bdi','',n.name),tag('small','',n.type.toUpperCase()+' · '+(n.address?'当前 '+n.address:'待解析')+' · 端口 '+n.port));
          line.append(info);
          if(answer?.candidates?.length && proposal) {
            const select=tag('select');
            select.setAttribute('aria-label','解析地址 '+n.name);
            for(const {address,country} of answer.candidates) select.add(new Option(address+' · '+region(country),address));
            if(answer.candidates.some(c=>c.address===n.address)) select.value=n.address;
            select.add(new Option('跳过此节点',''));
            line.append(select);
            options.push({id:n.id,select});
          } else line.append(tag('span','n-failed',answer?.reason || '没有通过验证的地址，已保留原记录。'));
          panel.append(line);
        }
        if(!options.length) {
          panel.append(tag('p','n-warn','未找到合规的候选地址，节点库未改变。请核对入口和节点域名，或更新来源。'));
          focusAfter=button('返回节点',()=>show('nodes'));
          panel.append(focusAfter);
          return;
        }
        const choices=()=>options.filter(o=>o.select.value).map(o=>({id:o.id,address:o.select.value}));
        const yes=finishBox(panel,'确认地址',async call=>{
          const selected=choices();
          if(!selected.length) return;
          const next=await call('confirm',{proposal:pending,choices:selected});
          pending=null;apply(next);
          if(el('country').value==='pending') el('country').value='';
          if(el('result').value==='pending') el('result').value='';
          show('nodes');
          report('已核对解析地址，共 '+selected.length+' 条。'+(selected.length<targets.length?'其余节点保持原样。':'')+'请测速后再选用。');
        });
        const sync=()=>{
          const count=choices().length;
          yes.disabled=!count;
          yes.textContent='确认地址 '+count+' 条';
        };
        for(const o of options) o.select.onchange=sync;
        sync();
        focusAfter=options[0].select;
      },'正在通过双跳查询域名…',true));
    }
    function test(rows) {
      if(!ready()) return;
      if(!routeReady()) {report(fixedAdvice(),true);return;}
      const targets=rows.filter(n=>n.country).slice(0,batchSize);
      if(!targets.length) return;
      confirmPeers(targets,false,trusted=>run(async (_,batch)=>{
        const data=await batch('test-batch',{ids:targets.map(n=>n.id),...fixed(),trusted});
        apply(data);
        if(view!=='nodes') show('nodes');
        const {success,total}=data.progress;
        report('测速完成 · '+success+' / '+total+' 条通过。'+
          (success<total?'点击失败原因查看修复建议。':'点击耗时查看分阶段诊断。')+'未切换节点。');
        // A result filter can immediately hide every row that just finished.
        // Keep a direct route to the completed sample, limited to this response.
        const ids=new Set(targets.map(n=>n.id));
        const measured=data.nodes.filter(n=>ids.has(n.id) && n.last && !n.stale);
        if(measured.length===total) {
          const review=el('review');
          review.hidden=false;
          review.textContent=total===1?'查看诊断':'查看本批';
          review.onclick=()=>total===1?diagnose(measured[0]):reviewBatch(measured);
          focusAfter=review;
        } else focusAfter=el('test');
      },'准备双跳测速…',true));
    }
    function reviewBatch(rows) {
      const panel=confirmBox('本批测速结果');
      const passed=rows.filter(n=>n.last.ok).sort((a,b)=>a.last.ms-b.last.ms);
      const failures=new Map();
      const addresses=new Set(rows.map(n=>n.address).filter(Boolean));
      for(const n of rows) {
        if(n.last.ok) continue;
        const {failedStage,failureCode,certificateIssue,entrySignal}=diagnosticData(n);
        const kind=[failedStage,failureCode,certificateIssue,entrySignal].join('/');
        if(!failures.has(kind)) failures.set(kind,[]);
        failures.get(kind).push(n);
      }
      const counts=tag('dl','n-meter n-summary');
      for(const [name,value] of [['通过',passed.length],['失败',rows.length-passed.length],['不同入口 IP',addresses.size]]) {
        const cell=tag('div');
        cell.append(tag('dt','',name),tag('dd','',String(value)));
        counts.append(cell);
      }
      const back=button('返回节点',()=>{show('nodes');el('tab-nodes').focus();});
      const download=button('导出本批脱敏报告',()=>downloadReport({
        schema:'vmgate-batch-diagnostic-1',distinctAddresses:addresses.size,results:rows.map(diagnosticData)
      },'VMGate-批量诊断.json'),'n-secondary');
      const actions=tag('div','n-end n-remedies');
      actions.append(back,download);
      panel.append(counts,actions);
      if(addresses.size===1 && rows.length>1) panel.append(tag('p','n-warn','本批共用同一个入口 IP。不同端口可能受同一条线路影响，建议另选入口对照。'));
      const sample=(title,info,node)=>{
        const line=tag('div','n-source-row');
        const detail=tag('div','n-item');
        detail.append(tag('b','',title),tag('p','n-help',info));
        line.append(detail,button('查看样本',()=>diagnose(node,rows),'n-secondary','查看样本 · '+title));
        panel.append(line);
      };
      if(passed.length) sample('本批最快 · '+passed[0].last.ms+' ms','按目标 HTTPS 耗时比较，未切换节点。',passed[0]);
      for(const group of [...failures.values()].sort((a,b)=>b.length-a.length)) {
        const {last}=group[0];
        sample(failureTitle(last)+' · '+group.length+' 条',repair(last),group[0]);
      }
      const tunneled=rows.filter(n=>!n.last.ok && n.last.failedStage==='firstHop' && n.last.routeHint==='tunnel').length;
      if(tunneled) panel.append(tag('p','n-help',tunneled+' 条第一跳失败时宿主选路为隧道。选路仅供排查，不能单独确定故障原因。'));
      panel.append(tag('p','n-help','报告仅含入口数量和各条的脱敏诊断，保留测量时间，不含节点名称、地址和凭据。'));
      const heading=panel.querySelector('h3');
      heading.tabIndex=-1;
      heading.focus();
    }
    function diagnose(n,batch=null) {
      const {last}=n;
      if(!last) return;
      const panel=confirmBox('双跳测速诊断',n.name);
      const summary=tag('div','n-diagnosis');
      summary.append(tag('b',last.ok?'n-ok':'n-failed',last.ok?'目标 HTTPS · '+last.ms+' ms':failureTitle(last)));
      summary.append(tag('p','n-help','本次测速 '+time(last.at)+' · 最后成功 '+(n.lastSuccess?time(n.lastSuccess):'暂无记录')));
      const transport=known(transports,last.transport)?transports[last.transport]:'未识别';
      const route=known(routeHints,last.routeHint)?routeHints[last.routeHint]:routeHints.unknown;
      summary.append(tag('p','n-help','第一跳传输 '+transport+' · 宿主选路 '+route+(last.exit?' · 出口 '+region(last.exit):'')));
      if(known(entrySignals,last.entrySignal)){
        const timing=last.timingsMs?.entryTcp;
        summary.append(tag('p','n-help','入口观测 · '+entrySignals[last.entrySignal]+(milliseconds(timing)?' · 最多 '+timing+'\u00a0ms':'')));
      }
      panel.append(summary);
      if(!last.ok) panel.append(tag('p','n-warn',repair(last)));
      const actions=tag('div','n-end n-remedies');
      const back=button('返回节点',()=>{
        show('nodes');
        el('rows').querySelector('[data-id="'+n.id+'"] .n-ms')?.focus();
      });
      const retry=button('重新测速',()=>test([n]),'n-primary');
      retry.disabled=!ready() || !routeReady();
      if(batch) actions.append(button('返回本批',()=>reviewBatch(batch)));
      actions.append(back);
      if(last.failedStage==='secondHop' && ready()) {
        actions.append(button(native?'返回免 Guest':'检查第二跳',configureFixed,'n-secondary'));
      } else if(last.failedStage==='firstHop') {
        if(n.domain && !routeAdvice()) actions.append(button('重新解析',()=>resolve(n),'n-secondary'));
        else actions.append(button('检查来源',()=>{show('sources');el('tab-sources').focus();},'n-secondary'));
      }
      actions.append(retry);
      panel.append(actions);
      if(!last.ok && ['tunnel','virtual'].includes(last.routeHint) && !localTcpOnly(last)) {
        panel.append(tag('p','n-help','系统选路经过'+route+'，可能受宿主 TUN 影响。是否经代理取决于宿主的分流规则。'));
      }
      const unknown=[];
      function meter(labels) {
        const table=tag('dl','n-meter');
        for(const [key,name] of Object.entries(labels)) {
          const ms=last.timingsMs?.[key] ?? (key==='targetTls'?last.ms:key==='total'?last.total:null);
          if(!milliseconds(ms)) {unknown.push(name);continue;}
          const line=tag('div',key===last.failedStage?'n-failed':'');
          line.append(tag('dt','',name),tag('dd','',ms+' ms'));
          table.append(line);
        }
        table.hidden=!table.childElementCount;
        return table;
      }
      panel.append(meter({...stages,total:'核验总耗时'}));
      const details=tag('details','n-measurements');
      details.append(tag('summary','','中继与内核明细'),meter(relayStages));
      if(known(entrySignals,last.entrySignal))details.append(tag('p','','仅记录本次测速进程的宿主入口事件。宿主 TCP 建连无法确认远端连接或证书核验结果，也不能据此判断中继是否故障。'));
      if(unknown.length) details.append(tag('p','','耗时未知 · '+unknown.join('、')));
      details.append(tag('p','','本机内核接入表示本地 CONNECT。出站就绪可能包含到中继的建链，不能据此拆分远端 TCP、QUIC 或 TLS 耗时。'));
      panel.append(details,tag('p','n-help','阶段可能重叠，不能相加。仅导出协议、选路类别、时间、阶段耗时与结果码。'));
      const end=tag('div','n-end');
      end.append(button('导出脱敏报告',()=>downloadReport(diagnosticData(n),'VMGate-节点诊断.json')));
      panel.append(end);
      const heading=panel.querySelector('h3');
      heading.tabIndex=-1;
      heading.focus();
    }
    function pick(n) {
      confirmPeers([n],false,trusted=>run(async call=>{
        const result=await call('select',{id:n.id,trusted});
        opts.choose?.(result.selected);
        close(true);
      },'正在复核节点…'));
    }
    function empty(label, hint, action, handler) {
      const group=tag('div','n-empty');
      group.append(tag('b','',label),tag('p','',hint),button(action,handler,'n-secondary'));
      return group;
    }
    function drawSources() {
      el('migration').hidden=!canMigrate();
      const groups=el('groups');
      groups.replaceChildren();
      if(!state.sources.length) groups.append(empty('还没有来源','可从本地文件或文本添加，有可信双跳后也可下载 HTTPS 订阅。','添加来源',()=>add()));
      for(const g of state.sources) {
        const row=tag('div','n-source-row'), head=tag('div','n-item');
        const name=tag('b','',g.name);name.title=g.name;
        head.append(name,tag('small','',(g.remote?'在线订阅':'本地导入')+' · '+g.members.length+' 条 · '+(g.forceVerify?'强制验签 · ':'')+time(g.updated)));
        row.append(head,button('查看',()=>{resetFilters();el('source').value=g.id;show('nodes');},'n-flat'));
        if(g.remote) {
          const update=button('更新订阅',()=>prepare(g),'n-secondary');
          update.disabled=Boolean(routeAdvice()); row.append(update);
        }
        row.append(button('移除',()=>edit(g,true),'n-remove'));
        groups.append(row);
      }
    }
    function filterChanged() {
      checked.clear();
      el('scope').value='page';
      page=0;
      if (state) draw();
    }
    function resetFilters() {
      onlyStars=false;
      for(const f of ['search','country','source','protocol','result','sort']) el(f).value='';
      filterChanged();
    }
    function checkRows(rows,selected) {
      if(selected) {
        const count=rows.filter(n=>!checked.has(n.id)).length;
        if(checked.size+count>batchSize) {
          report('每批最多 '+batchSize+' 条。请先处理已勾选的节点。',true);
          draw();
          return;
        }
        for(const n of rows) checked.add(n.id);
      } else for(const n of rows) checked.delete(n.id);
      el('scope').value=checked.size?'checked':'page';
      for(const row of el('rows').querySelectorAll('.n-row')) row.querySelector('input').checked=checked.has(row.dataset.id);
      updateBatch();
    }
    const untested=n=>n.country && !n.last;
    function scopeRows(scope=el('scope').value) {
      if(scope==='untested') return visible.filter(untested);
      if(scope==='checked') return visible.filter(n=>checked.has(n.id));
      return current;
    }
    function updateBatch() {
      const all=el('all'), scope=el('scope');
      const selected=current.filter(n=>checked.has(n.id)).length;
      all.checked=selected>0 && selected===current.length;
      all.indeterminate=selected>0 && selected<current.length;
      all.disabled=!current.length;
      el('clear').hidden=!checked.size;
      scope.options[1].disabled=!checked.size;
      if(!checked.size && scope.value==='checked') scope.value='page';
      const targets=scopeRows();
      const count=targets.filter(n=>n.country).length;
      const pendingCount=targets.length-count;
      el('resolve').hidden=!pendingCount;
      el('resolve').textContent='解析 '+pendingCount+' 项';
      el('resolve').disabled=Boolean(routeAdvice());
      const action={page:'测本页',checked:'测已选',untested:'测剩余'}[scope.value];
      el('test-label').textContent=count?action+' '+Math.min(batchSize,count)+' 项':'测速';
      el('test').hidden=!count && pendingCount>0;
      el('test').disabled=!ready() || !routeReady() || !count;
      const hint=el('batch-hint');
      if(scope.value==='untested') hint.textContent=count?'筛选内还有 '+count+' 项未测速，含已失效成绩。每批最多 '+batchSize+' 项，完成后可继续。':'当前筛选内没有可测速的剩余节点。';
      else if(checked.size) hint.textContent='已勾选 '+checked.size+' 条，跨页保留，更改筛选时清空。测速会消耗代理流量。';
      else if(visible.some(n=>n.stale)) hint.textContent='第二跳与上次测速不匹配，旧成绩已失效。选择“未测速”可重新测试。';
      else hint.textContent='测速会消耗代理流量。点击双跳 HTTPS 成绩可查看诊断。';
      hint.hidden=!visible.length;
    }
    function makeRow(n) {
      const row=tag('div','n-row');
      row.dataset.id=n.id;
      const pickBox=tag('div','n-check');
      const check=tag('input');
      check.type='checkbox';
      check.checked=checked.has(n.id);
      check.setAttribute('aria-label','勾选 '+n.name);
      check.onchange=()=>checkRows([n],check.checked);
      if(n.id===opts.selected) row.classList.add('n-picked');
      const star=button(n.favorite?'★':'☆',()=>run(async call=>{
        apply(await call('favorite',{id:n.id,value:!n.favorite}));report();
        focusAfter=el('rows').querySelector('[data-star="'+n.id+'"]')||el('stars');
      }),'n-star',(n.favorite?'取消收藏 ':'收藏 ')+n.name);
      star.dataset.star=n.id;
      star.setAttribute('aria-pressed',String(n.favorite));
      pickBox.append(check,star);
      const ident=tag('div','n-item');
      const name=tag('b','',n.name);name.title=n.name;
      ident.append(name,tag('small','',n.address?n.address+':'+n.port:'域名 · 需先解析'));
      const loc=tag('span','n-location',region(n.country));
      loc.title=loc.textContent;
      const protocol=tag('span','n-proto',n.type.toUpperCase());
      const measured=n.last;
      const elapsed=measured ? button(measured.ok?measured.ms+' ms':measured.reason,()=>diagnose(n),'n-ms','查看测速诊断 '+n.name) :
        tag('span','n-ms',n.stale?'已失效':n.country?'未测速':'—');
      if(n.stale) elapsed.title='第二跳与上次测速不匹配，请重新测速。';
      if(measured) {
        elapsed.classList.add(measured.ok?'n-ok':'n-failed');
        elapsed.title=time(measured.at)+(measured.ok?' · 出口 '+measured.exit+' · 全部核验 '+measured.total+' ms':
          Number.isFinite(measured.total)?' · 已耗时 '+measured.total+' ms':'');
      }
      const actions=tag('div','n-row-actions');
      if(n.country) {
        const measure=button('测速',()=>test([n]),'n-flat','测速 '+n.name);
        const choose=button(opts.selected===n.id?'已选':'选用',()=>pick(n),'n-secondary','选用 '+n.name);
        choose.disabled=!ready();
        measure.disabled=!ready() || !routeReady();
        actions.append(measure,choose);
      } else {
        const pin=button('解析域名',()=>resolve(n),'n-secondary');
        pin.disabled=Boolean(routeAdvice());actions.append(pin);
      }
      actions.append(button('···',()=>edit(n),'n-more','管理 '+n.name));
      row.append(pickBox,ident,loc,protocol,elapsed,actions);
      return row;
    }
    function draw() {
      guide();
      if (view==='sources') return drawSources();
      if (view!=='nodes') return;
      el('list').hidden=!state.nodes.length;
      el('start').hidden=Boolean(state.nodes.length);
      if(!state.nodes.length) {
        checked.clear();
        current=visible=[];
        el('rows').replaceChildren();
        startGuide();
        return;
      }
      const source = state.sources.find(g=>g.id===el('source').value);
      const members=source && new Set(source.members);
      const term=el('search').value.trim().toLowerCase();
      const code=el('country').value, type=el('protocol').value, result=el('result').value;
      const status={
        pending:n=>!n.country,untested,passed:n=>n.last?.ok,failed:n=>n.last?.ok===false,stale:n=>n.stale
      };
      const list=state.nodes.filter(n=>(!onlyStars || n.favorite) && (!members || members.has(n.id)) &&
        (!code || (n.country||'pending')===code) && (!type || n.type===type) && (!result || status[result](n)) &&
        (!term || [n.name,n.address,n.type,region(n.country)].join(' ').toLowerCase().includes(term)));
      const score=n=>n.last?.ok?n.last.ms:Infinity;
      const order=el('sort').value;
      if(order==='ms') list.sort((a,b)=>score(a)-score(b));
      if(order==='last') list.sort((a,b)=>(b.lastSuccess||0)-(a.lastSuccess||0));
      if(order==='name') list.sort((a,b)=>a.name.localeCompare(b.name,'zh-CN'));
      visible=list;
      if(checked.size) {
        const ids=new Set(list.map(n=>n.id));
        for(const id of checked) if(!ids.has(id)) checked.delete(id);
      }
      const pages=Math.max(1,Math.ceil(list.length/pageSize));
      page=Math.max(0,Math.min(page,pages-1));
      current=list.slice(page*pageSize,(page+1)*pageSize);
      el('pages').hidden=pages===1;
      el('page').textContent=(page+1)+' / '+pages;
      el('prev').disabled=page===0;
      el('next').disabled=page>=pages-1;
      el('stars').setAttribute('aria-pressed',String(onlyStars));
      el('stars').textContent=onlyStars?'★ 收藏':'☆ 收藏';
      const filtersActive=[source,code,type,result].filter(Boolean).length;
      el('toggle-filters').textContent=filtersActive?'筛选 '+filtersActive:'筛选';
      el('count').textContent='共 '+list.length+' 条';
      updateBatch();
      const rows=el('rows');
      rows.replaceChildren(...current.map(makeRow));
      if (!current.length) rows.append(empty('未找到匹配的节点','可以更换关键词或清除筛选条件。','清除筛选',resetFilters));
    }
    dialog.oncancel=e=>{
      e.preventDefault();
      if(liveRequest) cancel();
      else if(!busy && ['confirm','import'].includes(view)) {show('nodes');el('tab-nodes').focus();}
      else if(!busy) close();
    };
    el('close').onclick=()=>close();
    el('lock').onclick=()=>{close();opts.lock?.();};
    el('refresh').onclick=refresh;
    el('migrate').onclick=previewMigration;
    el('add').onclick=()=>add();
    el('via').onchange=()=>{via=el('via').value;report();draw();};
    for(const name of ['nodes','sources']) el('tab-'+name).onclick=()=>show(name);
    for(const name of ['text','url','file']) el('mode-'+name).onclick=()=>modeTo(name);
    el('toggle-filters').onclick=()=>{
      const toggle=el('toggle-filters');
      toggle.setAttribute('aria-expanded',String(toggle.getAttribute('aria-expanded')!=='true'));
    };
    for(const name of ['search','source','protocol','country','result']) el(name).oninput=filterChanged;
    el('stars').onclick=()=>{onlyStars=!onlyStars;filterChanged();};
    el('sort').onchange=()=>{page=0;draw();};
    el('scope').onchange=updateBatch;
    el('all').onchange=()=>checkRows(current,el('all').checked);
    el('clear').onclick=()=>{checkRows(scopeRows('checked'),false);el('all').focus();};
    el('show').onchange=()=>el('text').classList.toggle('n-mask',!el('show').checked);
    el('format').onchange=formatHelp;
    el('back').onclick=()=>{show('nodes');el('add').focus();};
    el('prepare').onclick=()=>prepare();
    el('test').onclick=()=>test(scopeRows());
    el('resolve').onclick=()=>resolve(scopeRows().filter(n=>!n.country));
    el('cancel').onclick=cancel;
    for(const [key,d] of [['prev',-1],['next',1]])el(key).onclick=()=>{page+=d;draw();el('content').scrollTop=0;};
    dialog.showModal();
    refresh();
  }
  return {open};
})();

if(document.body.classList.contains('n-standalone')) {
  fetch('/api/state',{cache:'no-store'}).then(r=>r.json()).then(s=>{
    document.getElementById('n-return').textContent='请在节点库选择第一跳。';
    VMGateNodes.open({native:true,auth:()=>s.token,fixedReady:s.fixed,fixedRisk:s.fixedRisk,draft:s.draft});
  }).catch(()=>{document.getElementById('n-return').textContent='连接已结束。请从免 Guest 窗口重新打开节点库。';});
}
