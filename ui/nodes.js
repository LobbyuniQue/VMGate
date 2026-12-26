/* Shared full-package first hop picker. All dynamic text is inserted via textContent. */
'use strict';
window.VMGateNodes = (() => {
  const pageSize = 12;
  const regions = new Intl.DisplayNames(['zh-CN'], {type:'region'});
  const region = cc => cc ? regions.of(cc) + ' · ' + cc : '待解析';
  const time = ts => new Date(ts * 1000).toLocaleString('zh-CN', {hour12:false});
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
  function open(opts) {
    if (document.getElementById('n-dialog')) return;
    let state, busy=false, liveRequest=false, serial=0, view='nodes', mode='text', focusAfter, via='', page=0;
    let current=[], pending, inFlight, activeTest='', order=false, onlyStars=false;
    const dialog = tag('dialog','n-panel');
    dialog.id = 'n-dialog';
    dialog.setAttribute('aria-labelledby','n-heading');
    dialog.innerHTML=`
      <div class="n-head">
        <div class="n-logo">`+logo+`</div>
        <div class="n-title"><h2 id="n-heading">节点库</h2><span>独立 Mihomo · 第一跳</span></div>
        <button type="button" id="n-lock" class="n-danger" hidden>立即锁定</button>
        <button type="button" id="n-add" class="n-primary">`+plus+`导入节点</button>
        <button type="button" id="n-close" aria-label="关闭节点库" title="关闭节点库" class="n-flat">`+closeIcon+`</button>
      </div>
      <div class="n-nav">
        <button type="button" id="n-tab-nodes">节点</button>
        <button type="button" id="n-tab-sources">订阅与来源</button>
        <button type="button" id="n-refresh" class="n-flat">刷新列表</button>
      </div>
      <div id="n-info" class="n-message" hidden><span id="n-status" role="status" aria-live="polite"></span><button type="button" id="n-cancel" hidden>停止</button></div>
      <div id="n-content" class="n-content">
        <div id="n-nodes">
          <div class="n-filters">
            <label class="n-search">`+searchIcon+`<input id="n-search" type="search" aria-label="搜索节点" placeholder="搜索名称、IP 或地区" autocomplete="off" spellcheck="false"></label>
            <select id="n-source" aria-label="筛选来源"></select>
            <select id="n-country" aria-label="筛选地区"></select>
            <select id="n-protocol" aria-label="筛选协议"></select>
            <button id="n-stars" type="button" aria-pressed="false">☆ 收藏</button>
          </div>
          <div class="n-actions"><span id="n-count"></span><button type="button" id="n-sort" aria-pressed="false">延迟优先 ↓</button><button type="button" id="n-resolve" class="n-secondary" hidden>解析本页</button><button type="button" id="n-test" class="n-secondary">`+speed+`本页测速</button></div>
          <div id="n-rows" aria-label="节点列表"></div>
          <div id="n-pages" class="n-actions" hidden><button type="button" id="n-prev">上一页</button><span id="n-page"></span><button type="button" id="n-next">下一页</button></div>
        </div>
        <div id="n-sources" hidden><p class="n-help">在线订阅仅在你点击更新时下载。更新和移除来源都不会替换已保存的出网链路。</p><div id="n-groups"></div></div>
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
          <label id="n-verify-box"><input id="n-verify" type="checkbox" aria-describedby="n-verify-help">改用强制验签</label>
          <p id="n-verify-help" class="n-help">仅用于标记跳过验签的 Clash Trojan 和 Hysteria2 节点。连接时必须通过证书校验，失败即阻断。</p>
          <details><summary>支持哪些协议与格式？</summary><p>SS、VMess、VLESS、Trojan、Hysteria2、TUIC v5、SOCKS5、HTTP 和 HTTPS 的常见配置。支持多行链接、Base64、Clash 的 proxies 列表、sing-box 的 outbounds 和节点 JSON。纯地址清单请先指定协议。每次上限 512 KiB 或 1,000 条。</p>
          <p>仅提取节点。忽略订阅中的分流规则和监听设置，拒绝不安全的证书选项、插件和配置引用。域名节点须经受保护的双跳解析后再用。</p></details>
          <div class="n-end"><button type="button" id="n-back">取消</button><button type="button" id="n-prepare" class="n-primary">检查并预览</button></div>
        </div>
        <div id="n-confirm" class="n-form" hidden></div>
      </div>
      <div class="n-foot"><div class="n-policy">`+lock+`<span id="n-policy"></span></div>
        <label id="n-via-box">订阅与解析使用<select id="n-via" aria-label="订阅与解析入口"></select></label></div>`;
    document.body.append(dialog);
    const el = id => dialog.querySelector('#n-'+id);
    const auth = () => opts.auth();
    const native = Boolean(opts.native);
    const ready = () => state && !state.online;
    const routeReady = () => native ? opts.fixedReady : Boolean(opts.fixed()?.host && opts.fixed()?.port);
    const fixed = () => native ? {} : {fixed:opts.fixed()};
    // A SOCKS5 / HTTP relay may expose authentication to its first hop.
    // Consent applies only to immutable endpoint IDs in this open picker.
    const trusted=new Set();
    function confirmPeers(rows, proceed) {
      const hop = native ? null : opts.fixed();
      const risk = native ? opts.fixedRisk : hop && hop.scheme!=='https' &&
        (hop.username || hop.usernameSet || hop.auth==='keep' || hop.auth==='replace');
      const peers=rows.filter(n=>n && !trusted.has(n.id));
      if(!risk || !peers.length || !routeReady()) return false;
      const box=tag('dialog','n-trust');
      box.setAttribute('aria-labelledby','n-trust-title');
      const heading=tag('h3','','确认第一跳可信');
      heading.id='n-trust-title';
      box.append(heading,tag('p','n-warn','当前固定第二跳使用未加密的认证。下列第一跳可能看到第二跳的账号和密码。请确认提供方可信，或改用支持证书验证的 HTTPS 第二跳。'));
      const list=tag('div','n-peers');
      for(const n of peers) {
        const line=tag('div','n-sample');
        line.append(tag('bdi','',n.name),tag('span','',n.type.toUpperCase()+' · '+n.address+':'+n.port));
        list.append(line);
      }
      const end=tag('div','n-end');
      end.append(button('取消',()=>box.close()),button('信任并继续',()=>{
        for(const n of peers) trusted.add(n.id);
        box.close();proceed();
      },'n-primary'));
      box.append(list,tag('p','n-help','仅在本次打开节点库期间信任这 '+peers.length+' 个节点。'),end);
      box.onclose=()=>box.remove();
      dialog.append(box);box.showModal();
      return true;
    }
    const confirmVia=next=>confirmPeers([via==='saved' ? opts.draft : state.nodes.find(n=>n.id===via)],next);
    const gateway = () => {
      if (!via) throw Error('请选择订阅与解析入口。没有可用链路时，请先从文件或文本导入公网 IP 节点。');
      if (via !== 'saved' && !routeReady()) throw Error('请返回出网链路填写固定第二跳，再使用此入口。');
      return via==='saved' ? {via} : {via, ...fixed()};
    };
    async function post(op, body={}, keepalive=false) {
      const r = await fetch('/api/nodes', {method:'POST',cache:'no-store',
        keepalive,
        headers:{'Content-Type':'application/json','X-VMGate-Token':auth()},
        body:JSON.stringify({token:state?.token, revision:state?.revision, op, ...body})});
      if (r.status===413) throw Error('文件过大。单次导入最多 512 KiB。');
      const value = await r.json().catch(()=>null);
      if (!r.ok || !value || value.ok===false) throw Error(value?.message || '请从 VMGate 重新打开节点库。');
      return value;
    }
    function report(message='', fail=false) {
      el('info').hidden = !message;
      el('info').classList.toggle('n-error', fail);
      el('status').textContent = message;
      el('cancel').hidden = !liveRequest;
    }
    function controls() {
      el('content').inert = busy;
      for (const id of ['tab-nodes','tab-sources','refresh','add']) el(id).disabled = busy || (!state && id!=='refresh');
      el('via').disabled = busy || !state || state.online;
      el('cancel').hidden = !liveRequest;
      dialog.setAttribute('aria-busy', String(busy));
    }
    async function run(task, message='', network=false) {
      if (busy) return;
      const stamp=++serial;
      busy=true; liveRequest=network;
      controls(); report(message);
      const call = async (...args) => {
        if (stamp!==serial) throw Error('已停止。');
        inFlight=post(...args);
        const result=await inFlight;
        if (stamp!==serial || !dialog.open) throw Error('已停止。');
        return result;
      };
      try { await task(call); }
      catch (err) { if(stamp===serial) report(err instanceof TypeError ? '本机服务未连接。请刷新列表重试。' : err.message, true); }
      finally {
        if (stamp===serial) {
          busy=liveRequest=false;
          activeTest='';
          controls();
          if (focusAfter) {focusAfter.focus(); focusAfter=null;}
        }
      }
    }
    async function cancel() {
      const stamp=++serial;
      liveRequest=false;
      activeTest='';
      controls();
      report('正在停止…');
      try {
        // The cancel API revokes admission immediately. Its reply can precede
        // cleanup of the old HTTP request and its temporary Mihomo by a few ms.
        await Promise.all([post('cancel'),inFlight?.catch(()=>{})]);
        if (stamp!==serial || !dialog.open) return;
        apply(await post('list'));
        report('本次操作已停止，未切换节点。');
      } catch { report('请点击刷新列表，确认本机服务状态。', true); }
      finally { busy=false;controls(); }
    }
    function clearInput() {
      for (const id of ['text','url','file','name']) el(id).value='';
      el('format').value='auto';
      el('show').checked=false;
      el('text').classList.add('n-mask');
    }
    function discard() {
      if (pending) post('discard',{proposal:pending}).catch(()=>{});
      pending=null;
    }
    function leaving() {
      if(native || liveRequest) post(native?'close':'cancel',{},true).catch(()=>{});
    }
    window.addEventListener('pagehide',leaving,{once:true});
    function close(selected=false) {
      if (!dialog.open) return;
      window.removeEventListener('pagehide',leaving);
      ++serial;
      if (liveRequest) post('cancel').catch(()=>{});
      discard(); clearInput();
      dialog.close();
      dialog.remove();
      if(native) {
        if(!selected) post('close').catch(()=>{});
        document.getElementById('n-return').textContent = selected ? '第一跳已选好。请返回免 Guest 窗口确认第二跳并开启网关。' : '节点库已关闭，请返回免 Guest 窗口。';
      }
    }
    function filters(select, values, label) {
      const old = select.value;
      select.replaceChildren(new Option(label, ''));
      for (const [value,name] of values) select.add(new Option(name, value));
      if(values.some(([v])=>v===old)) select.value=old;
    }
    function apply(data) {
      state=data;
      const list=data.nodes;
      const choices = list.filter(n=>n.country).map(n=>[n.id,n.name+' · '+n.type.toUpperCase()+' · '+n.address+':'+n.port]);
      if(data.saved) choices.unshift(['saved',native?'当前双跳':'已保存的严格双跳']);
      filters(el('via'), choices, '选择可用入口');
      if (!choices.some(([v])=>v===via)) via=data.saved?'saved':choices.find(([id])=>id===opts.selected)?.[0] || '';
      el('via').value=via;
      filters(el('source'), data.sources.map(g=>[g.id,g.name]), '全部来源');
      const regions=[...new Set(list.map(n=>n.country || 'pending'))].sort();
      filters(el('country'), regions.map(v=>[v,v==='pending'?'待解析':region(v)]), '全部地区');
      filters(el('protocol'), [...new Set(list.map(n=>n.type))].sort().map(v=>[v,v.toUpperCase()]), '全部协议');
      el('tab-nodes').textContent='节点 '+list.length;
      el('tab-sources').textContent='订阅与来源 '+data.sources.length;
      el('lock').hidden=!data.online || !opts.lock;
      el('policy').textContent=data.online?'网关使用中，先锁定才能测速、联网或选用节点。':
        '固定第二跳 · 中港澳封锁 · 断线锁网。测速不开放来宾入口。';
      draw();
    }
    function show(tab) {
      if (tab!=='confirm') discard();
      if (tab!=='import') clearInput();
      view=tab;
      report();
      for (const v of ['nodes','sources','confirm','import']) el(v).hidden=v!==tab;
      for (const v of ['nodes','sources']) el('tab-'+v).setAttribute('aria-pressed', String(v===tab));
      el('add').hidden=tab==='import';
      el('content').scrollTop=0;
      if (state) draw();
    }
    function refresh() {
      run(async call=>{apply(await call('list'));show(view==='sources'?'sources':'nodes');}, '正在读取本机节点库…');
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
      formatHelp();
    }
    function formatHelp() {
      const auto=el('format').value==='auto';
      el('verify-box').hidden=el('verify-help').hidden=!auto && mode!=='url';
      el('text').placeholder=auto?'每行一条分享链接，也可以粘贴 Base64、Clash YAML 或 sing-box JSON':
        '每行一条，例如 203.0.113.1:1080 或 用户名:密码@地址:端口';
      el('mode-help').textContent=mode==='url'?
        '仅经下方选定的双跳下载。若没有可用链路，请先导入文件或粘贴公网 IP 节点。订阅链接加密保存，只手动更新。':
        auto?'在本机解析，不发起网络连接。凭据随节点库加密保存，不会覆盖当前链路。':
        '每行填写 地址:端口、用户名:密码@地址:端口 或 地址:端口:用户名:密码。仅在本机解析，凭据加密保存。';
    }
    function add() {
      show('import');
      modeTo('text');
      el('verify').checked=false;
      let i=state.sources.length+1;
      while(state.sources.some(s=>s.name==='线路 '+i)) i++;
      el('name').value='线路 '+i;
      el('name').focus();el('name').select();
    }
    function prepare(source) {
      const remote = Boolean(source) || mode==='url';
      if(remote && confirmVia(()=>prepare(source)))return;
      run(async call=>{
        let payload;
        if (source) payload={id:source.id,...gateway()};
        else {
          const name=el('name').value.trim();
          if (!name) throw Error('请填写来源名称。');
          if (remote) payload={name,url:el('url').value.trim(),...gateway()};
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
        if(p.verifiedOnUse) panel.append(tag('p','n-help',p.verifiedOnUse+' 条已改用强制验签。请先测速，证书无效的节点无法出网。'));
        for(const n of p.examples) panel.append(tag('div','n-sample', n.name+'  ·  '+n.type.toUpperCase()+'  ·  '+region(n.country)));
        panel.append(tag('p','n-help','共 '+p.accepted+' 条。确认后仅更新加密节点库，已保存的链路保持原样。'));
        finishBox(panel,source?'确认更新':'确认导入',async finish=>{
          const next=await finish('confirm',{proposal:pending});
          pending=null;apply(next);resetFilters();el('source').value=p.source;
          show('nodes');report('已保存 '+p.accepted+' 条节点。选用后请返回链路设置并保存。');
        });
      },remote?'正在验证固定双跳并下载订阅…':'正在本机检查格式和地区…',remote);
    }
    function confirmBox(title, name) {
      show('confirm');
      const panel=el('confirm');
      panel.replaceChildren(tag('h3','',title),tag('b','n-item-name',name));
      return panel;
    }
    function finishBox(panel, label, commit, back='nodes', danger=false) {
      const end=tag('div','n-end');
      const yes=button(label,()=>run(commit,'正在写入节点库…'), danger?'n-danger':'n-primary');
      end.append(button('取消',()=>show(back)),yes);
      panel.append(end);
      focusAfter=danger?end.firstChild:yes;
      if(!busy) {focusAfter.focus();focusAfter=null;}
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
      if(!Array.isArray(rows))rows=[rows];
      if(confirmVia(()=>resolve(rows)))return;
      run(async call=>{
        const route=gateway();
        for(const [i,n] of rows.entries()) {
          report('双跳解析 '+(i+1)+' / '+rows.length+' · '+n.name);
          apply(await call('resolve',{id:n.id,...route}));
        }
        el('country').value=''; show('nodes');
        report('已通过双跳核对解析结果，共 '+rows.length+' 条。地址变化后，请重新选用该节点。');
      },'正在通过受保护的双跳解析域名…',true);
    }
    function test(rows) {
      const targets=rows.filter(n=>n.country);
      if(confirmPeers(targets,()=>test(targets)))return;
      run(async call=>{
        if(!routeReady()) throw Error('请先返回链路设置，填写固定第二跳后再测速。');
        const fixedHop=fixed();
        let success=0;
        for (const [i,n] of targets.entries()) {
          activeTest=n.id;
          report('双跳测速 '+(i+1)+' / '+targets.length+' · '+n.name+'，将消耗代理流量。');
          draw();
          const data=await call('test',{id:n.id,...fixedHop});
          if(data.nodes.find(row=>row.id===n.id)?.last?.ok) success++;
          activeTest='';
          apply(data);
        }
        report('测速完成 · '+success+' / '+targets.length+' 条通过。显示双跳 HTTPS 耗时，未切换节点。');
      },'准备双跳测速…',true).finally(()=>{if (dialog.open && !busy) draw();});
    }
    function pick(n) {
      run(async call=>{
        const result=await call('select',{id:n.id});
        opts.choose?.(result.selected);
        close(true);
      },'正在复核节点…');
    }
    function empty(label, hint, action, handler) {
      const group=tag('div','n-empty');
      group.append(tag('b','',label),tag('p','',hint),button(action,handler,'n-secondary'));
      return group;
    }
    function drawSources() {
      const groups=el('groups');
      groups.replaceChildren();
      if(!state.sources.length) groups.append(empty('还没有来源','可从本地文件、文本或 HTTPS 订阅添加。','添加来源',add));
      for(const g of state.sources) {
        const row=tag('div','n-source-row'), head=tag('div','n-item');
        const name=tag('b','',g.name);name.title=g.name;
        head.append(name,tag('small','',(g.remote?'在线订阅':'本地导入')+' · '+g.members.length+' 条 · '+(g.forceVerify?'强制验签 · ':'')+time(g.updated)));
        row.append(head,button('查看',()=>{resetFilters();el('source').value=g.id;show('nodes');},'n-flat'));
        if(g.remote) {
          const update=button('更新订阅',()=>prepare(g),'n-secondary');
          update.disabled=!ready(); row.append(update);
        }
        row.append(button('移除',()=>edit(g,true),'n-remove'));
        groups.append(row);
      }
    }
    function resetFilters() {
      onlyStars=order=false;
      for(const f of ['search','country','source','protocol']) el(f).value='';
      page=0;
      if (state) draw();
    }
    function makeRow(n) {
      const row=tag('div','n-row');
      if(n.id===opts.selected) row.classList.add('n-picked');
      const star=button(n.favorite?'★':'☆',()=>run(async call=>{
        apply(await call('favorite',{id:n.id,value:!n.favorite}));report();
        focusAfter=el('rows').querySelector('[data-star="'+n.id+'"]')||el('stars');
      }),'n-star',(n.favorite?'取消收藏 ':'收藏 ')+n.name);
      star.dataset.star=n.id;
      star.setAttribute('aria-pressed',String(n.favorite));
      const ident=tag('div','n-item');
      const name=tag('b','',n.name);name.title=n.name;
      ident.append(name,tag('small','',n.address?n.address+':'+n.port:'域名 · 需先解析'));
      const loc=tag('span','n-location',region(n.country));
      loc.title=loc.textContent;
      const protocol=tag('span','n-proto',n.type.toUpperCase());
      const measured=n.last;
      const elapsed=tag('span','n-ms',activeTest===n.id?'测试中…':!measured?'—':measured.ok?measured.ms+' ms':measured.reason);
      if(measured) {
        elapsed.classList.add(measured.ok?'n-ok':'n-failed');
        elapsed.title=time(measured.at)+(measured.ok?' · 出口 '+measured.exit+' · 全部核验 '+measured.total+' ms':
          Number.isFinite(measured.total)?' · 已耗时 '+measured.total+' ms':'');
      }
      const actions=tag('div','n-row-actions');
      if(n.country) {
        const measure=button('测速',()=>test([n]),'n-flat','测速 '+n.name);
        const choose=button(opts.selected===n.id?'已选':'选用',()=>pick(n),'n-secondary','选用 '+n.name);
        choose.disabled=measure.disabled=!ready();
        actions.append(measure,choose);
      } else {
        const pin=button('解析域名',()=>resolve(n),'n-secondary');
        pin.disabled=!ready();actions.append(pin);
      }
      actions.append(button('···',()=>edit(n),'n-more','管理 '+n.name));
      row.append(star,ident,loc,protocol,elapsed,actions);
      return row;
    }
    function draw() {
      if (view==='sources') return drawSources();
      if (view!=='nodes') return;
      const source = state.sources.find(g=>g.id===el('source').value);
      const members=source && new Set(source.members);
      const term=el('search').value.trim().toLowerCase();
      const code=el('country').value, type=el('protocol').value;
      const list=state.nodes.filter(n=>(!onlyStars || n.favorite) && (!members || members.has(n.id)) &&
        (!code || (n.country||'pending')===code) && (!type || n.type===type) &&
        (!term || [n.name,n.address,n.type,region(n.country)].join(' ').toLowerCase().includes(term)));
      const score=n=>n.last?.ok?n.last.ms:Infinity;
      if(order) list.sort((a,b)=>score(a)-score(b));
      const pages=Math.max(1,Math.ceil(list.length/pageSize));
      page=Math.max(0,Math.min(page,pages-1));
      current=list.slice(page*pageSize,(page+1)*pageSize);
      el('pages').hidden=pages===1;
      el('page').textContent=(page+1)+' / '+pages;
      el('prev').disabled=page===0;
      el('next').disabled=page>=pages-1;
      el('stars').setAttribute('aria-pressed',String(onlyStars));
      el('stars').textContent=onlyStars?'★ 收藏':'☆ 收藏';
      el('sort').setAttribute('aria-pressed',String(order));
      el('sort').textContent=order?'延迟优先 ↑':'按延迟排序';
      el('count').textContent=list.length+' 条 · 上次双跳 HTTPS';
      el('resolve').hidden=!current.some(n=>!n.country);
      el('resolve').disabled=!ready();
      el('test').disabled=!ready() || !current.some(n=>n.country);
      const rows=el('rows');
      rows.replaceChildren(...current.map(makeRow));
      if (!current.length) rows.append(!state.nodes.length ?
        empty('还没有节点','从分享链接、Clash 文件或 HTTPS 订阅导入。已有出网链路不会被更改。','导入第一批节点', add):
        empty('未找到匹配的节点','可以更换关键词或清除筛选条件。','清除筛选',resetFilters));
    }
    dialog.oncancel=e=>{e.preventDefault();if(!busy && ['confirm','import'].includes(view))show('nodes');else close();};
    el('close').onclick=()=>close();
    el('lock').onclick=()=>{close();opts.lock?.();};
    el('refresh').onclick=refresh;
    el('add').onclick=add;
    el('via').onchange=()=>{via=el('via').value;};
    for(const name of ['nodes','sources']) el('tab-'+name).onclick=()=>show(name);
    for(const name of ['text','url','file']) el('mode-'+name).onclick=()=>modeTo(name);
    for(const name of ['search','source','protocol','country']) el(name).oninput=()=>{page=0;draw();};
    el('stars').onclick=()=>{onlyStars=!onlyStars;page=0;draw();};
    el('sort').onclick=()=>{order=!order;page=0;draw();};
    el('show').onchange=()=>el('text').classList.toggle('n-mask',!el('show').checked);
    el('format').onchange=formatHelp;
    el('back').onclick=()=>show('nodes');
    el('prepare').onclick=()=>prepare();
    el('test').onclick=()=>test(current);
    el('resolve').onclick=()=>resolve(current.filter(n=>!n.country));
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
