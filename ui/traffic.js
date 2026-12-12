'use strict';

// Uses app.js's authenticated local transport and dashboard state. Traffic
// samples never enter the config draft, local storage or the normal event log.
const trafficPanel = (() => {
  const labels = {connecting:'建立中',active:'传输中',blocked:'阻断',closed:'已结束',error:'异常'};
  const live = row => row.state === 'connecting' || row.state === 'active';
  const stamp = ms => new Date(ms).toLocaleTimeString('zh-CN',{hour12:false});
  const millis = n => !Number.isFinite(n) ? '—' : (n < 1 ? '<1' : Math.round(n)) + ' ms';
  const size = n => n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : (n / 1048576).toFixed(2) + ' MB';
  let data = null, scope = 'all', paused = false, visible = false, loading = false;
  let processKey = '', profile;
  let selected = null, context = '', generation = 0, received = '', failure = false;
  let sortBy = '', direction = -1;
  const entries = new Map();

  function controls(writable,busy) {
    const issued = Boolean(state?.observerIssued);
    const canIssue = writable && !busy && !dirty && valid(statusOf('guest')) && !state?.diagnosticHold && !state?.receiptReview;
    $('get-observer').disabled = !canIssue;
    $('get-observer').lastElementChild.textContent = issued ? '重新生成识别包' : '下载识别包';
    $('revoke-observer').hidden = !issued;
    $('revoke-observer').disabled = !writable || busy || dirty;
    $('observer-hint').textContent = !connected ? '请等待本地服务连接。' : dirty ? '请先保存或撤销出网链路草稿。'
      : !valid(statusOf('guest')) || state.diagnosticHold || state.receiptReview ? '请先完成来宾保护并核对部署回执。'
      : issued ? '重新生成或撤销会立即停用旧包。' : '这个步骤可选。不安装也能查看目标 IP 和耗时。';
    $('watch-lock').disabled = !connected || !canStop() || !token || ['quit','stop'].includes(pending);
    $('watch-lock').hidden = !canStop();
  }
  function clear() {
    data = null;
    failure = false;
    selected = null;
    paused = false;
    received = '';
    entries.clear();
    processKey = '';
    $('watch-process').replaceChildren(new Option('全部应用',''));
    $('watch-rows').replaceChildren();
    generation++;
  }
  function sync() {
    const current = state?.profiles?.current;
    if (profile !== current) {
      profile = current;
      scope = 'all';
      $('watch-query').value = '';
      sortBy = '';
      direction = -1;
    }
    const shown = location.hash === '#monitor' && !document.hidden;
    const key = JSON.stringify([state?.profiles?.current, state?.revision, state?.status?.connectionSession, isOnline(), connected]);
    if (shown !== visible || key !== context) {
      visible = shown;
      context = key;
      clear();
      if (visible) { draw(); poll(); }
    } else if (visible && !isOnline()) draw();
  }
  async function poll() {
    if (!visible || loading || !isOnline() || paused || document.hidden || pending === 'stop' || closed) return;
    const prev = generation;
    loading = true;
    try {
      const res = await request('connections',{},3800);
      const result = await res.json();
      if (prev !== generation || paused || !visible || !isOnline()) return;
      const snapshot = result.traffic;
      if (!result.online || result.revision !== state.revision || !snapshot ||
          (state.status.connectionSession && snapshot.session !== state.status.connectionSession)) {
        clear();
        failure = true;
        draw();
        refresh();
        return;
      }
      if (!Array.isArray(snapshot.rows) || !Array.isArray(snapshot.samples)) throw new Error('invalid');
      if (data && data.session !== snapshot.session) clear();
      data = snapshot;
      received = stamp(Date.now());
      failure = false;
      draw();
    } catch (err) {
      if (prev !== generation || paused || !visible) return;
      clear();
      failure = true;
      if (err instanceof SessionExpired) disconnected('',true);
      draw();
    } finally {
      loading = false;
    }
  }
  function summary(rows) {
    const times = rows.map(r => r.connectMs).filter(Number.isFinite).sort((a,b) => a-b);
    const mid = Math.floor(times.length/2);
    const median = times.length % 2 ? times[mid] : (times[mid-1] + times[mid]) / 2;
    $('watch-ms').textContent = millis(median);
    $('watch-open').textContent = data ? rows.filter(live).length : '—';
    $('watch-blocked').textContent = data ? rows.filter(r => r.state === 'blocked').length : '—';
    const samples = data?.samples || [];
    const chart = $('watch-chart');
    const peak = Math.max(1,...samples);
    chart.setAttribute('aria-label', data ? '近 60 秒共 ' + samples.reduce((a,b) => a+b,0) + ' 个新连接' : '暂无数据');
    if (chart.childElementCount !== samples.length) chart.replaceChildren(...samples.map(() => elem('i')));
    samples.forEach((n,i) => {
      const bar = chart.children[i];
      bar.style.height = n ? Math.max(8, n / peak * 100) + '%' : '2px';
      bar.className = n ? 'sample' : '';
      bar.title = (samples.length === i + 1 ? '当前秒' : (samples.length - i - 1) + ' 秒前') + ' · ' + n + ' 个新连接';
    });
    const observer = $('observer-state');
    observer.textContent = !connected ? '待确认' : !state?.observerIssued ? '未配置' :
      !isOnline() ? '等待网关开启' : !data ? '等待连接状态' : data.observer ? (paused ? '已连接 · 暂停时' : '已连接') : '等待来宾组件';
    observer.classList.toggle('attached',Boolean(data?.observer));
  }
  function details(item, row) {
    const target = item.detail.firstElementChild;
    const specs = [
      ['源端口',row.sourcePort || '—'], ['持续',seconds(row.durationMs)],
      ['首包等待',millis(row.firstByteMs)], ['上传',size(row.uploaded)], ['下载',size(row.downloaded)],
      ['握手规则', row.rule || '未使用例外']
    ];
    const list = elem('dl','watch-facts');
    for (const [name,value] of specs) {
      const pair = elem('div');
      pair.append(elem('dt','',name),elem('dd','',value));
      list.append(pair);
    }
    const note = row.reason || (row.ip ? '目标 IP 为上游隧道确认连接的地址。' : '尚无确认连接的目标 IP。');
    const focus = target.contains(document.activeElement) ? document.activeElement : null;
    target.replaceChildren(list,elem('p','watch-reason',note));
    if (!row.app) {
      const hint = row.attribution === 'pending' ? '正在向来宾查询应用。' :
        row.attribution === 'offline' ? '连接开始时应用识别组件未连接。' :
        '连接结束前未确认进程，已保留为空。';
      target.append(elem('p','watch-attribution',hint));
    }
    if (row.state === 'error' || row.state === 'blocked') {
      const inspect = elem('button','watch-diagnose','查看诊断');
      inspect.type = 'button';
      inspect.addEventListener('click',() => diagnosticsPanel.inspect(row));
      target.append(inspect);
      if (focus?.classList.contains('watch-diagnose')) inspect.focus({preventScroll:true});
    }
    if (row.canSuggest) {
      const review = elem('button','text-link watch-review','在白名单中核对');
      review.type = 'button';
      review.disabled = hasConflict() || !ruleDataReady() || Boolean(pending);
      review.addEventListener('click',() => reviewHost(row.host));
      target.append(review);
      if (focus?.classList.contains('watch-review')) review.focus({preventScroll:true});
    }
  }
  function entry(row) {
    let item = entries.get(row.id);
    if (!item) {
      const main = elem('tr','watch-row'), detail = elem('tr','watch-detail');
      const more = elem('td');
      more.colSpan = 6;
      detail.id = 'detail-' + row.id;
      detail.append(more);
      const app = elem('td','watch-app'), destination = elem('td','watch-target');
      app.append(elem('strong'),elem('small'));
      destination.append(elem('strong'),elem('small'));
      const latency = elem('td','watch-time'), status = elem('td','watch-result'), since = elem('td','watch-since');
      status.append(elem('span'));
      const expand = elem('td','watch-more'), btn = elem('button','row-toggle');
      btn.type = 'button';
      btn.setAttribute('aria-controls',detail.id);
      btn.append(glyph('expand'));
      expand.append(btn);
      main.append(app,destination,latency,status,since,expand);
      main.addEventListener('click',() => {
        if (window.getSelection()?.toString() && !window.getSelection().isCollapsed) return;
        selected = selected === row.id ? null : row.id;
        draw();
      });
      decorate(main);
      item = {main,detail,btn,app,destination,latency,status,since};
      entries.set(row.id,item);
    }
    const open = selected === row.id;
    item.btn.setAttribute('aria-label',(open ? '收起 ' : '查看 ') + row.host + ' 详情');
    item.btn.setAttribute('aria-expanded',String(open));
    item.main.classList.toggle('expanded',open);
    item.detail.hidden = !open;
    const set = (node,value) => { if (node.textContent !== value) node.textContent = value; };
    set(item.app.firstElementChild, row.app || (row.attribution === 'pending' ? '识别中' : '未识别'));
    item.app.classList.toggle('unknown',!row.app);
    set(item.app.lastElementChild,row.pid ? 'PID ' + row.pid : '源端口 ' + (row.sourcePort || '—'));
    set(item.destination.firstElementChild,row.host);
    const address = row.ip?.includes(':') ? '[' + row.ip + ']' : row.ip;
    set(item.destination.lastElementChild,address ? address + ':' + row.port : 'IP — · 端口 ' + row.port);
    set(item.latency,millis(row.connectMs));
    set(item.status.firstElementChild,labels[row.state] || '待确认');
    item.status.firstElementChild.className = 'watch-label ' + row.state;
    set(item.since,stamp(row.startedAt));
    if (open) details(item,row);
    return item;
  }
  function display(rows) {
    const root = $('watch-rows');
    const keep = new Set(rows.map(r => r.id));
    for (const [id, item] of entries) {
      if (keep.has(id)) continue;
      item.main.remove();
      item.detail.remove();
      entries.delete(id);
    }
    if (!keep.has(selected)) selected = null;
    let next = root.firstChild;
    for (const row of rows) {
      const item = entry(row);
      for (const tr of [item.main,item.detail]) {
        if (tr !== next) root.insertBefore(tr,next);
        next = tr.nextSibling;
      }
    }
  }
  function draw() {
    const all = data?.rows || [];
    const name = state?.identity?.name || state?.profiles?.items?.find(p => p.id === state.profiles.current)?.name;
    $('watch-scope').textContent = connected ? [name || '当前来宾',savedConfig().guestIp, '仅显示经过网关的连接'].filter(Boolean).join('  ·  ') : '正在确认当前来宾。';
    const chooser = $('watch-process');
    const names = [...new Set(all.map(row => row.app).filter(Boolean))].sort();
    if (all.some(row => !row.app)) names.push(null);
    const key = JSON.stringify(names);
    if (processKey !== key) {
      processKey = key;
      const previous = chooser.value;
      chooser.replaceChildren(new Option('全部应用',''),...names.map(name => new Option(name || '未识别',name || '?')));
      if ([...chooser.options].some(option => option.value === previous)) chooser.value = previous;
    }
    chooser.disabled = !names.length;
    const q = $('watch-query').value.trim().toLowerCase();
    const rows = all.filter(row => (scope === 'all' || (scope === 'live' ? live(row) : scope === row.state))
      && (!chooser.value || (row.app || '?') === chooser.value)
      && (!q || [row.app,row.pid,row.host,row.ip,row.sourcePort,row.reason].join(' ').toLowerCase().includes(q)));
    summary(all);
    const pause = $('pause-watch');
    pause.disabled = !data;
    if (pause.getAttribute('aria-pressed') !== String(paused)) {
      pause.setAttribute('aria-pressed',String(paused));
      pause.replaceChildren(glyph(paused ? 'play' : 'pause'),document.createTextNode(paused ? '继续刷新' : '暂停刷新'));
      decorate(pause);
    }
    for (const btn of $('watch-filter').children) btn.setAttribute('aria-pressed',String(btn.dataset.scope === scope));
    for (const [id,key] of [['sort-ms','connectMs'],['sort-start','startedAt']]) {
      $(id).parentElement.setAttribute('aria-sort',sortBy !== key ? 'none' : direction > 0 ? 'ascending':'descending');
      $(id).lastElementChild.textContent = sortBy !== key ? '↕' : direction > 0 ? '↑' : '↓';
    }
    if (sortBy) rows.sort((a,b) => {
      const x = a[sortBy], y = b[sortBy];
      return !Number.isFinite(x) ? Number.isFinite(y) ? 1 : 0 : !Number.isFinite(y) ? -1 : direction * (x-y);
    });
    const status = $('watch-status');
    status.className = paused ? 'paused' : data ? 'running' : '';
    const message = !connected ? '控制服务未连接' : !isOnline() ? '网关已锁定' : failure ? '实时数据暂不可用'
      : paused ? '已暂停 · ' + received + ' 的快照' : data ? '实时更新 · 每秒' : '正在读取会话';
    if (status.textContent !== message) status.textContent = message;
    $('watch-total').textContent = data ? rows.length + ' / ' + all.length + ' 条' : '';
    $('watch-table').hidden = !rows.length;
    $('watch-empty').hidden = Boolean(rows.length);
    if (!rows.length) {
      const [title, body] = !connected ? ['等待控制台重新连接','上一次的连接信息已清空。']
        : !isOnline() ? ['网关已锁定','完成部署检查并启用网关后，这里会显示来宾连接。']
        : failure ? ['连接数据暂时无法读取','正在重新获取本机数据。']
        : !data ? ['正在读取会话','等待本机网关返回数据。']
        : all.length ? ['没有匹配的连接','试试其他关键词或选择“全部”。']
        : ['等待来宾发起请求','在来宾中打开网页，即可看到经过网关的请求。'];
      $('empty-title').textContent = title;
      $('empty-body').textContent = body;
      $('empty-deploy').hidden = !connected || isOnline();
    }
    display(rows);
  }
  function bind() {
    $('watch-query').addEventListener('input',draw);
    $('watch-process').addEventListener('change',draw);
    $('watch-filter').addEventListener('click',e => {
      const btn = e.target.closest('button');
      if (btn) { scope = btn.dataset.scope; draw(); }
    });
    $('pause-watch').addEventListener('click',() => {
      paused = !paused;
      generation++;
      draw();
      if (!paused) poll();
    });
    for (const [id,key] of [['sort-ms','connectMs'],['sort-start','startedAt']]) {
      $(id).addEventListener('click',() => {
        direction = sortBy === key ? -direction : -1; sortBy = key; draw();
      });
    }
    $('watch-lock').addEventListener('click',() => action('stop'));
    $('get-observer').addEventListener('click',() => {
      const revision = state.revision;
      const get = () => action('observer-kit',{revision},'已生成识别包，请在当前 Windows 来宾中解压并双击 Start-Observer.cmd。');
      if (!state.observerIssued) return get();
      confirmAction('重新生成应用识别包？','旧包会立即失效。请从来宾托盘退出旧组件，再运行新包。',[],'重新生成',get);
    });
    $('revoke-observer').addEventListener('click',() => {
      const revision = state.revision;
      confirmAction('撤销应用识别包？','当前组件会断开。已记录的进程名会保留至本次会话结束或记录过期。代理连接不受影响。',[],'撤销识别',() => action('revoke-observer',{revision}));
    });
    document.addEventListener('visibilitychange', sync);
    setInterval(poll,1000);
  }
  return {bind, sync, controls};
})();
