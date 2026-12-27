'use strict';

// Probe measurements describe a fixed HTTPS test. Never attribute its timings
// or outcome to a guest request. Selections live only in the active view.
const diagnosticsPanel = (() => {
  const labels = {request:'来宾请求', connect:'目标建连', policy:'访问策略', ech:'加密主机名', transfer:'数据传输'};
  const hints = {
    request:'核对来宾的 HTTP 代理地址和端口。仅支持通过网关建立的代理连接。',
    policy:'核对地区和目标地址。域名白名单仍会执行地区封锁，无法为受限地区放行。',
    ech:'检查客户端是否启用了 ECH。仅在确认目标可信时核对完整域名，地区检查仍会执行。',
    firstHop:'检查宿主机上的第一跳服务、代理协议和端口，再复测已保存链路。',
    secondHop:'核对第二跳地址、认证和可用性，确认第一跳可访问该代理。',
    exit:'核对出口服务和出口地区。验证未通过时让网关保持锁定。',
    dns:'检查代理链到加密 DNS 服务的可用性，并核对目标域名。解析失败时不会改用来宾直连。',
    targetTls:'检查目标站点可用性、宿主机时间和证书。请保留证书验证。',
    connect:'核对目标可达性和代理状态。当前证据不足以定位到某一跳。',
    transfer:'连接建立后传输中断。先检查链路稳定性，再核对目标服务状态。'
  };
  let context, selected, listKey, detailKey, traceKey;
  const title = stage => Object.hasOwn(labels,stage) ? labels[stage] :
    Object.hasOwn(stageNames,stage) ? stageNames[stage] : '未定位阶段';
  const hint = stage => Object.hasOwn(hints,stage) ? hints[stage] : '结合运行记录和部署检查核对原因。';
  const duration = n => !Number.isFinite(n) ? '—' : n >= 1000 ? seconds(n) : (n < 1 ? '<1' : Math.round(n)) + ' ms';
  const identify = entry => JSON.stringify([entry.time,entry.action,entry.message,entry.stage,entry.failedStage]);

  function reset() {
    selected = listKey = detailKey = traceKey = null;
    for (const id of ['fault-selection','fault-list','fault-probe','fault-probe-note','fault-test-help','fault-scope']) {
      $(id).replaceChildren();
    }
  }
  function probe() {
    const cfg = savedConfig(), value = statusOf('upstream');
    const issue = failed(value), ok = valid(value);
    const ms = value?.timingsMs || value?.result?.timingsMs || {};
    const stage = issue ? value.failedStage : null;
    const stamp = state?.health?.upstream?.lastSuccessAt;
    const waiting = pending === 'probe';
    $('fault-retry').lastElementChild.textContent = waiting ? '正在复测…' : '复测已保存链路';
    $('fault-test-help').textContent = !connected ? '服务连接恢复后可以复测。'
      : missingKernel() ? '此链路缺少独立内核。请改用完整包，或在出网链路中选择外部代理。'
      : dirty ? '请先保存或撤销草稿，再复测已保存的配置。'
      : 'HTTPS 测试目标为 example.com，沿用已保存的代理链。各阶段耗时可能重叠。' +
        (isOnline() ? '复测失败将锁定网关。' : '复测不会开启网关。');
    const key = JSON.stringify([value,stamp,waiting,connected,cfg.blockRegions,Boolean(cfg.secondHop)]);
    if (key === traceKey) return;
    traceKey = key;
    const target = $('fault-probe');
    const summary = !connected ? '状态未知' : waiting ? '复测中，以下为上次结果' :
      issue ? (stage ? title(stage) + '失败' : '检查未通过') : ok ? '上次检查通过' : '尚无有效结果';
    $('fault-probe-note').textContent = [summary, Number.isFinite(ms.total) && '总耗时 ' + duration(ms.total),
      ok && stamp && eventTime(stamp)].filter(Boolean).join(' · ');
    target.replaceChildren();
    if (!connected) return;
    const steps = ['firstHop',...(cfg.secondHop ? ['secondHop'] : []),'dns',...(cfg.blockRegions ? ['exit'] : []),'targetTls'];
    const list = elem('ol','fault-stages');
    for (const id of steps) {
      const step = elem('li');
      const timed = Number.isFinite(ms[id]);
      const result = stage === id ? 'failed' : !timed ? 'unknown' : ok ? 'passed' : 'measured';
      step.dataset.phase = id;
      step.dataset.result = result;
      const caption = {failed:'失败',unknown:'无数据',passed:'通过',measured:'有计时'}[result];
      step.append(elem('span','',title(id)),elem('strong','',duration(ms[id])),elem('small','',caption));
      list.append(step);
    }
    target.append(list);
    if (issue || ok) {
      const note = elem('div','fault-result' + (issue ? ' failed' : ''));
      note.append(elem('b','',value.message || summary));
      if (issue) note.append(elem('span','',hint(stage)), setupPanel.link(setupPanel.forCheck('upstream')));
      target.append(note);
    }
  }

  function describe(entry) {
    const node = $('fault-selection');
    const key = JSON.stringify([entry,connected]);
    if (key === detailKey) return;
    detailKey = key;
    if (!entry) {
      node.replaceChildren(elem('h2','','连接详情'),elem('p','fault-muted',connected
        ? '从实时通信展开异常或阻断的请求，选择“查看诊断”。' : '等待连接到本地服务。'));
      return;
    }
    const stage = entry.stage || entry.failedStage;
    const tag = elem('div','fault-bar');
    tag.append(elem('b','fault-tag ' + entry.action,actionNames[entry.action]),elem('time','',eventTime(entry.time)));
    const body = elem('div','fault-reason');
    if (entry.host) body.append(elem('strong','',entry.host));
    body.append(elem('p','',entry.message));
    if (entry.app) body.append(elem('p','fault-muted',entry.app));
    const help = elem('div','fault-next');
    help.append(elem('h3','',entry.action === 'deny' ? '核对策略' : '下一步'),elem('p','',hint(stage)));
    const target = setupPanel.logTarget(entry);
    if (target !== 'events') help.append(setupPanel.link(target));
    node.replaceChildren(tag,elem('h2','',title(stage)),body,help);
  }
  function recent() {
    const log = connected && Array.isArray(state?.events) ? state.events : [];
    // Manual stop is a normal operation, not evidence that the network failed.
    const events = log.filter(e => e.action === 'error' || e.action === 'deny' ||
      (e.action === 'lock' && (e.failedStage || e.level === 'error'))).slice(0,12);
    if (selected && !selected.fromTraffic && !events.some(e => identify(e) === identify(selected))) selected = null;
    const current = selected || events[0];
    describe(current);
    const key = JSON.stringify([events,Boolean(selected?.fromTraffic),current && identify(current),connected]);
    if (listKey === key) return;
    listKey = key;
    const list = $('fault-list');
    const focus = list.contains(document.activeElement) ? document.activeElement.dataset.key : null;
    const seen = new Set();
    const buttons = [];
    for (const entry of events) {
      const id = identify(entry);
      if (seen.has(id)) continue;
      seen.add(id);
      const button = elem('button');
      button.type = 'button';
      button.dataset.key = id;
      button.setAttribute('aria-pressed',String(!selected?.fromTraffic && id === identify(current)));
      const row = elem('span','fault-bar');
      row.append(elem('b','fault-tag ' + entry.action,actionNames[entry.action]),
        elem('strong','',title(entry.stage || entry.failedStage)),elem('time','',eventTime(entry.time)));
      button.append(row,elem('span','fault-summary',entry.message));
      button.addEventListener('click',() => { selected = entry; recent(); });
      buttons.push(button);
    }
    list.replaceChildren(...buttons);
    if (!buttons.length) list.append(elem('p','fault-muted',connected ? '当前记录中没有异常或阻断。' : '等待本地服务重新连接。'));
    if (focus) (buttons.find(el => el.dataset.key === focus) || buttons[0])?.focus({preventScroll:true});
  }
  function sync(writable,busy) {
    const key = JSON.stringify([connected,state?.profiles?.current,state?.revision,state?.status?.connectionSession,isOnline()]);
    const visible = location.hash === '#diagnose';
    if (key !== context || !visible) {
      if (context !== undefined || selected) reset();
      context = visible ? key : undefined;
    }
    if (!visible) return;
    $('fault-lock').disabled = !connected || !canStop() || !token || ['quit','stop'].includes(pending);
    $('fault-retry').disabled = !writable || busy || dirty || !token || missingKernel();
    $('fault-scope').textContent = !connected ? '本地服务失联，当前状态待确认。' :
      (gatewayPending() ? '入口状态待确认' : isOnline() ? '网关在线' : '网关已锁定') + ' · 来宾请求和宿主机复测分别显示。';
    probe();
    recent();
  }
  function inspect(row) {
    if (!isOnline() || !['blocked','error'].includes(row.state)) return;
    location.hash = 'diagnose';
    sync(hasRevision(),Boolean(pending) || serverBusy());
    selected = {fromTraffic:true,action:row.state === 'blocked' ? 'deny' : 'error',time:row.startedAt,
      stage:row.stage,host:row.host,message:row.reason || '无更多详情',app:row.app};
    recent();
  }
  function bind() {
    $('fault-retry').addEventListener('click',() => {
      if (!$('fault-retry').disabled) action('probe',{revision:state.revision},'上游验证已完成。');
    });
    $('fault-lock').addEventListener('click',() => action('stop',{},'网关已锁定。'));
  }
  return {bind,sync,inspect};
})();
