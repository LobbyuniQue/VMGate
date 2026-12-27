'use strict';

// Only fixed, local destinations may be focused. A diagnostic never invokes a
// network operation, writes a setting, or imports a receipt when it is clicked.
const setupPanel = (() => {
  const locations = {
    interface:['route','interface','选择隔离网卡'],
    listen:['route','listen-ip','核对网关地址'],
    port:['route','listen-port','核对监听端口'],
    guestIp:['route','guest-ip','核对虚拟机地址'],
    prefix:['route','prefix','核对子网'],
    host:['deploy','audit','检查宿主机'],
    harden:['deploy','harden','配置宿主隔离'],
    guest:['deploy','attest','导入来宾回执'],
    guide:['deploy','guest-platform','查看安装步骤'],
    kit:['deploy','kit','下载部署包'],
    removal:['deploy','guest-platform','查看卸载步骤'],
    identify:['profiles','identify','识别虚拟机'],
    bind:['profiles','bind','确认绑定'],
    profile:['profiles','profile-select','核对档案'],
    addProfile:['profiles','profile-label','检查新档案'],
    upstream:['deploy','probe','测试出网链路'],
    source:['route','up-source','选择外部代理'],
    firstHop:['route','up-host','检查上游代理'],
    node:['route','node-input','检查内核节点'],
    upPort:['route','up-port','检查上游端口'],
    upLogin:['route','up-user','核对代理凭据'],
    secondHop:['route','hop-host','核对第二跳'],
    secondPort:['route','hop-port','核对第二跳端口'],
    secondLogin:['route','hop-user','核对第二跳凭据'],
    hop:['route','hop-toggle','设置第二跳'],
    rules:['domain-rules','custom-domain','检查白名单'],
    region:['overview','relay-detail','查看地区策略'],
    policy:['overview','region-toggle','查看地区封锁'],
    test:['health','run-checkup','重新体检'],
    report:['health','load-guest-test','导入检查结果'],
    observer:['monitor','get-observer','检查应用识别'],
    confirm:['route','config-conflict','核对草稿冲突'],
    save:['route','save-bottom','处理未保存的配置'],
    probe:['diagnose','fault-retry','查看链路诊断'],
    events:['diagnose','fault-selection','查看诊断'],
    retry:['overview','control-state','重新连接'],
    restart:['overview','notice','查看重启说明'],
    lock:['overview','power','核对锁定状态']
  };
  const checkMap = {adapter:'interface', address:'listen', firewall:'harden', forwarding:'harden',
    bridge:'interface', ics:'interface', nat:'interface', hns:'interface', ready:'harden',
    link:'interface', filter:'harden', boot:'harden', staticLease:'guestIp', listener:'port',
    ruleTCP:'harden',ruleUDP:'harden',ruleGateway:'harden'};
  const byAction = {audit:'host', harden:'host', 'undo-host':'harden', kit:'kit',
    guest:'guest', 'removal-kit':'removal', 'guest-test':'report',
    'save-rules':'rules','check-rule':'rules','select-profile':'profile','create-profile':'addProfile',
    'observer-kit':'observer','revoke-observer':'observer',checkup:'test','check-kit':'test',
    identify:'identify',bind:'identify',probe:'firstHop',save:'save',stop:'lock',region:'region'};
  const quick = ['audit','harden','kit','attest','probe'];
  const pick = (map, key) => Object.hasOwn(map, key) ? map[key] : '';
  let pendingFocus, ring, ringTimer;
  function locate(key) {
    if (!connected) return sessionExpired || closed ? 'restart' : 'retry';
    if (['firstHop','upPort','upLogin','node'].includes(key) && usingKernel()) return missingKernel() ? 'source' : 'node';
    if (['secondHop','secondPort','secondLogin'].includes(key) && $('hop-fields').hidden) return 'hop';
    if (key === 'bind' && $('bind').hidden) return 'identify';
    if (key === 'confirm' && $('config-conflict').hidden) return 'save';
    return Object.hasOwn(locations,key) ? key : 'events';
  }
  function openParents(node) {
    for (let parent = node; parent; parent = parent.parentElement) {
      if (parent.tagName === 'DETAILS') parent.open = true;
    }
  }
  function afterNavigation() {
    if (!pendingFocus) return;
    const [page,id] = pendingFocus;
    pendingFocus = null;
    requestAnimationFrame(() => {
      if (location.hash !== '#' + page) return;
      let node = $(id);
      openParents(node);
      if (node.tagName === 'DETAILS') node = node.querySelector('summary');
      if (!node.getClientRects().length) node = $(page === 'domain-rules' ? 'route' : page);
      if (node.disabled) node = node.closest('label,.step-actions,.card,.step-body,.page') || node.parentElement;
      if (node.tabIndex < 0 && !node.hasAttribute('tabindex')) node.tabIndex = -1;
      node.focus({preventScroll:true});
      node.scrollIntoView({block:'center',behavior:'instant'});
      clearTimeout(ringTimer);
      ring?.classList.remove('repair-focus');
      ring = node;
      ring.classList.add('repair-focus');
      ringTimer = setTimeout(() => ring.classList.remove('repair-focus'), 2600);
    });
  }
  function go(key) {
    const dest = locate(key);
    if (dest === 'retry') { refresh(); return; }
    if (['guest','kit','guide','removal'].includes(dest)) {
      guestMode = dest === 'removal' ? 'remove' : valid(statusOf('guest')) ? 'update' : 'first';
      guestGuide();
    }
    pendingFocus = locations[dest];
    const hash = '#' + pendingFocus[0];
    if (location.hash === hash) afterNavigation();
    else location.hash = hash;
  }
  function stageTarget(stage) {
    switch (stage) {
      case 'firstHop': case 'secondHop': return stage;
      case 'exit': return state?.config?.secondHop ? 'secondHop' : 'firstHop';
      case 'policy': return 'region';
      case 'ech': return 'rules';
      case 'request': return 'guide';
      case 'connect': case 'transfer': case 'dns': case 'targetTls': return 'upstream';
      default: return '';
    }
  }
  function faultTarget(stage, message, heartbeatFailure) {
    if (heartbeatFailure === 'auth') {
      if (stage === 'secondHop') return 'secondLogin';
      if (stage === 'firstHop') return 'upLogin';
    }
    if (heartbeatFailure === 'timeout' && stage === 'exit') return 'upstream';
    // Local checks report through the upstream gate. A specific address or
    // port problem is more actionable than the generic first-hop stage.
    const detail = fromMessage(message);
    if (['listen','interface','port','prefix','upLogin','upPort','secondLogin','secondPort'].includes(detail))
      return detail;
    return stageTarget(stage) || detail;
  }
  function forCheck(key, entry) {
    const v = statusOf(key);
    if (key === 'host') {
      const issue = entry || v?.checks?.find?.(x => x?.ok === false);
      return pick(checkMap,issue?.id) || fromMessage(v?.message) || 'host';
    }
    if (key === 'guest') {
      if (state?.diagnosticHold) return 'test';
      if (state?.receiptReview) return 'guest';
      if (state?.identity?.required && !state.identity.name) return state.identity.preview ? 'bind' : 'identify';
      return valid(v) ? 'guide' : 'guest';
    }
    if (missingKernel()) return 'source';
    if (!state?.config?.upstream?.port) return 'upPort';
    return faultTarget(v?.failedStage, v?.message, v?.failureCode ?? v?.heartbeatFailure) || (failed(v) ? 'firstHop' : 'upstream');
  }
  function fromMessage(message = '') {
    if (/地区库|地区数据库|地区域名库/.test(message)) return 'region';
    if (/绑定|虚拟机身份/.test(message)) return 'identify';
    if (/锁网体检|来宾保护异常/.test(message)) return 'test';
    if (/回执/.test(message)) return 'guest';
    if (/第二跳/.test(message)) return /密码|认证|凭据/.test(message) ? 'secondLogin' : /端口/.test(message) ? 'secondPort' : 'secondHop';
    if (/上游|第一跳|代理认证/.test(message)) return /密码|认证|凭据/.test(message) ? 'upLogin' : /端口/.test(message) ? 'upPort' : 'firstHop';
    if (/DHCP|固定 IP/.test(message)) return 'guestIp';
    if (/前缀|子网/.test(message)) return 'prefix';
    if (/监听端口|网关端口/.test(message)) return 'port';
    if (/来宾地址|来宾 IP/.test(message)) return 'guestIp';
    if (/网关地址|监听地址/.test(message)) return 'listen';
    if (/网卡|接口/.test(message)) return 'interface';
    if (/宿主隔离|防火墙/.test(message)) return 'host';
    if (/白名单|自定义域名/.test(message)) return 'rules';
    return '';
  }
  function forAction(action, message) {
    if (hasConflict() && !['guest','stop'].includes(action)) return 'confirm';
    if (action === 'guest') return state?.diagnosticHold ? 'test' : 'guest';
    if (action === 'start' || action === 'checkup' || action === 'probe' || action === 'audit' || action === 'kit') {
      if (action !== 'probe' && failed(statusOf('host'))) return forCheck('host');
      if (action === 'start' && !valid(statusOf('guest'))) return forCheck('guest');
      if (!['audit','kit'].includes(action) && failed(statusOf('upstream'))) return forCheck('upstream');
    }
    return fromMessage(message) || pick(byAction, action) || 'events';
  }
  function link(key, caption, action) {
    const button = elem('button','repair-link');
    button.type = 'button';
    const target = () => locate(action ? forAction(action,caption) : key);
    button.textContent = locations[target()][2] + ' →';
    button.addEventListener('click', () => go(target()));
    return button;
  }
  function logTarget(entry) {
    return faultTarget(entry.stage || entry.failedStage, entry.message, entry.failureCode ?? entry.heartbeatFailure) || 'events';
  }
  function forExam(label, root) {
    if (label === '运行身份' || label === '运行身份复核') return 'identify';
    if (label.includes('宿主')) return forCheck('host');
    if (label.includes('回执')) return forCheck('guest');
    if (label === '地区封锁') return 'policy';
    if (label === '断线保护') return 'test';
    if (label.includes('链路') || label.includes('出口')) return forCheck('upstream');
    return root.id === 'guest-exam' ? 'guide' : 'test';
  }
  const lockButtons = ['power','deploy-power','profile-lock','exam-stop','watch-lock','fault-lock'];
  function showGlobalLock() {
    const top=document.querySelector('.topbar').offsetHeight;
    const visible = lockButtons.some(id=>{
      const rect=$(id).getBoundingClientRect();
      return rect.height && rect.top>=top && rect.bottom<=innerHeight;
    });
    $('global-lock').hidden = !connected || !canStop() || visible;
    $('global-lock').disabled = $('power').disabled;
  }
  function sync() {
    const data = connected ? state : null, cfg = data?.config, vm = data?.identity;
    for (const id of quick) {
      const source = $(id), shown = $('quick-' + id);
      shown.disabled = source.disabled;
      shown.title = source.title;
    }
    showGlobalLock();
    $('quick-route').disabled = !data || Boolean(data.profileError);
    const host = statusOf('host'), guest = statusOf('guest'), up = statusOf('upstream');
    const locked = data && !isOnline() && !gatewayPending();
    const confirmed = data && !data.profileError;
    const blocked = missingKernel();
    const active = isOnline() && !gatewayPending();
    const watched = data?.health?.linkActive && data.health.heartbeatActive;
    $('overview-address').textContent = confirmed ? cfg.guestIp || '未指定' : '待确认';
    $('overview-upstream').textContent = !confirmed ? '待确认' : blocked ? '缺少独立内核' :
      !cfg.upstream?.port ? '待设置' : cfg.upstream.scheme === 'mihomo' ? 'Mihomo 双跳' : cfg.secondHop ? '外部代理 · 双跳' : '外部代理 · 单跳';
    $('overview-policy').textContent = !confirmed ? '待确认' : regionProblem() ? '数据未就绪' :
      cfg.blockRegions ? '已开启' : '已关闭';
    $('overview-protection').textContent = active ? watched ? '实时监测' : '复核中' :
      locked ? '入口已关闭' : '待确认';
    $('overview-policy').classList.toggle('caution',Boolean(confirmed && (!cfg.blockRegions || regionProblem())));
    $('overview-upstream').classList.toggle('caution',blocked);
    const needsVm = vm?.required && !vm.name;
    const older = guest?.ok && data.guestBuild && guest.guestBuild < data.guestBuild;
    const issue = $('setup-issue');
    const issueTarget = data && !protectionIssue() && (
      hasConflict() ? ['confirm','草稿和当前配置有冲突'] :
      dirty ? ['save','有未保存的修改，搭建操作已暂停'] :
      data.profiles?.error ? ['profile','当前档案需要检查'] :
      data.diagnosticHold ? ['test','上次来宾保护检查异常，请保持锁网并重新体检'] :
      data.receiptReview ? ['guest','体检已通过，请重新导入来宾回执'] :
      blocked ? ['source','这条链路需要独立 Mihomo。请换用 Windows x64 完整包，或手动选择外部代理。原配置已保留'] :
      vm?.error ? ['identify','虚拟机身份未通过复核'] :
      needsVm && valid(host) ? [vm.preview ? 'bind' : 'identify','请确认要接入的虚拟机'] :
      locked && data.lastLock?.level === 'error' && ![host,guest,up].some(failed)
        ? [logTarget(data.lastLock),'上次自动锁定，' + data.lastLock.message] : null);
    issue.hidden = !issueTarget;
    if (issueTarget) {
      const [key, message] = issueTarget;
      issue.dataset.where = key;
      issue.textContent = message + ' · ' + locations[locate(key)][2] + ' →';
    }
    let next = true;
    for (const [index, item] of checks.entries()) {
      const key = item.key, result = statusOf(key);
      const pass = valid(result), bad = failed(result);
      const row = document.querySelector('[data-step="' + key + '"]');
      const button = row.querySelector('[data-help]');
      const text = !data ? '待确认' : bad ? '未通过 · 去处理' : pass ? item.done : item.waiting;
      const focus = next && !pass && data;
      row.dataset.phase = !data ? 'unknown' : bad ? 'failed' : pass ? 'done' : focus ? 'current' : 'waiting';
      if (focus) { row.setAttribute('aria-current','step'); next = false; }
      else row.removeAttribute('aria-current');
      button.textContent = text;
      button.disabled = !data;
      button.title = locations[locate(forCheck(key))][2];
      button.setAttribute('aria-label', item.name + '，' + text + '，' + button.title);
      document.querySelectorAll('.step-meter i')[index].className = row.dataset.phase;
    }
    const hostIssue = host?.checks?.find?.(item => item?.ok === false);
    const hostReason = hostIssue?.id;
    const hostHelp = {
      ruleGateway:hostIssue?.reason==='programMismatch'
        ? '当前安装位置与防火墙规则不符。请断开虚拟网线，退出旧版后重新配置隔离。'
        : '网关程序、地址或端口与放行规则不匹配。确认后重新配置隔离。',
      ruleTCP:'其他 TCP 入口未完成阻断，请重新配置隔离。',
      ruleUDP:'UDP 入口未完成阻断，请重新配置隔离。',
      listener:'此端口已被占用。请先退出旧网关，或更换监听端口。',
      staticLease:'请为虚拟机选择 DHCP 动态池外的空闲地址。',
      adapter:'当前网卡或地址未通过检查，请选择已连接的隔离网卡。',
      ics:'检测到网络共享异常。请核对隔离网卡与 Windows 网络共享。',
      ready:'维护期间的保护仍在生效。请核对并重新配置隔离。'
    };
    const simple = v => String(v?.message || v?.error || '请检查此步骤的设置。').slice(0,115);
    $('quick-host-hint').textContent = !data ? '等待本地服务连接。' : failed(host) ? pick(hostHelp,hostReason) || simple(host) :
      valid(host) ? (cfg.interfaceAlias || '隔离网卡') + ' · 隔离检查已通过。'
        : '确认使用仅主机网络，先检查 ' + (cfg.interfaceAlias || '隔离网卡') + '。';
    $('quick-guest-hint').textContent = !data ? '等待核对回执。' : failed(guest) ? simple(guest)
      : valid(guest) ? older ? '回执 G' + guest.guestBuild + '，可升级至 G' + data.guestBuild + '。'
        : '已导入' + (guest.guestBuild ? ' G' + guest.guestBuild : '') + ' 部署回执。'
      : '断开虚拟网线，在虚拟机内安装，再导入回执。';
    const time = guest?.checkedAt ? ' · 自检 ' + eventTime(guest.checkedAt) : '';
    $('quick-guest-time').textContent = !data ? '' : guest?.clockSkew ? '来宾时钟可能偏快，请校时后重新自检'
      : valid(guest) ? '仅反映部署时的状态' + time : '';
    $('quick-upstream-hint').textContent = !data ? '等待核对出口。'
      : blocked ? '独立内核不可用。请换用完整包，或选择外部代理。'
      : !cfg.upstream?.port ? '请点「设置上游」，填写并保存代理端口。' : failed(up) ? simple(up)
      : valid(up) ? (up.result?.exitCountry ? '出口地区 ' + up.result.exitCountry + ' · ' : '') + '已通过代理完成 HTTPS 验证。'
      : cfg.blockRegions && !cfg.secondHop && cfg.upstream?.scheme === 'http'
        ? '已开启地区封锁，本地代理还需要固定境外第二跳。' : '核对上游代理，测试通过后再启用网关。';
    const ready = data && readiness() && !dirty;
    $('quick-harden').classList.toggle('suggested',failed(host) && forCheck('host') === 'harden');
    $('quick-route').classList.toggle('suggested',Boolean(data) && (blocked || !cfg.upstream?.port || failed(up)));
    $('quick-attest').classList.toggle('suggested',!valid(guest) && !!data?.receiptReview);
    $('setup-title').textContent = isOnline() ? '网关检查' : '搭建网关';
    if (locked && !pending && !serverBusy() && !protectionIssue()) {
      $('route-summary').textContent = issueTarget ? '请先处理下方提示，再重新核验。' :
        ready ? '三项检查已完成。开启前会再次核对网络和出口。' :
        !valid(host) ? '第 1 步，确认仅主机网络后检查宿主隔离。' :
        !valid(guest) ? '第 2 步，部署来宾保护并导入回执。' :
        '第 3 步，核对上游代理并测试链路。';
    }
    $('region-note').textContent = !data ? '等待核对地区策略。' : data.profileError ? '原档案尚未加载，无法确认地区策略。'
      : regionProblem() ? '数据未就绪，请检查上方提示。' : cfg.blockRegions
      ? '已开启，地区未知的目标也会阻断。' : '已关闭，目标地区不受限制。';
    $('link-note').textContent = !data ? '状态暂时无法确认。' : active
      ? watched ? '正在监测本机链路和出口，异常时断开所有连接。' : '网关已开启，正在复核。'
      : locked ? '入口已关闭，恢复后需手动开启。' : '正在确认入口状态。';
    $('identity-link').href = data?.diagnosticHold ? '#health' : data?.receiptReview ? '#deploy' : '#profiles';
    if (!data) for (const el of document.querySelectorAll('[data-health], [data-quick-health]')) el.textContent = '';
  }
  function bind() {
    // Keep the emergency stop reachable on long, scrolled pages. Avoid
    // scroll-event rendering and observe only the inline lock controls.
    if (window.IntersectionObserver) {
      const observer = new IntersectionObserver(showGlobalLock, {rootMargin:'-54px 0px 0px',threshold:[0,1]});
      for(const id of lockButtons)observer.observe($(id));
    }
    document.addEventListener('click', event => {
      if (event.target.closest('button,a,input,select,summary,label') || String(getSelection())) return;
      const item = event.target.closest('.log-text, #last-lock, .exam-line, #notice, .fault-result, .result li, .result p.failed, [data-step] .step-info');
      if (!item) return;
      const help = item.closest('[data-step]')?.querySelector('[data-help]') ||
        item.querySelector('.repair-link') || (item.matches('.result p.failed') && item.parentElement.querySelector('.repair-link'));
      if (help) help.click();
    });
    for (const id of quick) $('quick-' + id).addEventListener('click', () => {
      if (!$(id).disabled) $(id).click();
    });
    $('global-lock').addEventListener('click', () => { if (canStop()) action('stop'); });
    $('quick-route').addEventListener('click', () => go(missingKernel() ? 'source' : state?.config?.upstream?.port ? 'firstHop' : 'upPort'));
    $('guest-how').addEventListener('click', () => go('guide'));
    $('setup-issue').addEventListener('click', event => go(event.currentTarget.dataset.where));
    for (const btn of document.querySelectorAll('[data-help]')) {
      btn.addEventListener('click', () => go(forCheck(btn.dataset.help)));
    }
    $('config-form').addEventListener('invalid', e => openParents(e.target), true);
  }
  return {bind, sync, go, link, logTarget, forCheck, forAction, forExam, afterNavigation, openParents};
})();
