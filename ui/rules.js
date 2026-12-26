'use strict';

// Draft editing is local. This module only reads the current control snapshot.
// It never commits a change, opens a listener or queries a destination.
const rulePanel = (() => {
  let sourceKey = '', pendingSync = false, sessionKey = '', nextExpiry = Infinity;
  const text = (node, value) => { if (node.textContent !== value) node.textContent = value; };
  const validDeadline = value => Number.isSafeInteger(value) && value > 0 && value < 1e11;
  const expired = row => Boolean(row.expiresAt) && (row.expiresAt * 1000 <= Date.now() ||
    (state?.expiredRules?.includes(row.domain) &&
      savedConfig().customRules?.some(r => r.domain === row.domain && r.expiresAt === row.expiresAt)));

  function paintRows(canEdit, activity) {
    for (const input of $('rules-table').querySelectorAll('tbody input')) {
      const tr = input.closest('tr');
      const until = Number(input.dataset.until);
      const elapsed = until && expired({domain: input.value, expiresAt:until});
      input.disabled = !canEdit || Boolean(elapsed);
      if (until) {
        const label = tr.querySelector('.rule-life');
        if (elapsed && !input.dataset.expiredChoice) {
          input.dataset.expiredChoice = String(input.checked);
          input.checked = false;
        }
        text(label, (elapsed ? '已到期 · ' : '临时至 ') + eventTime(until));
        tr.classList.toggle('expired-rule', Boolean(elapsed));
      }
      const cell = tr.querySelector('.rule-hits');
      const hit = activity?.hits?.[input.value];
      const count = hit && Number.isSafeInteger(hit.count) ? hit.count : 0;
      const stamp = count && Number.isFinite(hit.lastAt) ? eventTime(hit.lastAt) : '';
      const badge = !activity ? '—' : count + ' 次';
      if (cell.dataset.last === badge + stamp) continue;
      cell.dataset.last = badge + stamp;
      cell.replaceChildren(elem('span', count ? 'has-hit' : '', badge));
      if (stamp) cell.append(elem('small','',stamp));
    }
  }

  function paintDenied(items, canEdit) {
    const area = $('recent-ech'), list = $('denied-list');
    const hosts = (Array.isArray(items) ? items : []).slice(0,12).filter(item =>
      typeof item?.domain === 'string' && item.domain.length <= 253 &&
      Number.isSafeInteger(item.count) && item.count > 0 && Number.isFinite(item.lastAt));
    area.hidden = !hosts.length;
    text($('denied-count'), hosts.length ? hosts.length + ' 个域名' : '');
    if (!hosts.length) {
      if (list.childElementCount) list.replaceChildren();
      area.open = false;
      return;
    }
    // Key by host so polling does not steal focus while a domain is under review.
    const previous = new Map([...list.children].map(el => [el.dataset.host, el]));
    let index = 0;
    for (const {domain,count,lastAt} of hosts) {
      let row = previous.get(domain);
      if (!row) {
        row = elem('div','denied-rule');
        row.dataset.host = domain;
        const button = elem('button','inline-button','带入核对');
        button.type = 'button';
        button.setAttribute('aria-label','带入核对 ' + domain);
        button.addEventListener('click', () => take(domain));
        row.append(elem('code','',domain),elem('small'),button);
      }
      previous.delete(domain);
      text(row.querySelector('small'), count + ' 次 · ' + eventTime(lastAt));
      row.querySelector('button').disabled = !canEdit || checkingDomain;
      if (list.children[index] !== row) list.insertBefore(row, list.children[index] || null);
      index++;
    }
    for (const row of previous.values()) row.remove();
  }

  function paintSources() {
    const info = connected && state?.ruleSources;
    const region = connected && state?.country;
    const key = JSON.stringify([info,region,state?.ruleCatalog?.length]);
    if (sourceKey === key) return;
    sourceKey = key;
    const list = $('source-list');
    list.replaceChildren();
    const names = info?.domains;
    const ready = names?.ready && region?.ready;
    text($('sources-brief'), !info ? '待同步' : ready ? '校验通过' : '请检查资料');
    $('sources-brief').classList.toggle('invalid', Boolean(info && !ready));
    if (!info) {
      list.append(elem('dt','','资料状态'),elem('dd','','连接新版控制台后可查看。'));
      return;
    }
    const count = n => Number.isSafeInteger(n) ? n.toLocaleString('zh-CN') : '—';
    const add = (title, value, sha) => {
      const dd = elem('dd','',value);
      if (/^[0-9a-f]{64}$/.test(sha || '')) dd.append(elem('code','','SHA-256 · ' + sha));
      list.append(elem('dt','',title),dd);
    };
    add('地区域名', names?.ready ? names.version + ' · ' + count(names.ruleCount) + ' 条' : '校验未通过', info.domainSha256);
    add('IP 地区库', region?.ready ? 'DB-IP · ' + region.version + ' · ' + count(region.records) + ' 个区间（原始表）' : '校验未通过', info.countryCsvSha256);
    add('内置握手规则', count(state.ruleCatalog?.length) + ' 条 · Anthropic 入站网段 ' + count(info.ingressCount) + ' 段');
    add('地区封锁范围','中国大陆、香港、澳门和归属未知的 IP。共享 CDN 的内层域名无法识别。');
  }

  function feedback(canEdit, diffs) {
    const banner = $('rule-feedback'), sync = $('rule-refresh'), back = $('rule-return');
    const locked = connected && !isOnline() && !state?.status?.running;
    const message = closed ? '控制台已退出。请重新打开 VMGate。'
      : sessionExpired ? '会话已过期。请从启动器重新打开控制台。'
      : !connected ? '等待连接宿主机。已有草稿留在本页。'
      : pending ? '操作完成后即可继续编辑。'
      : hasConflict() ? '配置已变化。请先核对页面上方的冲突提示。'
      : !canEdit ? '请同步状态，核对当前页面与宿主程序是否为同一版本。'
      : serverBusy() ? (state.status.reviewingLink ? '正在自动复核链路。' : '后台正在检查。') +
          '可以编辑草稿，检查结束后再核对保存。'
      : diffs.rules ? '白名单有未保存的改动。核对并确认后才会生效。'
      : !savedConfig().blockRegions && usingKernel() ? '当前链路未开启地区封锁。保存独立内核链路后将强制开启。'
      : !savedConfig().blockRegions ? '地区封锁已关闭，当前不会使用 ECH 例外。'
      : locked ? '网关已锁定。可继续编辑，出网前请回到总览复核。' : '';
    banner.hidden = !message;
    banner.classList.toggle('waiting', Boolean(serverBusy() || hasConflict() || !connected));
    text($('rule-feedback-text'),message);
    back.hidden = !locked || Boolean(pending || serverBusy() || dirty || !canEdit);
    sync.hidden = closed || sessionExpired || Boolean(pending) || !back.hidden;
    sync.disabled = pendingSync;
    text(sync, pendingSync ? '同步中…' : '同步状态');
    sync.title = lastSync ? '上次同步 ' + lastSync + '。保留当前草稿。' : '重新读取本地状态';
  }

  function sync(canEdit, custom, diffs) {
    const timed = custom.filter(r => r.expiresAt);
    const ended = timed.filter(expired);
    nextExpiry = Math.min(Infinity, ...timed.filter(r => !expired(r)).map(r => r.expiresAt * 1000));
    const cleanup = $('clear-expired');
    cleanup.hidden = !ended.length;
    cleanup.disabled = !canEdit || checkingDomain;
    text(cleanup,'移除到期项 (' + ended.length + ')');
    const select = $('rule-duration');
    for (const option of select.options) {
      option.disabled = option.value !== '0' && !state?.temporaryMinutes?.includes(Number(option.value));
    }
    select.disabled = !canEdit || checkingDomain;
    $('rule-timing').hidden = select.value === '0';
    text($('rule-capacity'), state?.customLimit ? '自定义 ' + custom.length + ' / ' + state.customLimit : '');
    feedback(canEdit,diffs);
    const obsolete = ended.some(item => !formConfig().customRules?.some(saved =>
      saved.domain === item.domain && saved.expiresAt === item.expiresAt && saved.enabled === item.enabled));
    if (canEdit && obsolete) {
      $('save').disabled = $('save-bottom').disabled = true;
      if ($('confirm-dialog').classList.contains('change-review')) $('confirm-dialog').close('cancel');
      $('rule-feedback').hidden = false;
      text($('rule-feedback-text'),'草稿中有临时规则已到期。请移除到期项，或撤销本次编辑。');
      text($('form-message'),'请先处理白名单中已到期的草稿。');
    }
    const activity = isOnline() && state?.ruleActivity;
    const current = activity ? state.status.connectionSession || state.revision : '';
    if (current !== sessionKey) {
      sessionKey = current;
      $('recent-ech').open = false;
      $('denied-list').replaceChildren();
    }
    paintRows(canEdit,activity);
    paintDenied(activity?.denied,canEdit);
    paintSources();
    text($('rule-stats-hint'), activity
      ? '本次联网仅统计通过检查并转发的 ECH 握手。数字下方为最近命中时间，锁网后清空。'
      : '网关在线时显示本次 ECH 命中次数和最近时间。锁网后清空统计。');
  }

  function take(domain, search = false) {
    if ($('add-domain').disabled || !domain) return;
    const input = $('custom-domain');
    if (input.value.trim() && input.value.trim().toLowerCase() !== domain.toLowerCase()) {
      ruleHint('添加框内还有未处理的域名，请先加入草稿或清空。',true);
      input.focus();
      return;
    }
    reviewHost(domain);
    if (search && input.value) ruleHint('已带入搜索内容，请确认域名和有效期，再加入草稿。');
  }

  function bind() {
    $('clear-expired').addEventListener('click', () => {
      if ($('clear-expired').disabled || !connected || pending || checkingDomain || hasConflict()) return;
      drawCustom(readCustom().filter(item => !expired(item)));
      resetRuleFilter();
      ruleHint('已从草稿移除到期项。保存前可以撤销。');
      markDirty();
      $('custom-domain').focus();
    });
    $('rule-from-search').addEventListener('click', () => take($('rule-query').value.trim(),true));
    $('rule-duration').addEventListener('change', () => {
      $('rule-timing').hidden = $('rule-duration').value === '0';
    });
    $('rule-refresh').addEventListener('click', async () => {
      if (pendingSync || pending || closed || sessionExpired) return;
      pendingSync = true;
      controls();
      try {
        if (fetching) refreshQueued = true;
        else await refresh();
      } finally {
        pendingSync = false;
        controls();
      }
    });
  }
  function tick() {
    // Repaint only at the next deadline, including unsaved drafts. No polling request.
    if (Date.now() >= nextExpiry) controls();
  }
  return {bind, sync, tick, validDeadline, expired};
})();
