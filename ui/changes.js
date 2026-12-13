'use strict';

// Read-only views. Only the existing save actions can commit a configuration.
const changePanel = (() => {
  let historyKey = '', historyRequest = 0, versions = [], selected = 0;
  let reviewing = false, modal = null, loading = false;
  const versionKey = () => JSON.stringify([state?.profiles?.current, state?.revision]);
  const titles = {network:'网络',proxy:'代理',auth:'凭据',region:'地区',builtin:'内置',custom:'自定义'};

  function diffTable(rows, label) {
    const table = elem('table','change-diff');
    table.setAttribute('aria-label',label);
    const head = table.createTHead().insertRow();
    for (const text of ['变更项','当前值',label]) {
      const th = elem('th','',text);
      th.scope = 'col';
      head.append(th);
    }
    const body = table.createTBody();
    for (const row of rows) {
      const line = body.insertRow(), title = elem('th');
      title.scope = 'row';
      const rule = ['custom','builtin'].includes(row.kind);
      if (rule) title.append(elem('small','',titles[row.kind]));
      title.append(elem(rule ? 'code' : 'span','',row.label));
      const from = elem('td','change-before',row.before);
      from.dataset.label = '当前值';
      const to = elem('td','change-after',row.after);
      to.dataset.label = label;
      line.append(title,from,to);
    }
    return table;
  }
  function matches(snapshot) {
    return connected && !pending && !hasConflict() && versionKey() === snapshot.key &&
      location.hash === snapshot.page && epoch === snapshot.epoch && !checkingDomain &&
      !$('custom-domain').value.trim() && editableFingerprint(readForm()) === snapshot.form;
  }
  function showReview(plan, snapshot, body, routeFields) {
    const only = plan.target === 'save-rules';
    const saved = only ? '白名单' : '出网链路';
    const warning = plan.rebind ? '需要重新部署。原来宾回执、身份绑定、应用识别包和历史版本将失效。'
      : '保留来宾回执、身份绑定和应用识别配对。';
    const title = only && routeFields ? '仅保存白名单？' : '核对' + saved + '改动';
    const prompt = only && routeFields ? '仅保存白名单' : '保存并锁定';
    const onSave = () => {
      if (!matches(snapshot)) {
        notice('草稿或档案已有变化，请重新核对。','warning',true);
        return;
      }
      action(plan.target,body,'配置已保存，网关已锁定。',plan.proof);
    };
    const dialog = $('confirm-dialog');
    dialog.classList.add('change-review');
    confirmAction(title,warning,[],prompt,onSave);
    modal = snapshot;
    const content = $('dialog-body');
    content.firstChild.className = plan.rebind ? 'impact rebind' : 'impact';
    if (only && routeFields) {
      content.append(elem('p','kept-draft','出网链路草稿保留不提交。未保存的改动包括' + routeFields + '。'));
    }
    if (plan.adjustedPrefix != null) {
      content.append(elem('p','kept-draft','已按宿主机网卡信息采用 /' + plan.adjustedPrefix + ' 子网前缀。'));
    }
    if (plan.temporaryRules) {
      content.append(elem('p','kept-draft','其中 ' + plan.temporaryRules + ' 条为临时规则。计时已开始，保存不会延长时限。过期将关闭相关 ECH 连接，退出程序或切换档案后不保留。'));
    }
    if (plan.rebind && readCustom().some(item => item.expiresAt)) {
      content.append(elem('p','kept-draft','改绑会取消临时规则。请在新来宾上重新核对后添加。'));
    }
    if (!only && plan.rows.some(row=>['builtin','custom'].includes(row.kind))) {
      content.append(elem('p','kept-draft','本次一并保存白名单。若只需修改规则，请取消后转到“域名白名单”。'));
    }
    if (plan.rows.length) content.append(diffTable(plan.rows,'保存后'));
    else content.append(elem('p','','规范化后与当前配置相同，无需保存。'));
    const footer = elem('div','review-effect');
    footer.append(elem('strong','',plan.blockRegions ? '地区封锁已开启' : '地区封锁已关闭'),
      elem('span','','启用 ' + plan.activeRules + ' 条握手例外'));
    footer.classList.toggle('unprotected',!plan.blockRegions);
    content.append(footer,elem('p','review-lock','确认保存会关闭现有连接并锁定网关。重新检查后才能开启。'));
    if (!plan.rows.length) $('dialog-confirm').disabled = true;
    dialog.scrollTop = 0;
  }

  async function preview(target, draft, routeFields = '') {
    if (reviewing || pending || !connected || !token || hasConflict() || serverBusy() || dialogHandler) return;
    const snapshot = {key:versionKey(),page:location.hash,epoch,form:editableFingerprint(readForm())};
    const revision = formBase.revision;
    reviewing = true;
    controls();
    try {
      const response = await request('preview',postOptions({target,draft,revision}),12000);
      const plan = await response.json();
      if (!matches(snapshot) || dialogHandler) return;
      if (plan.revision !== revision || plan.target !== target || !Array.isArray(plan.rows) ||
          typeof plan.rebind !== 'boolean' || typeof plan.blockRegions !== 'boolean' ||
          !Number.isInteger(plan.activeRules) || !/^[a-f0-9]{88}$/.test(plan.proof || '')) {
        throw new Error('无法确认本次改动，请重新打开控制台。');
      }
      showReview(plan,snapshot,{...draft,revision},routeFields);
    } catch (error) {
      if (matches(snapshot)) await failedRead(error,'无法核对草稿，尚未提交。');
    } finally {
      reviewing = false;
      controls();
    }
  }

  async function failedRead(error, fallback) {
    if (error instanceof RevisionConflict) {
      if (dirty) draftRejected = true;
      notice('其他页面已更新此档案，请核对最新版本。','warning',true);
      await refresh();
    } else if (error instanceof SessionExpired || error instanceof TypeError || error.name === 'AbortError') {
      disconnected(fallback,error instanceof SessionExpired);
    } else notice(error.message || fallback,'failure',true,location.hash === '#domain-rules' ? 'save-rules' : 'save');
  }

  function forgetRecords() {
    historyRequest++;
    versions = [];
    loading = false;
    selected = 0;
    $('history-select').replaceChildren();
    $('history-diff').replaceChildren();
    $('history-message').textContent = '';
    $('history-actions').hidden = true;
    $('history-select-label').hidden = true;
  }
  function historyControls() {
    const record = versions[selected];
    const blocked = !connected || !hasRevision() || Boolean(pending) || serverBusy() || hasConflict() ||
      !ruleDataReady() || checkingDomain || reviewing || loading;
    const edited = Boolean(dirty && compareDraft().rules || $('custom-domain').value.trim());
    $('history-select').disabled = blocked || !record;
    $('history-load').disabled = blocked || !record?.rows.length || edited;
    $('history-clear').disabled = blocked || dirty || edited || canStop();
    $('history-hint').textContent = edited ? '请先保存或撤销白名单编辑，并处理输入框中的域名。'
      : dirty ? '载入白名单会保留未提交的链路草稿。' : canStop() ? '清空历史前请先锁定网关。'
      : '载入后仍需核对并保存，当前连接不会受影响。';
  }

  function paintRecord() {
    const record = versions[selected];
    $('history-select-label').hidden = !record;
    $('history-actions').hidden = !record && !state?.ruleHistory?.invalid;
    $('history-load').hidden = !record;
    $('history-diff').replaceChildren();
    if (record) {
      $('history-message').textContent = record.rows.length
        ? '与当前白名单相比，共有 ' + record.rows.length + ' 处不同。' : '该版本与当前白名单一致。';
      if (record.rows.length) $('history-diff').append(diffTable(record.rows,'历史值'));
    }
    historyControls();
  }
  async function fetchRecords() {
    forgetRecords();
    if (!connected || !hasRevision() || !token || !$('rule-history').open) return;
    const version = versionKey(), issued = historyRequest;
    const revision = state.revision;
    if (!state.ruleHistory?.count) {
      $('history-message').textContent = state.ruleHistory?.invalid
        ? '本地历史格式不完整，已忽略。当前白名单仍可使用。' : '还没有旧版本。下次保存不同的规则时会在这里保留当前名单。';
      paintRecord();
      return;
    }
    loading = true;
    $('history-message').textContent = '正在读取当前档案的白名单历史…';
    try {
      const response = await request('rule-history',postOptions({revision}),12000);
      const data = await response.json();
      if (issued !== historyRequest || !connected || version !== versionKey()) return;
      if (data.revision !== revision || !Array.isArray(data.items) || data.items.length !== state.ruleHistory.count ||
          !data.items.every(item => Array.isArray(item.rows) && Array.isArray(item.customRules) &&
            Array.isArray(item.allowedRuleIds) && Number.isFinite(Date.parse(item.replacedAt)))) {
        throw new Error('无法核对白名单历史。请收起后重新打开。');
      }
      versions = data.items;
      const fmt = new Intl.DateTimeFormat('zh-CN',{dateStyle:'short',timeStyle:'medium',hour12:false});
      versions.forEach((item,index)=>{
        const n = item.allowedRuleIds.length + item.customRules.filter(row=>row.enabled).length;
        $('history-select').add(new Option((index === 0 ? '上次' : '前 ' + (index+1) + ' 次') +
          '修改前 · ' + fmt.format(new Date(item.replacedAt)) + ' · 启用 ' + n + ' 条',String(index)));
      });
      paintRecord();
    } catch (error) {
      if (issued === historyRequest && version === versionKey()) {
        $('history-message').textContent = '未读到记录，请收起后重试。';
        await failedRead(error,'读取历史失败。');
      }
    } finally {
      if (issued === historyRequest) {
        loading = false;
        historyControls();
      }
    }
  }

  function sync() {
    if (reviewing) {
      $('save').disabled = $('save-bottom').disabled = true;
      $('form-message').textContent = '正在核对实际保存值，没有发起出网请求。';
    }
    if (modal && !matches(modal)) $('confirm-dialog').close('cancel');
    const key = connected && location.hash === '#domain-rules' ? versionKey() : '';
    if (historyKey !== key) {
      historyKey = key;
      $('rule-history').open = false;
      forgetRecords();
    }
    const info = state?.ruleHistory;
    $('history-count').textContent = !connected ? '待连接' : info?.invalid ? '需核对' : (info?.count || 0) + ' 个版本';
    if ($('rule-history').open) historyControls();
  }

  function bind() {
    $('rule-history').addEventListener('toggle',()=>{
      if ($('rule-history').open) fetchRecords(); else forgetRecords();
    });
    $('history-select').addEventListener('change',()=>{
      selected = Number($('history-select').value);
      paintRecord();
    });
    $('custom-domain').addEventListener('input',historyControls);
    $('history-load').addEventListener('click',()=>{
      historyControls();
      if ($('history-load').disabled || historyKey !== versionKey()) return;
      const record = versions[selected];
      drawCustom(record.customRules);
      for (const field of $('rule-rows').querySelectorAll('input')) field.checked = record.allowedRuleIds.includes(field.value);
      resetRuleFilter();
      $('rule-history').open = false;
      markDirty();
      ruleHint('已载入历史白名单草稿。核对后再保存，也可以撤销编辑。');
      $('save').focus();
    });
    $('history-clear').addEventListener('click',()=>{
      historyControls();
      if ($('history-clear').disabled || historyKey !== versionKey()) return;
      const revision = state.revision;
      confirmAction('清空本档案的白名单历史？','已保存的规则继续生效。清空后无法从这里找回旧名单。',[],
        '清空历史',()=>action('clear-rule-history',{revision}));
    });
  }
  function onClose() {
    if (modal) {
      modal = null;
      $('confirm-dialog').classList.remove('change-review');
      $('dialog-body').replaceChildren();
    }
    $('dialog-confirm').disabled = false;
  }
  return {bind,sync,preview,onClose};
})();
