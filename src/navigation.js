// Navigation for native samples. The string index contains at most four example sites.
const nav = { request: 0, xrefRequest: 0, extra: null, query: '', caller: '', group: 'all', marks: [], kind: 'all' };
const markLabels = { all: '全部', call: '调用', compare: '比较', branch: '条件跳转', string: '字符串' };
function resetNavigation() {
  resetFunctionTabs();
  nav.request++;
  nav.xrefRequest++;
  Object.assign(nav, { extra: null, query: '', caller: '', group: 'all', marks: [], kind: 'all' });
  Object.assign(S.func, { history: [], fwd: [], syncVa: '', filter: '' });
  Object.assign(S.drawer, { title: '', xrefItems: [], tab: 'xrefs' });
  closeDrawer();
  closeCtxMenu();
  $('mainView').scrollTop = 0;
}
function clueCategory(value) {
  if (/^(?:runtime error|unknown error|_matherr|mingw|assertion failed)/i.test(value)) return '其他';
  if (/\b(?:wrong|incorrect|fail(?:ed|ure)?|invalid|denied|nonono|bad|nope|sorry|try again|can't|error)\b|错误|失败|不正确/i.test(value)) return '失败';
  if (/\b(?:correct|success(?:ful(?:ly)?)?|congrat\w*|yeah|good|right|well done|accepted|you win|you got)\b|成功|正确|恭喜/i.test(value)) return '成功';
  if (/\b(?:input|enter|please type|password|give me)\b|输入|请输入|^%(?:\d+)?[sduc]/i.test(value)) return '输入';
  if (/flag|ctf\{|答案/i.test(value)) return 'Flag 候选';
  return '其他';
}
function parseSite(label) {
  const m = /^(?:(.+)@)?(0x[\da-f]+)$/i.exec(label);
  return m ? { fromFunc: m[1] || '', fromVa: m[2] } : null;
}
function clueRows(items) {
  return items.map(st => {
    const val = typeof st === 'string' ? st : (st.val || st.value || st.text || '');
    const sites = (st.xrefs || []).map(parseSite).filter(Boolean);
    const category = clueCategory(val);
    const score = (sites.length ? 3 : 0) + (/flag|ctf\{/i.test(val) ? 2 : 0) + ({'成功':6,'失败':5,'Flag 候选':4,'输入':3,'其他':0})[category];
    return { val, va: st.va || '', sites, category, score };
  }).sort((a,b) => b.score - a.score);
}
function cluePanel() {
  const t = S.triage.target || {}, main = t.mainCandidate;
  const conf = { high:'高', medium:'中', low:'低' }[main?.confidence] || '未知';
  const reason = { symtab:'符号表', crt_pattern:'启动代码', entry_point:'入口回退' }[main?.reason] || main?.reason || '';
  const entry = (label,va) => /^0x[\da-f]+$/i.test(va) ? `<button class="btn sm" onclick="openFunc('va:${va}',true)">${esc(label)} <span class="mono">${va}</span></button>` : '';
  return `<section class="section" id="cluePanel">
    <div class="nav-tools"><h2 class="section-title">解题线索</h2>
      ${entry("入口",t.entry)} ${entry(main?.symbol || "主函数候选",main?.va)}
      ${main ? `<span class="muted">${esc(reason)} · 置信度${conf}</span>` : ""}
      ${S.func.fwd.length ? '<button class="btn sm" onclick="funcFwd()">前进 →</button>' : ''}
      <button class="btn sm" id="expandClues" onclick="expandClues()" ${nav.extra ? "hidden" : ""}>扩展检索</button>
      <button class="btn sm" onclick="setTab('strings')">全部字符串</button>
    </div>
    <div class="nav-tools"><div class="seg" id="clueGroups"></div>
      <select class="input" id="clueCaller" aria-label="按引用函数筛选" onchange="nav.caller=this.value;drawClues()"></select>
      <input class="input" aria-label="筛选线索" placeholder="字符串、函数名或地址" value="${esc(nav.query)}" oninput="nav.query=this.value;drawClues()">
      <span id="clueCount" class="muted"></span>
    </div>
    <div id="clueRows"></div>
  </section>`;
}
async function expandClues() {
  const sample = S.triage, btn = $('expandClues');
  btn.disabled = true;
  btn.textContent = '检索中…';
  try {
    const r = await apiAction({ action:'query', kind:'strings', limit:1000 });
    if (sample !== S.triage || !r) return;
    nav.extra = r.items || [];
    if ($('expandClues')) $('expandClues').hidden = true;
    drawClues();
  } finally { btn.disabled = false; btn.textContent = '扩展检索'; }
}
function drawClues() {
  if (!$('clueRows')) return;
  const rows = clueRows(nav.extra || S.triage.highlights?.strings || []);
  const search = nav.query.trim().toLowerCase();
  const callers = new Map();
  for (const r of rows) {
    for (const name of new Set(r.sites.map(s=>s.fromFunc).filter(Boolean))) callers.set(name,(callers.get(name)||0)+1);
  }
  if (!callers.has(nav.caller)) nav.caller = '';
  $('clueCaller').innerHTML = '<option value="">全部引用函数</option>' + [...callers].sort((a,b)=>b[1]-a[1]).map(([name,n]) =>
    `<option value="${esc(name)}" ${name===nav.caller?'selected':''}>${esc(name)} · ${n}</option>`).join('');
  $('clueCaller').hidden = !callers.size;
  const matched = rows.filter(r => (!nav.caller || r.sites.some(s=>s.fromFunc===nav.caller)) && [r.val,r.va,...r.sites.flatMap(s => [s.fromFunc,s.fromVa])].some(x => x.toLowerCase().includes(search)));
  const visible = matched.filter(r => nav.group === 'all' || r.category === nav.group);
  $('clueGroups').innerHTML = ['all','成功','失败','输入','Flag 候选','其他'].map(k =>
    `<button class="btn ${nav.group===k?'active':''}" onclick="nav.group='${k}';drawClues()">${k==='all'?'全部':k} ${k==='all'?matched.length:matched.filter(r=>r.category===k).length}</button>`).join('');
  $('clueCount').textContent = (nav.extra ? '扩展结果' : '总览摘录') + ' · ' + rows.length + ' 条';
  $('clueRows').innerHTML = visible.map((r,i) => {
    const site = r.sites[0];
    const label = !site ? '查引用' : r.sites.length > 1 ? `选择引用 (${r.sites.length}${r.sites.length===4?'+':''})` : [site.fromFunc,site.fromVa].filter(Boolean).join('  ');
    const tone = {'成功':'emerald','失败':'rose','Flag 候选':'amber'}[r.category] || '';
    return `<div class="clue-row">
      <span class="badge ${tone}">${r.category}</span>
      <button class="clue-text mono" title="${esc(r.val)}" data-follow="${i}">${esc(r.val)}</button>
      <span class="mono muted">${esc(r.va)}</span>
      <button class="link-btn" data-follow="${i}">${esc(label)} →</button>
      <button class="btn sm" data-copy="${i}">复制</button>
    </div>`;
  }).join('') || '<div class="muted">没有匹配的线索。可扩展检索，或从入口查看调用和比较。</div>';
  $('clueRows').onclick = e => {
    const b = e.target.closest('button');
    if (!b) return;
    if (b.dataset.copy !== undefined) return copyText(visible[b.dataset.copy].val,'字符串');
    const r = visible[b.dataset.follow];
    followString(r.va, r.val, r.sites);
  };
}
function followString(va,val,sites) {
  if (sites.length === 1) return followSite(sites[0]);
  return openXrefs(va || val, true);
}
function followSite(site) {
  const va = site.fromVa || site.va, name = site.fromFunc || site.func;
  if (!/^0x[\da-f]+$/i.test(va)) return openFunc(name || va, true);
  const main = S.triage.target?.mainCandidate;
  // A stripped binary may only have a guessed main address. Verify the site after disassembly.
  let start = name;
  if (!start && main?.va && /^0x[\da-f]+$/i.test(main.va)) {
    const delta = BigInt(va) - BigInt(main.va);
    if (delta >= 0 && delta < 2048) start = 'va:' + main.va;
  }
  return openFunc(start || 'va:' + va, true, va);
}
function instructionMarks(lines) {
  const marks = [];
  for (const line of lines) {
    const m = /^(0x[\da-f]+):\s*([\w.]+)\s*(.*)$/i.exec(line);
    if (!m) continue;
    const [,va,op,args] = m;
    const text = line.slice(line.indexOf(':')+1).trim();
    const dest = /^(?:short\s+|near\s+)?(0x[0-9a-f]+)\b/i.exec(args)?.[1] || '';
    let kind = '';
    if (/^(callq?|bl|blr|jal|jalr)$/i.test(op)) {
      kind = /\b(?:_*(?:strn?cmp|wcscmp|memcmp|strcasecmp|stricmp|bcmp))\b/i.test(args) ? 'compare' : 'call';
    } else if (/^(?:cmp\w*|test|tst|cmn|ucomis[sd]|subs|ccmp)$/i.test(op)) kind = 'compare';
    else if (/^(?:j(?!mp)\w+|loop\w*|b\.\w+|[ct]bn?z)$/i.test(op)) kind = 'branch';
    if (kind) marks.push({va,kind,text,dest,call:/^(callq?|bl|blr|jal|jalr)$/i.test(op)});
    if (/;\s*.*"[^"]+"/.test(args)) marks.push({va,kind:'string',text});
  }
  return marks;
}
function matchesMark(m,k) {
  return k==='all' || m.kind===k || (k==='call' && m.call);
}
function markBar() {
  return `<div class="nav-tools mark-bar">
    <span class="muted">定位</span>
    ${Object.entries(markLabels).map(([k,label]) => {
      const count = nav.marks.filter(m=>matchesMark(m,k)).length;
      return `<button class="btn sm" ${count?'':'disabled'} onclick="showMarks('${k}')">${label} ${count}</button>`;
    }).join('')}
    <button class="btn sm" onclick="stepMark(-1)" title="上一个定位点">↑ 上一处</button>
    <button class="btn sm" onclick="stepMark(1)" title="下一个定位点">↓ 下一处</button>
    <span id="markStatus" class="mono muted"></span>
  </div>`;
}
function showMarks(kind) {
  nav.kind = kind;
  $('workspace').classList.add('drawer-open');
  setDrawerTab('marks');
  updateMarkStatus();
}
function drawMarks() {
  const marks = nav.marks.filter(m=>matchesMark(m,nav.kind));
  $('drawerSubTitle').textContent = `${S.func.data?.symbol || S.func.target} · ${markLabels[nav.kind]} (${marks.length})`;
  $('drawerBody').innerHTML = marks.map(m => {
    const idx = nav.marks.indexOf(m);
    return `<div class="mark-item" data-site="${m.va}">
      <button class="mark-site" onclick="goMark(${idx})"><span class="mono">${m.va}</span> · ${markLabels[m.kind]}
        <div class="mono">${esc(m.text)}</div></button>
      ${m.dest ? `<button class="btn sm" onclick="followAddress('${m.dest}')">${m.call?'进入':'目标'} → ${m.dest}</button>` : ''}
    </div>`;
  }).join('') || '<div class="muted">当前反汇编窗口内没有匹配项。</div>';
  updateMarkStatus();
}
function updateMarkStatus() {
  const va = normKey(S.func.syncVa);
  if ($('markStatus')) $('markStatus').textContent = markLabels[nav.kind] + (va ? ' · ' + va : '');
  document.querySelectorAll('#drawerBody [data-site]').forEach(el => {
    const hit = normKey(el.dataset.site)===va;
    el.classList.toggle('current',hit);
    if (hit) el.scrollIntoView({block:'nearest'});
  });
}
function stepMark(dir) {
  const marks = nav.marks.filter(m=>matchesMark(m,nav.kind));
  if (!marks.length) return toast('当前分类没有定位点');
  if (dir < 0) marks.reverse();
  const va = /^0x[\da-f]+$/i.test(S.func.syncVa) ? S.func.syncVa : '';
  const next = va && marks.find(m=>dir>0 ? BigInt(m.va)>BigInt(va) : BigInt(m.va)<BigInt(va));
  goMark(nav.marks.indexOf(next || marks[0]));
}
function goMark(i) {
  const mark = nav.marks[i];
  if (mark) followAddress(mark.va);
}
function containsAddress(data,va) {
  return data?.disasm?.lines?.some(line => normKey(line.split(':',1)[0]) === normKey(va));
}
function followAddress(va) {
  if (!/^0x[\da-f]+$/i.test(va)) return openFunc(va,true);
  if (S.tab!=='func' || !containsAddress(S.func.data,va)) return openFunc('va:'+va,true);
  if (normKey(va)!==normKey(S.func.syncVa)) rememberLocation();
  S.func.syncVa = va;
  S.func.filter = '';
  if (S.func.mode==='cfg' || (S.func.mode==='pseudo' && !hasPseudo(va))) S.func.mode = 'split';
  renderFunc();
}
function hasPseudo(va) {
  return S.func.data?.pseudocode?.some(p => normKey(p.va)===normKey(va));
}
function focusLocation() {
  if (!S.func.syncVa) return;
  const rows = document.querySelectorAll('#tabBody .va-sync');
  const panes = new Set();
  for (const row of rows) {
    const box = row.closest('.disasm-box');
    if (!box || panes.has(box)) continue;
    panes.add(box);
    box.scrollTop += row.getBoundingClientRect().top - box.getBoundingClientRect().top - box.clientHeight * .42;
  }
  if (rows.length) rows[0].scrollIntoView({block:'nearest'});
}
function locationSnapshot() {
  const {target,syncVa,filter,mode,maxInsns} = S.func;
  const tab = ['overview','strings','functions','crypto'].includes(S.tab) ? S.tab : 'func';
  return { tab,target,syncVa,filter,mode,maxInsns,kind:nav.kind,scroll:$('mainView').scrollTop,clueScroll:$('clueRows')?.scrollTop };
}
function rememberLocation(loc=locationSnapshot()) {
  S.func.history.push(loc);
  if (S.func.history.length>100) S.func.history.shift();
  S.func.fwd = [];
}
async function travel(from,to) {
  if (!from.length) return;
  const prev = locationSnapshot(), dest = from.pop();
  to.push(prev);
  closeDrawer();
  if (dest.tab !== 'func') {
    setTab(dest.tab);
    $('mainView').scrollTop = dest.scroll;
    if ($('clueRows')) $('clueRows').scrollTop = dest.clueScroll || 0;
    return;
  }
  if (prev.tab==='func' && dest.target===prev.target && prev.maxInsns===dest.maxInsns && S.func.data) {
    Object.assign(S.func,{syncVa:dest.syncVa,mode:dest.mode,filter:dest.filter});
    nav.kind=dest.kind;
    renderFunc();
    if (!dest.syncVa) $('mainView').scrollTop=dest.scroll;
    return;
  }
  const ok = await navigateFunction(dest.target,false,dest.syncVa,dest);
  if (!ok && to.at(-1)===prev) { to.pop(); from.push(dest); if(S.tab==='func') renderFunc(); }
}
function funcBack() { return travel(S.func.history,S.func.fwd); }
function funcFwd() { return travel(S.func.fwd,S.func.history); }
function openFunc(target,pushHistory,va='') { return navigateFunction(target,pushHistory,va); }
function loadFunc(target,pushHistory) { return navigateFunction(target,pushHistory,''); }
async function navigateFunction(target,pushHistory,va,restore) {
  if (S.staticMode) return toast('离线报告不支持动态函数分析');
  saveFunctionTab();
  const prev = locationSnapshot(), id = ++nav.request;
  nav.xrefRequest++;
  const tgt = (target || 'main').trim(), same = S.func.target===tgt;
  let chosen = tgt, limit = restore?.maxInsns || S.func.maxInsns;
  const fetchFunc = async () => apiJson('/api/analyze-func', {
    method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({target:chosen, member:S.member || undefined, max_insns:limit})
  });
  const drawerOpen = $('workspace').classList.contains('drawer-open');
  const pending = setTimeout(()=>{if (id===nav.request) toast('正在分析 '+tgt+'…');},300);
  try {
    let data = restore?.cached || await fetchFunc();
    if (id!==nav.request) return;
    if (va && !containsAddress(data,va) && data?.disasm?.lines?.length >= limit && limit<300) {
      limit = 300;
      data = await fetchFunc();
      if (id!==nav.request) return;
    }
    if (va && !containsAddress(data,va) && chosen!=='va:'+va) {
      chosen = 'va:'+va;
      data = await fetchFunc();
      if (id!==nav.request) return;
    }
    if (!data) return;
    if (va && !containsAddress(data,va)) return toast('无法确认引用指令 '+va+'，保留原位置');
    if (pushHistory && (S.tab!=='func' || !same || va!==S.func.syncVa)) rememberLocation(prev);
    if (restore?.tabState) closeDrawer();
    if (drawerOpen && (S.drawer.tab==='xrefs' || S.drawer.tab==='callers')) closeDrawer();
    const refresh = same && !pushHistory && !restore && !va;
    Object.assign(S.func, {target:chosen,data,maxInsns:limit,mode:restore?.mode || S.func.mode,
      filter:restore?.filter ?? (refresh ? prev.filter : ''), syncVa:va || (refresh ? prev.syncVa : ''),
      selectedTok:'',selectedVar:'',cfg:{scale:1,tx:0,ty:0}});
    if (va && !restore && (S.func.mode==='cfg' || (S.func.mode==='pseudo' && !hasPseudo(va)))) S.func.mode='split';
    nav.marks = instructionMarks(data.disasm?.lines || []);
    nav.kind = restore?.kind || (refresh ? nav.kind : 'all');
    S.tab='func';
    trackFunctionTab(data);
    if (restore?.tabState) S.func.selectedVar = restore.tabState.selectedVar;
    renderSidebar();
    $('mainView').scrollTop=0;
    renderFunc();
    if ($('workspace').classList.contains('drawer-open')) renderDrawer();
    if (restore?.tabState) restoreTabScroll(restore.tabState);
    if (va && chosen!==tgt) toast('已按引用地址定位，原函数窗口未覆盖此处');
    return true;
  } catch (err) {
    if (id===nav.request) toast('函数分析失败：'+err.message);
  } finally { clearTimeout(pending); }
}
