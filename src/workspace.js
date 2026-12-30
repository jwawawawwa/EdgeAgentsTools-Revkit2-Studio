// Function snapshots are scoped to the active sample. Never reuse lifted code after a project edit.
const fnTabs = { items: [], active: '', graph: false };
function resetFunctionTabs() {
  fnTabs.items = [];
  fnTabs.active = '';
  fnTabs.graph = false;
}
function saveFunctionTab() {
  if (S.tab !== 'func' || !S.func.data) return;
  const tab = fnTabs.items.find(t => t.key===fnTabs.active);
  if (!tab) return;
  tab.state = {...locationSnapshot(), selectedVar:S.func.selectedVar,
    scrolls:[...document.querySelectorAll('#tabBody .disasm-box')].map(el=>[el.scrollLeft,el.scrollTop])};
}
function restoreTabScroll(state) {
  document.querySelectorAll('#tabBody .disasm-box').forEach((el,i)=>{
    const pos = state.scrolls?.[i];
    if (pos) el.scrollTo(...pos);
  });
  $('mainView').scrollTop = state.scroll;
}
function trackFunctionTab(data) {
  const key = normKey(data.va || S.func.target);
  let tab = fnTabs.items.find(t=>t.key===key);
  if (!tab) {
    tab = {key};
    fnTabs.items.push(tab);
  }
  fnTabs.active = key;
  Object.assign(tab,{data, project:S.project, state:locationSnapshot(), label:data.symbol || S.func.target});
  // Retain tab locations but bound the number of cached disassemblies.
  const others = fnTabs.items.filter(t=>t!==tab && t.data);
  while (others.length >= 10) others.shift().data = null;
}
function functionTabsHtml() {
  if (!fnTabs.items.length) return '';
  return `<div class="fn-tabs" role="tablist" aria-label="打开的函数">${fnTabs.items.map((t,i)=>{
    const active = t.key===fnTabs.active;
    const name = getRename(t.key) || getRename(t.label) || t.label;
    return `<div class="fn-tab ${active?'current':''}">
      <button class="mono" role="tab" aria-selected="${active}" title="${esc(name+' · '+t.key)}" onclick="activateFunctionTab(${i})">${esc(name)}</button>
      <button aria-label="关闭 ${esc(name)}" onclick="closeFunctionTab(${i})">×</button>
    </div>`;
  }).join('')}</div>`;
}
async function activateFunctionTab(i) {
  const tab = fnTabs.items[i];
  if (!tab || tab.key===fnTabs.active) return;
  const st = tab.state;
  const cached = tab.project===S.project ? tab.data : null;
  return navigateFunction(st.target,true,st.syncVa,{...st,tabState:st,cached});
}
async function closeFunctionTab(i) {
  const tab = fnTabs.items[i];
  if (!tab) return;
  if (fnTabs.items.length===1) {
    resetFunctionTabs();
    S.func.data=null;
    S.func.syncVa='';
    nav.marks=[];
    setTab('overview');
    return;
  }
  if (fnTabs.active===tab.key && !await activateFunctionTab(i ? i-1 : 1)) return;
  fnTabs.items=fnTabs.items.filter(t=>t!==tab);
  const bar=document.querySelector('.fn-tabs');
  if (bar) bar.outerHTML=functionTabsHtml();
}
function toggleCallGraph(force) {
  fnTabs.graph=force ?? !fnTabs.graph;
  drawCallGraph();
  if (fnTabs.graph) $('callGraph')?.scrollIntoView({block:'nearest'});
}
function drawCallGraph() {
  const root=$('callGraph'), d=S.func.data;
  if (!root) return;
  $('graphToggle').setAttribute('aria-expanded',String(fnTabs.graph));
  root.innerHTML='';
  if (!fnTabs.graph || !d) return;
  const calls=d.outgoingCalls || [];
  const refs=d.callers || [];
  const name=getRename(d.va) || getRename(d.symbol) || d.symbol || d.va;
  root.innerHTML=`<div class="nav-tools"><b>调用关系</b>
    <input class="input" id="graphQuery" placeholder="函数名或地址" aria-label="筛选调用关系">
    <span class="muted">点函数进入 · 点地址定位调用点</span>
    <button class="btn sm" style="margin-left:auto" onclick="toggleCallGraph(false)">收起</button></div>
    <div class="graph-flow">
      <div class="graph-col" id="graphIn"></div>
      <div class="graph-node graph-center"><strong class="mono">${esc(name)}</strong>
        <div class="mono">${esc(d.va)}</div><button class="btn sm" id="graphRefs">查引用</button></div>
      <div class="graph-col" id="graphOut"></div>
    </div>`;
  $('graphRefs').onclick=()=>openXrefs(d.va || d.symbol);
  const redraw=()=>{
    const q=$('graphQuery').value.trim().toLowerCase();
    const matches=parts=>parts.join(' ').toLowerCase().includes(q);
    const incoming=refs.map((r,i)=>{
      const from=getRename(r.fromFunc) || r.fromFunc || '未知函数';
      if (!matches([from,r.fromVa,r.kind])) return '';
      return `<div class="graph-node"><button class="link-btn" data-in="${i}">${esc(from)} · ${esc(r.fromVa)}</button>
        <div class="mono muted">${esc(r.insn || r.kind || '引用')}</div></div>`;
    }).filter(Boolean);
    const outgoing=calls.map((c,i)=>{
      if (!matches([c.label,c.target,...c.sites])) return '';
      const link=c.target ? `<button class="link-btn" title="${esc(c.target)}" data-out="${i}">${esc(c.label)} ↗</button>` :
        `<span class="mono">${esc(c.label)} · 间接调用</span>`;
      return `<div class="graph-node">${link}<div class="graph-sites">${c.sites.map((va,j)=>
        `<button class="link-btn" data-edge="${i}" data-index="${j}">${esc(va)}</button>`).join('')}</div></div>`;
    }).filter(Boolean);
    $('graphIn').innerHTML=`<h4>上游引用 · ${incoming.length}${refs.length===40?'（最多 40 条）':''}</h4>`+(incoming.join('') || '无匹配引用');
    $('graphOut').innerHTML=`<h4>当前窗口调用 · ${outgoing.length}</h4>`+(outgoing.join('') || '无匹配调用');
  };
  root.onclick=e=>{
    const ds=e.target.closest('button')?.dataset;
    if (!ds) return;
    if (ds.in!==undefined) followSite(refs[ds.in]);
    if (ds.out!==undefined) openFunc('va:'+calls[ds.out].target,true);
    if (ds.edge!==undefined) followAddress(calls[ds.edge].sites[ds.index]);
  };
  $('graphQuery').oninput=redraw;
  redraw();
}
function foldRegion(index,button) {
  const rows=[...$('pseudoBox').children], lines=S.func.data.pseudocode;
  const row=rows[index];
  row.classList.toggle('folded');
  button.textContent=row.classList.contains('folded')?'…':'−';
  let depth=Infinity;
  rows.forEach((el,i)=>{
    if (lines[i].indent<=depth) depth=Infinity;
    el.hidden=lines[i].indent>depth;
    if (!el.hidden && el.classList.contains('folded')) depth=lines[i].indent;
  });
}
function drawVariableTools() {
  const tools=$('varTools');
  if (!tools) return;
  const refs=new Map();
  for (const tok of $('pseudoBox').querySelectorAll('[data-var]')) {
    const key=tok.dataset.var;
    if (!refs.has(key)) refs.set(key,new Set());
    refs.get(key).add(tok.closest('.pseudo-line'));
  }
  if (!refs.size) return;
  const sel=S.func.selectedVar;
  tools.innerHTML=`<select id="varPick" class="input" aria-label="变量引用"><option value="">变量 · ${refs.size}</option>${[...refs].map(([key,rows])=>
    `<option value="${esc(key)}" ${sel===key?'selected':''}>${esc(key)} · ${rows.size} 行</option>`).join('')}</select>
    <button class="btn sm" id="varPrev" ${sel?'':'disabled'}>↑ 引用</button>
    <button class="btn sm" id="varNext" ${sel?'':'disabled'}>↓ 引用</button>
    <button class="btn sm" onclick="expandPseudo()">全部展开</button>`;
  $('varPick').onchange=e=>selectPseudoVar(e.target.value);
  const step=dir=>{
    const rows=[...(refs.get(sel) || [])];
    if (!rows.length) return;
    expandPseudo();
    const i=rows.findIndex(r=>r.classList.contains('va-sync'));
    const row=rows[i<0 ? (dir>0?0:rows.length-1) : (i+dir+rows.length)%rows.length];
    syncVa(row.dataset.va,'pseudo');
    row.scrollIntoView({block:'nearest'});
  };
  $('varNext').onclick=()=>step(1);
  $('varPrev').onclick=()=>step(-1);
}
function expandPseudo() {
  const box=$('pseudoBox');
  for (const row of box.querySelectorAll('.pseudo-line')) {
    row.hidden=false;
    row.classList.remove('folded');
  }
  for (const b of box.querySelectorAll('.fold-btn')) b.textContent='−';
}
