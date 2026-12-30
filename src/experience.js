// View preferences are the only persistent state here. Byte selections and debugger snapshots stay in memory.
function readPref(key, fallback) {
  try { return localStorage.getItem('rk.'+key) ?? fallback; } catch { return fallback; }
}
function writePref(key, value) {
  try { localStorage.setItem('rk.'+key,String(value)); } catch {}
}
const viewPrefs = { compact:readPref('compact','0')==='1', focus:false, split:Number(readPref('split','53')) || 53 };
function applyReadingLayout() {
  const ws=$('workspace');
  ws.classList.toggle('reading',viewPrefs.focus && S.tab==='func');
  ws.classList.toggle('compact-code',viewPrefs.compact);
  for (const name of ['focus','compact']) {
    const btn=$(name+'Toggle');
    if (btn) btn.setAttribute('aria-pressed',String(viewPrefs[name]));
  }
  if ($('focusToggle')) $('focusToggle').textContent=viewPrefs.focus?'退出专注':'专注';
}
function toggleReading(key) {
  viewPrefs[key]=!viewPrefs[key];
  if (key==='compact') writePref(key,viewPrefs.compact?1:0);
  applyReadingLayout();
}
function wireSplit() {
  applyReadingLayout();
  const handle=$('codeSplitter');
  if (!handle) return;
  const grid=handle.parentElement;
  function change(value) {
    viewPrefs.split=Math.round(Math.min(74,Math.max(26,value)));
    grid.style.setProperty('--left-share',viewPrefs.split+'%');
    handle.setAttribute('aria-valuenow',viewPrefs.split);
  }
  change(viewPrefs.split);
  handle.onpointerdown=e=>{ if (!e.button) handle.setPointerCapture(e.pointerId); };
  handle.onpointermove=e=>{
    if (!handle.hasPointerCapture(e.pointerId)) return;
    const box=grid.getBoundingClientRect();
    change((e.clientX-box.left)*100/box.width);
  };
  handle.onlostpointercapture=()=>writePref('split',viewPrefs.split);
  handle.ondblclick=()=>{change(53);writePref('split',53);};
  handle.onkeydown=e=>{
    if (!['ArrowLeft','ArrowRight'].includes(e.key)) return;
    e.preventDefault(); e.stopPropagation();
    change(viewPrefs.split+(e.key==='ArrowRight'?3:-3));
    writePref('split',viewPrefs.split);
  };
}

const inspectState={request:0, conversion:0, target:'', bytes:[], start:0, end:0, kind:'u8', order:'le', length:128};
function clearExperience() {
  ++inspectState.request;
  ++inspectState.conversion;
  clearTimeout(inspectState.timer);
  Object.assign(inspectState,{target:'',bytes:[],start:0,end:0});
  viewPrefs.focus=false;
  resetDiff();
  S.bytes.returnToCode=false;
  S.bytes.transform='raw';
  S.bytes.target='off:0x0';
  S.solver.result=null;
}
function addressPlus(addr,delta) {
  if (!/^0x[0-9a-f]+$/i.test(addr)) return '';
  return '0x'+(BigInt(addr)+BigInt(delta)).toString(16);
}
function inspectSelection() {
  const s=inspectState;
  const lo=Math.min(s.start,s.end), hi=Math.max(s.start,s.end);
  return {lo,hi,bytes:s.bytes.slice(lo,hi+1)};
}
function openInspector(target) {
  if (S.staticMode || !target) return;
  $('workspace').classList.add('drawer-open');
  setDrawerTab('inspect');
  fetchInspector(target);
}
async function fetchInspector(target) {
  const s=inspectState, id=++s.request;
  ++s.conversion;
  s.target=target.trim();
  clearTimeout(s.timer);
  s.bytes=[];
  drawInspector('读取中…');
  const result=await apiAction({action:'bytes',target:s.target,length:s.length,transform:'raw'}).catch(()=>null);
  if (id!==s.request) return;
  s.bytes=extractRawBytes(result?.lines);
  s.va=result?.va || '';
  s.off=result?.off || '';
  s.start=0;
  s.end=Math.max(0,Math.min(16,s.bytes.length)-1);
  drawInspector();
}
function hexOf(n) { return n.toString(16).padStart(2,'0'); }
function drawInspector(status) {
  if (S.drawer.tab!=='inspect') return;
  const s=inspectState;
  $('drawerSubTitle').textContent='数据预览 · 原始字节';
  $('drawerBody').innerHTML=`<div class="nav-tools">
    <input class="input mono" style="width:9rem;flex:1;min-width:6rem" id="peekAddr" aria-label="数据地址" placeholder="va:0x… / off:0x…" value="${esc(s.target)}">
    <select class="input" aria-label="预览长度" id="peekLength">${[64,128,256,512,1024,4096].map(n=>`<option value="${n}" ${s.length===n?'selected':''}>${n} B</option>`).join('')}</select>
    <button class="btn sm" id="peekRead">读取</button></div>
    ${!s.bytes.length ? `<div class="muted">${status || (s.target?'没有可读数据，请检查地址。':'输入地址，或点函数上方的数据地址。')}</div>` : `
    <div class="nav-tools"><button class="btn sm" id="peekAll">全选</button><button class="btn sm" id="peekZero" title="从选区起点到下一个零字节之前">到 00 前</button>
    <button class="btn sm" id="peekHex">打开 Hex ↗</button><span class="muted">拖选或 Shift＋点选</span></div>
    <div id="peekGrid" class="mono">${s.bytes.map((b,i)=>`${i%8===0?`<span class="muted">+${i.toString(16).padStart(3,'0')}</span>`:''}<button data-byte="${i}" title="${addressPlus(s.va,i)} · ${b}">${hexOf(b)}</button>`).join('')}</div>
    <div id="peekRange" class="mono"></div>
    <div class="nav-tools">
      <select id="peekType" class="input" aria-label="数组类型">${['u8','i8','u16','i16','u32','i32','u64','i64','f32','f64'].map(k=>`<option ${s.kind===k?'selected':''}>${k}</option>`).join('')}</select>
      <select id="peekOrder" class="input" aria-label="字节序"><option value="le">小端 LE</option><option value="be" ${s.order==='be'?'selected':''}>大端 BE</option></select>
    </div><div id="peekResult"></div>`}`;
  $('peekRead').onclick=()=>fetchInspector($('peekAddr').value);
  $('peekAddr').onkeydown=e=>{if(e.key==='Enter') $('peekRead').click();};
  $('peekLength').onchange=e=>{s.length=Number(e.target.value);$('peekRead').click();};
  if (!s.bytes.length) return;
  const grid=$('peekGrid');
  const select=i=>{s.end=i;paintSelection();};
  grid.onpointerdown=e=>{
    if (e.button || e.target.dataset.byte===undefined) return;
    e.preventDefault();
    grid.setPointerCapture(e.pointerId);
    const i=Number(e.target.dataset.byte);
    if (!e.shiftKey) s.start=i;
    select(i);
  };
  grid.onpointermove=e=>{
    if (!grid.hasPointerCapture(e.pointerId)) return;
    const el=document.elementFromPoint(e.clientX,e.clientY);
    if (el?.dataset.byte!==undefined && Number(el.dataset.byte)!==s.end) select(Number(el.dataset.byte));
  };
  grid.onclick=e=>{
    if (e.detail===0 && e.target.dataset.byte!==undefined) {
      if (!e.shiftKey) s.start=Number(e.target.dataset.byte);
      select(Number(e.target.dataset.byte));
    }
  };
  $('peekAll').onclick=()=>{s.start=0;select(s.bytes.length-1);};
  $('peekZero').onclick=()=>{
    const start=inspectSelection().lo, zero=s.bytes.indexOf(0,start);
    if (zero===start) return toast('起始字节就是 00');
    s.start=start;
    select(zero<0?s.bytes.length-1:zero-1);
  };
  $('peekHex').onclick=()=>{
    const {lo}=inspectSelection();
    const target=s.va?'va:'+addressPlus(s.va,lo):'off:'+addressPlus(s.off,lo);
    S.bytes.transform='raw';
    openBytes(target);
  };
  $('peekType').onchange=e=>{s.kind=e.target.value;paintSelection();};
  $('peekOrder').onchange=e=>{s.order=e.target.value;paintSelection();};
  paintSelection();
}
function paintSelection() {
  const {lo,hi,bytes}=inspectSelection(), s=inspectState;
  for (const el of $('peekGrid').querySelectorAll('button')) {
    const i=Number(el.dataset.byte);
    el.classList.toggle('chosen',i>=lo && i<=hi);
  }
  $('peekRange').textContent=[addressPlus(s.va,lo),s.off?'文件 '+addressPlus(s.off,lo):'',bytes.length+' B'].filter(Boolean).join(' · ');
  const id=++s.conversion;
  $('peekResult').textContent='…';
  clearTimeout(s.timer);
  s.timer=setTimeout(async()=>{
    const hex=bytes.map(hexOf).join(' ');
    const r=await apiJson('/api/inspect',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({kind:s.kind,order:s.order,hex})}).catch(()=>null);
    const root=$('peekResult');
    if (s.conversion!==id || !root) return;
    if (!r) {root.textContent='转换失败';return;}
    const forms=[['Hex',hex],['数组','['+r.values+']'],['UTF-8',r.utf8],['UTF-16',r.utf16]];
    const copies=[...forms,['Python',`bytes.fromhex('${hex}')`],['C 字节',`{ ${bytes.map(v=>'0x'+hexOf(v)).join(', ')} }`]];
    root.innerHTML=`<div class="nav-tools">复制 ${copies.map(([label],i)=>`<button class="btn sm" data-copy-value="${i}">${label}</button>`).join('')}</div>`+
      (Number(r.tail)?`<div class="muted">数组末尾不足一项，余 ${esc(r.tail)} 字节未转换。</div>`:'')+
      forms.slice(1).map(([name,val])=>`<div class="muted">${name}${name==='UTF-16' && bytes.length%2?'（余 1 字节）':''}</div><pre class="peek-text">${esc(val.replaceAll('\0','␀'))}</pre>`).join('');
    root.onclick=e=>{
      const item=copies[e.target.dataset.copyValue];
      if (item) copyText(item[1],item[0]);
    };
  },60);
}
function backToCode() {
  S.bytes.returnToCode=false;
  setTab('func');
  const state=fnTabs.items.find(t=>t.key===fnTabs.active)?.state;
  if (state) restoreTabScroll(state);
}

// A fixed baseline is explicit and session-local. Never mix two targets or different memory addresses.
const diff={session:'', registers:null, memory:null, only:false, read:0};
function resetDiff() {
  Object.assign(diff,{session:'',registers:null,memory:null,only:false,read:diff.read+1});
  S.dbg.memData=null;
}
function checkDiffSession(sn) {
  const session=sn.active ? [sn.backend,sn.pid,sn.imageBase].join(':') : '';
  if (session!==diff.session) {resetDiff();diff.session=session;}
}
function memoryMap(lines) {
  const entries=new Map();
  for (const row of lines || []) {
    extractRawBytes([row]).forEach((b,i)=>{
      const addr=addressPlus(row.addr,i);
      if (addr) entries.set(addr,b);
    });
  }
  return entries;
}
function diffControls(regs) {
  if (!regs.length) return '';
  const n=regs.filter(regChanged).length;
  return `<div class="nav-tools"><button class="btn sm" id="pinRegs" onclick="diff.registers=new Map(S.dbg.snap.registers.map(r=>[r.name,r.value]));renderDebugTab()">${diff.registers?'更新基准':'固定寄存器'}</button>
    <button class="btn sm" id="onlyChanged" aria-pressed="${diff.only}" onclick="diff.only=!diff.only;renderDebugTab()">${diff.only?'显示全部':'仅看变化'} · ${n}</button>
    ${diff.registers?'<button class="btn sm" onclick="diff.registers=null;diff.only=false;renderDebugTab()">取消基准</button>':'<span class="muted">与上一步比较</span>'}</div>`;
}
function regChanged(r) {
  return diff.registers ? diff.registers.has(r.name) && r.value!==diff.registers.get(r.name) : !!r.changed;
}
function memoryControls(lines) {
  const current=memoryMap(lines);
  let overlap=0, changes=0;
  if (diff.memory) for (const [addr,b] of current) {
    if (diff.memory.has(addr)) { overlap++; if (diff.memory.get(addr)!==b) changes++; }
  }
  return `<div class="nav-tools"><button class="btn sm" id="pinMem" onclick="diff.memory=memoryMap(S.dbg.memData.lines);renderDebugTab()">${diff.memory?'更新基准':'固定内存'}</button>
    ${diff.memory?`<button class="btn sm" onclick="diff.memory=null;renderDebugTab()">清除</button><span id="memoryDelta">${overlap?`同址 ${overlap} B · 变化 ${changes} B`:'地址无重叠'}</span>`:'<span class="muted">固定后重新读取可对比</span>'}</div>`;
}
