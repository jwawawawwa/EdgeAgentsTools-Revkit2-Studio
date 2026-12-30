// The server keeps static presets across restarts. Present resolved sites only once.
function breakpointRows(sn) {
  const live=sn?.breakpoints || [];
  const resolved=new Set(live.filter(b=>b.staticVa).map(b=>normKey(b.staticVa)));
  const pending=(sn?.pendingStaticBps || []).filter(b=>!resolved.has(normKey(b.staticVa)));
  return [...live,...pending];
}
function currentStaticIp(sn) {
  return sn?.active && sn.state==='paused' ? sn.disasm?.find(row=>row.isRip)?.staticVa || '' : '';
}
function breakpointStatus(sn) {
  const btn=$('bpSummary');
  if (!btn) return;
  const rows=breakpointRows(sn);
  btn.hidden=S.staticMode || (!S.triage && S.tab!=='debug');
  btn.classList.toggle('armed',rows.length>0);
  btn.textContent='断点 '+rows.length;
  btn.title='管理断点 · Shift+F2';
  if (S.drawer.tab==='breakpoints' && $('workspace').classList.contains('drawer-open')) drawBreakpoints();
}
function showBreakpoints() {
  if (S.staticMode) return;
  if (!S.triage && S.tab!=='debug') enterDebugOnlyMode();
  if (S.drawer.tab==='breakpoints' && $('workspace').classList.contains('drawer-open')) return closeDrawer();
  $('workspace').classList.add('drawer-open');
  setDrawerTab('breakpoints');
  refreshDbgState(true);
}
function bpLocation(va) {
  if (!va) return '—';
  if (!S.triage) return esc(va);
  return `<button class="link-btn mono" data-bp-link="${esc(va)}" onclick="followSite({va:this.dataset.bpLink})" title="定位并高亮指令">${esc(va)}</button>`;
}
function drawBreakpoints() {
  const sn=S.dbg.snap,rows=breakpointRows(sn),count=rows.filter(b=>b.addr).length;
  const ip=currentStaticIp(sn);
  $('drawerSubTitle').textContent=`已设置 ${count} · ${sn?.active?'未生效':'预设'} ${rows.length-count}`;
  $('drawerBody').innerHTML=`<div class="nav-tools">
    <button class="btn sm" onclick="setTab('debug');closeDrawer()">动态调试</button>
    ${ip?`<span>当前 ${bpLocation(ip)}</span>`:''}
    ${rows.length?`<button class="btn sm ghost" onclick="clearAllBp()">清空</button>`:''}
  </div>`+(rows.length?rows.map(b=>{
    const current=ip && normKey(ip)===normKey(b.staticVa);
    const address=b.staticVa || b.addr;
    const label=getRename(address) || (b.label!==address && b.label!==b.addr && b.label) || resolveFuncOffset(b.staticVa);
    return `<div class="bp-item ${current?'hit':''}">
      <div>${b.staticVa?bpLocation(b.staticVa):esc(b.addr)} ${label?`<span class="muted">${esc(label)}</span>`:''}
        <div class="muted mono">${b.addr?`${b.staticVa?esc(b.addr)+' · ':''}命中 ${b.hits}`:(sn?.active?'未生效 · 请查看控制台':'预设 · 等待启动')}</div></div>
      <button class="btn sm" aria-label="移除断点 ${esc(address)}" onclick="dbgCmd('/api/debug/bp',${esc(JSON.stringify({op:'remove',addr:b.addr,staticVa:b.staticVa}))})">移除</button>
    </div>`;
  }).join(''):`<div class="muted bp-empty">点击汇编、伪代码行首或 CFG 块头的圆点。选中指令后也可按 F2 或 B。</div>`);
}
function clearAllBp() {
  const n=breakpointRows(S.dbg.snap).length;
  if (n && (n===1 || confirm(`清空全部 ${n} 个断点和预设？`))) dbgCmd('/api/debug/bp',{op:'clear'});
}
function toggleFocusedBreakpoint() {
  if (S.staticMode) return;
  if (S.tab==='debug') {
    const target=S.dbg.selectedAddr || S.dbg.snap?.rip;
    if (target && target!=='0x0') return toggleRuntimeBp(target,'',target);
    $('dbgBpIn')?.focus();
    return;
  }
  const button=document.activeElement?.closest('[data-bp-va]');
  const selected=document.querySelector('.dis-row.va-sync,.pseudo-line.va-sync');
  const va=button?.dataset.bpVa || selected?.dataset.va || (S.tab==='func' && (S.func.syncVa || S.func.data?.va));
  if (va) return toggleStaticBp(va,va);
  if (S.tab==='func') return toast('请先选中一条指令');
  S.triage ? setTab('debug') : enterDebugOnlyMode();
}
function markPausedSite() {
  const ip=normKey(currentStaticIp(S.dbg.snap));
  for (const row of document.querySelectorAll('.dis-row[data-va],.pseudo-line[data-va]')) {
    row.classList.toggle('dbg-here',!!ip && normKey(row.dataset.va)===ip);
  }
}
function shellQuoteFile(name) {
  return "'" + ('./'+name).replaceAll("'", "'\\''") + "'";
}
function wslCommand(name,port) {
  return `gdbserver --once 127.0.0.1:${port} ${shellQuoteFile(name || 'chall')}`;
}
function setupGdbDialog() {
  const port=Number($('gdbPortIn').value);
  const ok=$('gdbHostIn').value.trim()==='127.0.0.1' && Number.isInteger(port) && port>0 && port<=65535;
  $('gdbLocalExample').hidden=!ok;
  $('gdbExample').textContent=ok?wslCommand(S.filename,port):'';
}

function beginDebugView(res,message) {
  resetDiff();
  ++dbgSync.generation;
  Object.assign(S.dbg,{selectedAddr:'',consoleClearedAt:0,lastConsoleSeq:-1,unreadConsole:false,
    memAddr:res.arch==='aarch64'?'sp':res.bits===32?'esp':'rsp',memWriteHex:'',bpSpace:'auto'});
  applyDebugState(res,true);
  if (!res.active) toast(res.stopReason || '会话已结束');
  else if (res.state==='connecting') toast('正在协商 GDB 会话…');
  else toast(message);
}
function debugSelection(addr) {
  S.dbg.selectedAddr=addr;
  for (const el of document.querySelectorAll('.dbg-dis-row')) {
    el.classList.toggle('sel',el.dataset.runtime===addr);
  }
  const run=$('dbgRunTo');
  if (run) run.disabled=!S.dbg.snap?.active || S.dbg.snap.state!=='paused' || S.dbg.snap.rip===addr;
}
function moveLiveSelection(step) {
  const rows=[...document.querySelectorAll('.dbg-dis-row')];
  const index=rows.findIndex(row=>row.dataset.runtime===(S.dbg.selectedAddr || S.dbg.snap?.rip));
  const next=rows[Math.max(0,Math.min(rows.length-1,index+step))];
  if (!next) return;
  debugSelection(next.dataset.runtime);
  next.scrollIntoView({block:'nearest'});
}
