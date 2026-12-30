const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),vm=require('node:vm');
const ui=fs.readFileSync(require.resolve('../src/ui.html'),'utf8');
function load(start,end,globals={}) {
  const i=ui.indexOf(start),j=ui.indexOf(end,i);
  assert.ok(i>=0 && j>i);
  const ctx=vm.createContext(globals);
  vm.runInContext(ui.slice(i,j),ctx);
  return ctx;
}
test('same number of breakpoints still refreshes changed sites and hit counts',()=>{
  const {dbgSnapshotSig:sig}=load('function dbgSnapshotSig','function startDbgPoll');
  const a={breakpoints:[{addr:'0x10',hits:0}]};
  assert.notEqual(sig(a),sig({breakpoints:[{addr:'0x11',hits:0}]}));
  assert.notEqual(sig(a),sig({breakpoints:[{addr:'0x10',hits:1}]}));
  assert.notEqual(sig({pendingStaticBps:[{staticVa:'0x10'}]}),sig({pendingStaticBps:[{staticVa:'0x20'}]}));
});
test('stale poll cannot overwrite later command',async()=>{
  const changes=[];
  let finish;
  const c=load('const dbgSync=', 'function clearDbgConsole()', {
    S:{dbg:{}}, fetch:()=>new Promise(resolve=>{finish=resolve;})
  });
  c.applyDebugState=res=>changes.push(res);
  const poll=c.refreshDbgState(true);
  vm.runInContext('++dbgSync.generation',c);
  finish({ok:true,json:async()=>({state:'running'})});
  await poll;
  assert.deepEqual(changes,[]);
});
test('focused input does not suppress a new stop',()=>{
  let painted=0;
  const c=load('const dbgSync=','function clearDbgConsole()',{
    S:{tab:'debug',dbg:{snap:{rip:'0x10'},selectedAddr:'0x10'}},
    document:{activeElement:{tagName:'INPUT'}},
    checkDiffSession(){},renderSidebar(){},renderStatusBar(){}
  });
  c.startDbgPoll=()=>{};
  c.repaintDebugger=()=>painted++;
  const hit={rip:'0x20',state:'paused',active:true};
  c.applyDebugState(hit);
  c.applyDebugState(hit);
  assert.equal(painted,1);
  assert.equal(c.S.dbg.selectedAddr,'');
});
test('zoom keeps the graph coordinate at the cursor, even when scale is clamped',()=>{
  const cfg={scale:1.5,tx:80,ty:-17};
  const c=load('function cfgZoom(', 'function cfgReset()',{
    S:{func:{cfg}},$:()=>({getBoundingClientRect:()=>({left:20,top:30,width:800,height:500})}),
    cfgPoint:(x,y)=>({x:(x-20)*2,y:(y-30)*2}),paintCfg(){}
  });
  const anchor=()=>[(320-cfg.tx)/cfg.scale,(180-cfg.ty)/cfg.scale];
  const old=anchor();
  for(const factor of [1.12,0.8,300,0.001]) {
    c.cfgZoom(factor,180,120);
    anchor().forEach((n,i)=>assert.ok(Math.abs(n-old[i])<1e-9));
  }
});
