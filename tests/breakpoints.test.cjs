const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),vm=require('node:vm');
function view(globals={}) {
  const ui=fs.readFileSync(require.resolve('../src/ui.html'),'utf8');
  const context=vm.createContext(globals);
  vm.runInContext(ui.slice(ui.indexOf('function normKey('),ui.indexOf('function getRename(')),context);
  vm.runInContext(fs.readFileSync(require.resolve('../src/breakpoints.js'),'utf8'),context);
  return context;
}
test('a resolved preset is shown only once while runtime-only sites remain visible',()=>{
  const v=view();
  const rows=v.breakpointRows({
    breakpoints:[{addr:'0x210',staticVa:'0x10',hits:2},{addr:'0x300'}],
    pendingStaticBps:[{staticVa:'0x0010'},{staticVa:'0x20'}]
  });
  assert.equal(rows.length,3);
  assert.equal(rows[0].hits,2);
  assert.equal(rows[2].staticVa,'0x20');
});
test('only a paused target highlights the live instruction',()=>{
  const v=view(),sn={active:true,state:'paused',disasm:[{isRip:true,staticVa:'0x20'}]};
  assert.equal(v.currentStaticIp(sn),'0x20');
  assert.equal(v.currentStaticIp({...sn,state:'running'}),'');
  assert.equal(v.currentStaticIp({...sn,active:false}),'');
});
test('WSL copy uses loopback, the chosen port, and one quoted relative filename',()=>{
  const v=view();
  assert.equal(v.wslCommand("a b'c",19341),"gdbserver --once 127.0.0.1:19341 './a b'\\''c'");
});
test('breakpoint key uses a focused function entry before a previous selection',()=>{
  let pressed;
  const c=view({S:{tab:'functions'},document:{
    activeElement:{closest:()=>({dataset:{bpVa:'0x99'}})},
    querySelector:()=>({dataset:{va:'0x10'}})
  },toggleStaticBp(va){pressed=va;}});
  c.toggleFocusedBreakpoint();
  assert.equal(pressed,'0x99');
});
test('resume waits for a preceding breakpoint command and drops queued commands for a new sample',async()=>{
  const ui=fs.readFileSync(require.resolve('../src/ui.html'),'utf8');
  const calls=[];
  let done;
  const c=vm.createContext({S:{triage:{}},dbgSync:{bpQueue:Promise.resolve()},
    sendDebugCommand(path){calls.push(path);return new Promise(resolve=>{done=resolve;});}});
  vm.runInContext(ui.slice(ui.indexOf('function dbgCmd('),ui.indexOf('async function sendDebugCommand(')),c);
  const bp=c.dbgCmd('/api/debug/bp');
  const run=c.dbgCmd('/api/debug/continue');
  const stale=c.dbgCmd('/api/debug/step-into');
  await Promise.resolve();
  assert.deepEqual(calls,['/api/debug/bp']);
  done(true);await bp;await new Promise(setImmediate);
  assert.deepEqual(calls,['/api/debug/bp','/api/debug/continue']);
  c.S.triage={};
  done(true);await run;await stale;
  assert.equal(calls.length,2);
});
