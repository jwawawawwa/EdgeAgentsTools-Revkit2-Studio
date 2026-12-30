const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const ctx=vm.createContext({S:{dbg:{}},extractRawBytes:([r])=>r.hex.split(' ').map(b=>parseInt(b,16))});
vm.runInContext(fs.readFileSync(require.resolve('../src/experience.js'),'utf8'),ctx);
test('reverse selection includes both ends',()=>{
  vm.runInContext('Object.assign(inspectState,{bytes:[1,2,3,4],start:3,end:1})',ctx);
  assert.deepEqual([...ctx.inspectSelection().bytes],[2,3,4]);
});
test('compare only matching 64-bit addresses',()=>{
  vm.runInContext("diff.memory=memoryMap([{addr:'0xffffffffffff0100',hex:'01 02 03'}])",ctx);
  assert.match(ctx.memoryControls([{addr:'0xffffffffffff0101',hex:'02 04 ff'}]),/同址 2 B · 变化 1 B/);
  assert.match(ctx.memoryControls([{addr:'0xffffffffffff0200',hex:'02 04 ff'}]),/地址无重叠/);
});
test('clear fixed register values across sessions',()=>{
  ctx.checkDiffSession({active:true,pid:23});
  vm.runInContext("diff.registers=new Map([['rax','0x1']])",ctx);
  assert.equal(ctx.regChanged({name:'rax',value:'0x2'}),true);
  ctx.checkDiffSession({active:true,pid:24});
  assert.equal(ctx.regChanged({name:'rax',value:'0x2'}),false);
});
