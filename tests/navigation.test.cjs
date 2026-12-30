// node --test tests/navigation.test.cjs
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const ctx = vm.createContext({});
vm.runInContext(fs.readFileSync(require.resolve('../src/navigation.js'),'utf8'), ctx);

test('site labels preserve decorated names and support stripped binaries', () => {
  assert.equal(ctx.parseSite('func@12@0x40').fromFunc,'func@12');
  assert.equal(ctx.parseSite('0x4010a5').fromVa,'0x4010a5');
  assert.equal(ctx.parseSite('0x40;bad'),null);
});
test('rank outcome clues above runtime diagnostics', () => {
  const rows = ctx.clueRows([{val:'runtime error %d',xrefs:['lib@0x10']},{val:'Correct! You got the flag!',xrefs:['main@0x20']}]);
  assert.equal(rows[0].category,'成功');
  assert.equal(ctx.clueCategory('Wrong flag!'),'失败');
  assert.equal(ctx.clueCategory('Enter flag:'),'输入');
  assert.equal(ctx.clueCategory('flag{md5(path)}'),'Flag 候选');
});
test('comparison calls belong to both filters, indirect calls have no direct destination', () => {
  const m = ctx.instructionMarks(['0x10: call 0x60 ; strcmp','0x15: test eax, eax','0x17: jne short 0x90','0x19: lea rax, [0xaa] ; "yes"','0x20: call [0x50]']);
  assert.equal(m.length,5);
  assert.equal(m.filter(x=>ctx.matchesMark(x,'compare')).length,2);
  assert.equal(m.filter(x=>ctx.matchesMark(x,'call')).length,2);
  assert.equal(m[2].dest,'0x90');
  assert.equal(m[3].kind,'string');
  assert.equal(m[4].dest,'');
});
test('conditional branches exclude unconditional jumps', () => {
  const m = ctx.instructionMarks(['0x10: jmp 0x60','0x15: b.eq 0x80','0x20: cbnz x0, 0x30']);
  assert.equal(m.length,2);
  assert.ok(m.every(x=>x.kind==='branch'));
});
