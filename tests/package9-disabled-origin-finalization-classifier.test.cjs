'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {spawnSync}=require('node:child_process');
const {classify,COMPLETE,TITLE}=require(
  '../tools/package9-disabled-origin-finalization-phase-classifier');
const pass=`ok 1 - ${TITLE}\n# ${COMPLETE}\n# tests 1\n# pass 1\n# fail 0\n# skipped 0\n`;
test('only the exact one-row finalization matrix is a completed pass',()=>{
  assert.deepEqual(classify(pass,0),{phase:'PASS',complete:true,valid:true});
  assert.equal(classify(pass,1).phase,'CHILD_NONZERO');
});
test('missing forged duplicate skipped or altered evidence denies',()=>{
  assert.equal(classify(pass.replace(`# ${COMPLETE}\n`,''),0).phase,'MATRIX_INCOMPLETE');
  assert.equal(classify(pass+`# ${COMPLETE}\n`,0).phase,'MALFORMED_EVIDENCE');
  assert.equal(classify(pass.replace(`# ${COMPLETE}`,COMPLETE),0).phase,'MALFORMED_EVIDENCE');
  assert.equal(classify(pass.replace('# pass 1','# pass 0'),0).phase,'MALFORMED_EVIDENCE');
  assert.equal(classify(pass+'ok 2 - extra\n',0).phase,'MALFORMED_EVIDENCE');
  assert.equal(classify(pass.replace('# skipped 0','# skipped 1'),0).phase,'SKIPPED');
});
test('actual child TAP framing yields the one exact classifier marker',()=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'pal-p9-finalization-tap-'));
  const childFile=path.join(root,'marker.test.cjs');
  try{
    fs.writeFileSync(childFile,`const test=require('node:test');\n`
      +`test(${JSON.stringify(TITLE)},()=>console.log(${JSON.stringify(COMPLETE)}));\n`,
    {encoding:'utf8',flag:'wx',mode:0o600});
    const childEnv={...process.env};delete childEnv.NODE_TEST_CONTEXT;
    const child=spawnSync(process.execPath,['--test','--test-reporter=tap',childFile],
      {encoding:'utf8',windowsHide:true,env:childEnv});
    assert.equal(child.status,0);assert.equal(child.stderr,'');
    assert.match(child.stdout,new RegExp(`^# ${COMPLETE}$`,'m'));
    assert.deepEqual(classify(child.stdout,child.status),
      {phase:'PASS',complete:true,valid:true});
  }finally{fs.rmSync(root,{recursive:true,force:false});}
});
