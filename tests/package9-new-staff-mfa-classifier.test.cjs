'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {classify,COMPLETE,TITLE}=require('../tools/package9-new-staff-mfa-phase-classifier');

const pass=`ok 1 - ${TITLE}\n# ${COMPLETE}\n# tests 1\n# pass 1\n# fail 0\n# skipped 0\n`;
test('exact one-row clean success is the sole completed pass',()=>{
  assert.deepEqual(classify(pass,0),{phase:'PASS',complete:true,valid:true});
  assert.equal(classify(pass,1).phase,'CHILD_NONZERO');
});
test('missing, duplicate, or forged completion evidence denies',()=>{
  assert.equal(classify(pass.replace(`# ${COMPLETE}\n`,''),0).phase,'MATRIX_INCOMPLETE');
  assert.equal(classify(pass+`# ${COMPLETE}\n`,0).phase,'MALFORMED_EVIDENCE');
  assert.equal(classify(pass.replace(`# ${COMPLETE}`,COMPLETE),0).phase,'MALFORMED_EVIDENCE');
  assert.equal(classify(pass.replace('# pass 1','# pass 0'),0).phase,'MALFORMED_EVIDENCE');
  assert.equal(classify(pass.replace('ok 1 - '+TITLE,'ok 1 - other row'),0).phase,'MALFORMED_EVIDENCE');
});
test('skip, extra row, source load and malformed summaries deny',()=>{
  assert.equal(classify(pass.replace('# skipped 0','# skipped 1'),0).phase,'SKIPPED');
  assert.equal(classify(pass+'ok 2 - extra\n',0).phase,'MALFORMED_EVIDENCE');
  assert.equal(classify(pass+'# tests 1\n',0).phase,'MALFORMED_EVIDENCE');
  assert.equal(classify(pass+'Failed to load function definition from source\n',0).phase,'SOURCE_LOAD_WARNING');
});
