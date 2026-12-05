'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {classify,COMPLETE,TITLE}=require('../tools/package9-reservation-phase-classifier');
const pass=`ok 1 - ${TITLE}\n# ${COMPLETE}\n# tests 1\n# pass 1\n# fail 0\n# skipped 0\n`;
test('only the exact one-row reservation matrix is a completed pass',()=>{
  assert.deepEqual(classify(pass,0),{phase:'PASS',complete:true,valid:true});
  assert.equal(classify(pass,1).phase,'CHILD_NONZERO');
});
test('missing, forged, duplicate or altered reservation evidence denies',()=>{
  assert.equal(classify(pass.replace(`# ${COMPLETE}\n`,''),0).phase,'MATRIX_INCOMPLETE');
  assert.equal(classify(pass+`# ${COMPLETE}\n`,0).phase,'MALFORMED_EVIDENCE');
  assert.equal(classify(pass.replace(`# ${COMPLETE}`,COMPLETE),0).phase,'MALFORMED_EVIDENCE');
  assert.equal(classify(pass.replace('# pass 1','# pass 0'),0).phase,'MALFORMED_EVIDENCE');
  assert.equal(classify(pass+'ok 2 - extra\n',0).phase,'MALFORMED_EVIDENCE');
  assert.equal(classify(pass.replace('# skipped 0','# skipped 1'),0).phase,'SKIPPED');
});
