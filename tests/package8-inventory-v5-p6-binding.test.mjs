import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import path from 'node:path';

const repo=path.resolve(import.meta.dirname,'..');
const read=name=>readFileSync(path.join(repo,name),'utf8');
const sha=name=>createHash('sha256').update(readFileSync(path.join(repo,name))).digest('hex');
const source=read('tools/package8-staging-readonly-inventory-v5.sh');
const latest='pal-staging-malware-scanner-00015-qvl';
const serving='pal-staging-malware-scanner-00010-p6g';

function policy(value){
  if(value?.status?.latestReadyRevisionName!==latest) return 'P6_REVISION_DRIFT';
  const traffic=value?.status?.traffic;
  if(!Array.isArray(traffic)||traffic.length!==1) return 'P6_TRAFFIC_DRIFT';
  const entry=traffic[0];
  if(!entry||typeof entry!=='object'||Array.isArray(entry)) return 'P6_TRAFFIC_DRIFT';
  if(entry.revisionName!==serving||typeof entry.percent!=='number'||!Number.isInteger(entry.percent)||entry.percent!==100) return 'P6_TRAFFIC_DRIFT';
  return 'PASS';
}

test('v5 intentionally separates newest-ready and sole serving revision',()=>{
  assert.notEqual(latest,serving);
  assert.match(source,/P6_LATEST_READY_FILTER=.*latestReadyRevisionName == \"pal-staging-malware-scanner-00015-qvl\"/);
  assert.match(source,/\(\.status\.traffic \| length\) != 1/);
  assert.match(source,/P6_SERVING_TRAFFIC_FILTER=.*revisionName:\"pal-staging-malware-scanner-00010-p6g\"/);
  assert.match(source,/\.percent \| type\) == "number"/);
  assert.match(source,/\(\.status\.traffic\[0\]\.percent \| floor\) != \.status\.traffic\[0\]\.percent/);
  assert.match(source,/jq_capture P6_BINDING p6_revision "\$P6_LATEST_READY_FILTER"/);
  assert.match(source,/jq_capture P6_BINDING p6_traffic_ok "\$P6_SERVING_TRAFFIC_FILTER"/);
  assert.doesNotMatch(source,/p6_revision" == 'pal-staging-malware-scanner-00010-p6g'/);
  for(const label of ['SPLIT_SUCCESS','TRAFFIC_SUCCESS','LATEST_WRONG','TRAFFIC_WRONG_REVISION','TRAFFIC_MULTIPLE','TRAFFIC_DUPLICATE','TRAFFIC_STRING','TRAFFIC_NULL','TRAFFIC_RANGE','TRAFFIC_FRACTION','MISSING_STATUS','MALFORMED_TRAFFIC']) assert.match(source,new RegExp(`P6_SELFTEST_${label}`));
});

test('valid split latest-ready and serving state passes',()=>{
  assert.equal(policy({status:{latestReadyRevisionName:latest,traffic:[{revisionName:serving,percent:100}]}}),'PASS');
});

test('wrong newest-ready revision fails independently',()=>{
  assert.equal(policy({status:{latestReadyRevisionName:serving,traffic:[{revisionName:serving,percent:100}]}}),'P6_REVISION_DRIFT');
});

test('wrong multiple duplicate string null and out-of-range traffic fail',()=>{
  const values=[
    [{revisionName:latest,percent:100}],
    [{revisionName:serving,percent:100},{revisionName:latest,percent:0}],
    [{revisionName:serving,percent:100},{revisionName:serving,percent:100}],
    [{revisionName:serving,percent:'100'}],
    [{revisionName:serving,percent:null}],
    [{revisionName:serving,percent:101}],
    [{revisionName:serving,percent:-1}],
    [{revisionName:serving,percent:99.5}],
  ];
  for(const traffic of values) assert.equal(policy({status:{latestReadyRevisionName:latest,traffic}}),'P6_TRAFFIC_DRIFT');
});

test('missing and malformed schemas fail closed',()=>{
  for(const value of [{},null,{status:null},{status:{}},{status:{latestReadyRevisionName:latest}},{status:{latestReadyRevisionName:latest,traffic:{}}},{status:{latestReadyRevisionName:latest,traffic:[null]}}]) {
    assert.notEqual(policy(value),'PASS');
  }
});

test('all v1-v4 sources and approved v4 evidence classifier remain byte-identical',()=>{
  assert.equal(sha('tools/package8-staging-readonly-inventory.sh'),'9cc5aeb9042166284f722032339d46014e66c9047ae618a680607f8e6ffe43e9');
  assert.equal(sha('tools/package8-staging-readonly-inventory-v2.sh'),'b9c3bd537e4e0f91e67e0d9ee7e111205a08f5b6a7718e0bc3680999b908de47');
  assert.equal(sha('tools/package8-staging-readonly-inventory-v3.sh'),'f391d207ec0fb15e88b908a1c4a5f9de0f46b92cbc4ffdedf2d759f66a0034e9');
  assert.equal(sha('tools/package8-staging-readonly-inventory-v4.sh'),'5feb5644b3551023e4d98933b0641e887d411f5f4fb376207d4d1bfdd71520cc');
  assert.equal(sha('tools/package8-v4-preserved-evidence-classifier.sh'),'ae56a23848e0e82bd1dc1eac311d4eb0d8f8c1bf6731d02c9495dad459a99ad4');
});
