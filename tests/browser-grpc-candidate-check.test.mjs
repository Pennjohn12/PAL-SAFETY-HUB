import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {EventEmitter} from 'node:events';
import {GRPC_CANDIDATES,checkGrpcCandidates} from '../tools/package8-browser-grpc-candidate-check.mjs';
function fake(replies){
  const calls=[];
  const transport=(options,callback)=>{
    const request=new EventEmitter();request.destroy=()=>{};
    request.end=payload=>{const reply=replies[calls.length];calls.push({options,graph:JSON.parse(payload)});
      queueMicrotask(()=>{
        if(reply instanceof Error){request.emit('error',reply);return;}
        const response=new EventEmitter();response.statusCode=200;response.headers={};response.resume=()=>{};
        callback(response);response.emit('data',Buffer.from(reply));response.emit('end');
      });};return request;
  };return {calls,transport};
}
test('two exact distinct candidate reads do not include application or full-lock graph and do not select/install a version',async()=>{
  const m=fake(['{"@grpc/grpc-js":[{"id":1,"severity":"high","vulnerable_versions":"*"}]}','{}']),emitted=[];
  const result=await checkGrpcCandidates({transport:m.transport,emit:row=>emitted.push(row)});
  assert.deepEqual(GRPC_CANDIDATES,['1.14.5','1.14.6']);assert.ok(Object.isFrozen(GRPC_CANDIDATES));
  assert.equal(result.completed,true);assert.equal(m.calls.length,2);assert.deepEqual(result.results,emitted);
  for(let i=0;i<2;i++){
    assert.deepEqual(m.calls[i].graph,{'@grpc/grpc-js':[GRPC_CANDIDATES[i]]});
    assert.equal(m.calls[i].options.hostname,'registry.npmjs.org');
    assert.equal(m.calls[i].options.path,'/-/npm/v1/security/advisories/bulk');
    assert.equal(emitted[i].scope,'CANDIDATE_PACKAGE_ONLY_NOT_INSTALLED_NOT_FULL_GRAPH_OR_COMPATIBILITY');
    assert.equal(Object.hasOwn(emitted[i],'lockSha256'),false);
  }
  assert.equal(emitted[0].counts.high,1);assert.equal(emitted[1].counts.high,0);
});
test('transport or schema failure stops without retry, second request or invented candidate clearance',async()=>{
  for(const reply of [Object.assign(Error('private token/path'),{code:'ECONNRESET'}),'<html>private</html>','{"foreign":[]}']){
    const m=fake([reply,'{}']),rows=[];const result=await checkGrpcCandidates({transport:m.transport,emit:row=>rows.push(row)});
    assert.equal(result.completed,false);assert.equal(m.calls.length,1);assert.equal(rows.length,1);
    assert.equal(rows[0].status,'ADVISORY_CHECK_DENIED');assert.doesNotMatch(JSON.stringify(rows),/private|token|path/);
  }
  const later=fake(['{}',Object.assign(Error('private'),{code:'ENOTFOUND'})]),rows=[];
  const result=await checkGrpcCandidates({transport:later.transport,emit:row=>rows.push(row)});
  assert.equal(result.completed,false);assert.equal(later.calls.length,2);assert.equal(rows.length,2);
  assert.equal(rows[0].status,'NO_REPORTED_ADVISORIES_NOT_SOURCE_PROVENANCE');assert.equal(rows[1].status,'ADVISORY_CHECK_DENIED');
});
test('candidate driver is closed approval-gated source with no install, override adoption or SDK execution',()=>{
  const source=fs.readFileSync(new URL('../tools/package8-browser-grpc-candidate-check.mjs',import.meta.url),'utf8');
  assert.match(source,/process\.argv\[2\]!=='--approved-two-candidate-reads'/);
  assert.match(source,/\["1\.9\.16"\]/);
  assert.doesNotMatch(source,/writeFile|unlink|child_process|spawn\(|import\(|require\(|pnpm.*install|fetch\(/);
});
