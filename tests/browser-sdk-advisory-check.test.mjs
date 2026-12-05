import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {EventEmitter} from 'node:events';
import {lockedGraph,parsePackageSection,summarizeAdvisories,requestAdvisories,networkReason,failureSummary,contentTypeClass} from '../tools/package8-browser-sdk-advisory-check.mjs';
const raw=fs.readFileSync(new URL('./security-emulator/pnpm-lock.yaml',import.meta.url));
test('exact pinned lock yields only sorted package identities/versions; drift and malformed entries deny',()=>{
  const graph=lockedGraph(raw);assert.deepEqual(graph.firebase,['11.10.0']);
  assert.deepEqual(graph['@firebase/rules-unit-testing'],['4.0.1']);
  assert.deepEqual(Object.keys(graph),Object.keys(graph).sort());
  assert.equal(Object.keys(graph).length,86);assert.equal(Buffer.byteLength(JSON.stringify(graph)),2716);
  assert.throws(()=>lockedGraph(Buffer.concat([raw,Buffer.from('\n')])));
  for(const text of ['',"  evil@file:../x:\n",'  pkg@1.0.0:\n  pkg@1.0.0:\n','  __proto__@1.0.0:\n'])
    assert.throws(()=>parsePackageSection(text));
});
test('advisory summaries emit only fixed severity/locked identity/numeric ID; unknown or malformed response denies',()=>{
  const graph={firebase:['11.10.0']},item={name:'firebase',id:123,severity:'high',vulnerable_versions:'<12',title:'sensitive arbitrary text',url:'private URL'};
  const result=summarizeAdvisories(Buffer.from(JSON.stringify({firebase:[item]})),graph);
  assert.equal(result.counts.high,1);assert.deepEqual(result.findings,[{packageName:'firebase',id:123,severity:'high'}]);
  assert.doesNotMatch(JSON.stringify(result),/sensitive|private URL|vulnerable_versions/);
  assert.equal(summarizeAdvisories(Buffer.from('{}'),graph).status,'NO_REPORTED_ADVISORIES_NOT_SOURCE_PROVENANCE');
  for(const body of ['[]','null','malformed',JSON.stringify({foreign:[item]}),JSON.stringify({firebase:[item,item]}),
    ...[{id:0},{name:'foreign'},{severity:'invented'},{vulnerable_versions:null}].map(delta=>JSON.stringify({firebase:[{...item,...delta}]}))])
    assert.throws(()=>summarizeAdvisories(Buffer.from(body),graph));
});
function mockTransport({status=200,type='application/json',body=Buffer.from('{}'),error=false,omitContentType=false}={}){
  const calls=[];const transport=(options,callback)=>{
    const request=new EventEmitter();request.destroy=()=>{};
    request.end=payload=>{calls.push({options,payload});queueMicrotask(()=>{
      if(error){request.emit('error',Error('sensitive failure'));return;}
      const response=new EventEmitter();response.statusCode=status;response.headers=omitContentType?{}:{'content-type':type};response.resume=()=>{};
      callback(response);if(status===200){response.emit('data',body);response.emit('end');}
    });};return request;
  };return {transport,calls};
}
test('mocked transport makes one exact advisory POST with identities only and never retries or follows redirects',async()=>{
  const graph=lockedGraph(raw),m=mockTransport();assert.equal((await requestAdvisories(graph,m.transport)).toString(),'{}');
  assert.equal(m.calls.length,1);const {options,payload}=m.calls[0];
  assert.equal(options.hostname,'registry.npmjs.org');assert.equal(options.path,'/-/npm/v1/security/advisories/bulk');
  assert.equal(options.method,'POST');assert.equal(options.rejectUnauthorized,true);assert.equal(options.agent,false);
  assert.deepEqual(JSON.parse(payload),graph);assert.equal(Object.hasOwn(options.headers,'authorization'),false);
  for(const settings of [{status:302},{status:500},{type:'text/plain'},{error:true},{body:Buffer.alloc(2097153)}]){
    const bad=mockTransport(settings);await assert.rejects(requestAdvisories(graph,bad.transport),/^Error: P8_BROWSER_ADVISORY_CHECK_DENIED$/);
    assert.equal(bad.calls.length,1);
  }
});
test('request remains explicit CLI approval gated and excludes SDK/manager/cloud/installation/mutation',()=>{
  const text=fs.readFileSync(new URL('../tools/package8-browser-sdk-advisory-check.mjs',import.meta.url),'utf8');
  assert.match(text,/process\.argv\[2\]!=='--approved-advisory-read'/);
  assert.match(text,/clock\.set\(\(\)=>finish\('REQUEST_TIMEOUT'\),30000\)/);
  assert.match(text,/5d32d523816474d7c183fbd44ecd23e9939fc35e361a9ab6f1ea3ab42d5bb1d0/);
  assert.doesNotMatch(text,/import\(|require\(|child_process|writeFile|unlink|spawn\(|execFile|execSync|\.tgz|\.tar|cloud\.google/);
});
test('absolute timeout destroys exactly the one request and emits only the fixed rejection',async()=>{
  let fire,cleared=0,destroyed=0,requests=0;
  const clock={set:(callback,ms)=>{assert.equal(ms,30000);fire=callback;return 42;},clear:id=>{assert.equal(id,42);cleared++;}};
  const transport=()=>{requests++;const request=new EventEmitter();request.end=()=>{};request.destroy=()=>{destroyed++;};return request;};
  const promise=requestAdvisories({firebase:['11.10.0']},transport,clock);
  fire();await assert.rejects(promise,/^Error: P8_BROWSER_ADVISORY_CHECK_DENIED$/);fire();
  assert.equal(requests,1);assert.equal(destroyed,1);assert.equal(cleared,1);
});
test('fixed stage and request reasons suppress arbitrary sensitive errors and do not invoke getters',()=>{
  for(const code of ['ENOTFOUND','ECONNRESET','CERT_HAS_EXPIRED','UNABLE_TO_VERIFY_LEAF_SIGNATURE']){
    const error=Object.assign(Error('private email/path/token'),{code});
    assert.equal(networkReason(error),'NETWORK_'+code);
    assert.deepEqual(failureSummary('REQUEST',{advisoryReason:networkReason(error)}),
      {status:'ADVISORY_CHECK_DENIED',stage:'REQUEST',reason:'NETWORK_'+code});
  }
  let called=false;const hostile={};Object.defineProperty(hostile,'code',{get(){called=true;throw Error('private');}});
  Object.defineProperty(hostile,'advisoryReason',{get(){called=true;throw Error('private');}});
  for(const error of [hostile,{code:'private email/path/token',advisoryReason:'private email/path/token'},null]){
    assert.equal(networkReason(error),'NETWORK_OTHER');
    assert.deepEqual(failureSummary('private stage',error),{status:'ADVISORY_CHECK_DENIED',stage:'ARGUMENTS',reason:'CHECK_DENIED'});
  }
  assert.equal(called,false);
});
test('bounded public response metadata stays fixed-only and explicit non-JSON formats still deny',async()=>{
  for(const [value,expected] of [[undefined,'MISSING'],['','MISSING'],['application/json','JSON'],
    [' Application/JSON ; charset=utf-8','JSON'],['application/vnd.npm.audit+json','JSON_SUFFIX'],
    ['text/html; charset=utf-8','HTML'],['text/plain','TEXT'],['private arbitrary header','OTHER'],
    ['private\nheader','INVALID'],['x'.repeat(257),'INVALID'],[{},'INVALID']])
    assert.equal(contentTypeClass(value),expected);
  for(const [type,expected] of [['text/html','HTML'],['text/plain','TEXT'],['application/vnd.npm.audit+json','JSON_SUFFIX']]){
    const mock=mockTransport({type});
    await assert.rejects(requestAdvisories({firebase:['11.10.0']},mock.transport),error=>{
      assert.deepEqual(failureSummary('REQUEST',error),{status:'ADVISORY_CHECK_DENIED',stage:'REQUEST',reason:'CONTENT_TYPE',
        httpStatus:200,contentTypeClass:expected});return true;
    });assert.equal(mock.calls.length,1);
  }
  const hostile={advisoryReason:'CONTENT_TYPE',advisoryHttpStatus:'private',advisoryContentTypeClass:'private'};
  assert.deepEqual(failureSummary('REQUEST',hostile),{status:'ADVISORY_CHECK_DENIED',stage:'REQUEST',reason:'CONTENT_TYPE'});
  let getterCalled=false;Object.defineProperty(hostile,'advisoryHttpStatus',{get(){getterCalled=true;throw Error('private');}});
  failureSummary('REQUEST',hostile);assert.equal(getterCalled,false);
});
test('headerless HTTP200 must still pass strict bulk JSON schema; malformed/HTML/empty/foreign responses cannot become clean audit',async()=>{
  const graph=lockedGraph(raw);
  for(const settings of [{omitContentType:true},{type:' Application/JSON ; charset=utf-8'}]){
    const mock=mockTransport(settings);
    const result=summarizeAdvisories(await requestAdvisories(graph,mock.transport),graph);
    assert.equal(result.status,'NO_REPORTED_ADVISORIES_NOT_SOURCE_PROVENANCE');assert.equal(mock.calls.length,1);
  }
  for(const text of ['', '<html>not an advisory response</html>', 'null', '[]', '{bad', '{"foreign":[]}',
    '{"firebase":[{"name":"firebase","id":1,"severity":"invented","vulnerable_versions":"*"}]}']){
    const mock=mockTransport({omitContentType:true,body:Buffer.from(text)});
    const body=await requestAdvisories(graph,mock.transport);
    assert.throws(()=>summarizeAdvisories(body,graph),/^Error: P8_BROWSER_ADVISORY_CHECK_DENIED$/);
    assert.equal(mock.calls.length,1);
  }
});
test('bulk advisory identity comes from the requested outer package key; optional duplicate name cannot change it',async()=>{
  const graph=lockedGraph(raw),advisory={id:1234,severity:'moderate',vulnerable_versions:'<12',title:'arbitrary private text'};
  for(const item of [advisory,{...advisory,name:'firebase'}]){
    const mock=mockTransport({omitContentType:true,body:Buffer.from(JSON.stringify({firebase:[item]}))});
    const result=summarizeAdvisories(await requestAdvisories(graph,mock.transport),graph);
    assert.equal(mock.calls.length,1);
    assert.deepEqual(result.findings,[{packageName:'firebase',id:1234,severity:'moderate'}]);
    assert.equal(result.status,'ADVISORIES_REPORTED_EXECUTION_STILL_BLOCKED');assert.equal(result.counts.moderate,1);
    assert.doesNotMatch(JSON.stringify(result),/arbitrary|private text|vulnerable_versions/);
  }
  for(const body of [{firebase:[{...advisory,name:'foreign'}]},{foreign:[advisory]},{firebase:[[]]},
    {firebase:[{...advisory,id:'1234'}]},{firebase:[{...advisory,severity:'unknown'}]}])
    assert.throws(()=>summarizeAdvisories(Buffer.from(JSON.stringify(body)),graph));
});
test('all schema failures emit distinct fixed reasons, never raw response text or property values',()=>{
  const graph=lockedGraph(raw),a={id:1,severity:'high',vulnerable_versions:'*'};
  const cases=[[Buffer.alloc(2097153),'RESPONSE_SIZE'],[Buffer.from('private malformed'),'RESPONSE_JSON'],
    [Buffer.from('null'),'RESPONSE_SHAPE'],[Buffer.from('{"foreign":[]}'),'RESPONSE_PACKAGE'],
    [Buffer.from('{"firebase":{}}'),'RESPONSE_SHAPE'],
    [Buffer.from(JSON.stringify({firebase:[{...a,severity:'private'}]})),'RESPONSE_ADVISORY'],
    [Buffer.from(JSON.stringify({firebase:[a,a]})),'RESPONSE_DUPLICATE']];
  for(const [body,reason] of cases)assert.throws(()=>summarizeAdvisories(body,graph),error=>{
    assert.deepEqual(failureSummary('RESPONSE',error),{status:'ADVISORY_CHECK_DENIED',stage:'RESPONSE',reason});return true;
  });
});
