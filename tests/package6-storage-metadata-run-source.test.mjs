import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildP6StorageMetadataRunSource as build} from '../tools/package6-storage-metadata-run-source.mjs';
import {P6_METADATA_HOST_GRAPH as graph,P6_METADATA_HOST_BUILD_INPUTS as helpers} from '../tools/package6-storage-metadata-host-source.mjs';
import {P6_METADATA_SUPERVISOR_INPUTS as original} from '../tools/package6-storage-metadata-supervisor-qualification-source.mjs';
const inputs=()=>Object.fromEntries([...new Set([...graph,...helpers,...original].map(x=>x.path))].map(path=>[path,fs.readFileSync(new URL('../'+path,import.meta.url))]));
const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
test('complete native runner is built and parsed as DATA only, exact file and compressed command limits retained',()=>{
  const out=build(inputs());assert.equal(out.executionReady,false);assert.equal(out.approvalRequired,true);assert.equal(out.operatorLimitMs,90000);
  assert.equal(out.files.length,12);assert.ok(out.commandBytes<=65536);assert.ok(out.compressedBytes<=49152);assert.ok(out.javascriptBytes<=262144);
  assert.equal(out.commandSha256,hash(Buffer.from(out.command)));assert.equal(out.javascriptSha256,hash(Buffer.from(out.javascript)));
  new vm.Script('(async()=>{\n'+out.javascript+'\n})');new vm.Script('(async()=>{\n'+out.wrapper+'\n})');
  const quoted=out.command.slice(out.command.indexOf(" -e '")+5,-6);assert.equal(quoted.replaceAll("'\\''","'"),out.wrapper);
  assert.ok(out.wrapper.includes('maxOutputLength:262144'));assert.ok(out.wrapper.includes(out.javascriptSha256));
});
test('native entry and parent guards keep files/evidence private, no cleanup, raw error publication or old-root overwrite',()=>{
  const out=build(inputs()),text=out.javascript;
  assert.ok(text.indexOf('assertP6StorageMetadataToolAdmission({io:fs,hash,uid:process.getuid()});')<text.indexOf('fs.mkdirSync(root'));
  assert.ok(text.indexOf('RUN_STARTED')<text.indexOf("phase='RUN'"));assert.ok(text.indexOf('sourceCheck();syncRoot();')<text.indexOf('await import(root+'));
  assert.ok(text.includes("fs.openSync(path,'wx',0o600)"));assert.ok(text.includes('O_DIRECTORY|fs.constants.O_NOFOLLOW'));
  assert.ok(text.includes("syncDirectory('/home/jvpanettiere',home)"));assert.ok(text.includes('processGroupAbsent===true'));
  assert.ok(text.includes("evidence='RESULT_WRITE'"));assert.ok(text.includes("postflight='POSTFLIGHT'"));
  assert.ok(text.includes("receiptState:'REQUIRES_MATCHING_TERMINAL_NO_EVIDENCE_ERROR'"));
  assert.ok(text.includes('diagnostic=ports.diagnostic()'));assert.ok(text.includes('postflight,evidence,diagnostic,'));
  assert.ok(text.includes("diagnostic.exitCode===0&&diagnostic.stage==='COMPLETE'"));
  assert.doesNotMatch(text,/\.(?:unlink|rm|rmdir|chmod|chown|spawnSync)\s*\(/);
  assert.doesNotMatch(text,/error\.(?:message|stack)|console\.(?:error|warn)/);
});
test('changed repository source cannot generate a runtime command',()=>{
  const source=inputs();source[graph[0].path]=Buffer.concat([source[graph[0].path],Buffer.from(' ')]);
  assert.throws(()=>build(source),/^Error: P6_METADATA_HOST_SOURCE_DRIFT$/);
});

test('actual generated pre-root guard block distinguishes initial failures with only injected model ports',()=>{
  const text=build(inputs()).javascript;
  const start=text.indexOf("  if(process.argv.length!==1)stop();"),end=text.indexOf("  phase='ROOT';",start);
  assert.ok(start>0&&end>start);
  const block=text.slice(start,end);assert.doesNotMatch(block,/\bimport\s*\(|mkdir|spawn|fetch|writeFile|print-access-token/);
  const run=(change={})=>{
    const c=vm.createContext({process:{argv:['node'],env:{},platform:'linux',version:'synthetic',execPath:'synthetic',getuid:()=>1000},
      fs:{},hash:()=>'',inspect:()=>({status:'NODE_SUBSET_VERIFIED_ONLY'}),assertP6StorageMetadataToolAdmission:()=>{},...change});
    new vm.Script("let hostCheck='ENTRY_ARGV';const stop=()=>{throw 0;};try{\n"+block+"\nresult='ADMITTED';}catch{result='HOST_'+hostCheck;}").runInContext(c,{timeout:1000});return c.result;
  };
  assert.equal(run(),'ADMITTED');
  assert.equal(run({process:{argv:[]}}),'HOST_ENTRY_ARGV');
  assert.equal(run({process:{argv:['node'],env:{UNKNOWN:'not reported'}}}),'HOST_ENTRY_ENV');
  const stages=['HOST','DIR0','DIR1','DIR2','DIR3','DIR4','DIR5','STARTED_STAT','STARTED_READ','STARTED_CONTENT','RESULT_STAT','RESULT_READ','RESULT_CONTENT','MANIFEST_STAT','MANIFEST_READ','MANIFEST_CONTENT','NODE_STAT','NODE_READ','NODE_CONTENT','DIR_STABLE'];
  for(const stage of stages)assert.equal(run({inspect:()=>({status:'DENIED',stage})}),'HOST_PRIVATE_NODE_'+stage);
  assert.equal(run({inspect:()=>({status:'DENIED',stage:'PRIVATE payload'})}),'HOST_PRIVATE_NODE_UNKNOWN');
  for(const stage of ['INPUT','CACHE_BEFORE_0_STAT','CACHE_BEFORE_1_OWNER','CACHE_AFTER_0_MODE','CACHE_STABLE_1_INO','VENDOR_GCLOUD_PIN','VENDOR_VERSION','VENDOR_PIN_6']){
    assert.equal(run({assertP6StorageMetadataToolAdmission:()=>{const e=Error('PRIVATE');Object.defineProperty(e,'stage',{value:stage});throw e;}}),'HOST_TOOL_'+stage);
  }
  for(const stage of ['PRIVATE value','CACHE_BEFORE_2_OWNER','VENDOR_PIN_7'])assert.equal(run({assertP6StorageMetadataToolAdmission:()=>{throw {stage};}}),'HOST_TOOL_ADMISSION');
  assert.equal(run({assertP6StorageMetadataToolAdmission:()=>{throw {get stage(){throw Error('PRIVATE');}};}}),'HOST_TOOL_ADMISSION');
});
