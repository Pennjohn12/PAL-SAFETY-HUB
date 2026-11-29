// Offline source/hash + injected resolver tests. NO SDK import/evaluation,
// native resolution, app, credential, network, process or evidence writes.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {createProviderCoveredLoadGuard,providerFailureOutput} from '../tools/package6-payroll-review-provider-check.mjs';
const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
// Preserved r03 evidence is read ONLY as offline test data, never as future run input.
const retained=JSON.parse(fs.readFileSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p6-review-provider-sdk-r03/retained-source.json','utf8'));
const caller=path.resolve(retained.root,'.pnpm/debug@4.4.3/node_modules/debug/src/node.js');
const callerBytes=fs.readFileSync(caller);
assert.equal(digest(callerBytes),'d7b26d7c92f8ea7794b77ce11f3c11cd18c9084df7c357e3c7025344fa28aac6');
const gaxCaller=path.resolve(retained.root,'.pnpm/google-gax@6.12.1/node_modules/google-gax/build/src/observability/metadataResolver.js');
const gaxBytes=fs.readFileSync(gaxCaller),gaxPackage=path.resolve(path.dirname(gaxCaller),'../../../package.json'),gaxPackageBytes=fs.readFileSync(gaxPackage);
assert.equal(digest(gaxBytes),'82af1bdeafbd9a5f177df7bdff37e02fcfaef505623bfaf14543ab5b7a228fdc');
function fixture(kind='debug'){
  const canon=v=>path.resolve(v).toLowerCase(),aliases=new Map(retained.links.map(row=>[canon(path.resolve(retained.root,row.path)),path.resolve(retained.root,row.target)]));
  const f={caller:kind==='gax'?gaxCaller:caller,bytes:kind==='gax'?gaxBytes:callerBytes,packageBytes:gaxPackageBytes,redirect:false,executions:0,resolution:'missing',snapshot:retained,allowPackage:false};
  f.error=Object.assign(Error('PRIVATE dependency path'),{code:'MODULE_NOT_FOUND'});
  f.io={realpathSync:value=>aliases.get(canon(value))??(f.redirect&&canon(value)===canon(f.caller)?path.resolve(retained.root,'different.js'):value),
    lstatSync:value=>({isSymbolicLink:()=>aliases.has(canon(value)),isFile:()=>!aliases.has(canon(value)),size:canon(value)===canon(gaxPackage)?f.packageBytes.length:f.bytes.length}),
    readFileSync:value=>{if(canon(value)===canon(gaxPackage))return f.packageBytes;assert.equal(canon(value),canon(f.caller));return f.bytes;}};
  f.moduleApi={_resolveFilename:()=>{if(f.resolution==='missing')throw f.error;return f.resolution==='fallback'?gaxPackage:path.resolve(retained.root,'unexpected.js');},_load:spec=>{f.executions++;if(f.allowPackage&&spec==='../../../package.json')return JSON.parse(f.packageBytes);assert.fail('original load must never run for an unresolved or unpinned request');}};
  f.create=()=>createProviderCoveredLoadGuard({moduleApi:f.moduleApi,retained:f.snapshot,io:f.io,builtin:()=>false});
  return f;
}
test('only pinned absent supports-color propagates its original exception and remains non-loading',()=>{
  const f=fixture(),guard=f.create();
  assert.throws(()=>guard.load('supports-color',{filename:caller}),error=>error===f.error);
  assert.equal(guard.approvedAbsences(),1);assert.equal(guard.denied(),0);assert.equal(guard.failureEvidence(),null);
  assert.equal(f.executions,0);assert.doesNotThrow(()=>guard.postflight());
  assert.match(callerBytes.toString('utf8'),/require\('supports-color'\)/); // source observation, not evaluation
});
test('other parents requests errors snapshots or changed caller bytes remain sticky denials',()=>{
  const cases=[f=>({spec:'other-helper',parent:{filename:caller}}),f=>({spec:'supports-color',parent:{filename:path.resolve(retained.root,'other.js')}}),
    f=>{f.error.code='EACCES';return {};},f=>{f.snapshot={...retained,manifestSha256:'a'.repeat(64)};return {};},
    f=>{f.bytes=Buffer.from(callerBytes);f.bytes[0]^=1;return {};},f=>{f.redirect=true;return {};}];
  for(const change of cases){const f=fixture(),v=change(f),guard=f.create();
    assert.throws(()=>guard.load(v.spec??'supports-color',v.parent??{filename:caller}));
    assert.equal(guard.approvedAbsences(),0);assert.equal(guard.denied(),1);assert.equal(f.executions,0);assert.throws(()=>guard.postflight());
    assert.doesNotMatch(providerFailureOutput('SDK',Error('PRIVATE'),guard.failureEvidence()),/PRIVATE|supports-color|Users/);
  }
});
test('a real resolved file or MODULE_NOT_FOUND after filename resolution is never an approved absence',()=>{
  const f=fixture();f.resolution='resolved';const guard=f.create();
  assert.throws(()=>guard.load('supports-color',{filename:caller}),{code:'LOAD_UNPINNED_FILE'});assert.equal(guard.approvedAbsences(),0);
  // Keep the exact alias model, but throw only for the successfully resolved target.
  const original=fixture();const originalRealpath=original.io.realpathSync;original.resolution='resolved';
  original.io.realpathSync=value=>{if(value.endsWith('unexpected.js'))throw original.error;return originalRealpath(value);};
  const other=original.create();assert.throws(()=>other.load('supports-color',{filename:caller}),{code:'LOAD_RESOLUTION'});
  assert.equal(other.failureEvidence().assertion,'REALPATH');assert.equal(other.approvedAbsences(),0);
});
test('caller drift after an approved absence still fails postflight and repeated negative probes are capped',()=>{
  const f=fixture(),guard=f.create();assert.throws(()=>guard.load('supports-color',{filename:caller}),error=>error===f.error);
  f.bytes=Buffer.from(callerBytes);f.bytes[0]^=1;assert.throws(()=>guard.postflight(),{code:'LOAD_CONTENT_DRIFT'});
  const repeated=fixture(),g=repeated.create();for(let i=0;i<16;i++)assert.throws(()=>g.load('supports-color',{filename:caller}),error=>error===repeated.error);
  assert.throws(()=>g.load('supports-color',{filename:caller}),{code:'LOAD_RESOLUTION'});assert.equal(g.approvedAbsences(),16);assert.equal(g.denied(),1);assert.throws(()=>g.postflight());
});
test('resolver capture ignores later substitution and code/filename accessors cannot authorize the negative path',()=>{
  const f=fixture(),guard=f.create();f.moduleApi._resolveFilename=()=>{throw Error('must not use replacement');};
  assert.throws(()=>guard.load('supports-color',{filename:caller}),error=>error===f.error);assert.equal(guard.approvedAbsences(),1);
  for(const kind of ['error','parent']){const f=fixture();let reads=0;let parent={filename:caller};
    if(kind==='error'){f.error={};Object.defineProperty(f.error,'code',{get(){reads++;return 'MODULE_NOT_FOUND';}});}
    else {parent={};Object.defineProperty(parent,'filename',{get(){reads++;return caller;}});}
    const g=f.create();assert.throws(()=>g.load('supports-color',parent));assert.equal(reads,0);assert.equal(g.approvedAbsences(),0);assert.equal(g.denied(),1);
  }
});

test('approved exact google-gax absence preserves its original exception and loads its successful fallback normally',()=>{
  const f=fixture('gax'),guard=f.create();
  assert.throws(()=>guard.load('../../package.json',{filename:gaxCaller}),error=>error===f.error);assert.equal(f.executions,0);
  assert.deepEqual(guard.negativeCounts(),{supportsColor:0,gaxMetadata:1});assert.equal(guard.denied(),0);
  f.resolution='fallback';f.allowPackage=true;assert.equal(guard.load('../../../package.json',{filename:gaxCaller}).version,'6.12.1');
  assert.equal(f.executions,1);assert.doesNotThrow(()=>guard.postflight());
});

test('google-gax exception denies wrong callers requests changed source snapshots and other errors',()=>{
  for(const change of [f=>({spec:'../package.json'}),f=>({parent:caller}),f=>{f.error.code='EACCES';return {};},
    f=>{f.bytes=Buffer.from(gaxBytes);f.bytes[0]^=1;return {};},f=>{f.snapshot={...retained,manifestSha256:'a'.repeat(64)};return {};},f=>{f.redirect=true;return {};}]){
    const f=fixture('gax'),value=change(f),guard=f.create();assert.throws(()=>guard.load(value.spec??'../../package.json',{filename:value.parent??gaxCaller}));
    assert.equal(guard.approvedAbsences(),0);assert.equal(guard.denied(),1);assert.equal(f.executions,0);assert.throws(()=>guard.postflight());
  }
  const cross=fixture('gax'),guard=cross.create();assert.throws(()=>guard.load('supports-color',{filename:gaxCaller}));assert.equal(guard.denied(),1);
});

test('fallback missing content drift or unpinned files never borrow the negative allowance',()=>{
  for(const kind of ['missing','changed','unpinned']){
    const f=fixture('gax'),guard=f.create();assert.throws(()=>guard.load('../../package.json',{filename:gaxCaller}),error=>error===f.error);
    if(kind==='changed'){f.resolution='fallback';f.packageBytes=Buffer.from(gaxPackageBytes);f.packageBytes[0]^=1;}
    if(kind==='unpinned')f.resolution='resolved';
    assert.throws(()=>guard.load('../../../package.json',{filename:gaxCaller}));assert.equal(f.executions,0);assert.equal(guard.denied(),1);assert.throws(()=>guard.postflight());
  }
  const f=fixture('gax'),guard=f.create();assert.throws(()=>guard.load('../../package.json',{filename:gaxCaller}),error=>error===f.error);
  f.resolution='fallback';f.allowPackage=true;guard.load('../../../package.json',{filename:gaxCaller});
  f.packageBytes=Buffer.from(gaxPackageBytes);f.packageBytes[0]^=1;assert.throws(()=>guard.postflight(),{code:'LOAD_CONTENT_DRIFT'});
});

test('two approved edges share one total cap rather than expanding the sixteen-absence boundary',()=>{
  const f=fixture(),guard=f.create();for(let i=0;i<16;i++)assert.throws(()=>guard.load('supports-color',{filename:caller}),error=>error===f.error);
  assert.throws(()=>guard.load('../../package.json',{filename:gaxCaller}),{code:'LOAD_RESOLUTION'});
  assert.equal(guard.approvedAbsences(),16);assert.deepEqual(guard.negativeCounts(),{supportsColor:16,gaxMetadata:0});assert.equal(guard.denied(),1);
});

test('prepared supervisor requires an exact bounded absence count and emits no unchecked pass suffix',()=>{
  const source=fs.readFileSync(new URL('../tools/package6-payroll-review-provider-sdk-run.ps1',import.meta.url),'utf8');
  const pattern=[...source.matchAll(/-cnotmatch '([^']+)'/g)].map(row=>row[1]).find(value=>value.startsWith('\\AP6_PROVIDER_PASS'));
  assert.ok(pattern);const model=new RegExp(pattern.replace(/^\\A/,'^').replace(/\\z$/,'(?![\\s\\S])'));
  const base='P6_PROVIDER_PASS|NATIVE_BINDINGS_3|SYNTHETIC_REFUSAL_1|NO_RPC|APPS_0|ABSENT_SUPPORTS_COLOR_';
  const valid=value=>{const match=model.exec(value);return !!match&&Number(match[1])+Number(match[2])<=16;};
  assert.match(source,/\[int\]\$Matches\[1\]\+\[int\]\$Matches\[2\]/);
  for(let a=0;a<=16;a++)for(let b=0;b<=16;b++)assert.equal(valid(base+a+'|ABSENT_GAX_METADATA_'+b),a+b<=16);
  for(const value of ['17','-1','01','1\n','1|PRIVATE',''])assert.equal(valid(base+value+'|ABSENT_GAX_METADATA_0'),false);
  assert.equal(model.test(base.slice(0,base.indexOf('|ABSENT_'))),false);
});
