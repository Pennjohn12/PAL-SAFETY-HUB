import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {buildPayrollReviewRuntimeSource} from '../tools/package6-payroll-review-runtime-source.mjs';
import {qualifyPayrollReviewNativeProviders} from '../tools/package6-payroll-review-provider-qualifier.mjs';
import {providerRootMatches,verifyProviderManifest,providerFailureOutput,createProviderCoveredLoadGuard} from '../tools/package6-payroll-review-provider-check.mjs';
function fixture(){
  const active=[],credential={synthetic:true};let initialized=0,reads=0,terminated=0,deleted=0;
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const value={bundle:buildPayrollReviewRuntimeSource(),syntheticCredential:credential,
    apps:{getApps:()=>active,initializeApp:(options,name)=>{initialized++;assert.equal(name,'pal-p6-review-provider-sdk-r01');const app={options};active.push(app);return app;},deleteApp:async app=>{deleted++;active.splice(active.indexOf(app),1);}},
    firestore:{getFirestore:app=>({projectId:app.options.projectId,terminate:async()=>{terminated++;}})},
    auth:{getAuth:app=>({app,getUser:()=>{reads++;assert.fail('real Auth RPC is forbidden');}})},
    storage:{getStorage:app=>({app,bucket:name=>{assert.equal(name,'pal-p6-synthetic-provider-bucket');assert.equal(app.options.storageBucket,name);return {name,file:()=>assert.fail('object access forbidden')};}})},
    https:{HttpsError,onCall:(caps,handler)=>{const fn=async()=>assert.fail('HTTP invocation forbidden');fn.run=handler;
      fn.__endpoint={platform:'gcfv2',region:[caps.region],timeoutSeconds:caps.timeoutSeconds,availableMemoryMb:256,minInstances:caps.minInstances,maxInstances:caps.maxInstances,
        concurrency:caps.concurrency,cpu:caps.cpu,serviceAccountEmail:caps.serviceAccount,callableTrigger:{}};return fn;}}};
  return {value,counts:()=>({initialized,reads,terminated,deleted}),active};
}
test('provider qualification composes native-shaped same-app bindings actual runtime and synthetic refusal without RPC ports',async()=>{
  const f=fixture();assert.deepEqual(await qualifyPayrollReviewNativeProviders(f.value),{nativeProviderBindings:3,routes:1,syntheticRefusals:1,backendTouches:0,appsRemaining:0});
  assert.deepEqual(f.counts(),{initialized:1,reads:0,terminated:1,deleted:1});assert.equal(f.active.length,0);
});
test('provider qualification rejects identity and source drift while preserving independent closure failure',async()=>{
  for(const mutate of [f=>f.value.auth.getAuth=()=>({app:{}}),f=>f.value.firestore.getFirestore=()=>({projectId:'pal-safety-hub',terminate:async()=>{}}),
    f=>f.value.storage.getStorage=()=>({app:{}}),f=>f.value.storage.getStorage=app=>({app,bucket:()=>({name:'wrong-bucket'})}),
    f=>{const entry=f.value.bundle.manifest.entry;f.value.bundle={...f.value.bundle,files:{...f.value.bundle.files,[entry]:f.value.bundle.files[entry]+'\n/*drift*/'}};}]){
    const f=fixture();mutate(f);await assert.rejects(qualifyPayrollReviewNativeProviders(f.value),/P6_PROVIDER_PRIMARY_(PROVIDERS|INITIAL)\|CLOSURE_PASS/);assert.equal(f.active.length,0);assert.equal(f.counts().reads,0);
  }
  const f=fixture();f.value.auth.getAuth=()=>{throw Error('PRIVATE provider failure');};f.value.apps.deleteApp=async()=>{throw Error('PRIVATE close failure');};
  await assert.rejects(qualifyPayrollReviewNativeProviders(f.value),e=>e.message==='P6_PROVIDER_PRIMARY_PROVIDERS|CLOSURE_FAILED');
  const blocked=fixture();blocked.value.auth.getAuth=()=>{throw Object.assign(Error('PRIVATE load path'),{code:'LOAD_UNPINNED_FILE'});};
  await assert.rejects(qualifyPayrollReviewNativeProviders(blocked.value),e=>e.code==='LOAD_UNPINNED_FILE'&&e.message==='P6_PROVIDER_PRIMARY_PROVIDERS|CLOSURE_PASS');
});
test('prepared native entry places durable process proof and guards before SDK or in-memory key generation',()=>{
  const source=fs.readFileSync(new URL('../tools/package6-payroll-review-provider-check.mjs',import.meta.url),'utf8');
  const proof=source.indexOf("stage='PROCESS_PROOF'"),guard=source.indexOf('installNativeSdkNetworkDeny(slots)'),loadGuard=source.indexOf("stage='LOAD_GUARD'"),sdk=source.indexOf("stage='SDK'"),key=source.indexOf("stage='SYNTHETIC_CERT'");
  assert.ok(proof>0&&guard>proof&&loadGuard>guard&&sdk>loadGuard&&key>sdk);assert.match(source,/fs\.fsyncSync\(fd\)/);
  assert.match(source,/moduleApi\._resolveFilename/);assert.match(source,/coverage\.get/);assert.match(source,/sourceGuard\.postflight\(\)/);
  assert.ok(source.indexOf("Object.defineProperty(Module,'_resolveFilename'")<sdk);assert.match(source,/resolveFilename\.call\(moduleApi/);
  assert.doesNotMatch(source,/readFileSync\([^\n]*(credential|privateKey)|console\.log\([^\n]*(privateKey|credential|receipt)/);
});
test('covered-load denials stay sticky across caught optional requires and covered bytes are rechecked after native work',()=>{
  const root=path.resolve('synthetic-provider'),file=path.join(root,'a.js');let changed=false,executed=0;
  const retained={root,files:[{path:'a.js',bytes:1,sha256:'known'}],links:[]};
  const io={realpathSync:p=>p,lstatSync:()=>({isFile:()=>true,isSymbolicLink:()=>false,size:1}),readFileSync:()=>changed?'changed':'known'};
  const moduleApi={_resolveFilename:spec=>path.join(root,spec),_load:()=>++executed};
  const guard=createProviderCoveredLoadGuard({moduleApi,retained,io,builtin:()=>false,hash:v=>v});
  assert.equal(guard.load('a.js'),1);assert.doesNotThrow(()=>guard.postflight());
  changed=true;assert.throws(()=>guard.postflight(),{code:'LOAD_CONTENT_DRIFT'});changed=false;
  try{guard.load('uncovered.node');}catch{} // Simulates a dependency swallowing an optional-require failure.
  assert.equal(guard.denied(),1);assert.equal(executed,1);assert.throws(()=>guard.postflight(),{code:'LOAD_UNPINNED_FILE'});
});

test('caught load failures retain their first exact fixed class without executing or exposing private resolution errors',()=>{
  for(const expected of ['LOAD_RESOLUTION','LOAD_UNPINNED_FILE','LOAD_CONTENT_DRIFT']){
    const root=path.resolve('synthetic-provider'),retained={root,files:[{path:'a.js',bytes:1,sha256:'known'}],links:[]};
    let calls=0,executed=0;
    const io={realpathSync:p=>p,lstatSync:()=>({isFile:()=>true,isSymbolicLink:()=>false,size:2}),readFileSync:()=>assert.fail('size drift must stop before reading')};
    const moduleApi={_resolveFilename:()=>{calls++;if(calls>1||expected==='LOAD_RESOLUTION')throw Error('PRIVATE provider path/token');return path.join(root,expected==='LOAD_UNPINNED_FILE'?'missing.node':'a.js');},_load:()=>{executed++;}};
    const guard=createProviderCoveredLoadGuard({moduleApi,retained,io,builtin:()=>false});
    assert.throws(()=>guard.load('synthetic'),{code:expected});
    assert.throws(()=>guard.load('later'),{code:'LOAD_RESOLUTION'});
    assert.equal(guard.denied(),2);assert.equal(executed,0);
    assert.throws(()=>guard.postflight(),error=>{
      assert.equal(error.code,expected);assert.equal(providerFailureOutput('POSTFLIGHT',error),'P6_PROVIDER_FAIL|'+expected);
      assert.doesNotMatch(error.message,/PRIVATE|token|missing/);return true;
    });
  }
});
test('Windows root spellings remain exact and inner manifest digest is not confused with whole-file SHA',()=>{
  const root='C:/Users/JVPAN/retained/node_modules';
  assert.equal(providerRootMatches(root,'c:\\users\\jvpan\\retained\\node_modules','win32'),true);
  assert.equal(providerRootMatches(root,'C:\\Users\\JVPAN\\other\\node_modules','win32'),false);
  assert.equal(providerRootMatches(root,root+'/outside','win32'),false);
  const body={root,files:[{path:'a.js',bytes:1,sha256:'a'.repeat(64)}]},pin=createHash('sha256').update(JSON.stringify(body)).digest('hex');
  const manifest={...body,manifestSha256:pin};verifyProviderManifest(manifest,pin);
  const wholeFileSha=createHash('sha256').update(JSON.stringify(manifest)).digest('hex');assert.notEqual(wholeFileSha,pin);
  assert.throws(()=>verifyProviderManifest(manifest,wholeFileSha));assert.throws(()=>verifyProviderManifest({...manifest,root:root+'/changed'},pin));
});
test('prepared new supervisor pins current inputs and uses independent proof with explicitly revised source limit',()=>{
  const runner=fs.readFileSync(new URL('../tools/package6-payroll-review-provider-sdk-run.ps1',import.meta.url),'utf8');
  const pins=[...runner.matchAll(/\(Join-Path \$repo '([^']+)'\)\s+(\d+)\s+'([a-f0-9]{64})'/g)];assert.ok(pins.length>=20);
  for(const [,name,length,digest]of pins){assert.ok(!name.includes('..'));const bytes=fs.readFileSync(new URL('../'+name.replaceAll('\\','/'),import.meta.url));
    assert.equal(bytes.length,Number(length),name);assert.equal(createHash('sha256').update(bytes).digest('hex'),digest,name);}
  assert.match(runner,/param\(\[switch\]\$ApprovedP6ProviderSdkCheck/);assert.match(runner,/Require-Absent \$root/);
  assert.match(runner,/Invoke-P6ProviderProcessProof/);assert.match(runner,/Get-P6ProviderProofFailure \$proof/);
  assert.match(runner,/P6_PROVIDER_FAILURE_REASON/);
  const proof=fs.readFileSync(new URL('../tools/package6-review-provider-process-proof.ps1',import.meta.url),'utf8');
  assert.match(proof,/\$limit=if\(\$Phase -ceq 'SOURCE'\)\{120000\}else\{30000\}/);
  assert.match(runner,/pal-p6-review-provider-sdk-r04/);assert.doesNotMatch(runner,/pal-p6-review-provider-sdk-r0[123]/);
  assert.match(runner,/package6-provider-supervision-hooks\.ps1/);
  assert.doesNotMatch(runner,/Invoke-Sdk14Process \$node|demo-pal-p6-review-sdk/);
});

test('caught package probe and successful fallback remain denied with exact hash-only first-load association',()=>{
  const root=path.resolve('synthetic-provider'),parentFile=path.join(root,'build/src/metadata.js'),parentBytes=Buffer.from('synthetic parent'),packageBytes=Buffer.from('{}');
  const hash=v=>createHash('sha256').update(v).digest('hex');
  const retained={root,links:[],files:[{path:'build/src/metadata.js',bytes:parentBytes.length,sha256:hash(parentBytes)},{path:'package.json',bytes:2,sha256:hash(packageBytes)}]};
  let executed=0;
  const moduleApi={_resolveFilename:spec=>{if(spec==='../../package.json')throw Object.assign(Error('PRIVATE path/token'),{code:'MODULE_NOT_FOUND'});return path.join(root,'package.json');},_load:()=>{executed++;return {version:'synthetic'};}};
  const guard=createProviderCoveredLoadGuard({moduleApi,retained,builtin:()=>false,io:{realpathSync:p=>p,lstatSync:()=>({isFile:()=>true,isSymbolicLink:()=>false,size:2}),readFileSync:()=>packageBytes}});
  const parent={filename:parentFile};
  assert.throws(()=>guard.load('../../package.json',parent),{code:'LOAD_RESOLUTION'});
  assert.equal(guard.load('../../../package.json',parent).version,'synthetic');assert.equal(executed,1);
  const evidence=guard.failureEvidence();assert.ok(Object.isFrozen(evidence));
  assert.deepEqual(evidence,{version:1,code:'LOAD_RESOLUTION',assertion:'RESOLVE_FILENAME',resolution:'MODULE_NOT_FOUND',parentSha256:hash(parentBytes),specifierSha256:hash('../../package.json'),targetSha256:'NONE'});
  assert.throws(()=>guard.postflight(),error=>{
    const output=providerFailureOutput('POSTFLIGHT',error,evidence);
    assert.equal(output,'P6_PROVIDER_FAIL|LOAD_RESOLUTION|LOAD_V1|LOAD_RESOLUTION|RESOLVE_FILENAME|MODULE_NOT_FOUND|P='+hash(parentBytes)+'|S='+hash('../../package.json')+'|T=NONE');
    assert.doesNotMatch(output,/PRIVATE|token|synthetic-provider|package.json/);assert.ok(Buffer.byteLength(output)<512);return true;
  });
});

test('resolved outside coverage and changed content retain target association without allowing execution',()=>{
  const root=path.resolve('synthetic-provider'),hash=v=>createHash('sha256').update(v).digest('hex');
  for(const code of ['LOAD_UNPINNED_FILE','LOAD_CONTENT_DRIFT']){
    let executions=0;const target=path.join(root,code==='LOAD_UNPINNED_FILE'?'other.js':'a.js');
    const guard=createProviderCoveredLoadGuard({retained:{root,links:[],files:[{path:'a.js',bytes:1,sha256:hash('a')}]},builtin:()=>false,
      moduleApi:{_resolveFilename:()=>target,_load:()=>{executions++;}},io:{realpathSync:p=>p,lstatSync:()=>({isFile:()=>true,isSymbolicLink:()=>false,size:2}),readFileSync:()=>assert.fail('no content read after size drift')}});
    assert.throws(()=>guard.load('./a.js',{}),{code});assert.equal(executions,0);
    const evidence=guard.failureEvidence();assert.equal(evidence.code,code);assert.equal(evidence.resolution,'RESOLVED');assert.equal(evidence.parentSha256,'NONE');
    assert.equal(evidence.targetSha256,hash(process.platform==='win32'?path.win32.resolve(target).toLowerCase():path.resolve(target)));
    assert.throws(()=>guard.postflight(),{code});
  }
});

test('malformed load diagnostic fields and getters never print arbitrary content or bypass fixed denial',()=>{
  const base={version:1,code:'LOAD_RESOLUTION',assertion:'RESOLVE_FILENAME',resolution:'MODULE_NOT_FOUND',parentSha256:'NONE',specifierSha256:'a'.repeat(64),targetSha256:'NONE'};
  let getters=0;const getter={...base};Object.defineProperty(getter,'specifierSha256',{get(){getters++;throw Error('PRIVATE');}});
  for(const value of [getter,{...base,extra:'PRIVATE'},{...base,code:'PRIVATE'},{...base,assertion:'PRIVATE'},{...base,assertion:'FILE_SIZE'},{...base,resolution:'RESOLVED'},{...base,parentSha256:'a'.repeat(64)+'\n'},{...base,specifierSha256:'PRIVATE'}]){
    assert.equal(providerFailureOutput('LOAD_RESOLUTION',Error('PRIVATE'),value),'P6_PROVIDER_FAIL|LOAD_RESOLUTION');
  }
  assert.equal(getters,0);
});

test('each first covered-load assertion has distinct sanitized evidence and no original load after rejection',()=>{
  const root=path.resolve('synthetic-provider'),target=path.join(root,'a.js');
  for(const assertion of ['RESOLVE_FILENAME','REALPATH','COVERAGE','FILE_STAT','FILE_TYPE','FILE_SIZE','FILE_READ','FILE_HASH']){
    let executions=0,privateCodeReads=0;
    const failure={};Object.defineProperty(failure,'code',{get(){privateCodeReads++;throw Error('PRIVATE');}});
    const moduleApi={_resolveFilename:()=>{if(assertion==='RESOLVE_FILENAME')throw failure;return target;},_load:()=>{executions++;}};
    const io={realpathSync:p=>{if(assertion==='REALPATH')throw failure;return p;},lstatSync:()=>{if(assertion==='FILE_STAT')throw failure;return {isFile:()=>assertion!=='FILE_TYPE',isSymbolicLink:()=>false,size:assertion==='FILE_SIZE'?2:1};},
      readFileSync:()=>{if(assertion==='FILE_READ')throw failure;return Buffer.from('a');}};
    const retained={root,links:[],files:assertion==='COVERAGE'?[]:[{path:'a.js',bytes:1,sha256:'a'.repeat(64)}]};
    const guard=createProviderCoveredLoadGuard({moduleApi,retained,io,builtin:()=>false,hash:()=>assertion==='FILE_HASH'?'b'.repeat(64):'a'.repeat(64)});
    assert.throws(()=>guard.load('./a.js',{filename:target}));assert.equal(executions,0);assert.equal(privateCodeReads,0);
    const evidence=guard.failureEvidence();assert.equal(evidence.assertion,assertion);
    const output=providerFailureOutput('POSTFLIGHT',Error('PRIVATE'),evidence);assert.ok(output.includes('|'+assertion+'|'));assert.ok(Buffer.byteLength(output)<512);assert.doesNotMatch(output,/PRIVATE|Users|synthetic-provider/);
    assert.throws(()=>guard.postflight());
  }
});
test('failure formatter preserves only fixed primary closure tuples without getters provider text or injected lines',()=>{
  for(const primary of ['INITIAL','APP','PROVIDERS','RUNTIME','DISABLED','ENABLED_REFUSAL','NONE'])for(const closure of ['PASS','FAILED']){
    const message='P6_PROVIDER_PRIMARY_'+primary+'|CLOSURE_'+closure;
    assert.equal(providerFailureOutput('QUALIFICATION',Error(message)),'P6_PROVIDER_FAIL|QUALIFICATION|'+message);
  }
  let touched=0;const getter={};Object.defineProperty(getter,'message',{get(){touched++;throw Error('PRIVATE');}});
  for(const error of [getter,Error('PRIVATE token'),Error('P6_PROVIDER_PRIMARY_APP|CLOSURE_PASS\n'),{message:{toString(){throw Error('PRIVATE');}}}])assert.equal(providerFailureOutput('QUALIFICATION',error),'P6_PROVIDER_FAIL|QUALIFICATION');
  assert.equal(touched,0);assert.equal(providerFailureOutput('PRIVATE',Error('PRIVATE')),'P6_PROVIDER_FAIL|SCOPE');
  assert.equal(providerFailureOutput('QUALIFICATION',Object.assign(Error('P6_PROVIDER_PRIMARY_PROVIDERS|CLOSURE_PASS'),{code:'LOAD_UNPINNED_FILE'})),
    'P6_PROVIDER_FAIL|LOAD_UNPINNED_FILE|P6_PROVIDER_PRIMARY_PROVIDERS|CLOSURE_PASS');
  for(const code of ['LOAD_ALIAS_DRIFT','LOAD_RESOLUTION','LOAD_UNPINNED_FILE','LOAD_CONTENT_DRIFT'])assert.equal(providerFailureOutput(code,Error('PRIVATE')),'P6_PROVIDER_FAIL|'+code);
});

test('prepared source diagnostics separate inventory summary flush and natural exit without timers or forced exit',()=>{
  const source=fs.readFileSync(new URL('../tools/package6-payroll-review-provider-check.mjs',import.meta.url),'utf8');
  assert.match(source,/source\.trace\.jsonl/);assert.match(source,/process\.hrtime\.bigint/);
  for(const stage of ['INPUTS_VERIFIED','BUNDLE_BUILT','INVENTORY_PROGRESS','INVENTORY_COMPLETE','MANIFEST_PERSISTED','SUMMARY_QUEUED','SUMMARY_FLUSHED','BEFORE_EXIT','EXIT'])assert.ok(source.includes("'"+stage+"'"));
  assert.match(source,/process\.once\('beforeExit'/);assert.match(source,/process\.once\('exit'/);
  assert.match(source,/process\.stdout\.write\(JSON\.stringify\(summary\)\+'\\n',error=>/);
  assert.doesNotMatch(source,/setInterval|setTimeout|process\.exit\(/);
  assert.match(source,/buildRetainedProviderSourceManifest\(fs,totals=>sourceTrace\.record/);
});
