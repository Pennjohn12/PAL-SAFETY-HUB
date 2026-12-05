// Offline parse-only checks. No SDK, module linking/evaluation or IO ports.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildUploadFlowRuntimeImportClosure,UPLOAD_FLOW_IMPORT_SOURCE_PINS} from '../tools/package6-upload-flow-runtime-import-closure.mjs';
const read=name=>fs.readFileSync(new URL('../'+name,import.meta.url));
const denied={message:'P6_UPLOAD_IMPORT_CLOSURE_DENIED'};
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');

test('upload import closure inventories the actual static ESM, createRequire and six-file factory graph',()=>{
  const result=buildUploadFlowRuntimeImportClosure();
  assert.equal(result.executionReady,false);assert.equal(result.nativeQualified,false);
  assert.equal(result.cleanupReady,false);assert.equal(result.transportVerified,false);
  assert.equal(result.sourceToRuntimeBindingQualified,false);
  assert.equal(result.sourcePins.length,Object.keys(UPLOAD_FLOW_IMPORT_SOURCE_PINS).length);
  assert.equal(result.factory.nodes.length,6);
  for(const graph of [result.runtime,result.host,result.builders,result.factory]){
    assert.equal(graph.staticImportsClosed,true);assert.equal(graph.literalRequiresClosed,true);
    assert.ok(graph.nodes.length>0);
    const names=new Set(graph.nodes.map(node=>node.path));
    for(const edge of graph.edges)assert.ok(edge.builtin?graph.builtins.includes(edge.to):names.has(edge.to));
    for(const node of graph.nodes){assert.match(node.sha256,/^[a-f0-9]{64}$/);assert.ok(node.bytes>0);}
  }
  const policy='functions-public-intake/initial-scan-policy.js';
  for(const from of ['plan','object-readback','copy-contract'])assert.ok(result.runtime.edges.some(edge=>
    edge.from===`tools/package6-upload-flow-runtime-${from}.mjs`&&edge.to===policy&&edge.kind==='require'));
  assert.ok(result.factory.edges.some(edge=>edge.specifier==='./sensitive-vault-policy'&&edge.to==='functions-public-intake/sensitive-vault-policy.js'));
  assert.ok(result.runtime.builtins.includes('node:module'));assert.ok(result.factory.builtins.includes('crypto'));
  assert.ok(Object.isFrozen(result));assert.ok(Object.isFrozen(result.runtime.edges));
  assert.ok(Object.isFrozen(result.dynamicFilesystemReads.uninvoked[0]));
});

test('upload import closure separates source build reads and unclosed external SDK reads',()=>{
  const reads=[];const result=buildUploadFlowRuntimeImportClosure(name=>{reads.push(name);return read(name);});
  assert.equal(result.buildTimeInputs.length,8);
  for(const input of result.buildTimeInputs){
    assert.equal(input.sha256,UPLOAD_FLOW_IMPORT_SOURCE_PINS[input.path]);
    assert.equal(input.disposition,'HASHED_SOURCE_ONLY_NOT_IMPORTED_OR_EXECUTED');
  }
  // Legacy configured entry is a derivation input, not an execution root.
  assert.ok(result.buildTimeInputs.some(row=>row.path==='functions-public-intake/index.js'));
  assert.ok(!result.runtime.nodes.some(row=>row.path==='functions-public-intake/index.js'));
  assert.equal(result.dynamicFilesystemReads.closed,false);
  assert.deepEqual(result.dynamicFilesystemReads.uninvoked.map(row=>row.method),
    ['inspectUploadOwnedStreamSource','inspectUploadMutationSeams','inspectUploadOwnedDeleteSource','inspectUploadFlowFirestoreRouteSource','inspectUploadFlowHostSettingsSource',
      'buildUploadRecoveryClosure','buildRetentionContainmentCandidate','buildLegacyBackendSource','buildLegacyIncidentCandidates']);
  assert.ok(result.dynamicFilesystemReads.uninvoked.every(row=>row.closed===false));
  assert.ok(result.missing.includes('EXACT_EXECUTION_APPROVAL'));
  assert.ok(result.missing.includes('DYNAMIC_FILESYSTEM_AND_SDK_DEPENDENCY_CLOSURE'));
  assert.equal(reads.length,Object.keys(UPLOAD_FLOW_IMPORT_SOURCE_PINS).length*2);
  assert.ok(reads.every(name=>Object.hasOwn(UPLOAD_FLOW_IMPORT_SOURCE_PINS,name)));
  assert.ok(reads.every(name=>!name.includes('node_modules')&&!name.includes('Temp')));
});

test('upload import closure rejects changed, unresolved, escaping, external and dynamic imports by exact source pin',()=>{
  const name='tools/package6-upload-flow-runtime-plan.mjs';
  const original=read(name).toString('utf8');
  for(const injection of ["import '../missing.mjs';", "import '../../../outside.mjs';",
    "import 'firebase-admin';", "import('node:fs');", "require(process.env.PATH);",
    "const loader=createRequire(import.meta.url);loader('../outside.js');"]){
    const changed=Buffer.from(injection+'\n'+original);
    assert.notEqual(sha(changed),UPLOAD_FLOW_IMPORT_SOURCE_PINS[name]);
    assert.throws(()=>buildUploadFlowRuntimeImportClosure(path=>path===name?changed:read(path)),denied);
  }
});

test('upload import closure does not link, evaluate or run discovered initialization',()=>{
  let executions=0;const originals=[];
  const blocked=()=>{executions++;throw Error('MODULE_EXECUTION_FORBIDDEN');};
  // Guard both the ESM traversal and the reviewed builders' CJS syntax checks.
  for(const [prototype,names] of [[vm.SourceTextModule.prototype,['link','evaluate']],
    [vm.Script.prototype,['runInContext','runInThisContext','runInNewContext']]]){
    for(const name of names){const own=Object.getOwnPropertyDescriptor(prototype,name);
      originals.push([prototype,name,own]);Object.defineProperty(prototype,name,{value:blocked,configurable:true});}
  }
  try{
    const result=buildUploadFlowRuntimeImportClosure();assert.equal(result.factory.nodes.length,6);
    assert.equal(result.host.roots.length,6);assert.equal(result.dynamicCompilation.executed,false);
    const key='tools/package6-upload-flow-runtime-plan.mjs';
    const poisoned=Buffer.from('throw Error("INITIALIZATION_MUST_NOT_EXECUTE");\n'+read(key));
    assert.throws(()=>buildUploadFlowRuntimeImportClosure(name=>name===key?poisoned:read(name)),denied);
    assert.equal(executions,0);
  }finally{for(const [prototype,name,own] of originals){if(own)Object.defineProperty(prototype,name,own);else delete prototype[name];}}
});

test('upload host closure covers actual entry driver route provider and their real loader helpers',()=>{
  const result=buildUploadFlowRuntimeImportClosure();
  assert.equal(result.baseline,'2f12f0b760cc399d8adcc03457c98400d427f18a');
  assert.deepEqual(result.host.roots,['tools/package6-upload-flow-runtime-entry.mjs','tools/package6-upload-flow-runtime-driver.mjs',
    'tools/package6-upload-flow-runtime-firestore-route.mjs','tools/package6-upload-flow-runtime-provider-binding.mjs',
    'tools/package6-upload-flow-runtime-host.mjs','tools/package6-upload-flow-runtime-host-scope.mjs']);
  assert.equal(result.sourcePins.length,42);assert.equal(result.host.nodes.length,36);
  for(const name of [...result.host.roots,'tests/helpers/package6-upload-flow-fixture.mjs',
    'tools/package6-upload-recovery-closure.mjs','tools/package6-retention-containment-candidate.mjs']){
    assert.ok(result.host.nodes.some(row=>row.path===name&&row.sha256===UPLOAD_FLOW_IMPORT_SOURCE_PINS[name]));
  }
  assert.ok(result.host.edges.some(row=>row.from==='tools/package6-upload-flow-runtime-driver.mjs'&&row.to==='tests/helpers/package6-upload-flow-fixture.mjs'));
  assert.ok(result.host.edges.some(row=>row.from==='tests/helpers/package6-upload-flow-fixture.mjs'&&row.to==='tools/package6-upload-recovery-closure.mjs'));
  assert.ok(result.host.builtins.includes('node:events'));
  assert.equal(result.dynamicCompilation.executed,false);assert.equal(result.dynamicCompilation.genericLoaderVerified,false);
  assert.equal(result.dynamicCompilation.sites.length,2);
  assert.equal(result.dynamicCompilation.sites[0].generatedSha256,result.runtime.nodes.find(row=>row.path===result.runtime.roots[0]).sha256);
  assert.equal(result.dynamicCompilation.sites[1].inventoryRoot,result.factory.roots[0]);
  assert.ok(result.missing.includes('PREIMPORT_HOST_PIN_ENFORCEMENT'));
  assert.ok(result.dynamicFilesystemReads.uninvoked.some(row=>row.method==='buildRetentionContainmentCandidate'&&row.closed===false));
});

test('upload host closure refuses root drift unknown imports aliases and loader replacement before execution',()=>{
  const changes=[
    ['tools/package6-upload-flow-runtime-entry.mjs',"import './not-captured.mjs';"],
    ['tools/package6-upload-flow-runtime-driver.mjs',"import x from 'firebase-admin';"],
    ['tools/package6-upload-flow-runtime-provider-binding.mjs',"import 'events';"],
    ['tools/package6-upload-flow-runtime-firestore-route.mjs',"import './package6-upload-flow-runtime-plan.mjs?alias';"],
    ['tests/helpers/package6-upload-flow-fixture.mjs',"import '../../../outside.mjs';"],
    ['tests/helpers/package6-upload-flow-fixture.mjs',"const alias = globalThis.require; alias('firebase-admin');"],
    ['tools/package6-upload-recovery-closure.mjs',"import('node:fs');"],
    ['tools/package6-upload-flow-runtime-host.mjs',"import admin from 'firebase-admin';"],
    ['tools/package6-upload-flow-runtime-host-scope.mjs',"import './package6-upload-flow-runtime-host.mjs?alternate';"]
  ];
  for(const [name,injection] of changes){
    const bytes=Buffer.from(injection+'\n'+read(name));
    assert.notEqual(sha(bytes),UPLOAD_FLOW_IMPORT_SOURCE_PINS[name]);
    assert.throws(()=>buildUploadFlowRuntimeImportClosure(path=>path===name?bytes:read(path)),denied);
  }
  // Exact-pin refusal, not a general loader/alias parser or execution guard.
});

test('upload final host closure inventories construction source and three SDK inspections without executing them',()=>{
  const reads=[];const result=buildUploadFlowRuntimeImportClosure(name=>{reads.push(name);return read(name);});
  const host='tools/package6-upload-flow-runtime-host.mjs',scope='tools/package6-upload-flow-runtime-host-scope.mjs';
  for(const target of ['tools/package6-upload-flow-runtime-entry.mjs','tools/package6-upload-flow-runtime-driver.mjs',scope]){
    assert.ok(result.host.edges.some(edge=>edge.from===host&&edge.to===target&&edge.kind==='import'));
  }
  assert.ok(result.host.edges.some(edge=>edge.from===scope&&edge.to==='tools/package6-upload-flow-runtime-firestore-route.mjs'));
  const open=result.dynamicFilesystemReads.uninvoked.find(row=>row.method==='inspectUploadFlowHostSettingsSource');
  assert.equal(open.source,scope);assert.equal(open.closed,false);assert.equal(open.declaredSources.length,3);
  const source=read(scope).toString('utf8');
  assert.deepEqual(open.declaredSources.map(row=>row.module),['firebase-admin@14.5.0','@google-cloud/storage@8.4.0','@google-cloud/firestore@9.3.1']);
  for(const row of open.declaredSources){assert.equal(row.inspected,false);assert.ok(source.includes(row.sha256));assert.ok(source.includes(row.file));assert.ok(source.includes('bytes:'+row.bytes));}
  assert.ok(reads.every(name=>Object.hasOwn(UPLOAD_FLOW_IMPORT_SOURCE_PINS,name)&&!name.includes('node_modules')));
  assert.equal(result.executionReady,false);assert.equal(result.nativeQualified,false);assert.equal(result.sourceToRuntimeBindingQualified,false);
  assert.ok(Object.isFrozen(open.declaredSources[0]));assert.equal(result.dynamicCompilation.executed,false);
});

test('upload import closure refuses missing files, wrong bytes, nonbuffers and unavailable parser',()=>{
  const key='functions-public-intake/sensitive-vault-policy.js';
  for(const value of [Buffer.from('wrong bytes'),Buffer.alloc(131073),read(key).toString('utf8'),null]){
    assert.throws(()=>buildUploadFlowRuntimeImportClosure(name=>name===key?value:read(name)),denied);
  }
  assert.throws(()=>buildUploadFlowRuntimeImportClosure(()=>{throw Error('private source details');}),denied);
  assert.throws(()=>buildUploadFlowRuntimeImportClosure(null),denied);
  const original=vm.SourceTextModule;
  try{vm.SourceTextModule=undefined;assert.throws(()=>buildUploadFlowRuntimeImportClosure(),denied);}
  finally{vm.SourceTextModule=original;}
});

test('upload import closure snapshots caller buffers and rejects source drift across generation',()=>{
  const key='functions-public-intake/initial-scan-policy.js';let seen=0;
  assert.throws(()=>buildUploadFlowRuntimeImportClosure(name=>{
    const value=read(name);if(name===key&&++seen===2)value[0]^=1;return value;
  }),denied);
  const buffers=new Map();let calls=0;
  assert.throws(()=>buildUploadFlowRuntimeImportClosure(name=>{
    if(calls++===Object.keys(UPLOAD_FLOW_IMPORT_SOURCE_PINS).length)buffers.get(key)[0]^=1;
    if(!buffers.has(name))buffers.set(name,read(name));return buffers.get(name);
  }),denied);
});
