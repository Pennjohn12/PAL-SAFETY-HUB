// Only source parsing/diffs and injected lifecycle models. No generated child
// linking/evaluation, SDK, actual loader hooks, key generation, PS or process.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildDocumentFirestoreQualificationSource,qualifyDocumentFirestoreHostBindings,DOCUMENT_FIRESTORE_QUALIFICATION_PINS} from '../tools/package6-document-flow-runtime-firestore-qualification-source.mjs';
const hash=value=>createHash('sha256').update(value).digest('hex');
const read=name=>fs.readFileSync(new URL('../tools/'+name,import.meta.url));
const built=buildDocumentFirestoreQualificationSource();
const credential=()=>Object.freeze({client_email:'synthetic-firestore-host@example.invalid',private_key:'-----BEGIN PRIVATE KEY-----\nSYNTHETIC-MODEL-ONLY\n-----END PRIVATE KEY-----\n'});
function model(fault={}){
  const calls=[];let db,hostClosed=false,closed=false,installed=false,collected=false;
  class Firestore{
    constructor(settings){calls.push('client');if(fault.client)throw Error('private client failure must not echo');
      this._projectId=settings.projectId;this._databaseId=settings.databaseId;this._settings={...settings};db=this;
      if(fault.credentials)this._settings.credentials={};
      if(fault.ambient)this._settings.keyFilename='unapproved';
    }
    async terminate(){calls.push('terminate');if(fault.terminate)throw Error('private termination failure');}
  }
  const modules={'index.js':{Firestore}};for(let n=0;n<14;n++)modules['memory-'+n]={};
  const host={valueContract:{snapshotValue:()=>{}},diagnostic:()=>({phase:'PREPARED',unsafe:false,closed:hostClosed}),
    close(){calls.push('host-close');if(fault.hostClose)throw Error('close failed');hostClosed=true;}};
  const loader={
    install(){calls.push('install');installed=true;if(fault.install)throw Object.assign(Error('native original denial'),{code:'LOAD_CONTENT_DRIFT'});},
    collect(){calls.push('collect');if(fault.collect)throw Error('collection failed');collected=true;return modules;},
    assertCurrent(){calls.push('assert');if(fault.assert)throw Error('postflight failed');},
    prepareHost(input){calls.push('prepare');assert.equal(input.db,db);assert.equal(input.qualificationMaxAttempts,1);if(fault.prepare)throw Error('host failed');return host;},
    close(){calls.push('loader-close');closed=true;if(fault.loaderClose)throw Error('restoration failed');},
    diagnostic:()=>({phase:closed?'CLOSED':collected?'COLLECTED':'ACTIVE',unsafe:closed&&!!fault.unsafe,pending:0,requiredExports:collected?15:0,
      ownedHookCount:installed&&!fault.hooks?4:0,restoredHookCount:closed&&installed?4:0})
  };
  return {loader,calls,get db(){return db;}};
}

test('fresh source capsule is unlinked, uses exact same guard and does not repeat registration',()=>{
  const module=new vm.SourceTextModule(built.child);assert.equal(module.status,'unlinked');
  assert.ok(module.dependencySpecifiers.some(name=>name.endsWith('package6-document-flow-runtime-firestore-loader-source.mjs')));
  assert.ok(module.dependencySpecifiers.some(name=>name.endsWith('package6-document-flow-runtime-firestore-qualification-source.mjs')));
  assert.ok(!built.child.includes('qualifyDocumentInitiationNativeProviders'));
  assert.ok(!built.child.includes("load('firebase-admin/app')"));assert.ok(!built.child.includes('NATIVE_BINDINGS_3'));
  const prior=read('package6-document-provider-r04-check.mjs').toString('utf8');
  const extract=text=>text.slice(text.indexOf('export function createProviderCoveredLoadGuard('),text.indexOf('export function providerFailureOutput('));
  assert.equal(extract(built.child),extract(prior),'existing source guard remains byte-identical');
  assert.ok(built.child.includes('P6_DOCUMENT_FIRESTORE_HOST_PASS|EXPORTS_15|HOST_PREPARED_1|CLIENT_CLOSED_1|HOOKS_RESTORED_4|NO_RPC|JOURNEY_UNQUALIFIED'));
  assert.equal(built.manifest.bundleSha256,'0f693bde6dd61798b7601f6fc99396de0a94695793ade0282f43c94c294930d7');
  assert.equal(built.manifest.files,44);assert.equal(built.manifest.routes,11);
  for(const key of ['approved','executed','materialized','rootCreated','attemptMarkerCreated','nativeQualified','executionReady','ownershipCredit','cleanupReady'])assert.equal(built.manifest[key],false);
});

test('fresh supervisor pins every new input and preserves one-run process ownership and budgets',()=>{
  for(const key of ['child','proof','runner']){
    assert.equal(Buffer.byteLength(built[key]),built.manifest[key+'Bytes']);assert.equal(hash(built[key]),built.manifest[key+'Sha256']);
  }
  assert.ok(built.runner.includes(built.manifest.childSha256));assert.equal(built.runner.split(built.manifest.proofSha256).length,3);
  assert.match(built.runner,/ApprovedP6DocumentFirestoreHostCheck.*ApprovedP6PowerShellCandidate/);
  assert.ok(built.runner.includes('Require-Absent $root'));assert.match(built.runner,/FileMode\]::CreateNew/);
  assert.ok(built.runner.includes('package6-document-firestore-host-r02-run.ps1'));
  assert.ok(built.proof.includes("$limit=if($Phase -ceq 'SOURCE'){120000}else{30000}"));
  assert.ok(built.proof.includes('Confirm-P6ProviderProcessAbsent'));
  assert.ok(built.runner.includes('P6_PROVIDER_SHUTDOWN_OR_PROCESS_UNCERTAIN'));
  assert.equal(built.manifest.sourceBytesPerStream,1048576);assert.equal(built.manifest.sdkBytesPerStream,65536);
  assert.equal(built.proof,read('package6-document-provider-r04-proof.ps1').toString('utf8')
    .replace('pal-p6-document-provider-sdk-r04','pal-p6-document-firestore-host-r02').replace('# Fresh document r04 proposal:','# Fresh Firestore host r02 proposal:'));
  for(const row of built.manifest.extraPins){const bytes=fs.readFileSync(new URL('../'+row.path,import.meta.url));
    assert.equal(bytes.length,row.bytes);assert.equal(hash(bytes),row.sha256);assert.ok(built.runner.includes(row.sha256));}
});

test('future credentials are explicitly synthetic and network deny precedes all SDK loading',()=>{
  const c=built.child;
  assert.ok(c.indexOf('installNativeSdkNetworkDeny(slots)')<c.indexOf('sourceGuard=createProviderCoveredLoadGuard({moduleApi:Module,retained})'));
  assert.ok(c.indexOf('Object.freeze({client_email:')<c.indexOf('await qualifyDocumentFirestoreHostBindings'));
  assert.ok(c.includes("client_email:'synthetic-firestore-host@example.invalid',private_key:privateKey"));
  assert.ok(c.includes('finally{credential=null;}'));assert.ok(c.includes('modulusLength:2048'));
  for(const key of ['GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN','NODE_OPTIONS','FIRESTORE_EMULATOR_HOST','HTTP_PROXY'])assert.ok(c.includes("'"+key+"'"));
  assert.ok(c.includes("env.METADATA_SERVER_DETECTION!=='none'"));assert.ok(c.includes("env.PAL_P6_PROVIDER_MODE!=='NO_RPC'"));
  assert.ok(!c.includes('applicationDefault('));assert.ok(!c.includes('getFirestore(app)'));
});

test('source or helper drift denies new assembly without touching old consumed files',()=>{
  for(const name of Object.keys(DOCUMENT_FIRESTORE_QUALIFICATION_PINS))assert.throws(()=>buildDocumentFirestoreQualificationSource(n=>n===name?Buffer.concat([read(n),Buffer.from('\n')]):read(n)));
  for(const[name,[length,pin]]of Object.entries(DOCUMENT_FIRESTORE_QUALIFICATION_PINS)){const bytes=read(name);assert.equal(bytes.length,length);assert.equal(hash(bytes),pin);}
  for(const [name,bytes,pin]of [
    ['check.mjs',18119,'d30dfb324a4884087bad04cd4e3bd1c3a1c36c6003ad60f43db2aa7c996d68ad'],
    ['proof.ps1',7996,'d12915c7a57104801c52cad4bb70cb096a4998a5f8c9e9aa58a105781d015220'],
    ['run.ps1',22764,'1c14f0a692e53a8000ddfbe2828f8ed43885c6280ee2b3c1f6813ec467fd8394']
  ]){const historical=read('package6-document-firestore-host-r01-'+name);assert.equal(historical.length,bytes);assert.equal(hash(historical),pin);}
  assert.equal(built.manifest.root,'C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-firestore-host-r02');
  for(const key of ['child','proof','runner'])assert.ok(!built[key].includes('pal-p6-document-firestore-host-r01'));
  assert.ok(built.runner.includes('680533508b7d6e8005830c5510e9b240691e88e1aa218fd0060e694f2bfd6331'));
  assert.ok(!built.runner.includes('2262eb0edbf90157b9b1c1480320fd3a437638f5eb0bf4465f1dcf8da4877a1c'));
});

test('injected lifecycle prepares only same owned client/host then closes before restoring hooks',async()=>{
  const x=model(),c=credential();const result=await qualifyDocumentFirestoreHostBindings({loader:x.loader,credential:c});
  assert.equal(x.db._settings.credentials,c);assert.equal(x.db._settings.preferRest,false);assert.equal(x.db._settings.maxIdleChannels,0);
  assert.deepEqual(x.calls,['install','collect','assert','client','assert','prepare','assert','host-close','terminate','assert','loader-close']);
  assert.equal(result.exports,15);assert.equal(result.hostPrepared,1);assert.equal(result.clientClosed,1);assert.equal(result.backendCalls,0);
  for(const key of ['nativeQualified','executionReady','ownershipCredit','cleanupReady','journeyQualified'])assert.equal(result[key],false);
});

test('missing, ambient or substituted credentials cannot yield a prepared native-host result',async()=>{
  for(const c of [undefined,{},Object.freeze({...credential(),client_email:'real@example.com'}),Object.freeze({...credential(),keyFilename:'unapproved'})]){
    const x=model();await assert.rejects(qualifyDocumentFirestoreHostBindings({loader:x.loader,credential:c}),/PRIMARY_SCOPE/);assert.ok(!x.calls.includes('install'));assert.ok(!x.db);
  }
  for(const fault of [{credentials:true},{ambient:true}]){
    const x=model(fault);await assert.rejects(qualifyDocumentFirestoreHostBindings({loader:x.loader,credential:credential()}),/PRIMARY_CLIENT/);
    assert.ok(x.calls.includes('terminate'));assert.ok(!x.calls.includes('prepare'));
  }
  const hooks=model({hooks:true});await assert.rejects(qualifyDocumentFirestoreHostBindings({loader:hooks.loader,credential:credential()}),/PRIMARY_EXPORTS/);
  assert.ok(!hooks.calls.includes('client'));
});

test('every setup failure is sanitized with closure separately preserved, never a success stamp',async()=>{
  for(const [fault,stage]of [['install','INSTALL'],['collect','EXPORTS'],['client','CLIENT'],['prepare','HOST']]){
    const x=model({[fault]:true});await assert.rejects(qualifyDocumentFirestoreHostBindings({loader:x.loader,credential:credential()}),error=>{
      assert.match(error.message,new RegExp('^P6_FIRESTORE_HOST_PRIMARY_'+stage+'\\|CLOSURE_PASS$'));
      if(fault==='install')assert.equal(error.code,'LOAD_CONTENT_DRIFT');return true;
    });assert.ok(x.calls.includes('loader-close'));
  }
  const x=model({prepare:true,terminate:true});await assert.rejects(qualifyDocumentFirestoreHostBindings({loader:x.loader,credential:credential()}),/PRIMARY_HOST\|CLOSURE_FAILED/);
});

test('host, client, postflight and hook restoration failures keep native acceptance closed',async()=>{
  for(const fault of ['hostClose','terminate','loaderClose','unsafe']){
    const x=model({[fault]:true});await assert.rejects(qualifyDocumentFirestoreHostBindings({loader:x.loader,credential:credential()}),/PRIMARY_NONE\|CLOSURE_FAILED/);
    assert.ok(x.calls.includes('terminate'));assert.ok(x.calls.includes('loader-close'));
  }
  const x=model({assert:true});await assert.rejects(qualifyDocumentFirestoreHostBindings({loader:x.loader,credential:credential()}),/PRIMARY_EXPORTS\|CLOSURE_FAILED/);
});
