// Actual generated runtime/controller/transport against the established model.
// Loader, constructor, settings normalization and terminate are fake ports;
// no native SDK, credential generation, filesystem IO, process or listener.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const file=new URL('./package6-document-intake-runtime-owned.test.mjs',import.meta.url),text=fs.readFileSync(file,'utf8');
assert.equal(createHash('sha256').update(text).digest('hex'),'bfda16d34773e2bbc14aa8ced7612a07eb6eec2e8eb79a5c6637351c978b0fa9');
const cut=text.indexOf('\nconst {createDocumentHookHostFixture:fixture}=await import(');assert.ok(cut>0);
let prefix=text.slice(0,cut).replace(/(?<!['"])import\.meta\.url/g,JSON.stringify(file.href));
prefix=prefix.replace(/from '\.\.\/tools\/([^']+)'/g,(_,name)=>`from '${new URL('../tools/'+name,import.meta.url).href}'`);
const url=s=>'data:text/javascript;base64,'+Buffer.from(s).toString('base64');
const prepared=await import(url(prefix+'\nexport {source};'));
const once=(s,a,b)=>{assert.equal(s.split(a).length,2,a.slice(0,60));return s.replace(a,()=>b);};
let source=prepared.source;
source=once(source,'createDocumentIntakeOwnedRuntime as createDocumentIntakeRuntimeController','createDocumentIntakeNativeRuntime as createDocumentIntakeRuntimeController');
source=once(source,'package6-document-intake-runtime-owned.mjs','package6-document-intake-runtime-native-client.mjs');
source=once(source,'holdFinalStream=false','holdFinalStream=false,nativeOptions=()=>{},terminateError=false,loaderCloseError=false');
source=once(source,'constructor(){this.projectId=plan.project;',`constructor(options){nativeOptions(options);this._settings={...options,servicePath:'127.0.0.1',port:8095};delete this._settings.host;nativeConstructions++;this.projectId=plan.project;`);
source=once(source,'this._databaseId=undefined;','this._databaseId=options.databaseId;');
source=once(source,"    _settings={grpcOptions:{'grpc.enable_retries':0}};",'    async terminate(){nativeTerminations++;events.push(\'model-client-terminate\');if(terminateError)throw Error(\'SYNTHETIC_TERMINATE_FAILURE\');}');
source=once(source,'  const db=new Db();','  let db,nativeConstructions=0,nativeTerminations=0,loaderPhase=\'PREPARED\';');
source=once(source,'  const controller=createDocumentIntakeRuntimeController({startedAtMs,db,modules,',`  const credential=Object.freeze({client_email:'synthetic-firestore-host@example.invalid',private_key:'-----BEGIN PRIVATE KEY-----\\nSYNTHETIC\\n-----END PRIVATE KEY-----\\n'});
  const loader={install(){assert.equal(loaderPhase,'PREPARED');loaderPhase='ACTIVE';},collect(){assert.equal(loaderPhase,'ACTIVE');loaderPhase='COLLECTED';return modules;},
    assertCurrent(){assert.notEqual(loaderPhase,'CLOSED');return true;},close(){events.push('model-loader-close');loaderPhase='CLOSED';if(loaderCloseError)throw Error('SYNTHETIC_LOADER_CLOSE_FAILURE');},
    diagnostic:()=>({phase:loaderPhase,unsafe:false,pending:0,requiredExports:15,ownedHookCount:4,restoredHookCount:loaderPhase==='CLOSED'?4:0})};
  const controller=createDocumentIntakeRuntimeController({startedAtMs,loader,credential,`);
// Model references must bind to the actual constructor return before the first
// runtime read. No preexisting client is substituted for a fresh constructor.
source=once(source,'nativeConstructions++;this.projectId=plan.project;','nativeConstructions++;db=this;this.projectId=plan.project;');
source=once(source,'  return {controller,contract,Timestamp,','  return {controller,contract,Timestamp,nativeCounts:()=>({constructions:nativeConstructions,terminations:nativeTerminations}),nativeEnv:env,');
source=once(source,'HttpsError:f.options.HttpsError,env,now:',"providers:(()=>{const http=Object.freeze({HttpsError:f.options.HttpsError});return {prepare:()=>http,ports:()=>http,assertCurrent:()=>true};})(),env,now:");
const {createDocumentHookHostFixture:fixture}=await import(url(source));
async function cases(x){x.f.enable();for(const row of x.contract.cases){let reply;try{reply={data:await x.f.routes[row.route]({data:row.data})};}catch(error){reply={code:'functions/'+error.code};}x.contract.assertOutcome(row.id,reply);}}

test('fresh normalized local client joins the full generated runtime before native-shaped termination and loader close',async()=>{
  const x=await fixture({nativeOptions(options){assert.equal(options.host,'127.0.0.1:8095');assert.equal(options.ssl,false);assert.equal(options.grpcOptions['grpc.enable_retries'],0);}});
  await cases(x);assert.equal((await x.controller.validate()).observedReadStreams,18);
  await x.controller.close();await x.controller.close();assert.deepEqual(x.nativeCounts(),{constructions:1,terminations:1});
  assert.equal(x.descriptorCloses(),1);assert.deepEqual(x.events.slice(-2),['model-client-terminate','model-loader-close']);
  assert.equal(x.controller.diagnostic().terminated,true);assert.equal(x.controller.diagnostic().nativeQualified,false);
});

test('endpoint drift is sticky and does not turn native termination or loader failure into accepted shutdown',async()=>{
  const x=await fixture({terminateError:true,loaderCloseError:true});x.nativeEnv.FIRESTORE_EMULATOR_HOST='remote.invalid:8095';
  assert.throws(()=>x.controller.assertReady());x.nativeEnv.FIRESTORE_EMULATOR_HOST='127.0.0.1:8095';assert.throws(()=>x.controller.assertReady());
  await assert.rejects(x.controller.close());assert.equal(x.controller.diagnostic().terminated,false);
  assert.deepEqual(x.controller.diagnostic().closure,['RUNTIME','CLIENT_TERMINATE','LOADER_CLOSE']);
  assert.equal(x.descriptorCloses(),1);assert.equal(x.nativeCounts().terminations,1);assert.equal(x.controller.diagnostic().processShutdownProven,false);
});

test('a final unended stream prevents terminating the client or restoring loader hooks underneath it',async()=>{
  const x=await fixture({holdFinalStream:true});await cases(x);await assert.rejects(x.controller.validate());
  assert.throws(()=>x.controller.close());assert.equal(x.nativeCounts().terminations,0);assert.equal(x.descriptorCloses(),0);
  assert.equal(x.events.includes('model-loader-close'),false);assert.equal(x.controller.diagnostic().closed,false);
});
