// Models only. No SDK import, database process, filesystem data or socket IO.
import fs from 'node:fs';import assert from 'node:assert/strict';import test from 'node:test';
import {prepareJourneyLocalGeneratedR05} from '../tools/package6-document-journey-runtime-local-scope-r05.mjs';
import {prepareJourneyLocalGeneratedR06,projectJourneyLifecycleEvidence,digest,JOURNEY_LOCAL_R06 as C} from '../tools/package6-document-journey-runtime-local-scope-r06.mjs';
import {installJourneyScannerModelR05} from '../tools/package6-document-journey-model-sessions-r05.mjs';
const data=s=>'data:text/javascript;base64,'+Buffer.from(s).toString('base64');
const prior=prepareJourneyLocalGeneratedR05({startedAtMs:1800000000000}),current=prepareJourneyLocalGeneratedR06({startedAtMs:1800000000000});
const name='package6-document-journey-native-direct-runner.mjs';
test('reproduce R05 mutation of the actual frozen-carrier contract without native execution',async()=>{
 const old=await import(data(prior.files[name])),ports=await old.createDocumentJourneyModeledPorts({intakeId:'synthetic-frozen-carrier'});
 Object.freeze(ports.routeDependencies);let databaseCalls=0;const before=Object.getOwnPropertyDescriptors(ports.routeDependencies);
 const runtime={assertReady:()=>true,hostDependencies:()=>ports.routeDependencies,database(){databaseCalls++;throw Error('UNEXPECTED_DATABASE');}};
 await assert.rejects(old.runDocumentJourneyDirectHandlers({runtime,plan:{},fixture:ports.fixture,assertScope:()=>true,loadDocumentHost:ports.loadDocumentHost}),TypeError);
 assert.equal(databaseCalls,0);assert.deepEqual(Object.getOwnPropertyDescriptors(ports.routeDependencies),before);
 assert.equal(ports.fixture.mutations.length,0);assert.equal(ports.fixture.objectEntries().length,0);
});
test('R06 installs scanner during model setup and exact inverse preserves native freeze and all other contracts',async()=>{
 const restored={...current.files};for(const {name,before,after,count}of [...current.manifest.adaptation.edits].reverse()){
  assert.equal(restored[name].split(after).length,count+1);restored[name]=restored[name].replaceAll(after,before);
 }assert.deepEqual(restored,prior.files);assert.equal(current.files['journey-native-client.mjs'],prior.files['journey-native-client.mjs']);
 const mod=await import(data(current.files[name])),ports=await mod.createDocumentJourneyModeledPorts({intakeId:'synthetic-early-scanner'});
 assert.equal(typeof ports.scannerModelSession.complete,'function');assert.throws(()=>ports.scannerModelSession.complete(),/MISSING/);
 Object.freeze(ports.routeDependencies);assert.ok(Object.isFrozen(ports.routeDependencies));
 const source=current.files[name];assert.ok(source.indexOf('const scannerModelSession=installJourneyScannerModelR05')<source.indexOf(' f.enable();'));
 const flow=source.slice(source.indexOf('export async function runDocumentJourneyDirectHandlers'));
 assert.ok(!flow.includes('installJourneyScannerModelR05('));assert.ok(flow.includes('assert.equal(Object.isFrozen(carrier),true)'));
 assert.equal(ports.fixture.mutations.length,0);assert.equal(fs.existsSync(C.root),false);
});
test('failure evidence retains primary and closure stages without error text, getters or credentials',()=>{
 let getterCalls=0;const type=new TypeError('PRIVATE_VALUE'),code=new Error('SECRET');Object.defineProperty(code,'code',{get(){getterCalls++;throw Error('NEVER');}});
 const raw=Object.freeze({ok:false,primary:Object.freeze({stage:'runFlow',error:type}),failures:[{stage:'runFlow',error:type},{stage:'closeNative',error:code}],jobStopRequired:true});
 const result=projectJourneyLifecycleEvidence(raw);assert.deepEqual(result.primary,{stage:'runFlow',errorKind:'TYPE_ERROR'});assert.equal(result.failures[1].stage,'closeNative');assert.equal(result.failures[1].errorKind,'ERROR');assert.equal(result.jobStopRequired,true);
 assert.equal(raw.primary.error,type);assert.equal(getterCalls,0);assert.ok(!/PRIVATE_VALUE|SECRET|message|stack/.test(JSON.stringify(result)));
 const proxy=new Proxy({}, {get(){throw Error('NEVER');},getPrototypeOf(){throw Error('NEVER');}});
 assert.equal(projectJourneyLifecycleEvidence({primary:{stage:'startNative',error:proxy}}).primary.errorKind,'UNCLASSIFIED');
});
async function composition(){
 const url=new URL('./package6-document-journey-runtime-r05.test.mjs',import.meta.url),raw=fs.readFileSync(url,'utf8');
 assert.equal(digest(raw),'d6a8189301dd2d83e0329e22e054cc6e5b4d6e642feF04f6a0661194f7e4c572'.toLowerCase());
 let body=raw.slice(raw.indexOf('async function composition(){'),raw.indexOf("test('complete current owner"));
 body=body.replaceAll('prepareJourneyLocalGeneratedR05','prepareJourneyLocalGeneratedR06').replaceAll('runtime-local-scope-r05.mjs','runtime-local-scope-r06.mjs');
 const needle="new URL('./package6-document-journey-native-controller-composition.test.mjs',import.meta.url)";
 body=body.replace('"'+needle+'"','"__KEEP_NEEDLE__"');body=body.replaceAll('import.meta.url','baseUrl');body=body.replace('__KEEP_NEEDLE__',needle);
 const native=current.files['journey-native-client.mjs'],a=native.indexOf('      const getFirestore=function'),b=native.indexOf('      const seedData=',a);assert.ok(a>0&&b>a);
 const assign='f.options.Timestamp=Timestamp;f.options.FieldValue={serverTimestamp:()=>SERVER,delete:()=>DELETE};';
 const bind='('+new Function('routeDependencies','scope','own','db','Timestamp','FieldValue','HttpsError',native.slice(a,b)).toString()+')(f.options,()=>true,(v,k)=>Object.getOwnPropertyDescriptor(v,k).value,db,Timestamp,f.options.FieldValue,f.options.HttpsError);';
 const setup='const scannerModelSession=installJourneyScannerModelR05({fixture:f});'+assign+bind;
 const marker='intake.publicAccess.expiresAt=Timestamp.fromMillis(Date.now()+1439000);controller=createDocumentJourneyOwnedRuntime({';
 const augmentation='source='+JSON.stringify("import {installJourneyScannerModelR05} from '"+new URL('../tools/package6-document-journey-model-sessions-r05.mjs',import.meta.url).href+"';\n")+'+source;\n'+
  'assert.equal(source.split('+JSON.stringify(assign)+').length,2);source=source.replace('+JSON.stringify(assign)+',\'\');\n'+
  'assert.equal(source.split('+JSON.stringify(marker)+').length,2);source=source.replace('+JSON.stringify(marker)+','+JSON.stringify(setup+marker)+');\n'+
  'source=source.replace(\'return {controller,\',\'return {scannerModelSession,controller,\');\n';
 body=body.replace(" s+='\\nexport {api};';", " s=s.replace(' return source;',augmentation+' return source;');\n s+='\\nexport {api};';");
 return new Function('fs','assert','digest','C','baseUrl','augmentation',body+'\nreturn composition();')(fs,assert,digest,C,url.href,augmentation);
}
test('current13-stage flow succeeds through the actual immutable native carrier binding with slow model time',async()=>{
 process.env.PAL_REPO_ROOT=C.repo;const api=await composition(),ActualDate=Date;let clock=ActualDate.now(),x,primary;const start=clock;
 globalThis.Date=class extends ActualDate{constructor(...args){super(...(args.length?args:[clock]));}static now(){return clock;}};
 try{
  x=await api.fixture({onScope:()=>{clock+=580;}});const scannerModelSession=x.scannerModelSession;
  const carrier=x.f.options,descriptors=Object.getOwnPropertyDescriptors(carrier);assert.equal(Object.isFrozen(carrier),true);
  for(const key of ['getFirestore','Timestamp','FieldValue','HttpsError']){assert.equal(descriptors[key].writable,false);assert.equal(descriptors[key].configurable,false);}
  const runtime={...x.controller,hostDependencies:()=>carrier,diagnostic:()=>({runtime:x.controller.diagnostic()})};
  const result=await api.runDocumentJourneyDirectHandlers({runtime,plan:x.plan,fixture:x.f,scannerModelSession,assertScope:()=>true,loadDocumentHost:api.loadDocumentHost});
  assert.deepEqual(Object.getOwnPropertyDescriptors(carrier),descriptors);assert.equal(result.stages.length,13);assert.equal(result.denials.length,3);assert.equal(x.history.flat().length,35);
  assert.equal(result.result.canonical.applicationWrites,31);assert.equal(result.result.canonical.trackedPaths,13);assert.equal(result.result.canonical.auditPaths,8);assert.equal(result.result.actorProfileCreates,3);
  assert.equal(result.modelSignIns.length,9);assert.equal(result.scannerModelSession.expiresAt-result.scannerModelSession.issuedAt,600);assert.equal(x.f.counts().deleteAttempts,0);
  assert.equal(x.authority().total,1418);assert.equal(clock-start,822440);console.log('R06_FROZEN_CARRIER_MODEL '+JSON.stringify({stages:13,denials:3,writes:35,ownerChecks:1418,simulatedMs:clock-start,carrierUnchanged:true}));
 }catch(e){primary=e;e.stack=e.stack?.replace(/data:text\/javascript;base64,[^\s)]+/g,'[generated]');throw e;}finally{try{x?.controller.close();}catch(e){if(!primary){e.stack=e.stack?.replace(/data:text\/javascript;base64,[^\s)]+/g,'[generated]');throw e;}}finally{globalThis.Date=ActualDate;}}
 assert.equal(x.controller.diagnostic().closed,true);for(const io of x.journalAdapters)assert.equal(io.verifyClosed().exactReadback,true);
});
