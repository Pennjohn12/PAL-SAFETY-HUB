// Affected complete composition only. All IO remains injected; no SDK/runtime execution.
import fs from 'node:fs';import assert from 'node:assert/strict';import test from 'node:test';
import {prepareJourneyLocalGeneratedR08,digest,JOURNEY_LOCAL_R08 as C} from '../tools/package6-document-journey-runtime-local-scope-r08.mjs';
const current=prepareJourneyLocalGeneratedR08({startedAtMs:1800000000000});
async function composition(){
 const url=new URL('./package6-document-journey-runtime-r05.test.mjs',import.meta.url),raw=fs.readFileSync(url,'utf8');
 assert.equal(digest(raw),'d6a8189301dd2d83e0329e22e054cc6e5b4d6e642feF04f6a0661194f7e4c572'.toLowerCase());
 let body=raw.replaceAll('1439000','2099000').slice(raw.indexOf('async function composition(){'),raw.indexOf("test('complete current owner"));
 body=body.replaceAll('prepareJourneyLocalGeneratedR05','prepareJourneyLocalGeneratedR08').replaceAll('runtime-local-scope-r05.mjs','runtime-local-scope-r08.mjs');
 const needle="new URL('./package6-document-journey-native-controller-composition.test.mjs',import.meta.url)";
 body=body.replace('"'+needle+'"','"__KEEP_NEEDLE__"');body=body.replaceAll('import.meta.url','baseUrl');body=body.replace('__KEEP_NEEDLE__',needle);
 const native=current.files['journey-native-client.mjs'],a=native.indexOf('      const getFirestore=function'),b=native.indexOf('      const seedData=',a);assert.ok(a>0&&b>a);
 const assign='f.options.Timestamp=Timestamp;f.options.FieldValue={serverTimestamp:()=>SERVER,delete:()=>DELETE};';
 const bind='('+new Function('routeDependencies','scope','own','db','Timestamp','FieldValue','HttpsError',native.slice(a,b)).toString()+')(f.options,()=>true,(v,k)=>Object.getOwnPropertyDescriptor(v,k).value,db,Timestamp,f.options.FieldValue,f.options.HttpsError);';
 const setup='const scannerModelSession=installJourneyScannerModelR05({fixture:f});'+assign+bind;
 const marker='intake.publicAccess.expiresAt=Timestamp.fromMillis(Date.now()+2099000);controller=createDocumentJourneyOwnedRuntime({';
 let augmentation='source='+JSON.stringify("import {installJourneyScannerModelR05} from '"+new URL('../tools/package6-document-journey-model-sessions-r05.mjs',import.meta.url).href+"';\n")+'+source;\n'+
  'assert.equal(source.split('+JSON.stringify(assign)+').length,2);source=source.replace('+JSON.stringify(assign)+',\'\');\n'+
  'assert.equal(source.split('+JSON.stringify(marker)+').length,2);source=source.replace('+JSON.stringify(marker)+','+JSON.stringify(setup+marker)+');\n'+
  'source=source.replace(\'return {controller,\',\'return {scannerModelSession,controller,\');\n';
 body=body.replace(" s+='\\nexport {api};';", " s=s.replace(' return source;',augmentation+' return source;');\n s+='\\nexport {api};';");
 augmentation+="source=source.replaceAll(\"'tx-read-'+(++actorReadTag)\",\"'tx-read-'+this.id\");\n";
 augmentation+="source=source.replace(\"    async get(ref){assert.equal(this.pending.length,0);const request=\",\"    async get(ref){assert.equal(this.pending.length,0);let p6StartDone;if(!this.reads)this._p6Start=new Promise(resolve=>p6StartDone=resolve);else await this._p6Start;const request=\");source=source.replace(\"request,'tx-read-'+this.id);stream.emit('end');return snap(ref.path);\",\"request,'tx-read-'+this.id);stream.emit('end');p6StartDone?.();return snap(ref.path);\");\n";
 return new Function('fs','assert','digest','C','baseUrl','augmentation',body+'\nreturn composition();')(fs,assert,digest,C,url.href,augmentation);
}
test('R08 complete current flow crosses old24minute scope with fixed model tokens and unchanged security',async()=>{
 process.env.PAL_REPO_ROOT=C.repo;const api=await composition(),ActualDate=Date;let clock=ActualDate.now(),x,primary;const start=clock;
 globalThis.Date=class extends ActualDate{constructor(...args){super(...(args.length?args:[clock]));}static now(){return clock;}};
 try{
  x=await api.fixture({onScope:()=>{clock+=1400;}});const scannerModelSession=x.scannerModelSession;
  const carrier=x.f.options,descriptors=Object.getOwnPropertyDescriptors(carrier);assert.equal(Object.isFrozen(carrier),true);
  for(const key of ['getFirestore','Timestamp','FieldValue','HttpsError']){assert.equal(descriptors[key].writable,false);assert.equal(descriptors[key].configurable,false);}
  const runtime={...x.controller,hostDependencies:()=>carrier,diagnostic:()=>({runtime:x.controller.diagnostic()})};
  const result=await api.runDocumentJourneyDirectHandlers({runtime,plan:x.plan,fixture:x.f,scannerModelSession,assertScope:()=>true,loadDocumentHost:api.loadDocumentHost});
  assert.deepEqual(Object.getOwnPropertyDescriptors(carrier),descriptors);assert.equal(result.stages.length,13);assert.equal(result.denials.length,3);assert.equal(x.history.flat().length,35);
  assert.equal(result.result.canonical.applicationWrites,31);assert.equal(result.result.canonical.trackedPaths,13);assert.equal(result.result.canonical.auditPaths,8);assert.equal(result.result.actorProfileCreates,3);
  assert.equal(result.modelSignIns.length,9);assert.equal(result.scannerModelSession.expiresAt-result.scannerModelSession.issuedAt,600);assert.equal(x.f.counts().deleteAttempts,0);
  assert.equal(x.authority().total,1418);assert.equal(clock-start,1985200);console.log('R08_FROZEN_CARRIER_MODEL '+JSON.stringify({stages:13,denials:3,writes:35,ownerChecks:1418,simulatedMs:clock-start,carrierUnchanged:true}));
 }catch(e){primary=e;console.log('R08_MODEL_FAILURE '+JSON.stringify(x?.controller.diagnostic()));e.stack=e.stack?.replace(/data:text\/javascript;base64,[^\s)]+/g,'[generated]');throw e;}finally{try{x?.controller.close();}catch(e){if(!primary){e.stack=e.stack?.replace(/data:text\/javascript;base64,[^\s)]+/g,'[generated]');throw e;}}finally{globalThis.Date=ActualDate;}}
 assert.equal(x.controller.diagnostic().closed,true);for(const io of x.journalAdapters)assert.equal(io.verifyClosed().exactReadback,true);
});

test('R08 new35minute owner limit refuses additional writes at expiry',async()=>{
 process.env.PAL_REPO_ROOT=C.repo;const api=await composition(),actualNow=Date.now;let clock=actualNow(),x;
 Date.now=()=>clock;
 try{x=await api.fixture();const before=x.history.flat().length;clock+=2100000;
  assert.throws(()=>x.controller.assertReady());assert.equal(x.history.flat().length,before);
 }finally{try{x?.controller.close();}catch{assert.equal(x.controller.diagnostic().unsafe,true);}finally{Date.now=actualNow;}}
});
