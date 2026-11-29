import assert from 'node:assert/strict';
import path from 'node:path';
import * as crypto from 'node:crypto';
import * as util from 'node:util';
import {buildDocumentServerSource} from '../../tools/package6-document-server-source.mjs';
import {payrollReviewFixture} from './sensitive-payroll-review-fixture.mjs';
export function loadDocumentHost(input=buildDocumentServerSource()){
  const cache=new Map();
  function load(name){
    if(cache.has(name))return cache.get(name).exports;
    assert.ok(Object.hasOwn(input.files,name),name);const module={exports:{}};cache.set(name,module);
    if(name.endsWith('.json'))module.exports=JSON.parse(input.files[name]);
    else new Function('require','module','exports',input.files[name])(spec=>{
      if(['crypto','node:crypto'].includes(spec))return crypto;if(spec==='node:util')return util;
      assert.ok(spec.startsWith('.'));let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
      if(!path.posix.extname(target))target+='.js';return load(target);
    },module,module.exports);return module.exports;
  }
  return load(input.manifest.entry).createDocumentJourneyHostCandidate;
}
export function createDocumentServerFixture({intakeId='intake-1',writeObserver}={}){
  const identity=payrollReviewFixture(),epoch=Math.floor(Date.now()/1000),calls=[],registered=[],rows=new Map(),mutations=[];
  identity.auth.token.auth_time=epoch-10;identity.auth.token.iat=epoch-10;identity.auth.token.exp=epoch+600;
  let mode='disabled',afterRead;
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  class Timestamp{constructor(ms){this.seconds=Math.floor(ms/1000);this.nanoseconds=(ms-this.seconds*1000)*1000000;}toMillis(){return this.seconds*1000+this.nanoseconds/1000000;}toDate(){return new Date(this.toMillis());}static fromDate(date){return new Timestamp(date.getTime());}static fromMillis(ms){return new Timestamp(ms);}}
  const app={options:{projectId:'pal-safety-hub-staging',storageBucket:'synthetic-source-bucket'}};
  const token='synthetic-capability';rows.set('newHireIntakes/'+intakeId,{name:'Synthetic',payrollIdUploadCount:2,w4Completed:true,
    publicAccess:{tokenHash:crypto.createHash('sha256').update(token).digest('hex'),expiresAt:Timestamp.fromMillis(Date.now()+60000)}});
  rows.set('users/'+identity.uid,identity.profile);rows.set('sensitiveIntakeVaults/'+intakeId,{payrollIdFiles:[],syntheticPrivateMarker:true});
  // MODEL seam only: admission before mutating this Map, not native RPC proof.
  const beforeWrites=pending=>pending.length?writeObserver?.before(pending):undefined;
  const afterWrites=(receipt,pending)=>{if(pending.length)writeObserver?.after(receipt,pending);};
  const snapshot=p=>({exists:rows.has(p),data:()=>rows.get(p)});
  const ref=p=>({path:p,id:p.split('/').at(-1),get:async()=>{calls.push(['read',p]);afterRead?.(p);return snapshot(p);}});
  const db={projectId:'pal-safety-hub-staging',collection:name=>({doc:id=>ref(name+'/'+(id??'grant-source-01'))}),runTransaction:async callback=>{
    const pending=[];let writing=false;const result=await callback({get:async r=>{assert.equal(writing,false);calls.push(['read',r.path]);afterRead?.(r.path);return snapshot(r.path);},
      create:(r,value)=>{writing=true;assert.equal(rows.has(r.path),false);pending.push({kind:'create',path:r.path,value});},set:(r,value,options)=>{writing=true;pending.push({kind:'set',path:r.path,value,options});},
      update:(r,value)=>{writing=true;pending.push({kind:'update',path:r.path,value});}});
    const receipt=beforeWrites(pending);
    for(const item of pending){rows.set(item.path,item.kind==='update'||item.options?.merge?{...rows.get(item.path),...item.value}:item.value);mutations.push(item);}
    afterWrites(receipt,pending);return result;
  }};
  const authApi={app,getUser:async uid=>{calls.push(['auth',uid]);return {...identity.user};}},storage={app,bucket:name=>({name,file:()=>{throw Error('UNEXPECTED_STORAGE');}})};
  const options={app,getFirestore:a=>{assert.equal(a,app);calls.push(['firestore']);return db;},getAuth:a=>{assert.equal(a,app);calls.push(['getAuth']);return authApi;},getStorage:a=>{assert.equal(a,app);calls.push(['storage']);return storage;},
    FieldValue:{serverTimestamp:()=>Timestamp.fromMillis(Date.now()),delete:()=> 'synthetic-delete'},Timestamp,HttpsError,
    onCall:(config,handler)=>{registered.push({kind:'callable',config});return handler;},onRequest:(config,handler)=>{registered.push({kind:'http',config});return handler;},
    OAuth2Client:class{constructor(){calls.push(['sdk']);throw Error('UNEXPECTED_NATIVE_MODEL_CONSTRUCTION');}},
    httpsRequest:()=>{calls.push(['https']);throw Error('UNEXPECTED_NETWORK');},setTimer:()=>{calls.push(['timer']);throw Error('UNEXPECTED_TIMER');},clearTimer:()=>{},
    readActivationMode:()=>mode,readAudience:()=> 'https://scanner.example.invalid/initial',readScannerPrincipal:()=> 'scanner@example.invalid',now:()=>Date.now(),
    expectedBucket:'synthetic-source-bucket',expectedScanBucket:'synthetic-scan-bucket',serviceAccount:'synthetic-document@pal-safety-hub-staging.iam.gserviceaccount.com'};
  return {options,calls,registered,rows,db,authApi,storage,mutations,identity,intakeId,beforeWrites,afterWrites,request:{data:{intakeId,token}},enable:()=>mode='enabled',disable:()=>mode='disabled',afterRead:fn=>afterRead=fn};
}
