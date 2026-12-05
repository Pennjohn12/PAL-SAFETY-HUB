// One prepared real SDK/rules matrix. No external import or service operation
// occurs until the exact guarded entry calls runSameVersionRulesMatrix.
import assert from 'node:assert/strict';
import vm from 'node:vm';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildClientServerRulesCompatibility} from './package6-client-server-rules-compatibility-r08.mjs';
import {createSameVersionRulesFixture,SAME_VERSION as SDK_ACQUISITION_VERSION,SYNTHETIC_PROJECT} from './package6-client-server-rules-run-proposal.mjs';
import {requireSameVersionRulesScope} from './package6-client-server-rules-sdk.mjs';
const SAME_VERSION='65bf956f85869cbe147732813785cc95e2a3a46f1724d68c12f0a6ede29854df';
const sha=value=>createHash('sha256').update(value).digest('hex');
const clone=value=>JSON.parse(JSON.stringify(value));
const NOW=1800000000000,FILE_NAME='synthetic.pdf',LEAF=NOW+'_'+FILE_NAME;
export const MATRIX_BUDGET=Object.freeze({workMs:150000,testMs:185000,hostMatrixMs:195000});
// Check only at quiescent boundaries. Never race an in-flight SDK write against
// cleanup; a hung request still falls to the unchanged whole-Job safety stop.
export function createWorkBudget(now=()=>performance.now()){
  const start=now();let previous=start;
  assert.ok(Number.isFinite(start));
  return Object.freeze({check(){
    const current=now();assert.ok(Number.isFinite(current)&&current>=previous);previous=current;
    if(current-start>=MATRIX_BUDGET.workMs)throw Object.assign(Error('P6_WORK_BUDGET_EXHAUSTED'),{code:'P6_WORK_BUDGET_EXHAUSTED'});
  }});
}
// One context per exact immutable fixture actor, never one per matrix row.
// Different roles, even a shared uid with different claims, remain isolated.
export function createActorSessions(environment,actors,bucket){
  const definitions=new Map(),sessions=new Map();
  for(const actor of actors){assert.equal(typeof actor.role,'string');assert.ok(!definitions.has(actor.role));
    definitions.set(actor.role,{original:actor,bytes:JSON.stringify(actor)});}
  return Object.freeze({get(role){
    const definition=definitions.get(role);assert.ok(definition,'unknown fixture actor');
    assert.equal(JSON.stringify(definition.original),definition.bytes,'actor identity changed');
    if(!sessions.has(role)){
      const actor=JSON.parse(definition.bytes);
      const context=actor.uid?environment.authenticatedContext(actor.uid,actor.claims===undefined?undefined:clone(actor.claims)):environment.unauthenticatedContext();
      const storage=configureStorageRetryBudget(context.storage(bucket));
      sessions.set(role,Object.freeze({actor,context,storage}));
    }
    return sessions.get(role);
  },size:()=>sessions.size});
}
export const R09_RESULT_SHA256='a941153d49cdc606e9de3c7270b972d8d34e62e8e0fff182684366bb5f91335a';
export function requirePriorFirestoreResult(read=url=>fs.readFileSync(url)){
  const bytes=read(new URL('./package6-client-server-rules-execution-result-r09.json',import.meta.url));
  assert.equal(sha(bytes),R09_RESULT_SHA256);
  const prior=JSON.parse(bytes);
  assert.equal(prior.approval.consumedInvocations,1);
  assert.equal(prior.result.firestoreCasesPassed,258);
  assert.equal(prior.result.storageMatrixComplete,false);
  assert.equal(prior.invocation.planSha256,'f78173039a44b36df480f9e7cbf09a26a61aa2be80cde1b6024951e5e8d78564');
  return 258;
}
export function failureReceipt(error,phase,storageCases,ordinaryFlows){
  assert.ok(['SETUP','SEED','STORAGE','ORDINARY','POSTFLIGHT'].includes(phase));
  assert.ok(Number.isSafeInteger(storageCases)&&storageCases>=0&&storageCases<=488);
  assert.ok(Number.isSafeInteger(ordinaryFlows)&&ordinaryFlows>=0&&ordinaryFlows<=8);
  const descriptor=Object.getOwnPropertyDescriptor(error??{},'code');
  const code=descriptor&&Object.hasOwn(descriptor,'value')?descriptor.value:undefined;
  const allowed=['storage/unauthorized','storage/object-not-found','storage/retry-limit-exceeded','storage/unknown','permission-denied','ERR_ASSERTION','P6_WORK_BUDGET_EXHAUSTED'];
  // Never serialize messages, causes, URLs, tokens, request bodies or getters.
  return {phase,storageCasesCompleted:storageCases,ordinaryFlowsCompleted:ordinaryFlows,
    code:allowed.includes(code)?code:'UNCLASSIFIED',firestoreCasesRun:0,retainedR09FirestoreCases:258};
}
// Public compat setters delegate to the pinned modular Storage retry budgets.
// Zero suppresses default backoff windows, not the supervisor's socket deadline.
export function configureStorageRetryBudget(storage){
  assert.equal(typeof storage.setMaxOperationRetryTime,'function');
  assert.equal(typeof storage.setMaxUploadRetryTime,'function');
  storage.setMaxOperationRetryTime(0);storage.setMaxUploadRetryTime(0);
  assert.equal(storage.maxOperationRetryTime,0);assert.equal(storage.maxUploadRetryTime,0);
  return storage;
}
export function createExecutionFixture(){
  const base=clone(createSameVersionRulesFixture());
  const privateCollections=['sensitiveIntakeVaults','sensitiveDownloadApprovals','sensitiveVaultNotifications','sensitiveFalsePositiveReviews','publicIntakeUploadAuthorizations'];
  const extra=privateCollections.map(name=>[name+'/'+base.owner,{fixtureOwner:base.owner,synthetic:true,state:'synthetic'}]);
  base.firestore.seeded.push(...extra);base.firestore.paths.push(...extra.map(([p])=>p));base.firestore.extraPrivate=extra;
  base.storage.paths=base.storage.paths.map(p=>p.replace(/synthetic\.txt$/,LEAF));
  base.storage.seeded=base.storage.seeded.map(row=>({...row,path:row.path.replace(/synthetic\.txt$/,LEAF)}));
  base.storage.cases=base.storage.cases.flatMap(row=>{
    const current={...row,path:row.path.replace(/synthetic\.txt$/,LEAF)};
    return row.operation==='read'?[{...current,operation:'metadata'},{...current,operation:'download'}]:[current];
  });
  base.expected={firestoreSlots:33,firestoreSeeded:27,storageObjects:12,storageSeedBytes:108,firestoreCases:258,storageCases:488,
    ordinaryNativeUploadFlows:5,ordinaryDeniedFlows:2,signedOutNoRequestFlows:1};
  assert.equal(base.firestore.paths.length,33);assert.equal(new Set(base.firestore.paths).size,33);assert.equal(base.storage.cases.length,488);
  return base;
}
export async function requirePermissionResult(work,expected,kind){
  assert.ok(['ALLOW','DENY'].includes(expected));assert.ok(['firestore','storage'].includes(kind));
  if(expected==='ALLOW')return work();
  let rejected=false;
  try{await work();}catch(error){
    const d=Object.getOwnPropertyDescriptor(error??{},'code');
    assert.ok(d&&Object.hasOwn(d,'value'),'denial must carry an actual SDK permission code');
    assert.equal(d.value,kind==='storage'?'storage/unauthorized':'permission-denied','network/setup/type failures are not security denials');rejected=true;
  }assert.equal(rejected,true,'expected operation was unexpectedly allowed');
}
export async function cleanupSameVersionFixture({fixture,expectedDocs,expectedObjects,io}){
  // Verify ALL exact slots before the first deletion. No broad clear/list API.
  const observedDocs=new Map(),observedObjects=new Map();
  for(const p of fixture.firestore.paths){
    const value=await io.readDoc(p);if(value!==null){assert.equal(value.fixtureOwner,fixture.owner);assert.deepEqual(value,expectedDocs.get(p));}observedDocs.set(p,value);
  }
  for(const p of fixture.storage.paths){
    const value=await io.readObject(p);if(value!==null){assert.equal(value.metadata.customMetadata?.fixtureOwner,fixture.owner);assert.deepEqual(value,expectedObjects.get(p));}observedObjects.set(p,value);
  }
  for(const [p,value]of observedDocs)if(value!==null){assert.deepEqual(await io.readDoc(p),value);await io.removeDoc(p);}
  for(const [p,value]of observedObjects)if(value!==null){assert.deepEqual(await io.readObject(p),value);await io.removeObject(p);}
  for(const p of fixture.firestore.paths)assert.equal(await io.readDoc(p),null);
  for(const p of fixture.storage.paths)assert.equal(await io.readObject(p),null);
}
function helperSource(page,name){
  const marker='  async function '+name+'(',at=page.indexOf(marker);assert.ok(at>=0&&page.indexOf(marker,at+marker.length)===-1);
  const end=/\n  (?:async )?function [A-Za-z_$]/.exec(page.slice(at+marker.length));assert.ok(end);return page.slice(at,at+marker.length+end.index);
}
function objectIdentity(metadata,body){
  const keys=['bucket','fullPath','name','size','contentType','generation','metageneration','timeCreated','updated','md5Hash','customMetadata'];
  const fields={};for(const key of keys)if(Object.hasOwn(metadata,key)&&metadata[key]!==undefined)fields[key]=clone(metadata[key]);
  return {metadata:fields,bodySha256:sha(body),bodyBytes:body.length};
}
export async function runSameVersionRulesMatrix({env,loadSdk,emit=()=>{}}){
  requireSameVersionRulesScope(env);const snapshot=buildClientServerRulesCompatibility(),fixture=createExecutionFixture();
  assert.equal(snapshot.manifest.versionSha256,SAME_VERSION);
  const retainedFirestoreCases=requirePriorFirestoreResult();
  const loaded=await loadSdk(),api=loaded.api;let environment,seedAttempted=false,primary,cleanupFailed=false;
  let phase='SETUP',storageCases=0,ordinaryFlows=0,sessions;
  const budget=createWorkBudget();
  const progress=()=>emit('P6_SAME_VERSION_PROGRESS|'+JSON.stringify({phase,storageCasesCompleted:storageCases,ordinaryFlowsCompleted:ordinaryFlows}));
  const expectedDocs=new Map([...fixture.firestore.seeded,...fixture.firestore.attempts]),expectedObjects=new Map();
  const manifestDocs=new Set(fixture.firestore.paths),manifestObjects=new Set(fixture.storage.paths);
  const checkedDoc=(db,p)=>{assert.ok(manifestDocs.has(p));return api.doc(db,p);};
  const checkedObject=(storage,p)=>{assert.ok(manifestObjects.has(p));return api.ref(storage,p);};
  const bucket='gs://'+SYNTHETIC_PROJECT+'.appspot.com';
  const storageFor=c=>configureStorageRetryBudget(c.storage(bucket));
  async function adminIo(callback){return environment.withSecurityRulesDisabled(async c=>{
    const db=c.firestore(),storage=storageFor(c);
    const io={
      async readDoc(p){const row=await api.getDoc(checkedDoc(db,p));return row.exists()?row.data():null;},
      removeDoc:p=>api.deleteDoc(checkedDoc(db,p)),
      async readObject(p){
        const ref=checkedObject(storage,p);let metadata;
        try{metadata=await api.getMetadata(ref);}catch(error){if(error?.code==='storage/object-not-found')return null;throw error;}
        const bytes=Buffer.from(await api.getBytes(ref,10));assert.equal(bytes.length,9);assert.equal(metadata.size,9);
        return objectIdentity(metadata,bytes);
      },removeObject:p=>api.deleteObject(checkedObject(storage,p))
    };return callback(io,c);
  });}
  async function recordObject(p,body,contentType){await adminIo(async io=>{
    const value=await io.readObject(p);assert.ok(value);assert.equal(value.metadata.customMetadata.fixtureOwner,fixture.owner);
    assert.equal(value.bodySha256,sha(body));assert.equal(value.metadata.contentType,contentType);expectedObjects.set(p,value);
  });}
  try{
    assert.equal(loaded.sourceVersion,SDK_ACQUISITION_VERSION);
    environment=await api.initializeTestEnvironment({projectId:SYNTHETIC_PROJECT,firestore:{host:'127.0.0.1',port:8097,rules:snapshot.rules},
      storage:{host:'127.0.0.1',port:9201,rules:snapshot.storage}});emit('P6_SAME_VERSION_RULES_INITIALIZED');
    sessions=createActorSessions(environment,fixture.actors,bucket);phase='SEED';budget.check();
    await adminIo(async(io,c)=>{
      for(const p of fixture.firestore.paths)assert.equal(await io.readDoc(p),null,'pre-existing document');
      for(const p of fixture.storage.paths)assert.equal(await io.readObject(p),null,'pre-existing object');
      seedAttempted=true;const db=c.firestore(),storage=storageFor(c);
      await api.runTransaction(db,async tx=>{
        const rows=await Promise.all(fixture.firestore.paths.map(p=>tx.get(checkedDoc(db,p))));assert.ok(rows.every(row=>!row.exists()));
        for(const [p,row]of fixture.firestore.seeded)tx.set(checkedDoc(db,p),row);
      },{maxAttempts:1});
      for(const row of fixture.storage.seeded){await api.uploadBytes(checkedObject(storage,row.path),Buffer.from(row.body),{contentType:row.contentType,customMetadata:row.customMetadata});
        const observed=await io.readObject(row.path);assert.equal(observed?.metadata.customMetadata.fixtureOwner,fixture.owner);assert.equal(observed.bodySha256,sha(row.body));expectedObjects.set(row.path,observed);}
    });emit('P6_SAME_VERSION_FIXTURES_SEEDED');
    // Unchanged rules/fixtures and pinned R09 evidence retain those 258 passes.
    // Do not rerun the passing Firestore matrix to reach unfinished Storage work.
    emit('P6_SAME_VERSION_FIRESTORE_CASES_258_PRIOR_R09_REUSED');phase='STORAGE';
    for(const row of fixture.storage.cases){
      budget.check();
      const {storage}=sessions.get(row.actor),ref=checkedObject(storage,row.path);
      const type=row.contentType??'text/plain',body=Buffer.from('SYNTHETIC');
      const work=()=>row.operation==='metadata'?api.getMetadata(ref):row.operation==='download'?api.getBytes(ref,10):row.operation==='delete'?api.deleteObject(ref):
        api.uploadBytes(ref,body,{contentType:type,customMetadata:{fixtureOwner:fixture.owner}});
      await requirePermissionResult(work,row.expected,'storage');
      if(row.operation==='write'&&row.expected==='ALLOW')await recordObject(row.path,body,type);
      storageCases++;progress();
    }assert.equal(storageCases,488);emit('P6_SAME_VERSION_STORAGE_CASES_488_PASS');
    phase='ORDINARY';
    const page=snapshot.files['projects.html'],sentinels=new WeakSet(),file=new File(['%PDF-test'],FILE_NAME,{type:'application/pdf'});
    const normalize=value=>{
      if(value===null||typeof value!=='object')return value;if(sentinels.has(value))return value;
      if(Array.isArray(value))return Array.from(value,normalize);
      return Object.fromEntries(Object.entries(value).map(([k,v])=>[k,normalize(v)]));
    };
    const workflows=[['handleDocUpload',fixture.firestore.names.project,'documents'],['handlePhotoUpload',fixture.firestore.names.project,'photos'],
      ['saveCertification',fixture.firestore.names.employee,'certifications'],['updateCertification',fixture.firestore.names.employee,'certifications'],
      ['uploadNewHireCertFiles',fixture.firestore.names.intake,'certFiles']];
    async function ordinary(name,target,field,role='office'){
      const {actor,context:c,storage}=sessions.get(role),db=c.firestore(),controls=new Map(),events=[];let uploadFailureCode=null;
      const employee=clone(expectedDocs.get(fixture.firestore.names.employee)),intake=clone(expectedDocs.get(fixture.firestore.names.intake));
      const get=id=>{if(!controls.has(id))controls.set(id,{value:'Synthetic',files:[file],disabled:false,textContent:'',classList:{contains:()=>false}});return controls.get(id);};
      get('cert-issue-date').value='2026-11-12';get('cert-exp-date').value='2027-11-12';
      const vmContext={db,storage,document:{getElementById:get},currentUser:{uid:actor.uid,displayName:'Synthetic Office'},
        currentProject:{id:fixture.firestore.names.project.split('/')[1],name:'Synthetic'},currentEmployeeId:fixture.firestore.names.employee.split('/')[1],
        currentCertificationUploadedAt:employee.certifications?.[0]?.uploadedAt,currentNewHireReviewId:fixture.firestore.names.intake.split('/')[1],
        allEmployees:[{...employee,id:fixture.firestore.names.employee.split('/')[1]}],allNewHireIntakes:[{...intake,id:fixture.firestore.names.intake.split('/')[1]}],
        Date:class extends Date{constructor(...args){super(...(args.length?args:[NOW]));}static now(){return NOW;}},
        requireCloudConnection:()=>true,toast:()=>{},console:{error:()=>{}},ref:checkedObject,
        async uploadBytes(reference,value){assert.equal(value,file);assert.ok(manifestObjects.has(reference.fullPath));events.push('upload');
          let result;try{result=await api.uploadBytes(reference,value,{contentType:file.type,customMetadata:{fixtureOwner:fixture.owner}});}
          catch(error){uploadFailureCode=error?.code;throw error;}
          await recordObject(reference.fullPath,Buffer.from('%PDF-test'),'application/pdf');return result;},
        async getDownloadURL(reference){events.push('url');const value=await api.getDownloadURL(reference);const url=new URL(value);
          assert.equal(url.protocol,'http:');assert.equal(url.hostname,'127.0.0.1');assert.equal(url.port,'9201');return value;},
        doc:(actual,...parts)=>{assert.equal(actual,db);return checkedDoc(actual,parts.join('/'));},
        async updateDoc(reference,value){assert.equal(reference.path,target);assert.ok(Object.keys(value).every(k=>[field,'updatedAt'].includes(k)));
          const before=expectedDocs.get(target);await api.updateDoc(reference,normalize(value));
          await adminIo(async io=>{const after=await io.readDoc(target);assert.equal(after.fixtureOwner,fixture.owner);
            for(const key of Object.keys(before))if(![field,'updatedAt'].includes(key))assert.deepEqual(after[key],before[key]);
            assert.ok(Array.isArray(after[field])&&after[field].length>0);expectedDocs.set(target,after);});events.push('write');},
        arrayUnion:(...values)=>{const value=api.arrayUnion(...values.map(normalize));sentinels.add(value);return value;},
        serverTimestamp:()=>{const value=api.serverTimestamp();sentinels.add(value);return value;},
        async logAuditEvent(){events.push('synthetic-audit-callback');},loadProjectDocs(){},loadProjectPhotos(){},async loadEmployees(){},async loadNewHireIntakes(){},
        openNewHireReview(){},openEmployeeDetail(){},closeModal(){},resetCertificationForm(){},isArchivedRecord:()=>false};
      vm.createContext(vmContext);vm.runInContext(helperSource(page,name),vmContext,{timeout:1000});
      await vmContext[name]({files:[file],value:'synthetic-input'});
      if(role==='office'){assert.deepEqual(events,['upload','url','write','synthetic-audit-callback']);}
      else {assert.deepEqual(events,['upload'],'denied upload must not publish a record or success event');assert.equal(uploadFailureCode,'storage/unauthorized');}
    }
    for(const [name,target,field]of workflows){budget.check();await ordinary(name,target,field);ordinaryFlows++;progress();}
    for(const role of ['outsider','unverified']){budget.check();await ordinary('uploadNewHireCertFiles',fixture.firestore.names.intake,'certFiles',role);ordinaryFlows++;progress();}
    budget.check();
    const signedOut={currentUser:null,window:{open(){throw Error('SIGNED_OUT_POPUP');}},toast(){},getDownloadURL(){throw Error('SIGNED_OUT_REQUEST');}};
    vm.createContext(signedOut);vm.runInContext(helperSource(page,'openNewHireStoredFile'),signedOut,{timeout:1000});
    await signedOut.openNewHireStoredFile(encodeURIComponent(fixture.storage.paths[6]));
    ordinaryFlows++;progress();
    emit('P6_SAME_VERSION_CURRENT_PAGE_FLOWS_5_ALLOW_2_DENY_1_SIGNED_OUT_PASS');
    phase='POSTFLIGHT';
    assert.equal(buildClientServerRulesCompatibility().manifest.versionSha256,SAME_VERSION);emit('P6_SAME_VERSION_SNAPSHOT_POSTFLIGHT_PASS');
  }catch(error){primary=error;emit('P6_SAME_VERSION_FAILURE_RECEIPT|'+JSON.stringify(failureReceipt(error,phase,storageCases,ordinaryFlows)));}
  finally{
    if(environment){
      try{if(seedAttempted){await adminIo(io=>cleanupSameVersionFixture({fixture,expectedDocs,expectedObjects,io}));emit('P6_SAME_VERSION_EXACT_FIXTURE_CLEANUP_PASS');}}
      catch{cleanupFailed=true;}
      try{await environment.cleanup();}catch{cleanupFailed=true;}
    }
    try{loaded.close();}catch{cleanupFailed=true;}
  }
  if(cleanupFailed)throw Error('P6_SAME_VERSION_CLEANUP_INCOMPLETE');
  if(primary)throw Error('P6_SAME_VERSION_MATRIX_FAILED');
  return {sourceVersion:SAME_VERSION,firestoreCasesRun:0,retainedR09FirestoreCases:retainedFirestoreCases,storageCases:488,currentPageFlows:8,cleanupComplete:true,
    realSignInProven:false,serverSdkOrHttpExecuted:false,deployedCompatibilityProven:false,checklistComplete:false};
}
