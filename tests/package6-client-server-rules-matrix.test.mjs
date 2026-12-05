// Injected orchestration checks, NOT rules enforcement or SDK execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createExecutionFixture,runSameVersionRulesMatrix,cleanupSameVersionFixture,requirePermissionResult} from './security-emulator/package6-client-server-rules-matrix.mjs';
import {composeSameVersionSdkPort,importSameVersionSdk,verifySameVersionSdkSource} from '../tools/package6-client-server-rules-sdk.mjs';
const clone=value=>JSON.parse(JSON.stringify(value));
const env={PAL_APPROVED_P6_SAME_VERSION_RULES:'CONTROL_ROOM_ONE_RUN',GCLOUD_PROJECT:'demo-pal-p6-same-version-r01',GOOGLE_CLOUD_PROJECT:'demo-pal-p6-same-version-r01',
  FIRESTORE_EMULATOR_HOST:'127.0.0.1:8097',FIREBASE_STORAGE_EMULATOR_HOST:'127.0.0.1:9201'};
const error=code=>Object.assign(Error('SYNTHETIC'),{code});
function model(){
  const fixture=createExecutionFixture(),docs=new Map(),objects=new Map(),events=[],names=fixture.firestore.names;let gen=0,closed=0;
  const actor=uid=>fixture.actors.find(a=>a.uid===uid),isOffice=uid=>['office','reviewer','admin'].includes(actor(uid)?.role);
  const context=(uid,admin=false)=>({firestore:()=>({uid,admin}),storage:bucket=>{assert.equal(bucket,'gs://'+env.GCLOUD_PROJECT+'.appspot.com');return {uid,admin};}});
  function firestoreAllowed(ref,op){
    if(ref.db.admin)return;
    let allowed=false;
    if(op==='get')allowed=ref.path===names.project?!!ref.db.uid:[names.intake,names.employee].includes(ref.path)?isOffice(ref.db.uid):ref.path===names.attendance?(isOffice(ref.db.uid)||actor(ref.db.uid)?.role==='foreman'):false;
    if(op==='update')allowed=isOffice(ref.db.uid)&&[names.project,names.employee,names.intake].includes(ref.path);
    if(!allowed)throw error('permission-denied');
  }
  function storageAllowed(ref,op,type){
    if(ref.storage.admin)return;
    const row=fixture.storage.cases.find(c=>c.actor===actor(ref.storage.uid)?.role&&c.path===ref.fullPath&&c.operation===op&&(type==='application/javascript'?c.contentType===type:!c.contentType));
    if(row?.expected!=='ALLOW')throw error('storage/unauthorized');
  }
  const snapshot=p=>({exists:()=>docs.has(p),data:()=>clone(docs.get(p))});
  const api={
    async initializeTestEnvironment(config){assert.ok(config.firestore.rules.includes('sensitiveIntakeVaults'));assert.ok(config.storage.rules.includes("['certUploads', 'certs']"));return {
      authenticatedContext:uid=>context(uid),unauthenticatedContext:()=>context(null),
      withSecurityRulesDisabled:fn=>fn(context('owner',true)),async cleanup(){closed++;}
    };},
    doc:(db,path)=>({db,path}),collection:(db,path)=>({db,path}),
    async getDoc(ref){firestoreAllowed(ref,'get');return snapshot(ref.path);},async getDocs(ref){firestoreAllowed(ref,'list');return {docs:[]};},
    async setDoc(ref,value){firestoreAllowed(ref,'set');docs.set(ref.path,clone(value));},
    async deleteDoc(ref){firestoreAllowed(ref,'delete');docs.delete(ref.path);events.push('delete-doc');},
    async updateDoc(ref,patch){
      firestoreAllowed(ref,'update');const old=docs.get(ref.path),next=clone(old);
      for(const [key,value]of Object.entries(patch))next[key]=value?._union?[...(next[key]??[]),...clone(value._union)]:value?._timestamp?'synthetic-time':clone(value);
      docs.set(ref.path,next);
    },
    async runTransaction(db,fn){assert.equal(db.admin,true);return fn({get:async ref=>snapshot(ref.path),set:(ref,value)=>docs.set(ref.path,clone(value))});},
    deleteField:()=>({_delete:true}),arrayUnion:(...v)=>({_union:v}),serverTimestamp:()=>({_timestamp:true}),
    ref:(storage,p)=>({storage,fullPath:p}),
    async getMetadata(ref){storageAllowed(ref,'metadata');if(!objects.has(ref.fullPath))throw error('storage/object-not-found');return clone(objects.get(ref.fullPath).metadata);},
    async getBytes(ref,max){storageAllowed(ref,'download');assert.equal(max,10);if(!objects.has(ref.fullPath))throw error('storage/object-not-found');return objects.get(ref.fullPath).body;},
    async uploadBytes(ref,value,metadata){
      storageAllowed(ref,'write',metadata.contentType);const body=Buffer.isBuffer(value)?value:Buffer.from(await value.arrayBuffer());assert.equal(body.length,9);
      objects.set(ref.fullPath,{body,metadata:{bucket:env.GCLOUD_PROJECT+'.appspot.com',fullPath:ref.fullPath,name:ref.fullPath.split('/').at(-1),size:9,
        contentType:metadata.contentType,customMetadata:clone(metadata.customMetadata),generation:String(++gen),metageneration:'1'}});
      return {metadata:clone(objects.get(ref.fullPath).metadata)};
    },
    async getDownloadURL(ref){storageAllowed(ref,'metadata');return 'http://127.0.0.1:9201/v0/b/'+env.GCLOUD_PROJECT+'.appspot.com/o/'+encodeURIComponent(ref.fullPath)+'?alt=media&token=synthetic';},
    async deleteObject(ref){storageAllowed(ref,'delete');objects.delete(ref.fullPath);events.push('delete-object');}
  };
  return {api,docs,objects,events,closed:()=>closed,loadSdk:async()=>({api,close:()=>{events.push('loader-closed');}})};
}
test('entire new paired matrix composes current helper source and exact cleanup using injected ports only',async()=>{
  const m=model(),markers=[];const result=await runSameVersionRulesMatrix({env,loadSdk:m.loadSdk,emit:s=>markers.push(s)});
  assert.deepEqual({fs:result.firestoreCases,storage:result.storageCases,flows:result.currentPageFlows},{fs:258,storage:488,flows:8});
  assert.equal(result.checklistComplete,false);assert.equal(result.serverSdkOrHttpExecuted,false);assert.equal(result.realSignInProven,false);
  assert.equal(m.docs.size,0);assert.equal(m.objects.size,0);assert.equal(m.closed(),1);assert.equal(m.events.at(-1),'loader-closed');
  assert.ok(markers.includes('P6_SAME_VERSION_EXACT_FIXTURE_CLEANUP_PASS'));assert.ok(markers.includes('P6_SAME_VERSION_CURRENT_PAGE_FLOWS_5_ALLOW_2_DENY_1_SIGNED_OUT_PASS'));
  assert.equal(m.events.filter(v=>v==='delete-doc').length,27);assert.equal(m.events.filter(v=>v==='delete-object').length,12);
});
test('wrong boundary stops before loading and setup/network errors cannot count as permission denials',async()=>{
  let loaded=0;await assert.rejects(()=>runSameVersionRulesMatrix({env:{...env,GCLOUD_PROJECT:'real-project'},loadSdk:async()=>{loaded++;}}),/SDK_DENIED/);assert.equal(loaded,0);
  await requirePermissionResult(async()=>{throw error('storage/unauthorized');},'DENY','storage');
  await assert.rejects(()=>requirePermissionResult(async()=>{throw error('storage/retry-limit-exceeded');},'DENY','storage'));
  await assert.rejects(()=>requirePermissionResult(async()=>{},'DENY','firestore'));
});
test('all-slot cleanup refuses a changed object before deleting any synthetic record',async()=>{
  const fixture=createExecutionFixture(),expectedDocs=new Map(fixture.firestore.seeded),expectedObjects=new Map(),removed=[];
  for(const p of fixture.storage.paths)expectedObjects.set(p,{metadata:{customMetadata:{fixtureOwner:fixture.owner}},bodySha256:'expected'});
  const last=fixture.storage.paths.at(-1);
  const io={readDoc:async p=>expectedDocs.get(p)??null,readObject:async p=>p===last?{...expectedObjects.get(p),bodySha256:'changed'}:expectedObjects.get(p),
    removeDoc:async p=>removed.push(p),removeObject:async p=>removed.push(p)};
  await assert.rejects(()=>cleanupSameVersionFixture({fixture,expectedDocs,expectedObjects,io}));assert.deepEqual(removed,[]);
});
test('guarded loader composes only expected functions and restores admission hooks on failure without SDK evaluation',async()=>{
  const m=model(),rules={initializeTestEnvironment:m.api.initializeTestEnvironment},firestore={},storage={};
  for(const name of ['doc','getDoc','setDoc','updateDoc','deleteDoc','collection','getDocs','runTransaction','deleteField','arrayUnion','serverTimestamp'])firestore[name]=m.api[name];
  for(const name of ['ref','getMetadata','getBytes','getDownloadURL','uploadBytes','deleteObject'])storage[name]=m.api[name];
  assert.equal(Object.keys(composeSameVersionSdkPort(rules,firestore,storage)).length,18);
  let imports=0,restores=0,verified=0;
  const args={env,verify:()=>{verified++;return {urls:['rules','firestore','storage'],admit(){},sourceVersion:'synthetic'};},
    importer:async()=>[rules,firestore,storage][imports++],hooks:()=>({deregister(){restores++;}})};
  const result=await importSameVersionSdk(args);assert.equal(imports,3);assert.equal(verified,2);result.close();result.close();assert.equal(restores,1);
  await assert.rejects(()=>importSameVersionSdk({...args,env:{...env,HTTPS_PROXY:'http://example.invalid'}}),/SDK_DENIED/);assert.equal(imports,3);
  await assert.rejects(()=>importSameVersionSdk({...args,importer:async()=>{throw Error('synthetic');}}),/SDK_DENIED/);assert.equal(restores,2);
});
test('acquired SDK source inventory and selected export paths verify without importing any package',()=>{
  const source=verifySameVersionSdkSource();assert.equal(source.fileCount,8171);assert.equal(source.urls.length,3);
  for(const url of source.urls)source.admit(url);
  assert.throws(()=>source.admit('https://registry.npmjs.org/firebase'),/SDK_DENIED/);
  assert.throws(()=>source.admit(new URL('../projects.html',import.meta.url).href),/SDK_DENIED/);
});
