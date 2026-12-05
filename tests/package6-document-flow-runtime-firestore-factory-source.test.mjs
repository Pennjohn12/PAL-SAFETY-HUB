import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=process.env.PAL_REPO_ROOT;assert.ok(root);
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
let factorySource=fs.readFileSync(new URL('../tools/package6-document-flow-runtime-firestore-factory-source.mjs',import.meta.url),'utf8');
factorySource=factorySource.replace(/from '\.\/(package6-[^']+)'/g,(_,name)=>`from '${pathToFileURL(path.join(root,'tools',name))}'`);
const factoryUrl='data:text/javascript;base64,'+Buffer.from(factorySource).toString('base64');
const {DOCUMENT_FACTORY_SOURCE_PINS}=await import(factoryUrl);
const old=fs.readFileSync(path.join(root,'tests/helpers/package6-document-hook-host-fixture.mjs'),'utf8');
assert.equal(sha(old),'f0a4040880bfd85412436cd428b03c27eb6791fc29fcc8a221257f51f5344a6c');
function once(source,a,b){assert.equal(source.split(a).length,2,'unique adaptation: '+a.slice(0,60));return source.replace(a,()=>b);}
function section(source,start,end,replacement){assert.equal(source.split(start).length,2);assert.equal(source.split(end).length,2);const a=source.indexOf(start),b=source.indexOf(end,a);assert.ok(b>a);return source.slice(0,a)+replacement+source.slice(b);}
// Reuse the entire reviewed real-host/witness/journal/ledger backend fixture.
// Only replace its explicitly declared public factory facade with native-shaped
// Query/QuerySnapshot/DocumentSnapshot MODEL classes and the actual new adapter.
let source=old+'';
source=once(source,'{failConsumeAck=false,mutateConsumeReceipt=false}={}','{failConsumeAck=false,mutateConsumeReceipt=false,factoryDiagnostic=()=>{},queryReference=()=>{}}={}');
source=once(source,'this._path={relativeName:p};','this._path=new ResourcePath(...p.split("/"));');
source=once(source,'return this._path.relativeName;','return this._path.segments.join("/");');
source=once(source,'constructor(){this.projectId=plan.project;}','constructor(){this.projectId=plan.project;this._projectId=plan.project;this._databaseId=undefined;}');
source="import {installDocumentFlowFirestoreFactories} from '"+factoryUrl+"';\n"+source;
source=section(source,'  function makeRef(p){','  class Collection{',`  function makeRef(p){return new Ref(p);}
  let dataReads=0,queryDispatches=0;
  class DocumentSnapshot{
    constructor(p){this._ref=makeRef(p);this._ref._path=new QualifiedResourcePath(db._projectId,db._databaseId??'(default)',...p.split('/'));queryReference(this._ref);this._p=p;}
    get ref(){return this._ref;}get id(){return this._p.split('/').at(-1);}get exists(){return records.has(this._p);}
    data(){dataReads++;return records.get(this._p);}
  }
  class QueryDocumentSnapshot extends DocumentSnapshot{}
  class QuerySnapshot{
    constructor(docs){this._docs=docs;this._materializedDocs=null;}
    get docs(){if(this._materializedDocs)return this._materializedDocs;this._materializedDocs=this._docs();this._docs=null;return this._materializedDocs;}
  }
  class ResourcePath{constructor(...segments){this.segments=segments;}}
  class QualifiedResourcePath extends ResourcePath{constructor(projectId,databaseId,...segments){super(...segments);this.projectId=projectId;this.databaseId=databaseId;}}
  class FieldPath{constructor(...segments){this.segments=segments;}}
  class FieldFilter{constructor(serializer,field,value){this.serializer=serializer;this.field=field;this.op='EQUAL';this.value=value;}}
  class QueryOptions{
    constructor(name,filters=[],maximum=undefined){this.parentPath=new ResourcePath();this.collectionId=name;this.converter=converter;this.allDescendants=false;
      this.filters=filters;this.fieldOrders=[];this.startAt=undefined;this.endAt=undefined;this.limit=maximum;this.limitType=maximum===undefined?undefined:0;
      this.offset=undefined;this.projection=undefined;this.kindless=false;this.requireConsistency=true;}
  }
  class Query{
    constructor(name,filters=[],maximum=undefined){this._name=name;this._firestore=db;this._serializer={};this._queryOptions=new QueryOptions(name,filters,maximum);}
    where(field,operator,value){assert.equal(operator,'==');const o=this._queryOptions;return new Query(o.collectionId,[...o.filters,new FieldFilter(this._serializer,new FieldPath(field),value)],o.limit);}
    limit(maximum){return new Query(this._queryOptions.collectionId,this._queryOptions.filters,maximum);}
    async get(){queryDispatches++;const o=this._queryOptions;return new QuerySnapshot(()=>[...records].filter(([p,row])=>p.startsWith([...o.parentPath.segments,o.collectionId].join('/')+'/')&&o.filters.every(f=>row[f.field.segments[0]]===f.value))
      .slice(0,o.limit).map(([p])=>new QueryDocumentSnapshot(p)));}
  }
`);
source=once(source,'  class Collection{','  class Collection extends Query{');
source=once(source,'    constructor(name){this._name=name;this._firestore=db;this._queryOptions={converter};}', '    constructor(name){super(name);}');
source=section(source,'  function collection(name){','  class Tx{','  function collection(name){return new Collection(name);}\n');
source=once(source,'  binding.attachWitness(witness);',`  binding.attachWitness(witness);
  const factoryBinding=Object.freeze({...binding,diagnostic(){const value=binding.diagnostic();factoryDiagnostic();return value;}});
  const factory=installDocumentFlowFirestoreFactories({db,binding:factoryBinding,contract:{firestorePrototype:Db.prototype,collectionPrototype:Collection.prototype,
    queryPrototype:Query.prototype,referencePrototype:Ref.prototype,querySnapshotPrototype:QuerySnapshot.prototype,
    documentSnapshotPrototype:DocumentSnapshot.prototype,queryDocumentSnapshotPrototype:QueryDocumentSnapshot.prototype,
    queryOptionsPrototype:QueryOptions.prototype,resourcePathPrototype:ResourcePath.prototype,qualifiedResourcePathPrototype:QualifiedResourcePath.prototype,fieldPathPrototype:FieldPath.prototype,fieldFilterPrototype:FieldFilter.prototype,
    defaultConverter:converter,serverTimestamp:SERVER}});`);
source=once(source,'resolveReference:ref=>references.has(ref)?{path:references.get(ref),defaultConverter:true}:null','resolveReference:factory.resolveReference');
source=once(source,'  return {f,plan,built,ledger,','  return {factory,factoryClasses:{Query,Collection,Ref,DocumentSnapshot,QueryDocumentSnapshot,QuerySnapshot,ResourcePath,QualifiedResourcePath},dataReads:()=>dataReads,queryDispatches:()=>queryDispatches,f,plan,built,ledger,');
source=once(source,'publicFactoryModelOnly:true','publicFactoryModelOnly:false,nativeFactoryAttested:false');
source=once(source,'entry.close();binding.close();','entry.close();factory.close();binding.close();');
const {createDocumentHookHostFixture:fixture}=await import('data:text/javascript;base64,'+Buffer.from(source).toString('base64'));

async function journey(x){
  const {f,plan}=x,grant=await x.issue();await f.put(grant.uploadUrl,Buffer.from('%PDF-test'),'application/pdf');
  const finish={data:{...f.request.data,authorizationId:grant.authorizationId,grantToken:grant.grantToken}};
  await f.routes.finalizePublicIntakeUploadV2(finish);assert.equal((await f.routes.finalizePublicIntakeUploadV2(finish)).replayed,true);
  const purpose='Synthetic payroll identity review',status=()=>f.routes.getSensitiveIntakeVaultV1({auth:f.reviewerAuth(),data:{intakeId:plan.intakeId,purpose}});
  const queue=()=>f.routes.listSensitiveVaultApprovalsV1({auth:f.adminAuth(),data:{purpose}}),request=()=>f.routes.requestSensitiveIntakeDownloadV1({auth:f.reviewerAuth(),data:{intakeId:plan.intakeId,path:grant.path,purpose}});
  await status();assert.equal((await x.scan(grant.authorizationId)).code,200);await status();
  const pending=await request();assert.equal(pending.status,'approval-required');await queue();
  await f.routes.approveSensitiveIntakeDownloadV1({auth:f.adminAuth(),data:{approvalId:pending.approvalId}});
  await queue();await status();assert.equal((await request()).status,'authorized');return pending;
}

test('retained native query/docs/ref source pins match without imports',()=>{
  const r='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/@google-cloud+firestore@9.3.1/node_modules/@google-cloud/firestore/build/src/';
  for(const [key,file]of Object.entries({query:'reference/query.js',queryUtil:'reference/query-util.js',querySnapshot:'reference/query-snapshot.js',document:'document.js',firestore:'index.js',queryOptions:'reference/query-options.js',fieldFilter:'reference/field-filter-internal.js',path:'path.js',limitType:'reference/types.js'}))assert.equal(sha(fs.readFileSync(r+file)),DOCUMENT_FACTORY_SOURCE_PINS[key]);
});

test('real full-host route sequence uses actual factory adapter, query references and all three capture hooks',async()=>{
  const x=await fixture(),pending=await journey(x);await x.ledger.validate();
  assert.deepEqual(Object.fromEntries(['applicationWrites','trackedPaths','auditPaths','pending','unsafe'].map(k=>[k,x.ledger.diagnostic()[k]])),{applicationWrites:31,trackedPaths:13,auditPaths:8,pending:0,unsafe:false});
  assert.equal(x.factory.diagnostic().adds,1);assert.equal(x.factory.diagnostic().updates,1);assert.equal(x.journal.diagnostic().plannedWrites,31);
  assert.equal(x.records.get('sensitiveDownloadApprovals/'+pending.approvalId).state,'consumed');assert.equal(x.f.objectEntries().length,2);
  assert.equal(x.scope.publicFactoryModelOnly,false);assert.equal(x.scope.nativeFactoryAttested,false);assert.equal(x.factory.diagnostic().ownershipCredit,false);x.close();
});

test('query snapshot docs and original ref identities survive capture without reading content',async()=>{
  const x=await fixture(),p='sensitiveDownloadApprovals/from-query';x.records.set(p,{state:'approved'});
  const query=x.db.collection('sensitiveDownloadApprovals').where('state','==','approved').limit(1),snapshot=await query.get();
  assert.equal(Object.getPrototypeOf(snapshot),x.factoryClasses.QuerySnapshot.prototype);const docs=snapshot.docs;assert.equal(snapshot.docs,docs);
  const ref=docs[0].ref;assert.equal(ref,docs[0].ref);assert.equal(ref,docs[0]._ref);assert.equal(x.factory.resolveReference(ref).path,p);assert.equal(x.dataReads(),0);
  assert.equal(Object.getPrototypeOf(ref._path),x.factoryClasses.QualifiedResourcePath.prototype);
  assert.equal(ref._path.projectId,'pal-safety-hub-staging');assert.equal(ref._path.databaseId,'(default)');
  docs[0].data();assert.equal(x.dataReads(),1);
});

test('unknown factory/query forms fail before any RPC or content read',async()=>{
  for(const attempt of [x=>x.db.collection('unrelated'),x=>x.db.collection('sensitiveDownloadApprovals').where('secret','==','x'),
    x=>x.db.collection('sensitiveDownloadApprovals').limit(100),x=>x.db.collection('sensitiveDownloadApprovals').doc('bad/id'),
    x=>x.db.doc('unrelated/id')]){
    const x=await fixture();assert.throws(()=>attempt(x));assert.equal(x.counters().rpcs,1);assert.equal(x.dataReads(),0);
  }
});

test('lazy add and consume retain terminal guards after existing core restoration',async()=>{
  const x=await fixture(),c=x.db.collection('sensitiveDownloadApprovals');const ref=await c.add({state:'approved'});
  assert.equal(Object.getPrototypeOf(c),x.factoryClasses.Collection.prototype);assert.equal(Object.getPrototypeOf(ref),x.factoryClasses.Ref.prototype);
  assert.equal(x.factory.diagnostic().adds,1);assert.throws(()=>ref.create({state:'another'}));assert.equal(x.counters().rpcs,2);
  assert.throws(()=>c.add({state:'again'}));assert.equal(x.counters().rpcs,2);
});

test('factory guard prevents a second update even after consume core removed its own shadow',async()=>{
  const x=await fixture(),ref=await x.db.collection('sensitiveDownloadApprovals').add({state:'approved'});
  const sentinel=x.f.options.FieldValue.serverTimestamp();await ref.update({state:'consumed',consumedAt:sentinel});
  const before=x.counters().rpcs;assert.throws(()=>ref.update({state:'consumed',consumedAt:sentinel}));assert.equal(x.counters().rpcs,before);
});

test('lost consume ACK remains uncertain across factory and core without retry',async()=>{
  const x=await fixture({failConsumeAck:true});await assert.rejects(journey(x));assert.equal(x.factory.diagnostic().unsafe,true);
  assert.equal(x.factory.diagnostic().updates,0);assert.equal(x.ledger.diagnostic().pending,1);assert.equal(x.journal.diagnostic().pending,1);
});

test('captured reference path and query converter drift are rejected before dispatch',async()=>{
  for(const mutate of [x=>{const ref=x.db.doc('sensitiveDownloadApprovals/model');ref._path.segments[1]='other';return()=>ref.update({state:'consumed',consumedAt:x.f.options.FieldValue.serverTimestamp()});},
    x=>{const q=x.db.collection('sensitiveDownloadApprovals');q._queryOptions.converter={toFirestore:v=>v};return()=>q.where('state','==','approved');},
    x=>{const q=x.db.collection('sensitiveDownloadApprovals');q._queryOptions={...q._queryOptions};return()=>q.doc();}]){
    const x=await fixture(),action=mutate(x);assert.throws(action);assert.equal(x.counters().rpcs,1);assert.equal(x.factory.diagnostic().unsafe,true);
  }
});

test('unsupported direct writes and a closed factory retain no-write guards',async()=>{
  for(const method of ['create','set','delete']){const x=await fixture(),ref=x.db.doc('sensitiveDownloadApprovals/test');assert.throws(()=>ref[method]({}));assert.equal(x.counters().rpcs,1);}
  const x=await fixture(),c=x.db.collection('sensitiveDownloadApprovals'),ref=c.doc('test');x.factory.close();
  assert.throws(()=>c.doc('later'));assert.throws(()=>ref.update({}));assert.throws(()=>x.db.doc('users/test'));assert.equal(x.counters().rpcs,1);
});

test('borrowed factory receiver and own descriptor collision fail closed without overwrite',async()=>{
  const x=await fixture();assert.throws(()=>x.db.collection.call({},'sensitiveDownloadApprovals'));assert.equal(x.counters().rpcs,1);
  const y=await fixture(),c=y.db.collection('sensitiveDownloadApprovals'),foreign=()=>{};Object.defineProperty(c,'add',{value:foreign,configurable:true});
  assert.throws(()=>y.db.doc('users/test'));assert.equal(c.add,foreign);assert.equal(y.counters().rpcs,1);
});

test('malformed consume receipt preserves journal uncertainty and refuses later factory use',async()=>{
  const x=await fixture({mutateConsumeReceipt:true});await assert.rejects(journey(x));assert.equal(x.factory.diagnostic().unsafe,true);
  assert.equal(x.ledger.diagnostic().pending,1);assert.equal(x.journal.diagnostic().pending,1);const before=x.counters().rpcs;
  assert.throws(()=>x.db.collection('sensitiveDownloadApprovals'));assert.equal(x.counters().rpcs,before);
});

test('closing while a query is pending rejects its late result and terminal reuse',async()=>{
  const x=await fixture(),q=x.db.collection('sensitiveDownloadApprovals').limit(1),pending=q.get();
  assert.throws(()=>x.factory.close());await assert.rejects(pending);assert.equal(x.factory.diagnostic().pending,0);
  assert.equal(x.factory.diagnostic().unsafe,true);assert.throws(()=>q.where('state','==','approved'));assert.equal(x.counters().rpcs,1);
});

test('overlapping add attempts poison the shared binding instead of allowing a second write',async()=>{
  const x=await fixture(),c=x.db.collection('sensitiveDownloadApprovals'),first=c.add({state:'approved'});
  assert.throws(()=>c.add({state:'approved'}));await assert.rejects(first);assert.equal(x.factory.diagnostic().unsafe,true);
  assert.ok(x.counters().rpcs<=2);assert.equal(x.factory.diagnostic().adds,0);
});

test('core handoff never overwrites a conflicting restoration descriptor',async()=>{
  const x=await fixture(),c=x.db.collection('sensitiveDownloadApprovals'),pending=c.add({state:'approved'}),foreign=()=>{};
  Object.defineProperty(c,'add',{value:foreign,writable:true,configurable:true});await assert.rejects(pending);
  assert.equal(c.add,foreign);assert.equal(x.factory.diagnostic().unsafe,true);assert.ok(x.factory.diagnostic().closure.includes('HANDOFF_RESTORE_CONFLICT'));
  assert.equal(x.factory.diagnostic().adds,0);
});

for(const [name,mutate]of [
  ['limit',o=>o.limit=1000],['collectionId',o=>o.collectionId='users'],['parentPath',o=>o.parentPath.segments.push('foreign','root')],
  ['filter value',o=>o.filters[0].value='consumed'],['filter field path',o=>o.filters[0].field.segments[0]='requesterUid'],
  ['filter operator',o=>o.filters[0].op='NOT_EQUAL'],['all descendants',o=>o.allDescendants=true]
])test('same-object '+name+' drift is denied before native query dispatch',async()=>{
  const x=await fixture(),q=x.db.collection('sensitiveDownloadApprovals').where('state','==','approved').limit(25);mutate(q._queryOptions);
  await assert.rejects(q.get());assert.equal(x.queryDispatches(),0);assert.equal(x.dataReads(),0);assert.equal(x.factory.diagnostic().unsafe,true);
});

test('query scope accessor is rejected without executing it and unbounded reads are forbidden',async()=>{
  const x=await fixture(),q=x.db.collection('sensitiveDownloadApprovals').limit(25);let reads=0;
  Object.defineProperty(q._queryOptions,'limit',{get(){reads++;return 25;},configurable:true});await assert.rejects(q.get());assert.equal(reads,0);assert.equal(x.queryDispatches(),0);
  const y=await fixture();await assert.rejects(y.db.collection('sensitiveDownloadApprovals').get());assert.equal(y.queryDispatches(),0);
});

test('diagnostic callback cannot mutate query scope before dispatch',async()=>{
  let armed=false,q;const x=await fixture({factoryDiagnostic:()=>{if(armed){armed=false;q._queryOptions.limit=1000;}}});
  q=x.db.collection('sensitiveDownloadApprovals').limit(25);armed=true;await assert.rejects(q.get());
  assert.equal(x.queryDispatches(),0);assert.equal(x.factory.diagnostic().unsafe,true);
});

test('diagnostic callback cannot reenter factories before preparation ownership',async()=>{
  let armed=false,entered=0,x; x=await fixture({factoryDiagnostic:()=>{if(armed){armed=false;try{x.db.collection('sensitiveDownloadApprovals');entered++;}catch{}}}});
  const q=x.db.collection('sensitiveDownloadApprovals').limit(25);armed=true;await assert.rejects(q.get());
  assert.equal(entered,0);assert.equal(x.queryDispatches(),0);assert.equal(x.factory.diagnostic().unsafe,true);
});

test('qualified query results from another project or database are denied before data or writes',async()=>{
  for(const [key,value]of [['projectId','foreign-project'],['databaseId','foreign-database']]){
    const x=await fixture({queryReference:ref=>{ref._path[key]=value;}});
    x.records.set('sensitiveDownloadApprovals/from-query',{state:'approved'});
    await assert.rejects(x.db.collection('sensitiveDownloadApprovals').where('state','==','approved').limit(1).get());
    assert.equal(x.queryDispatches(),1);assert.equal(x.dataReads(),0);assert.equal(x.counters().rpcs,1);assert.equal(x.factory.diagnostic().unsafe,true);
  }
});

test('qualified scope accessors and wrong exact path prototypes are denied without reading scope getters',async()=>{
  for(const kind of ['projectId','databaseId','prototype']){
    let reads=0;
    const x=await fixture({queryReference:ref=>{
      if(kind==='prototype')Object.setPrototypeOf(ref._path,Object.create(Object.getPrototypeOf(ref._path)));
      else Object.defineProperty(ref._path,kind,{get(){reads++;return kind==='projectId'?'pal-safety-hub-staging':'(default)';},configurable:true});
    }});
    x.records.set('sensitiveDownloadApprovals/from-query',{state:'approved'});
    await assert.rejects(x.db.collection('sensitiveDownloadApprovals').limit(1).get());
    assert.equal(reads,0);assert.equal(x.dataReads(),0);assert.equal(x.counters().rpcs,1);
  }
});

test('captured qualified path scope segments and prototype drift deny consume before dispatch',async()=>{
  for(const mutate of [p=>p.projectId='foreign-project',p=>p.databaseId='foreign-database',p=>p.segments[1]='other',
    p=>Object.setPrototypeOf(p,Object.create(Object.getPrototypeOf(p))),p=>p.segments=[...p.segments]]){
    const x=await fixture();x.records.set('sensitiveDownloadApprovals/from-query',{state:'approved'});
    const ref=(await x.db.collection('sensitiveDownloadApprovals').limit(1).get()).docs[0].ref;
    mutate(ref._path);
    assert.throws(()=>ref.update({state:'consumed',consumedAt:x.f.options.FieldValue.serverTimestamp()}));
    assert.equal(x.dataReads(),0);assert.equal(x.counters().rpcs,1);assert.equal(x.factory.diagnostic().unsafe,true);
  }
});

test('current database descriptor drift denies native query dispatch',async()=>{
  for(const [key,value]of [['_projectId','foreign-project'],['_databaseId','foreign-database'],['_databaseId','(default)']]){
    const x=await fixture(),query=x.db.collection('sensitiveDownloadApprovals').limit(1);x.db[key]=value;
    await assert.rejects(query.get());assert.equal(x.queryDispatches(),0);assert.equal(x.dataReads(),0);assert.equal(x.counters().rpcs,1);
  }
});

test('plain public document references retain their exact unqualified path contract',async()=>{
  const x=await fixture(),ref=x.db.doc('sensitiveDownloadApprovals/plain');
  assert.equal(Object.getPrototypeOf(ref._path),x.factoryClasses.ResourcePath.prototype);
  assert.deepEqual(Reflect.ownKeys(ref._path),['segments']);assert.equal(x.factory.resolveReference(ref).path,'sensitiveDownloadApprovals/plain');
  Object.setPrototypeOf(ref._path,x.factoryClasses.QualifiedResourcePath.prototype);
  ref._path.projectId='pal-safety-hub-staging';ref._path.databaseId='(default)';
  assert.throws(()=>x.factory.resolveReference(ref));assert.equal(x.counters().rpcs,1);
});

test('diagnostic callback cannot mutate a qualified reference scope before consume',async()=>{
  let armed=false,ref;const x=await fixture({factoryDiagnostic:()=>{if(armed){armed=false;ref._path.databaseId='foreign-database';}}});
  x.records.set('sensitiveDownloadApprovals/from-query',{state:'approved'});
  ref=(await x.db.collection('sensitiveDownloadApprovals').limit(1).get()).docs[0].ref;armed=true;
  assert.throws(()=>ref.update({state:'consumed',consumedAt:x.f.options.FieldValue.serverTimestamp()}));
  assert.equal(x.counters().rpcs,1);assert.equal(x.factory.diagnostic().unsafe,true);
});
