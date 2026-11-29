import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {createHash} from 'node:crypto';
import fs from 'node:fs';
import {historyFixture} from './linked-field-history-fixture.mjs';
const require=createRequire(import.meta.url);
const {createLinkedFieldHistoryCatalog:create}=require('../functions/linked-field-history-catalog');
const {createLinkedFieldHistoryCatalogCallableCandidate:createCallable}=require('../functions/linked-field-callable-candidate');
const {createIncidentReviewerAccess}=require('../functions/incident-reviewer-access');
const {snapshotLinkedFieldAuth:ah,snapshotLinkedFieldEmployee:eh}=require('../functions/linked-field-snapshot-providers');
const hash=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
const copy=structuredClone,sub=n=>'s_'+n.toString(16).padStart(64,'0');
const DENIED=e=>e.code==='permission-denied'&&e.message==='Linked field history is unavailable.';
function fixture(){
  const docs=new Map(),auths=new Map(),queries=[],reads=[];let attempts=0,writes=0,retry=null,beforeQuery=null,pageHook=null,authHook=null;
  class Timestamp{constructor(s,n){this._seconds=s;this._nanoseconds=n;}get seconds(){return this._seconds;}get nanoseconds(){return this._nanoseconds;}}
  class FieldValue{static serverTimestamp(){return new FieldValue();}}
  for(const [uid,employeeId] of [['auth-1','employee-1'],['auth-2','employee-2'],['admin-1','employee-admin']]){
    const email=uid+'@example.invalid',auth={uid,email,emailVerified:true,disabled:false,
      tokensValidAfterTime:new Date(900000).toISOString(),multiFactor:{enrolledFactors:[{uid:'factor-1',factorId:'phone'}]}};
    auths.set(uid,auth);const employee={id:employeeId,emailCanonical:email,identityVersion:1};
    const link={authUid:uid,authEmailCanonical:email,employeeId,intakeId:'',state:'active',version:3,
      authSnapshotHash:ah(auth),employeeSnapshotHash:eh(employee),creatorUid:'office-1',approvingUid:'admin-2',lockVersion:3};
    docs.set('users/'+uid,{uid,email,accountState:'active',disabled:false,...(uid==='admin-1'?{role:'admin',accessLevel:'admin'}:{})});
    docs.set('employees/'+employeeId,employee);docs.set('employeeIdentityLinks/'+uid,link);
    docs.set('employeeIdentityClaims/'+employeeId,Object.fromEntries(['employeeId','authUid','creatorUid','approvingUid','state','version','lockVersion'].map(k=>[k,link[k]])));
  }
  docs.set('projects/project-1',{status:'active',memberUids:['auth-1','auth-2','admin-1'],foremanUids:[]});
  function add(n,form='incident-report',owner='auth-1',state=null){
    const row=historyFixture(form,owner,state).record,id=sub(n);row.operationId=id.slice(2);
    row.binding.authUid=owner;row.binding.employeeId=docs.get('employeeIdentityLinks/'+owner).employeeId;
    if(row.attestation)row.attestation.actorUid=owner;
    docs.set('projects/project-1/fieldForms/'+id,row);
    const common=Object.fromEntries(['schemaVersion','operationId','requestFingerprint','correlationId','createdAt'].map(k=>[k,row[k]]));
    docs.set('employeeFieldSubmissionOperations/'+row.operationId,copy({...common,binding:row.binding,completion:row.completion,
      result:{status:row.completion.state,submissionId:id,correlationId:row.correlationId}}));
    docs.set('employeeFieldSubmissionAudits/'+row.operationId,copy({...common,event:'field-submission-created',result:row.completion.state,
      completionPolicyVersion:row.completion.policyVersion,actorHash:hash([row.schemaVersion,'actor',owner]),
      employeeHash:hash([row.schemaVersion,'employee',row.binding.employeeId]),projectHash:hash([row.schemaVersion,'project','project-1']),
      bindingHash:hash(row.binding),submissionId:id}));return id;
  }
  const nested=(value,path)=>path.split('.').reduce((v,k)=>v?.[k],value);
  function query(collection,filters=[],order=null,after=null,cap=null){return {collection,filters,order,after,cap,
    where:(...filter)=>query(collection,[...filters,filter],order,after,cap),orderBy:(...value)=>query(collection,filters,value,after,cap),
    startAfter:value=>query(collection,filters,order,value,cap),limit:value=>query(collection,filters,order,after,value)};}
  const materialize=value=>value instanceof FieldValue?{seconds:1000,nanoseconds:123}:Array.isArray(value)?value.map(materialize):
    value&&typeof value==='object'?Object.fromEntries(Object.entries(value).map(([k,v])=>[k,materialize(v)])):value;
  function readData(value){const data=copy(value);for(const key of ['createdAt','updatedAt'])if(data[key])data[key]=new Timestamp(data[key].seconds,data[key].nanoseconds);return data;}
  const db={doc:path=>({path}),collection:path=>query(path),runTransaction:async(callback,options)=>{
    assert.deepEqual(options,{maxAttempts:3});
    for(let attempt=0;attempt<3;attempt++){
      attempts++;const staged=[];
      const tx={get:async ref=>{
        if(ref.path){reads.push(ref.path);return {exists:docs.has(ref.path),data:()=>readData(docs.get(ref.path))};}
        queries.push(ref);let entries=[...docs].filter(([p])=>p.startsWith(ref.collection+'/')&&p.slice(ref.collection.length+1).indexOf('/')===-1);
        for(const [field,op,value] of ref.filters)entries=entries.filter(([,r])=>op==='=='?nested(r,field)===value:op==='in'&&value.includes(nested(r,field)));
        if(ref.order){assert.deepEqual(ref.order,['__name__','asc']);if(beforeQuery){const hook=beforeQuery;beforeQuery=null;await hook();}
          entries.sort(([a],[b])=>a<b?-1:a>b?1:0);if(ref.after!==null)entries=entries.filter(([p])=>p.split('/').at(-1)>ref.after);}
        assert.ok([2,20].includes(ref.cap));entries=entries.slice(0,ref.cap);
        let page={size:entries.length,docs:entries.map(([path,data])=>({id:path.split('/').at(-1),exists:true,ref:{path},data:()=>readData(data)}))};
        if(ref.order&&pageHook)page=pageHook(page);return page;
      },create:(ref,value)=>staged.push([ref.path,materialize(value)]),set:(ref,value)=>staged.push([ref.path,materialize(value)])};
      const result=await callback(tx);if(retry){const hook=retry;retry=null;hook();continue;}
      for(const [path,value] of staged){docs.set(path,value);writes++;}return result;
    }throw Error('MODEL_RETRY_LIMIT');
  }};
  const options={db,authApi:{getUser:async uid=>{if(authHook)authHook(uid);return copy(auths.get(uid));}},Timestamp,FieldValue,now:()=>1000,readActivationMode:()=> 'enabled'};
  const auth=uid=>({uid,token:{email:uid+'@example.invalid',email_verified:true,auth_time:990,iat:995,exp:1200,
    firebase:{sign_in_second_factor:'phone',second_factor_identifier:'factor-1'}}});
  const body=(scope='mine',after=null)=>({projectId:'project-1',scope,after});
  const list=(scope='mine',uid='auth-1',after=null)=>create(options).list({auth:auth(uid),data:body(scope,after)});
  const change=(submissionId,action='grant',version=0)=>createIncidentReviewerAccess({db,authApi:options.authApi,now:options.now,
    serverTimestamp:()=>({seconds:1000,nanoseconds:123}),readTimestamp:t=>({seconds:t.seconds??t._seconds,nanoseconds:t.nanoseconds??t._nanoseconds})}).execute({action,
    projectId:'project-1',submissionId,reviewerUid:'auth-2',expectedVersion:version,correlationId:'correlation-123',idempotencyKey:action+'-reviewer-123'}, {auth:auth('admin-1')});
  return {docs,auths,queries,reads,add,options,auth,body,list,change,counts:()=>({attempts,writes}),retry:f=>{retry=f;},
    beforeQuery:f=>{beforeQuery=f;},pageHook:f=>{pageHook=f;},authHook:f=>{authHook=f;}};
}

test('three exact streams preserve own drafts/incidents and completed inspections without payloads or role authority',async()=>{
  const f=fixture(),incident=f.add(1),draft=f.add(2,'ppe-inspection-checklist','auth-1','draft');
  const other=f.add(3,'harness-checklist','auth-2');f.add(4,'incident-report','auth-2');f.add(5,'harness-checklist','auth-2','draft');
  const before=copy([...f.docs]);
  const own=await f.list();assert.deepEqual(own.items.map(x=>x.id),[incident,draft]);
  const completed=await f.list('project-completed');assert.deepEqual(completed.items.map(x=>x.id),[other]);
  assert.equal((await f.list('incident-review')).items.length,0);assert.equal((await f.list('mine','admin-1')).items.length,0);
  for(const page of [own,completed]){
    assert.deepEqual(Object.keys(page),['scope','items','nextAfter']);assert.equal(page.nextAfter,null);
    assert.ok(Object.isFrozen(page)&&Object.isFrozen(page.items));
    for(const item of page.items){assert.deepEqual(Object.keys(item),['id','formKey','status','createdAt']);assert.ok(Object.isFrozen(item));}
    assert.doesNotMatch(JSON.stringify(page),/documentData|payload|auth-1|employee-1|Synthetic|description|reviewer|fingerprint|@/);
  }
  assert.deepEqual([...f.docs],before);assert.equal(f.counts().writes,0);
  assert.ok(f.queries.filter(q=>q.order).every(q=>q.cap===20&&!q.collection.includes('collectionGroup')));
});

test('actual audited incident grants and exact receipts remain mandatory, revoke/replay cannot resurrect catalog entries',async()=>{
  const f=fixture(),id=f.add(1);assert.equal((await f.list('incident-review','auth-2')).items.length,0);
  await f.change(id);assert.deepEqual((await f.list('incident-review','auth-2')).items.map(x=>x.id),[id]);
  assert.equal((await f.list('incident-review','admin-1')).items.length,0);
  await f.change(id,'revoke',1);assert.equal((await f.list('incident-review','auth-2')).items.length,0);
  await f.change(id);assert.equal((await f.list('incident-review','auth-2')).items.length,0);
  const corrupt=fixture(),other=corrupt.add(1);await corrupt.change(other);
  const audit=[...corrupt.docs].find(([p])=>p.startsWith('incidentReviewerAudits/'));corrupt.docs.delete(audit[0]);
  await assert.rejects(corrupt.list('incident-review','auth-2'),DENIED);
});

test('empty pages and cursors still require enabled verified live session, unique canonical link and exact active project',async()=>{
  for(const mutate of [f=>f.auths.get('auth-1').disabled=true,f=>f.auths.get('auth-1').emailVerified=false,
    f=>f.auths.get('auth-1').tokensValidAfterTime=new Date(999000).toISOString(),f=>f.docs.get('projects/project-1').memberUids=[],
    f=>f.docs.get('projects/project-1').status='pending',f=>f.docs.get('employeeIdentityLinks/auth-1').state='revoked',
    f=>f.docs.get('employeeIdentityClaims/employee-1').authUid='other',f=>f.docs.set('employees/duplicate',{emailCanonical:'auth-1@example.invalid'})]){
    const f=fixture();mutate(f);await assert.rejects(f.list('mine','auth-1',sub(50)),DENIED);assert.equal(f.counts().writes,0);
  }
  const f=fixture();let touched=false;const request={auth:f.auth('auth-1')};Object.defineProperty(request,'data',{get(){touched=true;throw Error('private');},enumerable:true});
  for(const mode of ['disabled',undefined,'ENABLE'])await assert.rejects(create({...f.options,readActivationMode:()=>mode}).list(request),e=>e.code==='failed-precondition');
  assert.equal(touched,false);assert.equal(f.queries.length,0);assert.equal(f.reads.length,0);
  await assert.rejects(create(f.options).list({data:f.body()}),e=>e.code==='unauthenticated');
});

test('fixed twenty-row document-ID pages are deterministic, cursor-scoped and never total/chronological snapshot claims',async()=>{
  const f=fixture();for(let i=1;i<=21;i++)f.add(i,'harness-checklist');
  const first=await f.list();assert.equal(first.items.length,20);assert.equal(first.nextAfter,sub(20));
  const second=await f.list('mine','auth-1',first.nextAfter);assert.deepEqual(second.items.map(x=>x.id),[sub(21)]);assert.equal(second.nextAfter,null);
  const end=await f.list('mine','auth-1',sub(99));assert.equal(end.items.length,0);assert.equal(end.nextAfter,null);
  const query=f.queries.filter(q=>q.order).at(-2);assert.deepEqual(query.filters,[['binding.authUid','==','auth-1']]);assert.equal(query.after,sub(20));
  assert.equal(f.counts().writes,0);
});

test('outer retries refresh session project uniqueness grant and receipts with no nested transaction/cache/partial page',async()=>{
  for(const change of [f=>f.auths.get('auth-1').tokensValidAfterTime=new Date(999000).toISOString(),
    f=>f.docs.get('projects/project-1').memberUids=[],f=>f.docs.delete('employeeFieldSubmissionAudits/'+sub(2).slice(2))]){
    const f=fixture();f.add(1);f.add(2,'harness-checklist');f.retry(()=>change(f));await assert.rejects(f.list(),DENIED);
    assert.equal(f.counts().attempts,2);assert.equal(f.counts().writes,0);
  }
  const f=fixture(),id=f.add(1);await f.change(id);f.retry(()=>{
    const grant=[...f.docs].find(([p])=>p.startsWith('incidentReviewerGrants/'))[1];grant.reviewerLinkVersion++;
  });await assert.rejects(f.list('incident-review','auth-2'),DENIED);
});

test('activation loss during history reads retries or transaction return cannot release a catalog page',async()=>{
  for(const stage of ['facts','empty-query','populated-query','retry','transaction-return']){
    const f=fixture();let mode='enabled';f.options.readActivationMode=()=>mode;
    if(stage!=='empty-query')f.add(1,'harness-checklist');
    if(stage==='facts')f.authHook(()=>{mode='disabled';});
    if(stage==='empty-query'||stage==='populated-query')f.beforeQuery(()=>{mode='disabled';});
    if(stage==='retry')f.retry(()=>{mode='disabled';});
    if(stage==='transaction-return'){
      const run=f.options.db.runTransaction;
      f.options.db.runTransaction=async(...args)=>{const result=await run(...args);mode='disabled';return result;};
    }
    const before=copy([...f.docs]);
    await assert.rejects(f.list(),e=>e.code==='failed-precondition',stage);
    assert.deepEqual([...f.docs],before);assert.equal(f.counts().writes,0);
    if(stage==='facts')assert.equal(f.queries.filter(q=>q.order).length,0);
    if(stage==='retry')assert.equal(f.queries.filter(q=>q.order).length,1);
  }
});

test('unknown fields accessors caller mutation and malformed query results deny without sensitive text or fallback',async()=>{
  const f=fixture();f.add(1);
  for(const data of [{...f.body(),actorUid:'other'},{...f.body(),pageSize:100},{...f.body(),scope:'all'},
    {...f.body(),after:'../secret'},{...f.body(),after:'a'.repeat(64)},{...f.body('incident-review'),after:sub(1)}])
    await assert.rejects(create(f.options).list({auth:f.auth('auth-1'),data}),DENIED);
  let getter=false;const data={...f.body()};Object.defineProperty(data,'scope',{enumerable:true,get(){getter=true;return 'mine';}});
  await assert.rejects(create(f.options).list({auth:f.auth('auth-1'),data}),DENIED);assert.equal(getter,false);
  const request={auth:f.auth('auth-1'),data:f.body()};f.beforeQuery(()=>{request.data.projectId='other';request.auth.uid='other';});
  assert.equal((await create(f.options).list(request)).items[0].id,sub(1));
  for(const transform of [p=>({...p,size:21}),p=>({...p,size:2}),p=>({...p,docs:[...p.docs,...p.docs],size:2}),
    p=>({...p,docs:p.docs.map(r=>({...r,ref:{path:'other/'+r.id}}))}),p=>({...p,docs:p.docs.map(r=>({...r,id:'legacy'}))})]){
    const s=fixture();s.add(1);s.pageHook(transform);await assert.rejects(s.list(),DENIED);
  }
  const s=fixture();s.authHook(()=>{throw Error('sensitive token/email/path');});await assert.rejects(s.list(),DENIED);
  const proxy=fixture();await assert.rejects(create({...proxy.options,readActivationMode:()=>{throw new Proxy({}, {getOwnPropertyDescriptor(){throw Error('sensitive');}});}}).list({auth:proxy.auth('auth-1'),data:proxy.body()}),DENIED);
});

test('corrupt candidate or stale review eligibility aborts page rather than hiding a partial success or repairing evidence',async()=>{
  for(const change of [f=>f.docs.delete('employeeFieldSubmissionOperations/'+sub(2).slice(2)),
    f=>f.docs.get('employeeFieldSubmissionAudits/'+sub(2).slice(2)).extra=true,
    f=>f.docs.get('projects/project-1/fieldForms/'+sub(2)).payload.incident_description='',
    f=>f.docs.get('projects/project-1/fieldForms/'+sub(2)).binding.employeeId='other']){
    const f=fixture();f.add(1);f.add(2);change(f);const before=copy([...f.docs]);await assert.rejects(f.list(),DENIED);
    assert.deepEqual([...f.docs],before);assert.equal(f.counts().writes,0);
  }
});

test('separate local callable candidate reuses captured fixed transport limits and remains absent from active exports/pages',async()=>{
  const f=fixture(),registrations=[];class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const routes=createCallable({...f.options,onCall:(options,callback)=>{registrations.push(options);return callback;},HttpsError,
    serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'});
  assert.deepEqual(Object.keys(routes),['listLinkedEmployeeFieldHistoryV1']);assert.equal(registrations.length,1);
  assert.deepEqual(registrations[0],{region:'us-central1',timeoutSeconds:30,memory:'256MiB',minInstances:0,maxInstances:1,concurrency:1,cpu:1,
    serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'});
  const id=f.add(1);assert.equal((await routes.listLinkedEmployeeFieldHistoryV1({auth:f.auth('auth-1'),data:f.body()})).items[0].id,id);
  for(const file of ['../functions/index.js','../functions-employee-link/index.js','../projects.html'])
    assert.doesNotMatch(fs.readFileSync(new URL(file,import.meta.url),'utf8'),/listLinkedEmployeeFieldHistoryV1|linked-field-history-catalog/);
});

test('actual catalog callable and browser page controller compose without leaking content and clear on revoked session',async()=>{
  const source=fs.readFileSync(new URL('../assets/js/linked-field-history-catalog-controller.js',import.meta.url),'utf8');
  const make=new Function(source.replace('export function','function')+';return createLinkedFieldHistoryCatalogController;')();
  const f=fixture();f.add(1);const shown=[],calls=[];
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const routes=createCallable({...f.options,onCall:(_o,callback)=>callback,HttpsError,
    serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'});
  const api=make({listPage:async data=>{calls.push(data);return {data:await routes.listLinkedEmployeeFieldHistoryV1({auth:f.auth('auth-1'),data})};},
    getContext:()=>({actorUid:'auth-1',projectId:'project-1'}),render:p=>shown.push(p),clear:()=>{shown.length=0;},readActivationMode:()=> 'enabled'});
  assert.equal((await api.load('mine')).status,'loaded');assert.equal(shown[0].items[0].id,sub(1));
  assert.deepEqual(calls[0],{projectId:'project-1',scope:'mine',after:null});assert.doesNotMatch(JSON.stringify(shown),/payload|description|Synthetic|employeeId/);
  f.auths.get('auth-1').tokensValidAfterTime=new Date(999000).toISOString();
  assert.equal((await api.load('mine')).status,'denied');assert.equal(shown.length,0);assert.equal(f.counts().writes,0);
});

test('workspace composes actual catalog record and reviewer lifecycle without optimistic access or legacy reads',async()=>{
  const source=name=>fs.readFileSync(new URL('../assets/js/'+name,import.meta.url),'utf8');
  const compile=(text,name,keys=[],values=[])=>new Function(...keys,text.replace(/^import[^\n]*\n/gm,'').replace('export function','function')+';return '+name+';')(...values);
  const controller=compile(source('linked-field-history-controller.js'),'createLinkedFieldHistoryController');
  const detail=compile(source('linked-field-history-browser-composition.js'),'createLinkedFieldHistoryBrowserComposition',['createLinkedFieldHistoryController'],[controller]);
  const catalog=compile(source('linked-field-history-catalog-controller.js'),'createLinkedFieldHistoryCatalogController');
  const make=compile(source('linked-field-history-workspace.js'),'createLinkedFieldHistoryWorkspace',
    ['createLinkedFieldHistoryBrowserComposition','createLinkedFieldHistoryCatalogController'],[detail,catalog]);
  const f=fixture(),id=f.add(1),shown={catalog:[],record:[]},calls=[];let uid='auth-1';
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const options={...f.options,onCall:(_o,callback)=>callback,HttpsError,serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'};
  const {createLinkedFieldCallableCandidate}=require('../functions/linked-field-callable-candidate');
  const routes={...createLinkedFieldCallableCandidate(options),...createCallable(options)};
  const ports=Object.fromEntries(Object.keys(routes).map(name=>[name,async data=>{calls.push({name,data});return {data:await routes[name]({auth:f.auth(uid),data})};}]));
  const api=make({callables:ports,getContext:()=>({actorUid:uid,projectId:'project-1'}),
    catalogView:{render:p=>shown.catalog.push(p),clear:()=>{shown.catalog.length=0;}},
    recordView:{render:p=>shown.record.push(p),clear:()=>{shown.record.length=0;}},readActivationMode:()=> 'enabled'});
  assert.equal((await api.list('mine')).status,'loaded');assert.equal(shown.catalog[0].items[0].id,id);
  assert.equal((await api.open(id)).status,'loaded');assert.equal(shown.catalog.length,0);assert.equal(shown.record[0].documentData.incident_description,'Initial synthetic report');
  uid='admin-1';api.reset();const request={action:'grant',projectId:'project-1',submissionId:id,reviewerUid:'auth-2',expectedVersion:0,
    correlationId:'workspace-correlation',idempotencyKey:'workspace-grant-key'};
  assert.equal((await api.changeReviewer(request)).status,'recorded');assert.equal(shown.record.length,0);assert.equal(shown.catalog.length,0);
  uid='auth-2';api.reset();assert.equal((await api.list('incident-review')).status,'loaded');assert.equal(shown.catalog[0].items[0].id,id);
  assert.equal((await api.open(id)).status,'loaded');assert.equal(shown.record[0].formKey,'incident-report');
  uid='admin-1';api.reset();assert.equal((await api.changeReviewer({...request,action:'revoke',expectedVersion:1,idempotencyKey:'workspace-revoke-key'})).status,'recorded');
  assert.equal((await api.changeReviewer(request)).status,'recorded');assert.equal([...f.docs].find(([p])=>p.startsWith('incidentReviewerGrants/'))[1].state,'revoked');
  uid='auth-2';api.reset();assert.equal((await api.open(id)).status,'denied');assert.equal(shown.record.length,0);
  assert.equal((await api.list('incident-review')).status,'loaded');assert.equal(shown.catalog[0].items.length,0);
  assert.ok(calls.every(c=>!Object.hasOwn(c.data,'actorUid')&&!Object.hasOwn(c.data,'role')));assert.equal(f.counts().writes,6);
});

test('current Auth revocation disablement or expiry between records aborts the whole catalog page without writes or partial success',async()=>{
  for(const scope of ['mine','project-completed'])for(const failure of ['revoked','disabled','expired']){
    const f=fixture(),owner=scope==='mine'?'auth-1':'auth-2';let clock=1000,actorReads=0;
    f.options.now=()=>clock;f.add(1,'harness-checklist',owner);f.add(2,'harness-checklist',owner);
    f.authHook(uid=>{
      if(uid!=='auth-1'||++actorReads!==3)return;
      // Initial authorization and the first exact record are complete. The
      // next independent live Auth read must not reuse that earlier allow.
      if(failure==='revoked')f.auths.get(uid).tokensValidAfterTime=new Date(999000).toISOString();
      if(failure==='disabled')f.auths.get(uid).disabled=true;
      if(failure==='expired')clock=1200;
    });
    await assert.rejects(f.list(scope),DENIED);
    assert.ok(f.reads.includes('employeeFieldSubmissionAudits/'+sub(1).slice(2)),'first record receipt really validated');
    assert.ok(actorReads>=3,'later record re-read current actor Auth');
    assert.equal(f.counts().writes,0);assert.equal(f.counts().attempts,1);
  }
});
