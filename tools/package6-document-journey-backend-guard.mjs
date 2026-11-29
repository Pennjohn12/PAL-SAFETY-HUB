// Source-only loopback consistency and bounded read containment. Matching a client
// does NOT prove fresh emulator/process ownership or native route provenance.
import {types} from 'node:util';
const database='projects/pal-safety-hub-staging/databases/(default)',root=database+'/documents';
const denied=()=>{throw Object.assign(Error('P6_DOCUMENT_JOURNEY_BACKEND_DENIED'),{code:9});};
function own(v,k){if(!v||types.isProxy(v))denied();const d=Object.getOwnPropertyDescriptor(v,k);if(!d||!Object.hasOwn(d,'value'))denied();return d.value;}
function record(v,required,optional=[]){
  if(!v||types.isProxy(v)||![Object.prototype,null].includes(Object.getPrototypeOf(v)))denied();
  const keys=Reflect.ownKeys(v);if(keys.length>32||keys.some(k=>typeof k!=='string'||!required.includes(k)&&!optional.includes(k))||required.some(k=>!keys.includes(k)))denied();
  return Object.fromEntries(keys.map(k=>[k,own(v,k)]));
}
function list(v,max){if(!Array.isArray(v)||types.isProxy(v)||Object.getPrototypeOf(v)!==Array.prototype)denied();const n=own(v,'length');if(n>max||Reflect.ownKeys(v).length!==n+1)denied();return Array.from({length:n},(_,i)=>own(v,String(i)));}
const id=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{8,180}$/.test(v);
function absent(v,k){for(let p=v,n=0;p!==null;p=Object.getPrototypeOf(p)){if(types.isProxy(p)||++n>8)denied();if(Object.hasOwn(p,k)&&own(p,k)!==undefined)denied();}}
function copy(input){
  let nodes=0,strings=0,bytes=0;const stack=new Set();
  function clone(v,depth){
    if(++nodes>8192||depth>10)denied();
    if(typeof v==='string'){strings+=v.length;if(v.length>32768||strings>524288)denied();return v;}
    if(v===undefined||v===null||['boolean','number'].includes(typeof v))return v;
    if(types.isProxy(v)||stack.has(v))denied();
    if(Buffer.isBuffer(v)){bytes+=v.length;if(v.length<1||v.length>1024||bytes>65536)denied();return Buffer.from(v);}
    stack.add(v);
    try{
      if(Array.isArray(v))return Object.freeze(list(v,32).map(x=>clone(x,depth+1)));
      return Object.freeze(Object.fromEntries(Object.entries(record(v,[],Reflect.ownKeys(v))).map(([k,x])=>{
        strings+=k.length;if(k.length>1024||strings>524288)denied();return [k,clone(x,depth+1)];
      })));
    }finally{stack.delete(v);}
  }
  return clone(input,0);
}
export function createDocumentJourneyBackendGuard(input){
  const {db,routeDependencies,intakeId,officeUid,adminUid,employeeUid}=record(input,['db','routeDependencies','intakeId','officeUid','adminUid','employeeUid']);
  if(!id(intakeId)||![officeUid,adminUid,employeeUid].every(id)||new Set([officeUid,adminUid,employeeUid]).size!==3)denied();
  const getFirestore=own(routeDependencies,'getFirestore'),getFirestoreDescriptor=Object.getOwnPropertyDescriptor(routeDependencies,'getFirestore');
  if(typeof getFirestore!=='function'||types.isProxy(getFirestore)||types.isAsyncFunction(getFirestore)||types.isGeneratorFunction(getFirestore))denied();
  const settings=own(db,'_settings'),credentials=own(settings,'credentials'),grpc=own(settings,'grpcOptions');
  const paths=new Set(['newHireIntakes/'+intakeId,'sensitiveIntakeVaults/'+intakeId,'sensitiveVaultAuditState/head',...[officeUid,adminUid,employeeUid].map(uid=>'users/'+uid)]);
  let grant=null,approval=null,unsafe=false,closed=false,checking=false,reads=0,queries=0;const audits=new Set();
  function protect(fn){try{return fn();}catch{unsafe=true;denied();}}
  function current(){
    if(unsafe||closed||checking)denied();checking=true;
    try{
    const actual=Object.getOwnPropertyDescriptor(routeDependencies,'getFirestore');
    if(!actual||['value','get','set','writable','enumerable','configurable'].some(key=>actual[key]!==getFirestoreDescriptor[key]||Object.hasOwn(actual,key)!==Object.hasOwn(getFirestoreDescriptor,key))
      ||Reflect.apply(getFirestore,routeDependencies,[])!==db||unsafe||closed)denied();
    const after=Object.getOwnPropertyDescriptor(routeDependencies,'getFirestore');
    if(!after||['value','get','set','writable','enumerable','configurable'].some(key=>after[key]!==getFirestoreDescriptor[key]||Object.hasOwn(after,key)!==Object.hasOwn(getFirestoreDescriptor,key)))denied();
    if(own(db,'_projectId')!=='pal-safety-hub-staging'||own(db,'_databaseId')!=='(default)'||own(db,'_settings')!==settings)denied();
    for(const [key,value]of Object.entries({servicePath:'127.0.0.1',port:8095,ssl:false,preferRest:false,maxIdleChannels:0,credentials,grpcOptions:grpc}))if(own(settings,key)!==value)denied();
    if(own(grpc,'grpc.enable_retries')!==0||own(credentials,'client_email')!=='synthetic-firestore-host@example.invalid')denied();
    for(const name of ['host','apiEndpoint','keyFilename','authClient'])absent(settings,name);
    return true;
    }finally{checking=false;}
  }
  function admit(kind,value){return protect(()=>{current();if(!id(value))denied();
    if(kind==='grant'){if(grant)denied();grant=value;paths.add('publicIntakeUploadAuthorizations/'+value);}
    if(kind==='approval'){if(approval)denied();approval=value;paths.add('sensitiveDownloadApprovals/'+value);}
    if(kind==='audit'){if(audits.size>=8||audits.has(value)||!/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(value))denied();audits.add(value);paths.add('sensitiveVaultAuditEvents/'+value);}
    return true;
  });}
  function fieldFilter(value){const f=record(record(value,['fieldFilter']).fieldFilter,['field','op','value']);const field=record(f.field,['fieldPath']).fieldPath;const text=record(f.value,['stringValue']).stringValue;if(f.op!=='EQUAL'||typeof field!=='string'||typeof text!=='string')denied();return [field,text];}
  function query(request){
    const r=record(request,['parent','structuredQuery']);if(r.parent!==root)denied();
    const q=record(r.structuredQuery,['from','where','limit'],['startAt','endAt','offset','select']);
    for(const key of ['startAt','endAt','offset','select'])if(q[key]!==undefined)denied();
    const from=list(q.from,1);if(from.length!==1)denied();const collection=record(from[0],['collectionId']).collectionId;
    const limit=record(q.limit,['value']).value;
    if(limit===25){if(!['sensitiveDownloadApprovals','sensitiveFalsePositiveReviews'].includes(collection))denied();const [k,v]=fieldFilter(q.where);if(k!=='state'||v!=='pending')denied();}
    else if(limit===1){
      if(collection!=='sensitiveDownloadApprovals'||!grant)denied();
      const filter=record(record(q.where,['compositeFilter']).compositeFilter,['op','filters']);if(filter.op!=='AND')denied();
      const filters=list(filter.filters,4);if(filters.length!==4)denied();const pairs=filters.map(fieldFilter),actual=Object.fromEntries(pairs);
      const expected={intakeId,path:'quarantine/newHireIntakes/'+intakeId+'/payrollIdUploads/'+grant+'.pdf',requesterUid:officeUid,state:'approved'};
      if(new Set(pairs.map(p=>p[0])).size!==4||Object.keys(actual).length!==4||Object.entries(expected).some(([k,v])=>actual[k]!==v))denied();
    }else denied();
  }
  function batch(request){
    const r=record(request,['database','documents'],['transaction','newTransaction']);if(r.database!==database)denied();
    const documents=list(r.documents,16);if(!documents.length||new Set(documents).size!==documents.length||documents.some(p=>typeof p!=='string'||!p.startsWith(root+'/')||!paths.has(p.slice(root.length+1))))denied();
    if(Object.hasOwn(r,'transaction')){if(!Buffer.isBuffer(r.transaction)||types.isProxy(r.transaction)||r.transaction.length<1||r.transaction.length>1024||Object.hasOwn(r,'newTransaction'))denied();}
    if(Object.hasOwn(r,'newTransaction')){const t=record(r.newTransaction,['readWrite']);record(t.readWrite,[]);}
  }
  protect(current);
  return Object.freeze({assertCurrent:()=>protect(current),admitGrant:value=>admit('grant',value),admitApproval:value=>admit('approval',value),admitAudit:value=>admit('audit',value),
    assertRequest(name,request){return protect(()=>{current();const frozen=copy(request);if(name==='runQuery'){query(frozen);if(++queries>6)denied();}else if(name==='batchGetDocuments')batch(frozen);else denied();if(++reads>256)denied();return frozen;});},
    close(){if(closed)return;protect(current);closed=true;},
    diagnostic:()=>Object.freeze({unsafe,closed,reads,queries,admittedPaths:paths.size,grant:!!grant,approval:!!approval,audits:audits.size,
      nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false,processOwnershipProven:false})
  });
}
