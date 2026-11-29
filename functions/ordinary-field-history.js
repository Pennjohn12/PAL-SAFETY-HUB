'use strict';
const {randomBytes,createCipheriv,createDecipheriv}=require('node:crypto');
const {bindLinkedFieldSessionAuth}=require('./linked-field-session-service');
// This file is supplied by the reviewed in-memory candidate builder only.
const {canUseLegacyFieldForm}=require('./legacy-field-form-boundary');
const {requireEmployeeLinkActivation}=require('../functions-employee-link/activation-mode');
const ID=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const PATH=/^projects\/[A-Za-z0-9_-]{1,128}\/(fieldForms|reports)\/[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const TYPES=new Set(['harness-checklist','scissor-lift-inspection','scaffold-checklist',
  'decon-setup-checklist','ppe-inspection-checklist','respirator-checklist','demolition-safety-checklist',
  'daily-safety-meeting','ai-daily-safety','weekly-toolbox-talk','jha-fireproofing','jha-uploaded']);
const CAP=20;
const deny=()=>{throw Object.assign(Error('Ordinary record history is unavailable.'),{code:'permission-denied'});};
function own(v,k){const d=v&&typeof v==='object'?Object.getOwnPropertyDescriptor(v,k):null;
  if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return d.value;}
function exact(v,keys){
  if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)return deny();
  return Object.fromEntries(keys.map(k=>[k,own(v,k)]));
}
function identifier(v){if(typeof v!=='string'||!ID.test(v))return deny();return v;}
function profileRole(profile,uid){
  if(!profile||typeof profile!=='object'||Array.isArray(profile))return deny();
  if(Object.hasOwn(profile,'uid')&&own(profile,'uid')!==uid)return deny();
  for(const key of ['status','accountState'])if(Object.hasOwn(profile,key)&&own(profile,key)!=='active')return deny();
  if(Object.hasOwn(profile,'disabled')&&own(profile,'disabled')!==false)return deny();
  const roles=['role','accessLevel'].filter(k=>Object.hasOwn(profile,k)).map(k=>own(profile,k));
  if(!roles.length||roles.some(role=>!['employee','foreman','office','admin'].includes(role))||new Set(roles).size!==1)return deny();
  return roles[0]; // Flags/email/creator/assignedProjectIds NEVER grant authority.
}
function ordinaryProject(row,id){
  // Existing ordinary history remains readable in these three explicit stored
  // states. This read-only policy does NOT change P8's active-only write/link
  // policy, synthesize active facts, permit deletion recovery or grant membership.
  if(!row||![Object.prototype,null].includes(Object.getPrototypeOf(row))
    ||!['active','inactive','complete'].includes(own(row,'status')))return deny();
  if(Object.hasOwn(row,'id')&&own(row,'id')!==id)return deny();
  for(const flag of ['archived','deleted'])if(Object.hasOwn(row,flag)&&own(row,flag)!==false)return deny();
  const result={id};
  for(const field of ['memberUids','foremanUids']){
    const values=own(row,field);
    if(!Array.isArray(values)||values.length>500||Reflect.ownKeys(values).length!==values.length+1)return deny();
    const copy=Array.from({length:values.length},(_,i)=>own(values,String(i)));
    if(copy.some(uid=>typeof uid!=='string'||!/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/.test(uid))||new Set(copy).size!==copy.length)return deny();
    result[field]=Object.freeze(copy);
  }
  return Object.freeze(result);
}
function fields(row,id,projectId,collection){
  if(!row)return null;
  if(typeof row!=='object'||![Object.prototype,null].includes(Object.getPrototypeOf(row)))return deny();
  if(!canUseLegacyFieldForm({...row,id}))return null;
  // Existing payroll/expense duplication still requires its P6 sensitive-data
  // cutover. Neither Office role nor changing collection is a vault bypass.
  for(const k of ['formKey','sourcePageId','formTitle'])if(typeof row[k]==='string'
    &&['dailypayroll','weeklypayroll','expensereport'].includes(row[k].toLowerCase().replace(/[^a-z0-9]/g,'')))return null;
  if(Object.hasOwn(row,'projectId')&&own(row,'projectId')!==projectId)return deny();
  if(collection==='fieldForms'&&(!Object.hasOwn(row,'formKey')||!TYPES.has(own(row,'formKey'))))return null;
  // Reports are the existing daily-report collection, not a generic file store.
  let date=row.submittedAt??row.createdAt??row.localSubmittedAt??row.reportDate??row.date??'';
  if(date&&typeof date.toDate==='function')date=date.toDate().toISOString();
  if(typeof date!=='string')return deny();
  return {id,projectId,collection,formKey:collection==='reports'?'daily-report':row.formKey,
    formTitle:typeof row.formTitle==='string'?row.formTitle.slice(0,160):collection==='reports'?'Daily Report':'PAL Form',submittedAt:date.slice(0,80)};
}
function cursorKey(value){
  if(!Buffer.isBuffer(value)||value.length!==32)return deny();return Buffer.from(value);
}
function seal(key,payload){
  const nonce=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,nonce);
  const json=Buffer.from(JSON.stringify(payload),'utf8'),padded=Buffer.alloc(1024,32);
  if(json.length>padded.length)return deny();json.copy(padded);json.fill(0);
  const bytes=Buffer.concat([cipher.update(padded),cipher.final()]);padded.fill(0);
  return Buffer.concat([nonce,cipher.getAuthTag(),bytes]).toString('base64url');
}
function unseal(key,value){
  if(typeof value!=='string'||value.length<40||value.length>2048||!/^[A-Za-z0-9_-]+$/.test(value))return deny();
  const bytes=Buffer.from(value,'base64url');if(bytes.toString('base64url')!==value||bytes.length!==1052)return deny();
  const cipher=createDecipheriv('aes-256-gcm',key,bytes.subarray(0,12));cipher.setAuthTag(bytes.subarray(12,28));
  return JSON.parse(Buffer.concat([cipher.update(bytes.subarray(28)),cipher.final()]).toString('utf8'));
}
function selector(input,kind){
  const r=exact(input,kind==='list'?['scope','projectId','collection','cursor']:['projectId','collection','id']);
  if(!['fieldForms','reports'].includes(r.collection))return deny();
  if(kind==='list'){
    if(!['project','office'].includes(r.scope))return deny();
    if(r.scope==='office'){if(r.projectId!==null)return deny();}else identifier(r.projectId);
    if(r.cursor!==null&&(typeof r.cursor!=='string'||r.cursor.length>2048))return deny();
  }else{identifier(r.projectId);identifier(r.id);}
  return Object.freeze(r);
}
function snapshot(row){
  if(!row||typeof row.exists!=='boolean')return deny();
  if(!row.exists)return null;if(typeof row.data!=='function')return deny();return row.data();
}
// LOCAL CANDIDATE, not an active export. No SDK initialization or secret default.
// Server transport must verify ID-token signatures before supplying request.auth.
function createOrdinaryFieldHistory(options){
  const v=exact(options,['db','authApi','now','readActivationMode','readProjectId','readCursorKey']);
  if(['now','readActivationMode','readProjectId','readCursorKey'].some(k=>typeof v[k]!=='function')
    ||typeof v.db?.runTransaction!=='function'||typeof v.db?.doc!=='function'||typeof v.db?.collection!=='function'
    ||typeof v.db?.collectionGroup!=='function'||typeof v.authApi?.getUser!=='function')return deny();
  async function invoke(kind,request){
    let key;
    try{
      const a=request&&typeof request==='object'?Object.getOwnPropertyDescriptor(request,'auth'):null;
      if(!a?.enumerable||!Object.hasOwn(a,'value')||!a.value)throw Object.assign(Error(),{code:'unauthenticated'});
      const serverAuth=a.value;
      requireEmployeeLinkActivation(v.readActivationMode());
      if(v.readProjectId()!=='pal-safety-hub-staging')return deny();
      const {auth,authApi}=bindLinkedFieldSessionAuth(serverAuth,v.authApi,v.now),r=selector(own(request,'data'),kind);
      if(kind==='list')key=cursorKey(await v.readCursorKey());
      return await v.db.runTransaction(async tx=>{
        await authApi.getUser(auth.uid); // Current Auth on EVERY transaction retry.
        const role=profileRole(snapshot(await tx.get(v.db.doc('users/'+auth.uid))),auth.uid);
        const office=['office','admin'].includes(role);
        if(kind==='list'&&r.scope==='office'&&!office)return deny();
        const projects=new Map();
        async function project(id){
          if(projects.has(id))return projects.get(id);
          const p=ordinaryProject(snapshot(await tx.get(v.db.doc('projects/'+id))),id);
          if(!office&&!p.memberUids.includes(auth.uid)&&!p.foremanUids.includes(auth.uid))return deny();
          projects.set(id,p);return p;
        }
        if(kind==='get'||r.scope==='project')await project(r.projectId);
        if(kind==='get'){
          const path='projects/'+r.projectId+'/'+r.collection+'/'+r.id;
          const row=snapshot(await tx.get(v.db.doc(path))),meta=fields(row,r.id,r.projectId,r.collection);
          if(!meta)return deny();
          const serialized=JSON.stringify(r.collection==='fieldForms'?own(row,'documentData'):row);
          if(typeof serialized!=='string'||Buffer.byteLength(serialized)>150000)return deny();
          if(auth.token.exp<=v.now())return deny();
          // Plain JSON only; no signed URL creation, storage fetch, HTML sink or audit mutation.
          return Object.freeze({...meta,documentData:JSON.parse(serialized)});
        }
        let query=r.scope==='office'?v.db.collectionGroup(r.collection):v.db.collection('projects/'+r.projectId+'/'+r.collection);
        query=query.orderBy('__name__','asc');
        const binding={uid:auth.uid,authTime:auth.token.auth_time,scope:r.scope,projectId:r.projectId,collection:r.collection};
        if(r.cursor!==null){
          const c=exact(unseal(key,r.cursor),['binding','path','expires']);
          const b=exact(c.binding,Object.keys(binding));
          if(Object.keys(binding).some(k=>b[k]!==binding[k])||!Number.isSafeInteger(c.expires)||c.expires<=v.now()
            ||typeof c.path!=='string'||!PATH.test(c.path)||c.path.split('/')[2]!==r.collection
            ||(r.scope==='project'&&c.path.split('/')[1]!==r.projectId))return deny();
          query=query.startAfter(v.db.doc(c.path));
        }
        const page=await tx.get(query.limit(CAP));
        if(!page||!Number.isInteger(page.size)||page.size<0||page.size>CAP||!Array.isArray(page.docs)||page.docs.length!==page.size)return deny();
        const items=[];let last=null;
        for(const row of page.docs){
          const path=row?.ref?.path;
          if(typeof path!=='string'||!PATH.test(path)||path.split('/')[2]!==r.collection||last!==null&&path<=last)return deny();
          const [,projectId,,id]=path.split('/');if(r.scope==='project'&&projectId!==r.projectId)return deny();
          if(row.id!==id||row.exists!==true)return deny();
          last=path;const data=snapshot(row),meta=fields(data,id,projectId,r.collection);
          if(!meta)continue;await project(projectId);items.push(Object.freeze(meta));
        }
        // No blocked identifiers/titles/content/count in the response. Cursor is
        // confidential/authenticated and bound to actor/login/query until ID-token expiry.
        if(auth.token.exp<=v.now())return deny();
        return Object.freeze({items:Object.freeze(items),nextCursor:page.size===CAP?seal(key,{binding,path:last,expires:auth.token.exp}):null});
      },{maxAttempts:3});
    }catch(error){
      let code;
      try{const d=error&&typeof error==='object'?Object.getOwnPropertyDescriptor(error,'code'):null;
        if(d&&Object.hasOwn(d,'value'))code=d.value;}catch{}
      if(code==='unauthenticated')throw Object.assign(Error('Authentication required.'),{code});
      if(code==='failed-precondition')throw Object.assign(Error('Ordinary record history is disabled.'),{code});
      return deny();
    }finally{key?.fill(0);}
  }
  return Object.freeze({list:request=>invoke('list',request),get:request=>invoke('get',request)});
}
module.exports={createOrdinaryFieldHistory};
