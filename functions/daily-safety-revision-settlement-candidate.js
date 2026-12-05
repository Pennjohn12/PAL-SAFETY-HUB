'use strict';
const {createHash}=require('node:crypto');
const {bindLinkedFieldSessionAuth}=require('./linked-field-session-service');
const {canonicalEmail}=require('./employee-link-policy');
const {normalizeLinkedFieldProject}=require('./linked-field-project-normalizer');
const {createPrivilegedAuthPolicy}=require('../functions-employee-link/privileged-auth-policy');
const {requireEmployeeLinkActivation}=require('../functions-employee-link/activation-mode');
const {createDailySafetyRevisionProposal,prepareDailySafetyRevisionBase,copyDailySafetyRevisionChanges}=require('./daily-safety-revision-policy');
const {prepareDailySafetyRevisionSignoff}=require('./daily-safety-revision-signoff-policy');
const VERSION='daily-safety-revision-v1',ID=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/,KEY=/^[A-Za-z0-9_:-]{12,120}(?![\s\S])/,HEX=/^[a-f0-9]{64}(?![\s\S])/;
const deny=()=>{throw Object.assign(Error('Daily safety revision is unavailable.'),{code:'permission-denied'});};
function own(v,k){const d=v&&typeof v==='object'?Object.getOwnPropertyDescriptor(v,k):null;if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return d.value;}
function exact(v,keys){
  if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)return deny();
  return Object.fromEntries(keys.map(k=>[k,own(v,k)]));
}
function string(v,re){if(typeof v!=='string'||!re.test(v))return deny();return v;}
const hash=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
function freeze(v){if(v&&typeof v==='object'){for(const x of Object.values(v))freeze(x);Object.freeze(v);}return v;}
function stable(v,depth=0){
  if(depth>12)return deny();
  if(v===null||typeof v==='string'||typeof v==='boolean'||Number.isSafeInteger(v))return JSON.stringify(v);
  if(Array.isArray(v)){if(v.length>500||Reflect.ownKeys(v).length!==v.length+1)return deny();return '['+Array.from({length:v.length},(_,i)=>stable(own(v,String(i)),depth+1)).join(',')+']';}
  if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v)))return deny();
  const keys=Reflect.ownKeys(v);if(keys.length>100||keys.some(k=>typeof k!=='string'))return deny();
  return '{'+keys.sort().map(k=>JSON.stringify(k)+':'+stable(own(v,k),depth+1)).join(',')+'}';
}
// INACTIVE. Future verified transport supplies request.auth; never browser role,
// MFA, timestamp, classifier or provider overrides. No SDK/init or default mode.
// Protected UID membership/roles and canonical fresh-signoff/history integration
// must be qualified before activation. Original rows are NEVER modified.
function createDailySafetyRevisionService(options){
  const v=exact(options,['db','authApi','now','readActivationMode','serverTimestamp','readTimestamp','canUseLegacyFieldForm']);
  if(typeof v.db?.runTransaction!=='function'||typeof v.db?.doc!=='function'||typeof v.authApi?.getUser!=='function'
    ||['now','readActivationMode','serverTimestamp','readTimestamp','canUseLegacyFieldForm'].some(k=>typeof v[k]!=='function'))return deny();
  const gate=()=>requireEmployeeLinkActivation(v.readActivationMode());
  async function get(tx,path){const s=await tx.get(v.db.doc(path));if(!s||typeof s.exists!=='boolean')return deny();if(!s.exists)return null;return ownSnapshot(s);}
  function ownSnapshot(s){if(typeof s.data!=='function')return deny();return s.data();}
  async function authorize(tx,bound,projectId){
    gate();const uid=bound.auth.uid;
    const [profile,rawProject]=await Promise.all([get(tx,'users/'+uid),get(tx,'projects/'+projectId)]);
    if(!profile||own(profile,'uid')!==uid||own(profile,'accountState')!=='active'||own(profile,'disabled')!==false)return deny();
    for(const k of ['status'])if(Object.hasOwn(profile,k)&&own(profile,k)!=='active')return deny();
    for(const k of ['operationLock','factorOperationLock'])if(Object.hasOwn(profile,k)&&own(profile,k)!==null)return deny();
    if(canonicalEmail(own(profile,'email'))!==canonicalEmail(bound.auth.token.email))return deny();
    const role=own(profile,'role');if(own(profile,'accessLevel')!==role)return deny();
    const project=normalizeLinkedFieldProject(rawProject,projectId);
    if(role==='foreman'){
      if(!project.foremanUids.includes(uid))return deny();
      await bound.authApi.getUser(uid); // Current expiry/revocation, no ordinary-user MFA added.
    }else if(role==='office'||role==='admin'){
      if(!project.memberUids.includes(uid)&&!project.foremanUids.includes(uid))return deny();
      // New policy per phase/attempt: no cached MFA allow across transaction work.
      const policy=createPrivilegedAuthPolicy({readProfile:async()=>profile,authApi:bound.authApi,nowSeconds:v.now});
      const fresh=await policy.requireFreshMfa({auth:bound.auth});
      if(fresh.uid!==uid||fresh.role!==role)return deny();
    }else return deny();
    gate();return freeze({actorUid:uid,projectId,role});
  }
  async function parent(tx,r){
    // Canonical IDs cannot become "legacy originals" after marker stripping.
    if(/^[sr]_[a-f0-9]{64}(?![\s\S])/.test(r.parentId))return deny();
    const row=await get(tx,'projects/'+r.projectId+'/fieldForms/'+r.parentId);
    if(!row||!v.canUseLegacyFieldForm({...row,id:r.parentId}))return deny();
    if(Object.hasOwn(row,'projectId')&&own(row,'projectId')!==r.projectId)return deny();
    // Only existing legacy daily sheets. Canonical revision chaining requires
    // its separately qualified completed-signoff/receipt reader, not stripping
    // server markers and pretending it is a legacy record.
    return {id:r.parentId,projectId:r.projectId,formKey:own(row,'formKey'),documentData:own(row,'documentData')};
  }
  function timestamp(value){const parts=exact(v.readTimestamp(value),['seconds','nanoseconds']);
    if(!Number.isSafeInteger(parts.seconds)||parts.seconds<0||parts.seconds>253402300799||!Number.isInteger(parts.nanoseconds)||parts.nanoseconds<0||parts.nanoseconds>999999999)return deny();return stable(parts);}
  async function execute(kind,request){try{
    gate();const a=Object.getOwnPropertyDescriptor(request??{},'auth');if(!a?.enumerable||!Object.hasOwn(a,'value'))return deny();
    const bound=bindLinkedFieldSessionAuth(a.value,v.authApi,v.now),keys=kind==='base'?['projectId','parentId']:['projectId','parentId','expectedParentFingerprint','changes','correlationId','idempotencyKey'];
    const input=exact(own(request,'data'),keys),r={projectId:string(input.projectId,ID),parentId:string(input.parentId,ID)};
    if(kind!=='base')Object.assign(r,{expectedParentFingerprint:string(input.expectedParentFingerprint,HEX),changes:copyDailySafetyRevisionChanges(input.changes),
      correlationId:string(input.correlationId,KEY),idempotencyKey:string(input.idempotencyKey,KEY)});
    freeze(r);const result=await v.db.runTransaction(async tx=>{
      const binding=await authorize(tx,bound,r.projectId),prior=await parent(tx,r),base=prepareDailySafetyRevisionBase(prior);
      if(kind==='base'){await authorize(tx,bound,r.projectId);return freeze(base);}
      if(base.parentFingerprint!==r.expectedParentFingerprint)return deny();
      const proposal=createDailySafetyRevisionProposal(prior,r.changes),operationId=hash([VERSION,'operation',bound.auth.uid,r.idempotencyKey]);
      // A single deterministic child slot per exact parent snapshot prevents
      // competing editors creating divergent replacements. No parent mutation.
      const revisionId='r_'+hash([VERSION,'child',r.projectId,r.parentId,r.expectedParentFingerprint]);
      const signoffRequirement=prepareDailySafetyRevisionSignoff({revisionId,projectId:r.projectId,parentFingerprint:r.expectedParentFingerprint,
        formKey:proposal.formKey,documentData:proposal.documentData});
      const result={status:'awaiting-fresh-signoff',revisionId,correlationId:r.correlationId},fingerprint=hash([VERSION,bound.auth.uid,r]);
      const refs={revision:v.db.doc('projects/'+r.projectId+'/fieldForms/'+revisionId),operation:v.db.doc('dailySafetyRevisionOperations/'+operationId),audit:v.db.doc('dailySafetyRevisionAudits/'+operationId)};
      const common={schemaVersion:VERSION,operationId,requestFingerprint:fingerprint,correlationId:r.correlationId};
      const expected={
        revision:{...common,parentId:r.parentId,parentFingerprint:r.expectedParentFingerprint,projectId:r.projectId,formKey:proposal.formKey,
          documentData:proposal.documentData,signoffRequirement,state:'awaiting-fresh-signoff',createdBy:bound.auth.uid},
        operation:{...common,result},
        audit:{...common,event:'daily-safety-revision-created',actorHash:hash([VERSION,bound.auth.uid]),projectHash:hash([VERSION,r.projectId]),
          parentHash:hash([VERSION,r.parentId]),parentFingerprint:r.expectedParentFingerprint,revisionId}
      };
      const rows=await Promise.all(Object.values(refs).map(ref=>tx.get(ref)));if(rows.some(s=>!s||typeof s.exists!=='boolean'))return deny();
      if(rows.some(s=>s.exists)){
        if(!rows.every(s=>s.exists&&typeof s.data==='function'))return deny();let stamp;
        for(const [i,key]of Object.keys(refs).entries()){
          const row=exact(rows[i].data(),[...Object.keys(expected[key]),'createdAt']),t=timestamp(row.createdAt),{createdAt,...data}=row;
          if(stable(data)!==stable(expected[key])||(stamp!==undefined&&stamp!==t))return deny();stamp=t;
        }
        await authorize(tx,bound,r.projectId);return freeze(result);
      }
      if(kind==='reconcile')return deny();
      await authorize(tx,bound,r.projectId);gate();
      const createdAt=v.serverTimestamp();if(!createdAt||typeof createdAt!=='object'||typeof tx.create!=='function')return deny();
      for(const key of Object.keys(refs))tx.create(refs[key],{...expected[key],createdAt});
      gate();
      return freeze(result);
    },{maxAttempts:3});
    // Withdrawal while the provider settles must not report success. A write
    // may already have committed: preserve receipts and reconcile explicitly;
    // this is not a distributed kill switch or permission to resend.
    gate();
    // Provider settlement can outlive the current account/session. The write
    // may already exist: deny stale success, retain receipts, never resend.
    await bound.authApi.getUser(bound.auth.uid);
    gate();return result;
  }catch{return deny();}}
  return Object.freeze({getBase:request=>execute('base',request),createRevision:request=>execute('create',request),reconcile:request=>execute('reconcile',request)});
}
module.exports={createDailySafetyRevisionService};

