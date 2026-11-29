// Inactive successor of the complete recovery host. No current host/pin changes,
// SDK imports, deployment or automatic reconciliation execution.
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildDocumentRecoverySource} from './package6-document-recovery-source.mjs';
const PRIOR='af9db4b017dab88db9bd57b012d847bf8ba02cb8210bef1ead38c8d58f52effe';
const VAULT='functions-public-intake/sensitive-vault-routes-candidate.js';
const VAULT_PIN='bbd37351efc2f0a2ecf041bc2c0ba23e1f473d36c74342bde87ab6028397f63b';
const ENTRY='functions-public-intake/document-journey-host-with-approval-status-candidate.js';
const ROUTE='inspectSensitiveDownloadApprovalV1';
const hash=x=>createHash('sha256').update(x).digest('hex');
const deny=()=>{throw Error('P6_APPROVAL_STATUS_SOURCE_DENIED');};
const routeSource=String.raw`
  // An explicit status inspection retains the same MFA/entitlement and audit
  // policies as the Admin queue. It is NOT read-only: event + head writes only.
  exports.inspectSensitiveDownloadApprovalV1=onCall(VAULT_RUNTIME,async request=>{
    const fail=()=>{throw new HttpsError('permission-denied','The protected approval status remains unconfirmed.');};
    const own=(value,key)=>{const d=Object.getOwnPropertyDescriptor(value,key);if(!d||!Object.hasOwn(d,'value'))return fail();return d.value;};
    const plain=value=>{if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value)))return fail();return value;};
    const literal=(value,pattern)=>{if(typeof value!=='string'||/[\r\n\0]/.test(value)||!pattern.test(value))return fail();return value;};
    // Same exact Timestamp type/seconds/nanoseconds contract as the existing
    // retention confirmation, not millisecond truncation or a fabricated version.
    const stamp=value=>{
      if(!value||Object.getPrototypeOf(value)!==Timestamp.prototype)return fail();
      const {seconds,nanoseconds}=value;
      if(!Number.isSafeInteger(seconds)||seconds< -62135596800||seconds>253402300799||!Number.isInteger(nanoseconds)||nanoseconds<0||nanoseconds>999999999)return fail();
      return Object.freeze([seconds,nanoseconds]);
    };
    const millis=t=>t[0]*1000+t[1]/1000000;
    try{
      const auth=own(request,'auth'),data=plain(own(request,'data'));
      const keys=['approvalId','intakeId','path','purpose'];
      if(Reflect.ownKeys(data).length!==keys.length)return fail();
      const captured=Object.fromEntries(keys.map(key=>[key,own(data,key)]));
      const approvalId=literal(captured.approvalId,/^[A-Za-z0-9_-]{1,180}$/);
      const intakeId=literal(captured.intakeId,/^[A-Za-z0-9_-]{1,180}$/);
      const objectPath=literal(captured.path,/^quarantine\/newHireIntakes\/[A-Za-z0-9_-]{1,180}\/payrollIdUploads\/[A-Za-z0-9_-]{1,180}\.[A-Za-z0-9]{1,10}$/);
      if(!objectPath.startsWith('quarantine/newHireIntakes/'+intakeId+'/payrollIdUploads/')||typeof captured.purpose!=='string')return fail();
      const purpose=validatePurpose(captured.purpose),actor=await requireFreshSensitiveVaultActor(auth);
      const fresh=async()=>{const next=await requireFreshSensitiveVaultActor(auth);if(next.uid!==actor.uid||next.role!==actor.role||next.sensitiveVaultAccess!==actor.sensitiveVaultAccess)return fail();};
      const ref=db.collection('sensitiveDownloadApprovals').doc(approvalId);
      const capture=async()=>{
        const snapshot=await ref.get();await fresh();
        if(snapshot?.exists!==true||snapshot.ref?.path!==ref.path||typeof snapshot.data!=='function')return fail();
        const version=stamp(snapshot.updateTime),row=plain(snapshot.data());
        if(own(row,'intakeId')!==intakeId||own(row,'path')!==objectPath)return fail();
        const requesterUid=literal(own(row,'requesterUid'),/^[A-Za-z0-9_:-]{1,128}$/);
        if(actor.role!=='admin'&&requesterUid!==actor.uid)return fail();
        const state=own(row,'state'),expires=stamp(own(row,'expiresAt')),created=stamp(own(row,'createdAt'));
        if(!['pending','approved','consumed'].includes(state)||millis(created)>millis(expires))return fail();
        let approved=null,consumed=null,approverUid=null;
        if(state!=='pending'){
          approverUid=literal(own(row,'approverUid'),/^[A-Za-z0-9_:-]{1,128}$/);
          if(approverUid===requesterUid)return fail();approved=stamp(own(row,'approvedAt'));
        }else if(['approverUid','approvedAt','consumedAt'].some(key=>Object.hasOwn(row,key)))return fail();
        if(state==='consumed')consumed=stamp(own(row,'consumedAt'));
        else if(Object.hasOwn(row,'consumedAt'))return fail();
        const now=Date.now();if(!Number.isFinite(now))return fail();
        const observed=state==='consumed'?'consumed':millis(expires)<=now?'expired':state;
        return Object.freeze({observed,version,binding:JSON.stringify({intakeId,objectPath,requesterUid,state,expires,created,approverUid,approved,consumed})});
      };
      const first=await capture();await fresh();
      const versionBinding=crypto.createHash('sha256').update(JSON.stringify({approvalId,version:first.version,binding:first.binding})).digest('hex');
      await writeVaultAudit({action:'approval-queue',actorUid:actor.uid,actorEmail:actor.email,intakeId,objectPath,purpose,
        decision:'allowed',correlationId:approvalId,reason:'approval-status:'+first.observed+':'+versionBinding});
      await fresh();const last=await capture();await fresh();
      if(last.binding!==first.binding||last.observed!==first.observed||last.version[0]!==first.version[0]||last.version[1]!==first.version[1])return fail();
      // This is a stable observed state, never authorization to download and
      // never evidence that the user received bytes. A new request stays explicit.
      return Object.freeze({status:'observed',approvalId,state:last.observed,downloadAuthorized:false,deliveryConfirmed:false});
    }catch{return fail();}
  });
`;
export function buildDocumentApprovalStatusSource(readPrior=buildDocumentRecoverySource){
  const prior=readPrior();if(hash(JSON.stringify(prior))!==PRIOR||hash(prior.files[VAULT])!==VAULT_PIN)return deny();
  const boundary='  return Object.freeze(exports);';if(prior.files[VAULT].split(boundary).length!==2)return deny();
  const files={...prior.files,[VAULT]:prior.files[VAULT].replace(boundary,()=>routeSource+'\n'+boundary),[ENTRY]:prior.files[prior.manifest.entry]};
  delete files[prior.manifest.entry];
  for(const name of [VAULT,ENTRY])new vm.Script(files[name],{filename:name});
  return Object.freeze({files:Object.freeze(files),manifest:Object.freeze({entry:ENTRY,factory:prior.manifest.factory,
    routes:Object.freeze([...prior.manifest.routes,ROUTE]),state:'INACTIVE_AUDITED_APPROVAL_STATUS_SUCCESSOR_NOT_NATIVE_OR_BROWSER_QUALIFIED',
    priorBundleSha256:PRIOR,executionReady:false,nativeQualified:false,cleanupReady:false,
    inspection:Object.freeze({route:ROUTE,approvalReads:2,approvalWrites:0,auditWrites:2,storageCalls:0,
      authority:'EXISTING_FRESH_MFA_VAULT_ACTOR_AND_EXACT_REQUESTER_OR_ADMIN',
      response:Object.freeze(['status','approvalId','state','downloadAuthorized','deliveryConfirmed']),
      noAutomaticRetry:true,readOnly:false,doesNotProve:'No file delivery, permission to download, native transaction/version proof or live endpoint activation.'}),
    files:Object.freeze(Object.keys(files).sort().map(path=>Object.freeze({path,bytes:Buffer.byteLength(files[path]),sha256:hash(files[path])}))),
    missingEvidence:Object.freeze([...prior.manifest.missingEvidence,'same-version audited approval status route/native snapshot version and bounded audit witness',
      'explicit browser recovery integration retaining exact approval/intake/path and current account; no inferred consumption or automatic resend'])})});
}
