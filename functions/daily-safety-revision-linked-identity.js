'use strict';
const {canonicalEmail,normalizeAccessFacts,decideLinkedIdentityAccess}=require('./employee-link-policy');
const {projectUnlockedLinkedIdentity}=require('./linked-identity-pair-projection');
const {snapshotLinkedFieldAuth,snapshotLinkedFieldEmployee}=require('./linked-field-snapshot-providers');
const {normalizeLinkedFieldProject}=require('./linked-field-project-normalizer');
const deny=()=>{throw Error('DAILY_SAFETY_LINKED_IDENTITY_DENIED');};
function own(v,k){const d=v&&typeof v==='object'?Object.getOwnPropertyDescriptor(v,k):null;if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return d.value;}
function id(v){if(typeof v!=='string'||!/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/.test(v))return deny();return v;}
// Internal current-transaction account reader. No synthetic target JWT, name
// matching, SDK/default providers or writes. A subject need not be the Admin
// actor; this validates live account/link facts, not the subject's session.
async function readDailySafetyLinkedIdentity({tx,db,authApi,actorUid,projectId}){try{
  id(actorUid);if(typeof projectId!=='string'||!/^[A-Za-z0-9_-]{1,128}(?![\s\S])/.test(projectId))return deny();
  async function get(path){const s=await tx.get(db.doc(path));if(!s||s.exists!==true||typeof s.data!=='function')return deny();return s.data();}
  async function count(name,field,value){const s=await tx.get(db.collection(name).where(field,'==',value).limit(2));if(!s||!Number.isInteger(s.size)||s.size<0||s.size>2)return deny();return s.size;}
  const [auth,profile,storedLink,p]=await Promise.all([authApi.getUser(actorUid),get('users/'+actorUid),get('employeeIdentityLinks/'+actorUid),get('projects/'+projectId)]);
  if(own(auth,'uid')!==actorUid||own(profile,'uid')!==actorUid||own(profile,'accountState')!=='active'||own(profile,'disabled')!==false)return deny();
  if(Object.hasOwn(profile,'status')&&own(profile,'status')!=='active')return deny();
  for(const k of ['operationLock','factorOperationLock'])if(Object.hasOwn(profile,k)&&own(profile,k)!==null)return deny();
  const email=canonicalEmail(own(auth,'email')),project=normalizeLinkedFieldProject(p,projectId);
  if(!project.memberUids.includes(actorUid)&&!project.foremanUids.includes(actorUid))return deny();
  const employeeId=id(own(storedLink,'employeeId')),intakeId=own(storedLink,'intakeId');if(intakeId!=='')id(intakeId);
  const [claim,employee,intake]=await Promise.all([get('employeeIdentityClaims/'+employeeId),get('employees/'+employeeId),intakeId===''?null:get('newHireIntakes/'+intakeId)]);
  const pair=projectUnlockedLinkedIdentity({actorUid,linkDocumentId:actorUid,claimDocumentId:employeeId,link:storedLink,claim});
  if(!pair.allowed||own(employee,'id')!==employeeId||own(employee,'emailCanonical')!==email
    ||(intakeId!==''&&(own(intake,'id')!==intakeId||own(intake,'emailCanonical')!==email))
    ||snapshotLinkedFieldAuth(auth)!==pair.link.authSnapshotHash||snapshotLinkedFieldEmployee(employee)!==pair.link.employeeSnapshotHash)return deny();
  const [employees,intakes,uidLinks,employeeLinks]=await Promise.all([count('employees','emailCanonical',email),intakeId===''?0:count('newHireIntakes','emailCanonical',email),
    count('employeeIdentityLinks','authUid',actorUid),count('employeeIdentityLinks','employeeId',employeeId)]);
  const facts=normalizeAccessFacts({auth:{uid:actorUid,email,emailVerified:own(auth,'emailVerified'),disabled:own(auth,'disabled')},
    profile:{uid:actorUid,email:own(profile,'email'),accountState:own(profile,'accountState'),disabled:own(profile,'disabled')},link:pair.link,
    employee:{id:employeeId,snapshotHash:snapshotLinkedFieldEmployee(employee),matchCount:employees,intakeMatchCount:intakes},
    uniqueness:{known:true,activeLinksForAuth:uidLinks,activeLinksForEmployee:employeeLinks},expectedVersion:pair.link.version});
  const decision=decideLinkedIdentityAccess(facts);if(!decision.allowed||intakes!==(intakeId===''?0:1))return deny();
  if(snapshotLinkedFieldAuth(await authApi.getUser(actorUid))!==snapshotLinkedFieldAuth(auth))return deny();
  return decision.linkedIdentity;
}catch{return deny();}}
module.exports={readDailySafetyLinkedIdentity};
