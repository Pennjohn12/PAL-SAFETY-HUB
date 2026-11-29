// UNWIRED minimal assignment metadata controller. No SDK, grants, incident
// payloads, discovery, storage or retry. Server alone decides Admin/MFA access.
const fail=()=>{throw Error('INCIDENT_REVIEWER_STATUS_UNAVAILABLE');};
const UID=/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/,ID=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const SUB=/^s_[0-9a-f]{64}(?![\s\S])/,KEY=/^[A-Za-z0-9_:-]{12,120}(?![\s\S])/;
function copy(v,keys){
  if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)return fail();
  return Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(v,key);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [key,d.value];}));
}
const string=(v,re)=>{if(typeof v!=='string'||!re.test(v))return fail();return v;};
export function createIncidentReviewerStatusController(options){
  const v=Object.freeze(copy(options,['lookupStatus','getContext','readActivationMode','render','clear']));
  if(Object.values(v).some(fn=>typeof fn!=='function'))return fail();
  let generation=0;
  const context=()=>{const c=copy(v.getContext(),['actorUid','projectId']);
    return {actorUid:string(c.actorUid,UID),projectId:string(c.projectId,ID)};};
  const enabled=()=>{if(v.readActivationMode()!=='enabled')return fail();};
  const reset=()=>{generation++;try{v.clear();return true;}catch{return false;}};
  return Object.freeze({reset,async load(value){
    const token=++generation,current=()=>token===generation;
    try{
      v.clear();if(!current())return Object.freeze({status:'ignored'});
      enabled();const start=context();if(!current())return Object.freeze({status:'ignored'});
      const data=copy(value,['projectId','submissionId','reviewerUid','correlationId']);
      const request=Object.freeze({projectId:string(data.projectId,ID),submissionId:string(data.submissionId,SUB),
        reviewerUid:string(data.reviewerUid,UID),correlationId:string(data.correlationId,KEY)});
      if(request.projectId!==start.projectId)return fail();
      enabled(); // A synchronous context/selector callback may remove activation.
      if(!current())return Object.freeze({status:'ignored'});
      const raw=await v.lookupStatus(request);if(!current())return Object.freeze({status:'ignored'});
      const assignment=copy(copy(raw,['data']).data,['state','version','correlationId']);
      if(!['absent','active','revoked'].includes(assignment.state)||!Number.isSafeInteger(assignment.version)||
        assignment.version<0||(assignment.state==='absent'?(assignment.version!==0):(assignment.version<1))||
        assignment.correlationId!==request.correlationId)return fail();
      Object.freeze(assignment);enabled();const end=context();if(!current())return Object.freeze({status:'ignored'});
      if(end.actorUid!==start.actorUid||end.projectId!==start.projectId){reset();return Object.freeze({status:'ignored'});}
      v.render(assignment);if(!current())return Object.freeze({status:'ignored'});
      enabled();const after=context();if(!current())return Object.freeze({status:'ignored'});
      if(after.actorUid!==start.actorUid||after.projectId!==start.projectId){reset();return Object.freeze({status:'ignored'});}
      return Object.freeze({status:'loaded',assignment});
    }catch{
      if(!current())return Object.freeze({status:'ignored'});
      reset();return Object.freeze({status:'denied'});
    }
  }});
}
