// UNWIRED display controller. readRecord must call the future reviewed backend;
// getContext guards stale UI only, NEVER server authorization. No SDK/network,
// route registration, storage, listing, role inference or HTML construction.
export function createLinkedFieldHistoryController({readRecord,getContext,render,clear}={}) {
  if([readRecord,getContext,render,clear].some(fn=>typeof fn!=='function'))throw Error('FIELD_HISTORY_CONFIGURATION_DENIED');
  let generation=0;
  const deny=()=>{throw Error('FIELD_HISTORY_VIEW_DENIED');};
  function exact(value,keys){
    if(!value||typeof value!=='object'||Array.isArray(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value))
      ||Reflect.ownKeys(value).length!==keys.length)return deny();
    for(const key of keys){const d=Object.getOwnPropertyDescriptor(value,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();}return value;
  }
  function context(){
    const value=exact(getContext(),['actorUid','projectId']);
    if(typeof value.actorUid!=='string'||!/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/.test(value.actorUid)
      ||typeof value.projectId!=='string'||!/^[A-Za-z0-9_-]{1,128}(?![\s\S])/.test(value.projectId))return deny();
    return {actorUid:value.actorUid,projectId:value.projectId};
  }
  function view(value,id){
    exact(value,['id','formKey','documentData','status','createdAt']);
    if(value.id!==id||!['harness-checklist','scissor-lift-inspection','scaffold-checklist','incident-report',
      'decon-setup-checklist','ppe-inspection-checklist','respirator-checklist','demolition-safety-checklist'].includes(value.formKey)
      ||!['draft','needs-review','completed','completed-with-defects'].includes(value.status))return deny();
    const data=value.documentData;
    if(!data||typeof data!=='object'||Array.isArray(data)||![Object.prototype,null].includes(Object.getPrototypeOf(data)))return deny();
    const keys=Reflect.ownKeys(data);if(keys.length>256)return deny();
    const copy={};
    for(const key of keys){const d=Object.getOwnPropertyDescriptor(data,key);
      if(typeof key!=='string'||key.length>128||['__proto__','constructor','prototype'].includes(key)||!d?.enumerable
        ||!Object.hasOwn(d,'value')||typeof d.value!=='string'||d.value.length>16384)return deny();copy[key]=d.value;}
    if(new TextEncoder().encode(JSON.stringify(copy)).length>150000)return deny();
    const t=exact(value.createdAt,['seconds','nanoseconds']);
    if(!Number.isSafeInteger(t.seconds)||t.seconds<0||t.seconds>253402300799||!Number.isInteger(t.nanoseconds)||t.nanoseconds<0||t.nanoseconds>999999999)return deny();
    return Object.freeze({id,formKey:value.formKey,documentData:Object.freeze(copy),status:value.status,
      createdAt:Object.freeze({seconds:t.seconds,nanoseconds:t.nanoseconds})});
  }
  const safeClear=()=>{try{clear();return true;}catch{return false;}};
  return Object.freeze({reset(){generation++;return safeClear();},async load(submissionId){
    const token=++generation;let start;
    try{
      if(!safeClear())return Object.freeze({status:'denied'});
      if(token!==generation)return Object.freeze({status:'ignored'});
      start=context();
      if(token!==generation)return Object.freeze({status:'ignored'});
      if(typeof submissionId!=='string'||!/^s_[0-9a-f]{64}(?![\s\S])/.test(submissionId))return deny();
      const result=await readRecord(Object.freeze({projectId:start.projectId,submissionId}));
      if(token!==generation)return Object.freeze({status:'ignored'});
      // Validate/copy before the final context check: provider object traps can
      // synchronously reset the view or change accounts while being inspected.
      const display=view(result,submissionId);
      if(token!==generation)return Object.freeze({status:'ignored'});
      const now=context();
      if(token!==generation)return Object.freeze({status:'ignored'});
      if(now.actorUid!==start.actorUid||now.projectId!==start.projectId){safeClear();return Object.freeze({status:'ignored'});}
      render(display);
      if(token!==generation)return Object.freeze({status:'ignored'});
      // Rendering is also an injected synchronous boundary: it may reset the
      // controller or switch the selected account/project before returning.
      const after=context();
      if(token!==generation)return Object.freeze({status:'ignored'});
      if(after.actorUid!==start.actorUid||after.projectId!==start.projectId){safeClear();return Object.freeze({status:'ignored'});}
      return Object.freeze({status:'loaded'});
    }catch{
      if(token!==generation)return Object.freeze({status:'ignored'});
      safeClear();return Object.freeze({status:'denied'});
    }
  }});
}
