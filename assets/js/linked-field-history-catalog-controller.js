// UNWIRED single-page metadata controller. No SDK, Firestore fallback, bulk
// traversal, persistence, page hook or authority decision. The server callable
// must independently authorize every page and each record selected afterward.
const SUB=/^s_[0-9a-f]{64}(?![\s\S])/;
const HEX=/^[0-9a-f]{64}(?![\s\S])/;
const SCOPES=['mine','project-completed','incident-review'];
const FORMS=['harness-checklist','scissor-lift-inspection','scaffold-checklist','incident-report',
  'decon-setup-checklist','ppe-inspection-checklist','respirator-checklist','demolition-safety-checklist'];
const STATES=['draft','needs-review','completed','completed-with-defects'];
const fail=()=>{throw Error('FIELD_HISTORY_CATALOG_UNAVAILABLE');};
function exact(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return fail();
  return Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(value,key);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [key,d.value];}));
}
function cursor(scope,value){if(value!==null&&(typeof value!=='string'||!(scope==='incident-review'?HEX:SUB).test(value)))return fail();return value;}
function page(value,scope,after){
  const p=exact(value,['scope','items','nextAfter']);
  if(p.scope!==scope||!Array.isArray(p.items)||Object.getPrototypeOf(p.items)!==Array.prototype||p.items.length>20||
    Reflect.ownKeys(p.items).length!==p.items.length+1)return fail();
  const seen=new Set(),items=Array.from({length:p.items.length},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(p.items,String(i));if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();
    const item=exact(d.value,['id','formKey','status','createdAt']);
    if(typeof item.id!=='string'||!SUB.test(item.id)||seen.has(item.id)||!FORMS.includes(item.formKey)||!STATES.includes(item.status))return fail();
    if(scope==='project-completed'&&(item.formKey==='incident-report'||!['completed','completed-with-defects'].includes(item.status))||
      scope==='incident-review'&&(item.formKey!=='incident-report'||item.status!=='needs-review'))return fail();
    if(scope!=='incident-review'&&after!==null&&item.id<=after)return fail();
    seen.add(item.id);const t=exact(item.createdAt,['seconds','nanoseconds']);
    if(!Number.isSafeInteger(t.seconds)||t.seconds<0||t.seconds>253402300799||!Number.isInteger(t.nanoseconds)||t.nanoseconds<0||t.nanoseconds>999999999)return fail();
    return Object.freeze({...item,createdAt:Object.freeze(t)});
  });
  if(scope!=='incident-review'&&items.some((item,i)=>i>0&&item.id<=items[i-1].id))return fail();
  cursor(scope,p.nextAfter);
  if(p.nextAfter!==null&&(items.length!==20||scope!=='incident-review'&&p.nextAfter!==items.at(-1).id||after!==null&&p.nextAfter<=after))return fail();
  return Object.freeze({scope,items:Object.freeze(items),nextAfter:p.nextAfter});
}
export function createLinkedFieldHistoryCatalogController(options){
  const v=Object.freeze(exact(options,['listPage','getContext','render','clear','readActivationMode']));
  if(Object.values(v).some(fn=>typeof fn!=='function'))return fail();
  let generation=0;
  const clear=()=>{try{v.clear();return true;}catch{return false;}};
  function context(){const c=exact(v.getContext(),['actorUid','projectId']);
    if(typeof c.actorUid!=='string'||!/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/.test(c.actorUid)||
      typeof c.projectId!=='string'||!/^[A-Za-z0-9_-]{1,128}(?![\s\S])/.test(c.projectId))return fail();return c;}
  const enabled=()=>{if(v.readActivationMode()!=='enabled')return fail();};
  return Object.freeze({reset(){generation++;return clear();},async load(scope,after=null){
    const token=++generation;let start;
    try{
      if(!clear())return Object.freeze({status:'denied'});
      enabled();start=context();if(!SCOPES.includes(scope))return fail();cursor(scope,after);
      if(token!==generation)return Object.freeze({status:'ignored'});
      const response=await v.listPage(Object.freeze({projectId:start.projectId,scope,after}));
      if(token!==generation)return Object.freeze({status:'ignored'});
      const display=page(exact(response,['data']).data,scope,after);
      if(token!==generation)return Object.freeze({status:'ignored'});
      const current=context();enabled();if(token!==generation)return Object.freeze({status:'ignored'});
      if(current.actorUid!==start.actorUid||current.projectId!==start.projectId){clear();return Object.freeze({status:'ignored'});}
      v.render(display);
      if(token!==generation)return Object.freeze({status:'ignored'});
      // DOM callbacks can change live Auth/project/mode before returning.
      const afterRender=context();enabled();
      if(token!==generation)return Object.freeze({status:'ignored'});
      if(afterRender.actorUid!==start.actorUid||afterRender.projectId!==start.projectId){clear();return Object.freeze({status:'ignored'});}
      return Object.freeze({status:'loaded'});
    }catch{if(token!==generation)return Object.freeze({status:'ignored'});clear();return Object.freeze({status:'denied'});}
  }});
}
