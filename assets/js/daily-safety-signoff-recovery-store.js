// Local descriptor persistence only. The injected host may use sessionStorage;
// this module neither opens storage nor calls a service. A descriptor is NOT
// authority or proof of success. Server authorization is required on recovery.
const VERSION='daily-safety-signoff-pending-v1';
const ID=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/,UID=/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/;
const REV=/^r_[a-f0-9]{64}(?![\s\S])/,HEX=/^[a-f0-9]{64}(?![\s\S])/;
const KEY=/^[A-Za-z0-9_:-]{12,120}(?![\s\S])/,SLOT=/^(?:supervisor|attendee:(?:0|[1-9][0-9]{0,2}))(?![\s\S])/;
const fail=()=>{throw Error('DAILY_SIGNOFF_RECOVERY_STORE_UNAVAILABLE');};
function exact(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return fail();
  return Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(value,key);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [key,d.value];}));
}
function scalar(value,re){if(typeof value!=='string'||!re.test(value))return fail();return value;}
function context(value){const c=exact(value,['actorUid','projectId','revisionId','expectedRevisionFingerprint']);
  scalar(c.actorUid,UID);scalar(c.projectId,ID);scalar(c.revisionId,REV);scalar(c.expectedRevisionFingerprint,HEX);return Object.freeze(c);}
function kindOf(kind){if(!['signature','completion'].includes(kind))return fail();return kind;}
function key(c,kind){return 'pal:daily-signoff:pending:v1:'+JSON.stringify([c.actorUid,c.projectId,c.revisionId,kind]);}
function descriptor(value,c,kind){
  const d=exact(value,['schemaVersion','kind','actorUid','projectId','revisionId','expectedRevisionFingerprint','correlationId','idempotencyKey',...(kind==='signature'?['slotId']:[])]);
  if(d.schemaVersion!==VERSION||d.kind!==kind||Object.keys(c).some(k=>d[k]!==c[k]))return fail();
  scalar(d.correlationId,KEY);scalar(d.idempotencyKey,KEY);if(kind==='signature')scalar(d.slotId,SLOT);return Object.freeze(d);
}
export function createDailySafetySignoffRecoveryStore(options){
  const {storage}=exact(options,['storage']);
  // SessionStorage methods normally live on its prototype. Capture their callable
  // values once; no enumeration, removeItem, clear, key scan or fallback store.
  if(!storage||typeof storage!=='object')return fail();
  const get=storage.getItem,set=storage.setItem;if(typeof get!=='function'||typeof set!=='function')return fail();
  let busy=false;
  function locked(action){if(busy)return fail();busy=true;try{return action();}catch{return fail();}finally{busy=false;}}
  function readAt(c,kind){
    const raw=get.call(storage,key(c,kind));if(raw===null)return null;
    if(typeof raw!=='string'||raw.length>4096||new TextEncoder().encode(raw).length>4096)return fail();
    return descriptor(JSON.parse(raw),c,kind);
  }
  return Object.freeze({
    read:(selection,kind)=>locked(()=>readAt(context(selection),kindOf(kind))),
    reserve:(selection,kind,request)=>locked(()=>{
      const c=context(selection);kindOf(kind);
      const r=exact(request,['projectId','revisionId','expectedRevisionFingerprint','correlationId','idempotencyKey',
        ...(kind==='signature'?['slotId','signature','confirmed']:[])]);
      for(const k of ['projectId','revisionId','expectedRevisionFingerprint'])if(r[k]!==c[k])return fail();
      if(kind==='signature'&&(typeof r.signature!=='string'||!r.signature.trim()||r.signature.length>200000||r.confirmed!==true))return fail();
      const d=descriptor({schemaVersion:VERSION,kind,...c,correlationId:r.correlationId,idempotencyKey:r.idempotencyKey,
        ...(kind==='signature'?{slotId:r.slotId}:{})},c,kind);
      // Never overwrite an uncertain prior operation, including the same key.
      if(readAt(c,kind)!==null)return fail();
      const raw=JSON.stringify(d);if(new TextEncoder().encode(raw).length>4096)return fail();
      set.call(storage,key(c,kind),raw);
      const observed=readAt(c,kind);if(JSON.stringify(observed)!==raw)return fail();return d;
    })
  });
}
