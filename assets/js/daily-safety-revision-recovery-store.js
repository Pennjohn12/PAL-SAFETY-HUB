// Descriptor only: never signature, changed document content or credentials.
// Injected storage is not authority; recovery is an explicit server-authorized read.
const VERSION='daily-safety-revision-pending-v1';
const ID=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/,UID=/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/;
const HEX=/^[a-f0-9]{64}(?![\s\S])/,KEY=/^[A-Za-z0-9_:-]{12,120}(?![\s\S])/;
const fail=()=>{throw Error('DAILY_REVISION_RECOVERY_STORE_UNAVAILABLE');};
function exact(v,keys){
  if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)return fail();
  return Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(v,k);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [k,d.value];}));
}
function scalar(v,re){if(typeof v!=='string'||!re.test(v))return fail();return v;}
function context(v){const c=exact(v,['actorUid','projectId','parentId']);scalar(c.actorUid,UID);scalar(c.projectId,ID);scalar(c.parentId,ID);
  if(/^[rs]_[a-f0-9]{64}$/.test(c.parentId))return fail();return Object.freeze(c);}
function descriptor(v,c){const d=exact(v,['schemaVersion','actorUid','projectId','parentId','expectedParentFingerprint','correlationId','idempotencyKey']);
  if(d.schemaVersion!==VERSION||Object.keys(c).some(k=>d[k]!==c[k]))return fail();
  scalar(d.expectedParentFingerprint,HEX);scalar(d.correlationId,KEY);scalar(d.idempotencyKey,KEY);return Object.freeze(d);}
const key=c=>'pal:daily-revision:pending:v1:'+JSON.stringify([c.actorUid,c.projectId,c.parentId]);
export function createDailySafetyRevisionRecoveryStore(options){
  const {storage}=exact(options,['storage']);if(!storage||typeof storage!=='object')return fail();
  const get=storage.getItem,set=storage.setItem;if(typeof get!=='function'||typeof set!=='function')return fail();
  let busy=false;
  function locked(fn){if(busy)return fail();busy=true;try{return fn();}catch{return fail();}finally{busy=false;}}
  function readAt(c){const raw=get.call(storage,key(c));if(raw===null)return null;
    if(typeof raw!=='string'||raw.length>4096||new TextEncoder().encode(raw).length>4096)return fail();
    return descriptor(JSON.parse(raw),c);}
  return Object.freeze({read:selection=>locked(()=>readAt(context(selection))),
    reserve:(selection,value)=>locked(()=>{const c=context(selection),d=descriptor(value,c);
      if(readAt(c)!==null)return fail();const raw=JSON.stringify(d);if(new TextEncoder().encode(raw).length>4096)return fail();
      set.call(storage,key(c),raw);if(JSON.stringify(readAt(c))!==raw)return fail();return d;
    })});
}
