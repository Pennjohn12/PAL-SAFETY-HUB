'use strict';

const PEPPER_SCHEMA='P9_RECOVERY_PEPPER_V1';
const MAX_KEYS=8;
function deny(){const e=new Error('Privileged factor recovery pepper denied.');e.code='permission-denied';throw e;}
function exact(v,n){if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).sort().join('|')!==[...n].sort().join('|'))deny();return v;}
function keyId(v){if(typeof v!=='string'||!/^[A-Za-z0-9_-]{1,64}$/.test(v))deny();return v;}
function material(v,requested){exact(v,['schemaVersion','keyId','value']);if(v.schemaVersion!==PEPPER_SCHEMA
    ||keyId(v.keyId)!==requested||typeof v.value!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(v.value))deny();
  const bytes=Buffer.from(v.value,'base64url');if(bytes.byteLength!==32||bytes.toString('base64url')!==v.value
    ||bytes.every(byte=>byte===0))deny();return Buffer.from(bytes);}

function createPrivilegedFactorRecoveryPepperStore({config,readSecret}={}){
  exact(config,['activeKeyId','keyIds']);const active=keyId(config.activeKeyId);
  if(!Array.isArray(config.keyIds)||config.keyIds.length<1||config.keyIds.length>MAX_KEYS
    ||config.keyIds.some(id=>keyId(id)!==id)
    ||config.keyIds.some((id,index)=>index>0&&config.keyIds[index-1]>=id)
    ||config.keyIds.filter(id=>id===active).length!==1||typeof readSecret!=='function')deny();
  const allowed=Object.freeze([...config.keyIds]),allowedSet=new Set(allowed),cache=new Map(),inflight=new Map();
  async function load(id){keyId(id);if(!allowedSet.has(id))deny();if(cache.has(id))return Buffer.from(cache.get(id));
    if(!inflight.has(id)){const pending=(async()=>material(await readSecret(id),id))();inflight.set(id,pending);
      pending.then(bytes=>cache.set(id,Buffer.from(bytes)),()=>{}).finally(()=>inflight.delete(id));}
    try{return Buffer.from(await inflight.get(id));}catch{inflight.delete(id);deny();}}
  const getById=async id=>{try{const selected=keyId(id);if(!allowedSet.has(selected))deny();
    return Object.freeze({keyId:selected,key:new Uint8Array(await load(selected))});}catch{deny();}};
  return Object.freeze({getActive:async()=>getById(active),getById});
}

module.exports={PEPPER_SCHEMA,MAX_KEYS,createPrivilegedFactorRecoveryPepperStore};
