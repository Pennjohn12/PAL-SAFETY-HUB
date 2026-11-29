// Inactive writer response correction; retains existing accepted private W4
// write policy. Separate from the read-only reader: no new writer port there.
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildVaultAuthCandidate} from './package6-vault-auth-candidate.mjs';
import {buildMinimizedPublicIntakeSource} from './package6-public-intake-view-source.mjs';
const fail=()=>{throw Error('P6_PUBLIC_UPDATE_SOURCE_DENIED');};
function section(source,start,end){const a=source.indexOf(start),b=source.indexOf(end,a+start.length);
  if(a<0||b<=a||source.indexOf(start,a+start.length)!==-1)return fail();return source.slice(a,b).trim();}
function once(source,before,after){if(source.split(before).length!==2)return fail();return source.replace(before,()=>after);}
export function buildMinimizedPublicIntakeUpdateSource(){
  const candidate=buildVaultAuthCandidate(),source=candidate.source;
  const helpers=[['function text(','function hashToken('],['function hashToken(','function safeEqualHex('],
    ['function safeEqualHex(','function safeFileName('],['function accessState(','function publicView('],
    ['function basicPayload(','exports.issuePublicIntakeAccessV2 =']].map(([a,b])=>section(source,a,b));
  const view=section(buildMinimizedPublicIntakeSource().source,'function publicView(','const execute=');
  let route=section(source,'exports.updatePublicIntakeV2 =','exports.createPublicIntakeUploadV2 =');
  const start=route.indexOf('async request => {');if(start<0||!route.endsWith('});'))return fail();route='const execute='+route.slice(start,-3)+'};';
  route=once(route,'    const [snap, sensitiveSnap] = await Promise.all([transaction.get(ref), transaction.get(sensitiveRef)]);','    const snap = await transaction.get(ref);');
  route=once(route,'    const sensitive = sensitiveSnap.exists ? sensitiveSnap.data() : {};\n','');
  route=once(route,"publicView(intakeId, { ...row, ...update }, action === 'w4' ? { ...sensitive, w4Form: updatedW4Form } : sensitive)",'publicView(intakeId, { ...row, ...update })');
  const emitted=`'use strict';
const crypto=require('node:crypto');
function createMinimizedPublicIntakeUpdateCandidate(options){
  const keys=['db','FieldValue','HttpsError','readProjectId','readActivationMode'],p={};
  if(!options||Object.getPrototypeOf(options)!==Object.prototype||Reflect.ownKeys(options).length!==keys.length)throw Error('P6_PUBLIC_UPDATE_PORTS_DENIED');
  for(const key of keys){const d=Object.getOwnPropertyDescriptor(options,key);if(!d||!Object.hasOwn(d,'value'))throw Error('P6_PUBLIC_UPDATE_PORTS_DENIED');p[key]=d.value;}
  const {FieldValue,HttpsError}=p;
  if(['HttpsError','readProjectId','readActivationMode'].some(key=>typeof p[key]!=='function')||typeof p.db?.collection!=='function'||typeof p.db.runTransaction!=='function'||typeof FieldValue?.serverTimestamp!=='function'||typeof FieldValue?.delete!=='function')throw Error('P6_PUBLIC_UPDATE_PORTS_DENIED');
  const gate=()=>{if(p.readProjectId()!=='pal-safety-hub-staging'||p.readActivationMode()!=='enabled')throw new HttpsError('failed-precondition','Public packet access is unavailable.');};
  const db={collection:name=>{gate();if(!['newHireIntakes','sensitiveIntakeVaults'].includes(name))throw Error('P6_PUBLIC_UPDATE_COLLECTION_DENIED');return p.db.collection(name);},runTransaction:async callback=>{
    gate();const result=await p.db.runTransaction(async tx=>{gate();const result=await callback({
      get:async ref=>{gate();const value=await tx.get(ref);gate();return value;},
      set:(...args)=>{gate();return tx.set(...args);},update:(...args)=>{gate();return tx.update(...args);}});gate();return result;});gate();return result;
  }},CLOSED_STATUSES=new Set(['Archived','Good To Work']);
  const vaultRef=id=>db.collection('sensitiveIntakeVaults').doc(id);
  ${helpers.join('\n')}
  ${view}
  ${route}
  return Object.freeze({async updatePublicIntakeV2(request){gate();try{const result=await execute(request);gate();return result;}catch(error){if(error instanceof HttpsError)throw error;throw new HttpsError('unavailable','The packet update remains unconfirmed.');}}});
}
module.exports={createMinimizedPublicIntakeUpdateCandidate};
`;
  new vm.Script(emitted);
  return Object.freeze({source:emitted,manifest:Object.freeze({entry:'functions-public-intake/public-intake-update-minimized-candidate.js',
    factory:'createMinimizedPublicIntakeUpdateCandidate',baseSha256:candidate.baseSha256,bytes:Buffer.byteLength(emitted),sha256:createHash('sha256').update(emitted).digest('hex'),
    state:'INACTIVE_PRIVATE_WRITER_MINIMIZED_REPLY_NOT_NATIVE_OR_DEPLOYMENT_QUALIFIED',executionReady:false})});
}
