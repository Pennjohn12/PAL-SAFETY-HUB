// Inactive minimized read seam. Existing frozen backend remains untouched.
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildVaultAuthCandidate} from './package6-vault-auth-candidate.mjs';
const deny=()=>{throw Error('P6_PUBLIC_VIEW_SOURCE_DENIED');};
function section(source,start,end){const a=source.indexOf(start),b=source.indexOf(end,a+start.length);
  if(a<0||b<=a||source.indexOf(start,a+start.length)!==-1)return deny();return source.slice(a,b).trim();}
export function buildMinimizedPublicIntakeSource(){
  const candidate=buildVaultAuthCandidate(),source=candidate.source;
  const helpers=[['function text(','function hashToken('],['function hashToken(','function safeEqualHex('],
    ['function safeEqualHex(','function safeFileName('],['function accessState(','function publicView(']].map(([a,b])=>section(source,a,b));
  let view=section(source,'function publicView(','function basicPayload(');
  const tail=view.indexOf('  if (vault.w4Form !== undefined)');if(tail<0)return deny();
  view=view.slice(0,tail)+`  if (Number.isSafeInteger(row.payrollIdUploadCount) && row.payrollIdUploadCount >= 0) result.payrollIdUploadCount = row.payrollIdUploadCount;
  if (typeof row.w4Completed === 'boolean') result.w4Completed = row.w4Completed;
  return result;
}`;
  view=view.replace('function publicView(id, row, vault = {})','function publicView(id, row)');
  let route=section(source,'exports.getPublicIntakeV2 =','exports.updatePublicIntakeV2 =');
  const start=route.indexOf('async request => {');if(start<0||!route.endsWith('});'))return deny();
  route='const execute='+route.slice(start,-3)+'};';
  const before="  const vaultSnap = await vaultRef(intakeId).get();\n  return { intake: publicView(intakeId, row, vaultSnap.exists ? vaultSnap.data() : {}), expiresAt: row.publicAccess.expiresAt.toDate().toISOString() };";
  if(route.split(before).length!==2)return deny();
  route=route.replace(before,"  gate();requireActive(row, token);\n  return { intake: publicView(intakeId, row), expiresAt: row.publicAccess.expiresAt.toDate().toISOString() };");
  const emitted=`'use strict';
const crypto=require('node:crypto');
function createMinimizedPublicIntakeCandidate(options){
  const keys=['readIntake','HttpsError','readProjectId','readActivationMode'],p={};
  if(!options||Object.getPrototypeOf(options)!==Object.prototype||Reflect.ownKeys(options).length!==keys.length)throw Error('P6_PUBLIC_VIEW_PORTS_DENIED');
  for(const key of keys){const d=Object.getOwnPropertyDescriptor(options,key);if(!d||!Object.hasOwn(d,'value')||typeof d.value!=='function')throw Error('P6_PUBLIC_VIEW_PORTS_DENIED');p[key]=d.value;}
  const {HttpsError}=p,gate=()=>{if(p.readProjectId()!=='pal-safety-hub-staging'||p.readActivationMode()!=='enabled')throw new HttpsError('failed-precondition','Public packet access is unavailable.');};
  const db={collection:name=>{if(name!=='newHireIntakes')throw Error('P6_PUBLIC_VIEW_COLLECTION_DENIED');return {doc:id=>({get:async()=>{gate();const result=await p.readIntake(id);gate();return result;}})};}},CLOSED_STATUSES=new Set(['Archived','Good To Work']);
  ${helpers.join('\n')}
  ${view}
  ${route}
  return Object.freeze({async getPublicIntakeV2(request){gate();try{const result=await execute(request);gate();return result;}catch(error){if(error instanceof HttpsError)throw error;throw new HttpsError('unavailable','Public packet access is unavailable.');}}});
}
module.exports={createMinimizedPublicIntakeCandidate};
`;
  new vm.Script(emitted);
  return Object.freeze({source:emitted,manifest:Object.freeze({entry:'functions-public-intake/public-intake-minimized-candidate.js',
    factory:'createMinimizedPublicIntakeCandidate',baseSha256:candidate.baseSha256,bytes:Buffer.byteLength(emitted),sha256:createHash('sha256').update(emitted).digest('hex'),
    state:'INACTIVE_MINIMIZED_PUBLIC_READ_NOT_NATIVE_OR_DEPLOYMENT_QUALIFIED',executionReady:false})});
}
