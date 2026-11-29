// Source-only ownership preparation. No SDK, datastore or execution permission.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {reconciliationRuntimeFixture} from './reconciliation-runtime-fixture.mjs';
import {cleanupOwnedManifest} from '../rules-affected-keys-fixture-ownership.mjs';
export const PENDING_DEMO_PROJECT='demo-pal-package8-field-read-transactions';
export const PENDING_DEMO_HOST='127.0.0.1:8095';
export function requireServerPendingDemoScope(env){
  if(env.GCLOUD_PROJECT!==PENDING_DEMO_PROJECT||env.GOOGLE_CLOUD_PROJECT!==PENDING_DEMO_PROJECT||
    env.FIRESTORE_EMULATOR_HOST!==PENDING_DEMO_HOST||env.PAL_APPROVED_SERVER_PENDING_RUNTIME!=='CONTROL_ROOM_ONE_RUN')throw Error('P8_SERVER_PENDING_DEMO_GUARD_DENIED');
  for(const name of ['GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN',
    'FIREBASE_AUTH_EMULATOR_HOST','STORAGE_EMULATOR_HOST','PAL_ORDINARY_HISTORY_CURSOR_KEY','NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED'])
    if(env[name])throw Error('P8_SERVER_PENDING_DEMO_GUARD_DENIED');
}
export function serverPendingRuntimeFixture(owner,source){
  assert.match(owner,/^pending-[a-f0-9]{32}(?![\s\S])/);
  // Reuse the same exact linked users/project/request policy, not a second identity fixture.
  const base=reconciliationRuntimeFixture('reconcile-'+owner.slice(8),source);
  const request=base.requests[0],pendingId='p_'+createHash('sha256')
    .update(JSON.stringify(['linked-field-pending-v1','operation',base.author,request.idempotencyKey])).digest('hex');
  const groups=Object.freeze([Object.freeze(['employeeFieldPendingRequests/'+pendingId,'employeeFieldPendingAudits/'+pendingId]),base.groups[0]]);
  const manifest=Object.freeze([...base.seed.keys(),...groups.flat()]);
  assert.equal(manifest.length,14);assert.equal(new Set(manifest).size,14);
  return Object.freeze({owner,author:base.author,peer:base.peer,project:base.project,auths:base.auths,seed:base.seed,request,pendingId,groups,manifest});
}
export function serverPendingPaginationFixture(owner,source){
  const base=serverPendingRuntimeFixture(owner,source),requests=[base.request],pairs=[base.groups[0]];
  for(let i=1;i<=20;i++){
    const body={...base.request,idempotencyKey:'pending-page-operation-'+i,correlationId:'pending-page-correlation-'+i};requests.push(Object.freeze(body));
    const id='p_'+createHash('sha256').update(JSON.stringify(['linked-field-pending-v1','operation',base.author,body.idempotencyKey])).digest('hex');
    pairs.push(Object.freeze(['employeeFieldPendingRequests/'+id,'employeeFieldPendingAudits/'+id]));
  }
  const groups=Object.freeze([...pairs,base.groups[1]]),manifest=Object.freeze([...base.seed.keys(),...groups.flat()]);
  assert.equal(manifest.length,54);assert.equal(new Set(manifest).size,54);
  return Object.freeze({...base,requests:Object.freeze(requests),groups,manifest});
}
export function validateServerPendingRows({fixture:f,planned,rows,readTimestamp,earliestSeconds,latestSeconds}){
  const pairs=f.requests?21:1,count=9+pairs*2+3;
  assert.equal(f.seed.size,9);assert.equal(f.manifest.length,count);assert.equal(rows.length,count);
  if(f.requests)assert.equal(f.requests.length,21);
  assert.deepEqual(f.groups.map(g=>g.length),[...Array(pairs).fill(2),3]);assert.equal(new Set(f.manifest).size,count);
  assert.deepEqual(f.manifest,[...f.seed.keys(),...f.groups.flat()]);
  assert.ok(Number.isSafeInteger(earliestSeconds)&&Number.isSafeInteger(latestSeconds)&&earliestSeconds<=latestSeconds);
  assert.ok([...planned.keys()].every(p=>f.groups.flat().includes(p)));
  const present=new Map();
  for(let i=0;i<rows.length;i++){
    const r=rows[i],p=f.manifest[i];assert.equal(typeof r.exists,'boolean');if(!r.exists)continue;
    const data=r.data();if(f.seed.has(p)){assert.deepEqual(data,f.seed.get(p));continue;}
    assert.ok(planned.has(p));const {createdAt,...fields}=data;assert.deepEqual(fields,planned.get(p));
    const stamp=readTimestamp(createdAt);assert.deepEqual(Object.keys(stamp).sort(),['nanoseconds','seconds']);
    assert.ok(Number.isSafeInteger(stamp.seconds)&&stamp.seconds>=earliestSeconds&&stamp.seconds<=latestSeconds);
    assert.ok(Number.isInteger(stamp.nanoseconds)&&stamp.nanoseconds>=0&&stamp.nanoseconds<=999999999);
    present.set(p,stamp);
  }
  for(const group of f.groups){
    const found=group.filter(p=>present.has(p));assert.ok(found.length===0||found.length===group.length);
    for(const p of found)assert.deepEqual(present.get(p),present.get(group[0]));
  }
}
export async function cleanupServerPendingFixture({fixture:f,planned,readAll,remove,readTimestamp,earliestSeconds,latestSeconds}){
  // Validate EVERY exact path/content/atomic timestamp. Never adopt observed values as ownership.
  const rows=await readAll(f.manifest);
  validateServerPendingRows({fixture:f,planned,rows,readTimestamp,earliestSeconds,latestSeconds});
  // Reuse reviewed read-all-before-remove/post-absence contract. The owner marker is
  // synthetic adapter metadata AFTER exact content validation, never persisted into server records.
  let removing=false;
  await cleanupOwnedManifest({manifest:f.manifest,owner:f.owner,read:async p=>{
    const index=f.manifest.indexOf(p);assert.ok(index>=0);
    const current=await readAll([p]);assert.equal(current.length,1);
    if(removing){assert.equal(current[0].exists,false);return null;}
    assert.equal(current[0].exists,rows[index].exists);
    if(!current[0].exists)return null;
    assert.deepEqual(current[0].data(),rows[index].data());return {fixtureOwner:f.owner};
  },remove:async p=>{removing=true;return remove(p);}});
}
