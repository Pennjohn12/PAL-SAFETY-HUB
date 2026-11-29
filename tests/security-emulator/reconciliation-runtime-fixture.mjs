// Pure source/ownership preparation. No SDK import, data access or deletion.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {validateConnectedSubmissionRows} from './connected-submission-fixture.mjs';
export const RECONCILIATION_DEMO_PROJECT='demo-pal-package8-field-read-transactions';
export const RECONCILIATION_DEMO_HOST='127.0.0.1:8095';
// Firestore storage can discard sub-microsecond precision. A one-nanosecond
// mutation may therefore store the ORIGINAL value and is not a denial test.
// Keep the same second, change one full microsecond, and verify SDK readback
// in the runtime matrix before asking the server to reject the changed row.
export function reconciliationTimestampMutation(parts){
  assert.ok(parts&&Number.isSafeInteger(parts.seconds)&&parts.seconds>=0&&parts.seconds<=253402300799);
  assert.ok(Number.isInteger(parts.nanoseconds)&&parts.nanoseconds>=0&&parts.nanoseconds<=999999999);
  assert.equal(parts.nanoseconds%1000,0);
  return Object.freeze({seconds:parts.seconds,nanoseconds:parts.nanoseconds>=999999000?parts.nanoseconds-1000:parts.nanoseconds+1000});
}
export function requireReconciliationDemoScope(env){
  if(env.GCLOUD_PROJECT!==RECONCILIATION_DEMO_PROJECT||env.GOOGLE_CLOUD_PROJECT!==RECONCILIATION_DEMO_PROJECT||
    env.FIRESTORE_EMULATOR_HOST!==RECONCILIATION_DEMO_HOST||env.PAL_APPROVED_RECONCILIATION_RUNTIME!=='CONTROL_ROOM_ONE_RUN')throw Error('P8_RECONCILIATION_DEMO_GUARD_DENIED');
  for(const name of ['GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN',
    'FIREBASE_AUTH_EMULATOR_HOST','STORAGE_EMULATOR_HOST','PAL_ORDINARY_HISTORY_CURSOR_KEY','NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED'])
    if(env[name])throw Error('P8_RECONCILIATION_DEMO_GUARD_DENIED');
}
export function reconciliationRuntimeFixture(owner,{snapshotAuth,snapshotEmployee,catalog}){
  assert.match(owner,/^reconcile-[a-f0-9]{32}(?![\s\S])/);
  assert.equal(typeof snapshotAuth,'function');assert.equal(typeof snapshotEmployee,'function');
  const prefix='p8-'+owner,author=prefix+'-author',peer=prefix+'-peer',project=prefix+'-project';
  const seed=new Map(),auths=new Map();
  for(const uid of [author,peer]){
    const email=uid+'@example.invalid',employeeId=uid+'-employee';
    const auth={uid,email,emailVerified:true,disabled:false,tokensValidAfterTime:new Date(900000).toISOString()};auths.set(uid,auth);
    const employee={id:employeeId,emailCanonical:email,identityVersion:1};
    const link={authUid:uid,authEmailCanonical:email,employeeId,intakeId:'',state:'active',version:3,lockVersion:3,
      creatorUid:prefix+'-office',approvingUid:prefix+'-admin',authSnapshotHash:snapshotAuth(auth),employeeSnapshotHash:snapshotEmployee(employee)};
    seed.set('users/'+uid,{uid,email,accountState:'active',disabled:false});seed.set('employees/'+employeeId,employee);
    seed.set('employeeIdentityLinks/'+uid,link);seed.set('employeeIdentityClaims/'+employeeId,
      Object.fromEntries(['employeeId','authUid','creatorUid','approvingUid','state','version','lockVersion'].map(k=>[k,link[k]])));
  }
  seed.set('projects/'+project,{status:'active',memberUids:[author,peer],foremanUids:[]});
  const payload={date:'2026-10-28',inspector_name:'Synthetic inspector'};
  for(const [key,rule] of Object.entries(catalog.forms['harness-checklist']))if(rule.kind==='radio')payload[key]=rule.values[0];
  const requests=['final','incident','draft'].map(kind=>({projectId:project,formType:kind==='incident'?'incident-report':'harness-checklist',
    boundedFormPayload:kind==='incident'?{incident_description:'Synthetic initial incident'}:{...payload},
    correlationId:'reconcile-correlation-'+kind,idempotencyKey:'reconcile-operation-'+kind}));
  const groups=requests.map(body=>{
    const id=createHash('sha256').update(JSON.stringify(['linked-field-submission-v1','operation',author,body.idempotencyKey])).digest('hex');
    return Object.freeze(['projects/'+project+'/fieldForms/s_'+id,'employeeFieldSubmissionOperations/'+id,'employeeFieldSubmissionAudits/'+id]);
  });
  const manifest=Object.freeze([...seed.keys(),...groups.flat()]);assert.equal(seed.size,9);assert.equal(manifest.length,18);assert.equal(new Set(manifest).size,18);
  return Object.freeze({owner,author,peer,project,seed,auths,requests,groups:Object.freeze(groups),manifest});
}
export function validateReconciliationRows({fixture:f,planned,rows,readTimestamp,earliestSeconds,latestSeconds}){
  assert.equal(f.manifest.length,18);assert.equal(f.groups.length,3);assert.equal(f.seed.size,9);assert.equal(rows.length,18);
  assert.equal(new Set(f.manifest).size,18);assert.deepEqual(new Set(f.manifest),new Set([...f.seed.keys(),...f.groups.flat()]));
  assert.ok([...planned.keys()].every(p=>f.groups.flat().includes(p)));
  // Reuse the reviewed exact-content/atomic-trio/timestamp validator. Validate
  // overlapping 15-row windows only AFTER ALL18 snapshots have been read.
  for(const indices of [[0,1],[1,2]]){
    const groups=indices.map(i=>f.groups[i]),manifest=[...f.seed.keys(),...groups.flat()];
    const allowed=new Set(groups.flat()),subset=new Map([...planned].filter(([p])=>allowed.has(p)));
    validateConnectedSubmissionRows({manifest,seed:f.seed,planned:subset,groups,
      rows:manifest.map(p=>rows[f.manifest.indexOf(p)]),readTimestamp,earliestSeconds,latestSeconds});
  }
}
export async function cleanupReconciliationFixture({fixture:f,planned,readAll,remove,readTimestamp,earliestSeconds,latestSeconds}){
  const rows=await readAll(f.manifest);
  validateReconciliationRows({fixture:f,planned,rows,readTimestamp,earliestSeconds,latestSeconds});
  // No arbitrary path or observed-content adoption. Nothing is removed until
  // full exact seed/planned content and complete timestamp trios are validated.
  for(let i=0;i<f.manifest.length;i++)if(rows[i].exists)await remove(f.manifest[i]);
  assert.ok((await readAll(f.manifest)).every(row=>!row.exists));
}
