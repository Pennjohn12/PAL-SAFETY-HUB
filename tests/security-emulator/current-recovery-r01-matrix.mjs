// PREPARED matrix for a future exact one-use host. No SDK import/init, no direct
// invocation, no environment/credential resolution, no cleanup or old-root reuse.
// Injected runs verify orchestration only. Native credit requires real SDK ports,
// complete provenance, process/network isolation and separate approval upstream.
import assert from 'node:assert/strict';
import {currentRecoveryFixture,validateCurrentRecoveryRows,exerciseCurrentRecoveryJourney} from './current-recovery-r01-fixture.mjs';
function overlapBarrier(timeoutMs){
  let arrived=0,resolve,reject,timer,failed=false;
  const promise=new Promise((yes,no)=>{resolve=yes;reject=no;});
  // Attach a rejection observer before either transaction reaches the barrier.
  promise.catch(()=>{});
  return {async arrive(){
    if(failed)throw Error('P8_CURRENT_RECOVERY_OVERLAP_EXPIRED');
    arrived++;
    if(arrived===1)timer=setTimeout(()=>{failed=true;reject(Error('P8_CURRENT_RECOVERY_OVERLAP_EXPIRED'));},timeoutMs);
    if(arrived===2){clearTimeout(timer);resolve();}
    if(arrived>2)throw Error('P8_CURRENT_RECOVERY_OVERLAP_EXCESS');
    await promise;
  },close(){clearTimeout(timer);if(arrived<2){failed=true;reject(Error('P8_CURRENT_RECOVERY_OVERLAP_CLOSED'));}}};
}
export async function runCurrentRecoveryMatrix({source,db,Timestamp,FieldValue,owner,overlapMs=5000,nowSeconds=()=>Math.floor(Date.now()/1000)}){
  assert.ok(Number.isSafeInteger(overlapMs)&&overlapMs>=1&&overlapMs<=5000);
  const f=currentRecoveryFixture(owner,source),allowed=new Set(f.manifest),targets=new Set(f.groups.flat()),planned=new Map();
  const completionPaths=new Set(f.groups[4]),readTimestamp=source.timestamps({Timestamp,FieldValue}).readTimestamp;
  const counts={writes:0,completionWrites:0,completionOperations:0,maximumConcurrentCompletionOperations:0,
    completionAttempts:0,absentCompletionReaders:0,lostAcknowledgements:0};
  let overlap=false,active=0,finished=0;const barrier=overlapBarrier(overlapMs);
  const safeDoc=p=>{assert.ok(allowed.has(p));return db.doc(p);};
  const readAll=paths=>db.getAll(...paths.map(safeDoc));
  const seedValues=new Set([...f.auths.values()].map(a=>a.email));
  const capture={doc:safeDoc,collection:name=>{
    assert.ok(['employees','employeeIdentityLinks','employeeIdentityClaims'].includes(name));
    return {where(field,operator,value){
      assert.equal(operator,'==');assert.ok(['emailCanonical','authUid','employeeId'].includes(field));
      assert.ok(seedValues.has(value)||f.auths.has(value)||[...f.auths.keys()].some(uid=>value===uid+'-employee'));
      return {limit(cap){assert.equal(cap,2);return db.collection(name).where(field,operator,value).limit(cap);}};
    }};
  },runTransaction:async(callback,settings)=>{
    assert.deepEqual(settings,{maxAttempts:3});const participant=overlap&&counts.completionOperations<2;
    if(participant){counts.completionOperations++;active++;counts.maximumConcurrentCompletionOperations=Math.max(active,counts.maximumConcurrentCompletionOperations);}
    let committed=0,attempt=0;
    try{
      const result=await db.runTransaction(async tx=>{
        attempt++;if(participant)counts.completionAttempts++;let staged=0;
        const output=await callback({get:async ref=>{
          const row=await tx.get(ref);
          if(participant&&attempt===1&&ref.path===f.groups[4][0]){
            assert.equal(row.exists,false);counts.absentCompletionReaders++;await barrier.arrive();
          }
          return row;
        },create:(ref,row)=>{
          assert.ok(targets.has(ref.path));const {createdAt,...fields}=row;
          if(planned.has(ref.path))assert.deepEqual(planned.get(ref.path),fields);
          planned.set(ref.path,structuredClone(fields));staged++;tx.create(ref,row);
        }});committed=staged;return output;
      },settings);
      counts.writes+=committed;
      if(participant&&committed!==0){
        assert.equal(committed,3);counts.completionWrites+=committed;
        assert.equal(counts.lostAcknowledgements,0);counts.lostAcknowledgements++;
        throw Error('P8_CURRENT_RECOVERY_INJECTED_POSTCOMMIT_ACK_LOSS');
      }
      return result;
    }finally{if(participant){active--;finished++;if(finished===2)overlap=false;}}
  }};
  const makeService=()=>source.factory({db:capture,authApi:{getUser:async uid=>{
    assert.ok(f.auths.has(uid));return structuredClone(f.auths.get(uid));}},now:()=>1000,readActivationMode:()=> 'enabled',Timestamp,FieldValue});
  const earliestSeconds=nowSeconds()-2;
  try{
    assert.ok((await readAll(f.manifest)).every(row=>!row.exists),'Fresh exact owned records required.');
    const seed=db.batch();for(const [p,row]of f.seed)seed.create(safeDoc(p),row);await seed.commit();
    const summary=await exerciseCurrentRecoveryJourney({fixture:f,makeService,
      readRevision:async()=>(await safeDoc(f.groups[0][0]).get()).data(),
      readOriginal:async()=>(await safeDoc(f.parentPath).get()).data(),
      readCompletions:async()=>{
        const rows=await readAll(f.groups[4]);return rows.filter(r=>r.exists).map(r=>{
          const {createdAt,...fields}=r.data();return {path:r.ref.path,...fields,createdAt:readTimestamp(createdAt)};
        });
      },writeCount:()=>counts.writes,armCompletionOverlap:()=>{assert.equal(overlap,false);assert.equal(counts.completionOperations,0);overlap=true;},counters:()=>({...counts})});
    const rows=await readAll(f.manifest);assert.ok(rows.every(r=>r.exists));
    validateCurrentRecoveryRows({fixture:f,planned,rows,readTimestamp,earliestSeconds,latestSeconds:nowSeconds()+2});
    assert.equal(planned.size,17);assert.ok([...completionPaths].every(p=>planned.has(p)));
    // Preserve the already-read exact final rows as local evidence. The emulator
    // database itself is ephemeral and disappears when its process stops.
    const snapshotText=JSON.stringify(rows.map(r=>({path:r.ref.path,data:r.data()})),(_key,value)=>
      value instanceof Timestamp?{$timestamp:readTimestamp(value)}:value);
    assert.ok(Buffer.byteLength(snapshotText)<=262144,'Final evidence snapshot is bounded.');
    const evidenceSnapshot=JSON.parse(snapshotText);assert.equal(evidenceSnapshot.length,28);
    assert.deepEqual(evidenceSnapshot.map(r=>r.path),f.manifest);
    return Object.freeze({...summary,sourceVersion:source.sourceVersion,ownedPaths:f.manifest,evidenceSnapshot,
      retention:'FINAL_28_ROW_SNAPSHOT_ONLY_EPHEMERAL_DATABASE_ENDS_ON_SHUTDOWN_NO_DELETE_CALLS',
      qualification:'CALLER_MUST_DISTINGUISH_INJECTED_FROM_NATIVE',counts:Object.freeze({...counts})});
  }finally{barrier.close();}
}
