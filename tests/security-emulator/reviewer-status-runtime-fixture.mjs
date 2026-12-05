// Validate the complete bounded planned-write snapshot BEFORE any deletion.
// Random lookup paths come only from intercepted server PLANNED creates,
// never a datastore scan or adoption of observed data as ownership.
import assert from 'node:assert/strict';
import {validateConnectedSubmissionRows} from './connected-submission-fixture.mjs';
export function validateReviewerStatusRows({seed,submissionSeed,groups,reviewerPaths,lookupPaths,planned,rows,readTimestamp,earliestSeconds,latestSeconds}){
  assert.equal(seed.size,10);assert.equal(submissionSeed.size,9);
  assert.equal(reviewerPaths.length,5);assert.equal(new Set(reviewerPaths).size,5);
  assert.ok(lookupPaths.length<=3);assert.equal(new Set(lookupPaths).size,lookupPaths.length);
  for(const p of lookupPaths)assert.match(p,/^incidentReviewerAudits\/lookup_[a-f0-9]{64}$/);
  const manifest=[...seed.keys(),...groups.flat(),...reviewerPaths,...lookupPaths];
  assert.equal(manifest.length,21+lookupPaths.length);assert.equal(new Set(manifest).size,manifest.length);
  assert.equal(rows.length,manifest.length);const byPath=new Map();
  for(let i=0;i<rows.length;i++){assert.equal(rows[i].ref.path,manifest[i]);assert.equal(typeof rows[i].exists,'boolean');byPath.set(manifest[i],rows[i]);}
  const base=[...submissionSeed.keys(),...groups.flat()];
  validateConnectedSubmissionRows({manifest:base,seed:submissionSeed,planned:new Map([...planned].filter(([p])=>groups.flat().includes(p))),groups,
    rows:base.map(p=>byPath.get(p)),readTimestamp,earliestSeconds,latestSeconds});
  for(const [p,v] of submissionSeed)assert.deepEqual(seed.get(p),v);
  assert.ok([...planned.keys()].every(p=>[...groups.flat(),...reviewerPaths,...lookupPaths].includes(p)));
  const stamps=new Map();
  for(const p of [...seed.keys()].filter(p=>!submissionSeed.has(p)))if(byPath.get(p).exists)assert.deepEqual(byPath.get(p).data(),seed.get(p));
  for(const p of [...reviewerPaths,...lookupPaths]){
    const row=byPath.get(p);if(!row.exists)continue;assert.ok(planned.has(p));
    const value=row.data(),key=p===reviewerPaths[0]?'updatedAt':'createdAt',stamp=readTimestamp(value[key]);
    assert.ok(Number.isSafeInteger(stamp.seconds)&&stamp.seconds>=earliestSeconds&&stamp.seconds<=latestSeconds);
    assert.ok(Number.isInteger(stamp.nanoseconds)&&stamp.nanoseconds>=0&&stamp.nanoseconds<=999999999);
    const fields={...value};delete fields[key];assert.deepEqual(fields,planned.get(p));stamps.set(p,stamp);
  }
  // Each mutation operation/audit pair is atomic. The grant's final timestamp
  // must match the newest existing pair; no partial trio/pair can be removed.
  const [grant,op1,audit1,op2,audit2]=reviewerPaths;
  for(const [op,audit] of [[op1,audit1],[op2,audit2]]){
    assert.equal(stamps.has(op),stamps.has(audit));if(stamps.has(op))assert.deepEqual(stamps.get(op),stamps.get(audit));
  }
  assert.equal(stamps.has(grant),stamps.has(op1));
  if(stamps.has(op2))assert.ok(stamps.has(op1));
  if(stamps.has(grant))assert.deepEqual(stamps.get(grant),stamps.get(stamps.has(op2)?op2:op1));
  return Object.freeze(manifest);
}
