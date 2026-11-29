// Pure cleanup validation: validate ALL known content before any deletion.
// Planned writes, not observed datastore rows, supply expected record content.
import assert from 'node:assert/strict';
export function validateConnectedSubmissionRows({manifest,seed,planned,groups,rows,readTimestamp,earliestSeconds,latestSeconds}){
  assert.equal(manifest.length,15);assert.equal(new Set(manifest).size,15);
  assert.equal(seed.size,9);assert.equal(groups.length,2);assert.equal(rows.length,15);
  assert.ok(Number.isSafeInteger(earliestSeconds)&&Number.isSafeInteger(latestSeconds)&&earliestSeconds<=latestSeconds);
  assert.deepEqual(new Set(manifest),new Set([...seed.keys(),...groups.flat()]));
  assert.ok([...planned.keys()].every(p=>groups.flat().includes(p)));
  const byPath=new Map();
  for(let i=0;i<manifest.length;i++){
    const row=rows[i];assert.equal(typeof row.exists,'boolean');
    if(!row.exists)continue;
    const p=manifest[i],data=row.data();
    if(seed.has(p))assert.deepEqual(data,seed.get(p));
    else{
      assert.ok(planned.has(p));
      const stamp=readTimestamp(data.createdAt);
      assert.ok(Number.isSafeInteger(stamp.seconds)&&stamp.seconds>=earliestSeconds&&stamp.seconds<=latestSeconds);
      assert.ok(Number.isInteger(stamp.nanoseconds)&&stamp.nanoseconds>=0&&stamp.nanoseconds<=999999999);
      const {createdAt,...fields}=data;assert.deepEqual(fields,planned.get(p));byPath.set(p,stamp);
    }
  }
  for(const group of groups){
    assert.equal(group.length,3);
    const present=group.filter(p=>byPath.has(p));
    assert.ok(present.length===0||present.length===3);
    if(present.length)for(const p of group)assert.deepEqual(byPath.get(p),byPath.get(group[0]));
  }
}
