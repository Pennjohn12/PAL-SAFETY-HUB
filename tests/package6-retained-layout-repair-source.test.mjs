import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {digest} from '../tools/package6-retained-layout-repair-model.mjs';
import {buildRetainedLayoutRepairSource} from '../tools/package6-retained-layout-repair-source.mjs';
import {REPAIR_POLICY} from '../tools/package6-retained-layout-repair-check.mjs';
test('source-only supervisor retains exact approval/tool/ACL/owned shutdown gates and has one repair worker, no SDK phase',()=>{
  const s=buildRetainedLayoutRepairSource();assert.equal(s.manifest.executed,false);assert.equal(s.inputs.length,5);
  assert.match(s.runner,/-not \$ApprovedP6RetainedLayoutRepair -or -not \$ApprovedP6PowerShellCandidate/);
  assert.match(s.runner,/SourceSha256/);assert.match(s.runner,/Require-ExactWorkspaceAcl \$retained;Require-Absent \$root/);
  assert.match(s.runner,/Initialize-SecureWorkspace \$root/);assert.match(s.runner,/RUN_STARTED/);
  assert.equal((s.runner.match(/\$proof=Invoke-P6ProviderProcessProof/g)||[]).length,1);
  assert.doesNotMatch(s.runner,/--approved-p6-upload-methods-sdk|foreach\(\$phase|GCLOUD_PROJECT/);
  assert.match(s.proof,/\$limit=300000;\$cap=65536/);assert.match(s.proof,/BudgetMs -notin @\(300000\)/);
  assert.match(s.proof,/Confirm-P6ProviderProcessAbsent/);assert.match(s.proof,/pal-p6-retained-layout-repair-r01/);
  assert.equal(REPAIR_POLICY.files,3112);assert.equal(REPAIR_POLICY.links,754);assert.equal(REPAIR_POLICY.empty.length,7);
});
test('source drift refuses deriving an alternate repair supervisor',()=>assert.throws(()=>buildRetainedLayoutRepairSource(()=>Buffer.from('changed'))));
test('saved source exactly matches generated pins and guarded child has no alternate roots or SDK execution path',()=>{
  const s=buildRetainedLayoutRepairSource();
  for(const [name,source,pin]of [[s.manifest.runner,s.runner,s.manifest.runnerSha256],[s.manifest.proof,s.proof,s.manifest.proofSha256]]){
    const raw=fs.readFileSync(new URL('../'+name,import.meta.url));assert.equal(raw.toString(),source);assert.equal(digest(raw),pin);
  }
  const child=fs.readFileSync(new URL('../tools/package6-retained-layout-repair-check.mjs',import.meta.url),'utf8');
  assert.doesNotMatch(child,/from ['"](?:firebase|@google|node:(?:http|https|net|tls|child_process))/);
  assert.match(child,/--approved-p6-retained-layout-repair/);assert.match(child,/fs\.openSync\(p,'wx',0o600\)/);
  assert.match(child,/fs\.symlinkSync\(target,p,'junction'\)/);assert.match(child,/JSON\.stringify\(actual\)!==JSON\.stringify\(manifest\)/);
  assert.match(child,/Date\.now\(\)-started>=270000/);assert.match(child,/count>=2048/);assert.match(child,/total\+line\.length>524288/);
  assert.match(child,/PRIMARY_/);assert.match(child,/CLOSURE_/);assert.doesNotMatch(child,/\.unlink|\.rmSync|\.chmod|\.chown|\.copyFile|\.rename/);
});
