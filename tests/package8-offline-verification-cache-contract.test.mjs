import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';

// Read pinned bytes only. Never import/evaluate the package-manager module/main,
// invoke a fetch verifier, or read/write an actual verification-cache record.
const bundle='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-field-read-sdk14-r04/payload/tools/pnpm/dist/pnpm.mjs';
const bytes=fs.readFileSync(bundle);
assert.equal(bytes.length,12911929);
assert.equal(createHash('sha256').update(bytes).digest('hex'),'43695da62d5a62e0550977425ed39507f68d6f6c3390079ae8a33557f3dec989');
const source=bytes.toString('utf8');
function section(start,end){
  const first=source.indexOf(start);assert.notEqual(first,-1);
  const last=source.indexOf(end,first+start.length);assert.ok(last>first);
  return source.slice(first,last);
}
function identity(name){
  const body=section('    '+name+' = {','\n    };');
  return body.trimStart()+'\n    };';
}
function model({empty=false,hash='content-hash',mutate=()=>{}}={}){
  const appended=[];let hashes=0;
  const ctx=vm.createContext({BUILTIN_NAMED_REGISTRIES:{},logger:{debug:()=>{}},
    appendRecord:(_dir,row)=>appended.push(row),statLockfile:()=>({size:76272,mtimeNs:'new',inode:'new'})});
  const code=section('function createNpmResolutionVerifier(','\nasync function runAgeCheck(')+'\n'
    +section('function tryLockfileVerificationCache(','\nfunction everyVerifierTrustsCachedRun(')+'\n'
    +section('function everyVerifierTrustsCachedRun(','\nfunction mergePolicies(')+'\n'
    +'var RESOLUTION_SHAPE_CACHE_IDENTITY,DEPENDENCY_ALIAS_CACHE_IDENTITY;\n'
    +identity('RESOLUTION_SHAPE_CACHE_IDENTITY')+'\n'+identity('DEPENDENCY_ALIAS_CACHE_IDENTITY');
  vm.runInContext(code,ctx,{timeout:200});
  const verifier=vm.runInContext('createNpmResolutionVerifier({minimumReleaseAge:1440,now:0})',ctx,{timeout:200});
  const record={lockfile:{hash:'content-hash',path:'old/lock.yaml',size:76272,mtimeNs:'old',inode:'old'},
    verifiedAt:'SYNTHETIC',policy:{...verifier.policy,resolutionShapeCheck:true,dependencyAliasCheck:true}};
  mutate(record);
  ctx.readCache=()=>({byHash:new Map(empty?[]:[['content-hash',record]]),byPath:new Map()});
  const key={lockfilePath:'new/lock.yaml',hashLockfile:()=>{hashes++;return hash;},
    verifiers:[verifier,ctx.RESOLUTION_SHAPE_CACHE_IDENTITY,ctx.DEPENDENCY_ALIAS_CACHE_IDENTITY]};
  return {run:()=>ctx.tryLockfileVerificationCache('synthetic-cache',key),record,appended,hashes:()=>hashes};
}

test('pinned source separates default release-age verifier from offline dependency resolution',()=>{
  assert.match(source,/'?"minimum-release-age": 24 \* 60/);
  const factory=section('function createResolutionVerifiers(','\nvar init_lib58');
  assert.match(factory,/minimumReleaseAge: opts3\.minimumReleaseAge/);
  assert.doesNotMatch(factory,/offline:/);
  const verify=section('async function verifyLockfileResolutions(','\nfunction collectCandidates(');
  assert.ok(verify.indexOf('tryLockfileVerificationCache')<verify.indexOf('iterateLockfileViolations'));
  // Omission is a historical finding; corrected current preparation carries
  // only the exact historically pinned cache, never synthetic cache claims.
  const prepare=execFileSync('git',['show','417abf6:tools/package8-field-read-sdk-prepare.py'],{encoding:'utf8',windowsHide:true});
  assert.match(prepare,/state\\store/);assert.doesNotMatch(prepare,/lockfile-verified\.jsonl/);
});
test('empty verification cache misses even when a separate package store may exist',()=>{
  const m=model({empty:true});assert.equal(m.run().hit,false);assert.equal(m.hashes(),1);assert.equal(m.appended.length,0);
});
test('actual pinned content-hash fallback accepts matching policy across paths without editing old record',()=>{
  const m=model();const before=JSON.stringify(m.record);assert.equal(m.run().hit,true);
  assert.equal(m.hashes(),1);assert.equal(m.appended.length,1);
  assert.equal(m.appended[0].lockfile.path,'new/lock.yaml');assert.equal(m.appended[0].lockfile.hash,'content-hash');
  assert.equal(JSON.stringify(m.record),before);
});
test('actual pinned cache gate rejects different content and weaker/mismatched policy identities',()=>{
  const changed=model({hash:'different-content'});assert.equal(changed.run().hit,false);assert.equal(changed.appended.length,0);
  for(const mutate of [r=>{r.policy.minimumReleaseAge=0;},r=>{delete r.policy.tarballUrlBinding;},
    r=>{delete r.policy.integrityRequired;},r=>{delete r.policy.resolutionShapeCheck;},r=>{delete r.policy.dependencyAliasCheck;},
    r=>{r.policy.minimumReleaseAgeExclude=['other'];},r=>{r.policy.trustPolicy='no-downgrade';}]){
    const m=model({mutate});assert.equal(m.run().hit,false);assert.equal(m.appended.length,0);
  }
});
