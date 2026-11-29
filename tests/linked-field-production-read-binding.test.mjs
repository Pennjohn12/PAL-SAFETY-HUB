import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { snapshotLinkedFieldAuth: authHash, snapshotLinkedFieldEmployee: employeeHash } = require('../functions/linked-field-snapshot-providers');
const { createLinkedFieldProductionReadBinding: create } = require('../functions/linked-field-production-read-binding');
const { normalizeLinkedFieldProject } = require('../functions/linked-field-project-normalizer');

test('canonical snapshots match the exact reviewed link-creation provider on the supported strict domain',()=>{
  const source=fs.readFileSync(new URL('../functions/employee-link-production-binding.js',import.meta.url),'utf8');
  assert.equal(createHash('sha256').update(source).digest('hex'),'d14aaaa1ef088f291869ff1f4781dedc51084404f2836ab0d2d8145f6be77bcb');
  let providers;
  const context=vm.createContext({module:{exports:{}},require:name=>{
    if(name==='node:crypto') return {createHash};
    assert.equal(name,'./employee-link-transaction-adapter');
    return {createEmployeeLinkTransactionAdapter:options=>{providers=options;return {};},operationId:()=> 'unused'};
  }});
  vm.runInContext(source,context,{timeout:200});
  context.module.exports.createEmployeeLinkProductionBinding({admin:{firestore:()=>({}),auth:()=>({})}});
  const auth={uid:'uid-1',email:'Employee@Example.invalid',emailVerified:true,disabled:false};
  for(const patch of [{},{email:' EMPLOYEE@example.invalid '},{uid:'uid-2'},{emailVerified:false},{disabled:true}]){
    const row={...auth,...patch};assert.equal(authHash(row),providers.snapshotAuth(row));assert.match(authHash(row),/^[0-9a-f]{64}$/);
  }
  const employee={id:'employee-1',emailCanonical:'employee@example.invalid'};
  for(const patch of [{},{identityVersion:0},{identityVersion:1},{identityVersion:Number.MAX_SAFE_INTEGER},
    {id:'employee-2'},{emailCanonical:' EMPLOYEE@EXAMPLE.INVALID '}]){
    const row={...employee,...patch};assert.equal(employeeHash(row),providers.snapshotEmployee(row));
  }
  assert.notEqual(employeeHash({...employee,identityVersion:1}),employeeHash({...employee,identityVersion:2}));
});

test('snapshot providers reject malformed/coercible/getter identity evidence without executing accessors',()=>{
  const auth={uid:'uid-1',email:'employee@example.invalid',emailVerified:true,disabled:false};
  const employee={id:'employee-1',emailCanonical:'employee@example.invalid'};
  for(const row of [null,[],{...auth,uid:'uid-1\n'},{...auth,emailVerified:1},{...auth,disabled:'false'},{...auth,email:null}])
    assert.throws(()=>authHash(row),/^Error: LINKED_FIELD_SNAPSHOT_DENIED$/);
  for(const version of [null,'1',false,{},-1,1.5,NaN,Infinity,Number.MAX_SAFE_INTEGER+1])
    assert.throws(()=>employeeHash({...employee,identityVersion:version}),/^Error: LINKED_FIELD_SNAPSHOT_DENIED$/);
  let accessed=0;const getter={...employee};Object.defineProperty(getter,'identityVersion',{enumerable:true,get(){accessed++;return 1;}});
  assert.throws(()=>employeeHash(getter),/LINKED_FIELD_SNAPSHOT_DENIED/);assert.equal(accessed,0);
  assert.throws(()=>employeeHash(Object.assign(Object.create({identityVersion:1}),employee)),/LINKED_FIELD_SNAPSHOT_DENIED/);
  // SDK objects may have prototypes/extra fields; only exact own data fields hash.
  assert.equal(authHash(Object.assign(Object.create({sdkMethod(){}}),auth,{providerData:['ignored']})),authHash(auth));
});

function fixture(){
  const auth={uid:'uid-1',email:'employee@example.invalid',emailVerified:true,disabled:false};
  const employee={id:'employee-1',emailCanonical:auth.email,identityVersion:1};
  const link={authUid:auth.uid,authEmailCanonical:auth.email,employeeId:employee.id,intakeId:'',state:'active',version:2,
    authSnapshotHash:authHash(auth),employeeSnapshotHash:employeeHash(employee),creatorUid:'office-1',approvingUid:'admin-2',lockVersion:2};
  const claim=Object.fromEntries(['employeeId','authUid','creatorUid','approvingUid','state','version','lockVersion'].map(key=>[key,link[key]]));
  const docs=new Map([['users/'+auth.uid,{uid:auth.uid,email:auth.email,accountState:'active',disabled:false}],
    ['employees/'+employee.id,employee],['employeeIdentityLinks/'+auth.uid,link],['employeeIdentityClaims/'+employee.id,claim],
    ['projects/project-1',{active:true,memberUids:[auth.uid],foremanUids:[]}]]);
  let authReads=0;const gets=[];
  const options={db:{doc:path=>({path}),collection:name=>({where:(field,operator,value)=>({limit:cap=>({name,field,operator,value,cap})})})},
    authApi:{getUser:async()=>{authReads++;return structuredClone(auth);}},
    normalizeProject:(row,id)=>({id,active:row.active,memberUids:row.memberUids,foremanUids:row.foremanUids})};
  const transaction={get:async ref=>{
    gets.push(ref);if(ref.path) return {exists:docs.has(ref.path),data:()=>structuredClone(docs.get(ref.path))};
    assert.equal(ref.operator,'==');assert.equal(ref.cap,2);
    return {size:[...docs].filter(([path,row])=>path.startsWith(ref.name+'/') && row[ref.field]===ref.value).slice(0,ref.cap).length};
  }};
  const body={projectId:'project-1',formType:'harness-checklist',boundedFormPayload:{manufacturer_name:'Synthetic'},
    correlationId:'correlation-123',idempotencyKey:'idempotency-123'};
  return {auth,employee,docs,options,transaction,body,gets,authReads:()=>authReads};
}

test('strict stored-status project provider composes with the actual canonical read binding without legacy fallback',async()=>{
  const f=fixture(), project=f.docs.get('projects/project-1');
  delete project.active;project.status='active';
  const binding=create({...f.options,normalizeProject:normalizeLinkedFieldProject});
  const authorize=()=>binding.authorizeInTransaction(f.transaction,f.body,f.auth.uid);
  assert.equal((await authorize()).allowed,true);
  for(const status of ['inactive','complete','unknown',undefined]){
    project.status=status;assert.equal((await authorize()).allowed,false);
  }
  delete project.status;assert.equal((await authorize()).allowed,false);
  project.status='active';project.memberUids=[];project.memberEmails=[f.auth.email];
  assert.equal((await authorize()).allowed,false);
  project.memberUids=[f.auth.uid];project.archived=true;
  assert.equal((await authorize()).allowed,false);
  project.archived=false;assert.equal((await authorize()).allowed,true);
});

test('actual composed reader uses canonical persisted hashes and rechecks employee/Auth snapshot drift',async()=>{
  const f=fixture(), binding=create(f.options);
  const authorize=()=>binding.authorizeInTransaction(f.transaction,f.body,f.auth.uid);
  assert.equal((await authorize()).allowed,true);
  assert.ok(Object.isFrozen(binding));assert.deepEqual(Object.keys(binding),['authorizeInTransaction']);
  assert.equal(f.gets.length,8); // five document reads + three capped queries, no intake
  f.employee.identityVersion=2;
  assert.equal((await authorize()).allowed,false);
  f.employee.identityVersion='1';
  assert.equal((await authorize()).allowed,false);
  f.employee.identityVersion=1;
  f.auth.email='changed@example.invalid';f.docs.get('users/'+f.auth.uid).email=f.auth.email;
  f.employee.emailCanonical=f.auth.email;
  assert.equal((await authorize()).allowed,false);assert.equal(f.authReads(),4);
});

test('missing project provider and snapshot override injection deny rather than supply legacy/default authority',()=>{
  const f=fixture();let accessed=0;
  for(const options of [undefined,{}, {...f.options,normalizeProject:null}, {...f.options,snapshotAuth:()=> 'fake'},
    {...f.options,snapshotEmployee:()=> 'fake'}, Object.assign(Object.create(f.options),{})])
    assert.throws(()=>create(options),/^Error: LINKED_FIELD_READ_PROVIDER_DENIED$/);
  const getter={...f.options};Object.defineProperty(getter,'normalizeProject',{enumerable:true,get(){accessed++;return f.options.normalizeProject;}});
  assert.throws(()=>create(getter),/LINKED_FIELD_READ_PROVIDER_DENIED/);assert.equal(accessed,0);
});

test('new composition remains unwired/read-only and does not alter the frozen link provider',()=>{
  for(const name of ['functions/index.js','functions-employee-link/index.js']) assert.doesNotMatch(
    fs.readFileSync(new URL('../'+name,import.meta.url),'utf8'),/linked-field-production-read-binding|linked-field-snapshot-providers/);
  for(const name of ['linked-field-production-read-binding.js','linked-field-snapshot-providers.js']) assert.doesNotMatch(
    fs.readFileSync(new URL('../functions/'+name,import.meta.url),'utf8'),/\.runTransaction\(|(?:db|transaction|tx|batch|ref)\.(?:set|create|update|delete)\(|initializeApp\(|getFirestore\(|getAuth\(|console\.|fetch\(/);
});
