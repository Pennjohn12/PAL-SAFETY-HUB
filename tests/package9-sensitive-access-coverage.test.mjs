import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
import vm from 'node:vm';

const require=createRequire(import.meta.url);
const {authorizeOfficeActor}=require('../functions-public-intake/office-actor-policy.js');
const {notificationAudience}=require('../functions-public-intake/sensitive-vault-policy.js');
const coverage=fs.readFileSync(new URL('../PAL_CONTROL/PACKAGE_9_SENSITIVE_ACCESS_COVERAGE.md',import.meta.url),'utf8');
const firestore=fs.readFileSync(new URL('../firestore.rules',import.meta.url),'utf8');
const storage=fs.readFileSync(new URL('../storage.rules',import.meta.url),'utf8');
const main=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
const intake=fs.readFileSync(new URL('../functions-public-intake/index.js',import.meta.url),'utf8');

const auth=(overrides={})=>({uid:'office-1',token:{email:'office@pal.example',email_verified:true,...overrides}});
const profile=(overrides={})=>({uid:'office-1',email:'office@pal.example',role:'office',accessLevel:'office',
  disabled:false,accountState:'active',status:'active',...overrides});
const without=(value,...keys)=>{const copy={...value};for(const key of keys)delete copy[key];return copy;};

function namedFunction(source,name){
  const start=source.indexOf(`function ${name}(`);
  assert.notEqual(start,-1,name);
  const open=source.indexOf('{',source.indexOf(')',start));
  let depth=0,end=-1;
  for(let index=open;index<source.length;index++){
    if(source[index]==='{')depth++;
    else if(source[index]==='}'&&--depth===0){end=index+1;break;}
  }
  assert.notEqual(end,-1,name);
  return vm.runInNewContext(`(${source.slice(start,end)})`);
}

test('public-intake Office policy accepts only verified identity-consistent active authority',()=>{
  assert.deepEqual(authorizeOfficeActor({auth:auth(),profile:profile()}),{
    uid:'office-1',email:'office@pal.example',role:'office',sensitiveVaultAccess:false});
  assert.equal(authorizeOfficeActor({auth:auth(),profile:profile({role:'admin',accessLevel:'admin',sensitiveVaultAccess:true})}).role,'admin');
  assert.equal(authorizeOfficeActor({auth:auth(),profile:without(profile(),'accessLevel')}).role,'office');
  assert.equal(authorizeOfficeActor({auth:auth(),profile:without(profile(),'role')}).role,'office');
  assert.equal(authorizeOfficeActor({auth:auth(),profile:without(profile(),'uid','email')}).role,'office');
  for(const [a,p] of [[auth({email_verified:false}),profile()],[auth(),profile({disabled:true})],
    [auth(),profile({status:'pending'})],[auth(),profile({accountState:'new-staff-setup-pending'})],
    [auth(),profile({role:'employee',accessLevel:'employee'})],[auth(),profile({uid:'other'})],
    [auth(),profile({email:'other@pal.example'})],[auth(),profile({role:'office',accessLevel:'disabled'})],
    [auth(),profile({role:'office',accessLevel:'admin'})],[auth(),profile({role:'admin',accessLevel:'office'})],
    [auth(),profile({uid:''})],[auth(),profile({email:' '})],
    [auth(),profile({role:''})],[auth(),profile({accessLevel:''})]]) {
    assert.throws(()=>authorizeOfficeActor({auth:a,profile:p}),error=>error?.code==='permission-denied');
  }
  const malformed=[['office'],{value:'office'},1,true,null];
  for(const value of malformed)for(const field of ['uid','email','role','accessLevel'])
    assert.throws(()=>authorizeOfficeActor({auth:auth(),profile:profile({[field]:value})}),
      error=>error?.code==='permission-denied',`profile ${field}:${String(value)}`);
  for(const value of malformed){
    assert.throws(()=>authorizeOfficeActor({auth:{...auth(),uid:value},profile:profile()}),
      error=>error?.code==='permission-denied',`auth uid:${String(value)}`);
    assert.throws(()=>authorizeOfficeActor({auth:auth({email:value}),profile:profile()}),
      error=>error?.code==='permission-denied',`auth email:${String(value)}`);
  }
});

test('present malformed state fields deny across every changed pure helper',()=>{
  const mainProfileDisabled=namedFunction(main,'profileDisabled');
  const accountPolicies=['functions/account-access-policy.js','functions-account-admin/account-access-policy.js']
    .map(file=>require(`../${file}`));
  const valid={role:'admin',accessLevel:'admin',disabled:false,status:'active',accountState:'active'};
  assert.equal(mainProfileDisabled(valid),false);
  for(const policy of accountPolicies)assert.equal(policy.isDisabledProfile(valid),false);
  for(const key of ['disabled','status','accountState']){
    const missing=without(valid,key);
    assert.equal(mainProfileDisabled(missing),false,`main missing ${key}`);
    for(const policy of accountPolicies)assert.equal(policy.isDisabledProfile(missing),false,`policy missing ${key}`);
  }
  const invalid={disabled:[null,true,0,'','false',1],status:[null,false,0,'',' ','pending',[],{}],
    accountState:[null,false,0,'',' ','pending',[],{}]};
  for(const [key,values] of Object.entries(invalid))for(const value of values){
    const candidate={...valid,[key]:value};
    assert.equal(mainProfileDisabled(candidate),true,`main ${key}:${String(value)}`);
    for(const policy of accountPolicies)assert.equal(policy.isDisabledProfile(candidate),true,
      `policy ${key}:${String(value)}`);
    assert.throws(()=>authorizeOfficeActor({auth:auth(),profile:profile({[key]:value})}),
      error=>error?.code==='permission-denied',`office ${key}:${String(value)}`);
    assert.deepEqual(notificationAudience([{uid:'admin-1',role:'admin',[key]:value}]),[],
      `audience ${key}:${String(value)}`);
  }
  assert.deepEqual(notificationAudience([{uid:'admin-1',role:'admin'}]),['admin-1']);
  assert.deepEqual(notificationAudience([{uid:'admin-1',role:'admin',disabled:false,
    status:'active',accountState:'active'}]),['admin-1']);
});

test('current browser rules deny explicit non-active profile states on every shared gate',()=>{
  for(const rules of [firestore,storage]) {
    assert.match(rules,/!\('disabled' in profile\(\)\) \|\| profile\(\)\.disabled == false/);
    assert.match(rules,/!\('status' in profile\(\)\) \|\| profile\(\)\.status == 'active'/);
    assert.match(rules,/!\('accountState' in profile\(\)\) \|\| profile\(\)\.accountState == 'active'/);
  }
  assert.match(firestore,/match \/userAccessGrants[\s\S]*allow get: if activeProfile\(\)/);
  assert.match(firestore,/match \/dailyAccessSessions[\s\S]*allow list: if activeProfile\(\)/);
  assert.match(firestore,/match \/submissions[\s\S]*allow read: if activeProfile\(\)/);
  assert.match(firestore,/match \/auditLogs[\s\S]*allow create: if activeProfile\(\)/);
});

test('server active gates and public-intake actor use the corrected state policy',()=>{
  assert.match(main,/Object\.hasOwn\(profile, 'disabled'\) && profile\.disabled !== false/);
  assert.match(main,/Object\.hasOwn\(profile, 'status'\) && profile\.status !== 'active'/);
  assert.match(intake,/authorizeOfficeActor\(\{ auth, profile \}\)/);
  assert.doesNotMatch(intake,/const role = text\(profile\.role \|\| profile\.accessLevel/);
  for(const file of ['functions/account-access-policy.js','functions-account-admin/account-access-policy.js']) {
    const source=fs.readFileSync(new URL(`../${file}`,import.meta.url),'utf8');
    assert.match(source,/Object\.hasOwn\(profile, 'status'\) && profile\.status !== 'active'/,file);
  }
  for(const file of ['functions-account-admin/privileged-auth-policy.js','functions-employee-link/privileged-auth-policy.js']) {
    const source=fs.readFileSync(new URL(`../${file}`,import.meta.url),'utf8');
    assert.match(source,/Object\.hasOwn\(profile, 'status'\) && profile\.status !== 'active'/,file);
  }
});

test('coverage inventory accounts for every explicit deployed-codebase export',()=>{
  const expected=new Map([
    ['functions/index.js',14],['functions-public-intake/index.js',17],
    ['functions-account-admin/index.js',4],['functions-employee-link/index.js',7],
    ['functions-staging/index.js',1],['functions-maintenance/index.js',14]
  ]);
  for(const [file,count] of expected){
    const source=fs.readFileSync(new URL(`../${file}`,import.meta.url),'utf8');
    const names=[...source.matchAll(/^exports\.([A-Za-z0-9_]+)\s*=/gm)].map(match=>match[1]);
    assert.equal(names.length,count,file);
    for(const name of names)assert.ok(coverage.includes(`\`${name}\``),`${file}:${name}`);
  }
});

test('checkpoint separates corrected coverage from public capabilities and unknowns',()=>{
  for(const text of ['Authentication alone must grant no PAL sensitive-data authority',
    'Intentional bearer routes','Legacy public-intake endpoint','Admin SDK bypass',
    'Existing deployed behavior is unchanged','No existing emulator credit automatically transfers',
    'does not authorize a live SDK call'])assert.ok(coverage.includes(text),text);
});
