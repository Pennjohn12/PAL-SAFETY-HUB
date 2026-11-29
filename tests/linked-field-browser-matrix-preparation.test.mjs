import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {cleanupOwnedManifest} from './rules-affected-keys-fixture-ownership.mjs';
import {BROWSER_PROJECT,BROWSER_HOST,RULES_SHA256,SERVER_MARKERS,SERVER_NAMESPACES,BROWSER_ROLES,
  requireBrowserDemoScope,createBrowserOwnershipFixture,runBrowserOwnershipMatrix} from './security-emulator/package8-linked-field-browser-matrix.mjs';
const source=fs.readFileSync(new URL('./security-emulator/package8-linked-field-browser-matrix.mjs',import.meta.url),'utf8');
const scope={GCLOUD_PROJECT:BROWSER_PROJECT,FIRESTORE_EMULATOR_HOST:BROWSER_HOST};
const optional=['GOOGLE_CLOUD_PROJECT','GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN',
  'FIREBASE_AUTH_EMULATOR_HOST','FIREBASE_DATABASE_EMULATOR_HOST','STORAGE_EMULATOR_HOST'];
async function withScope(env,callback){
  const keys=[...Object.keys(scope),...optional],before=keys.map(k=>[k,process.env[k]]);
  try{for(const k of keys)delete process.env[k];Object.assign(process.env,env);return await callback();}
  finally{for(const [k,v] of before)if(v===undefined)delete process.env[k];else process.env[k]=v;}
}

// SDK-port CALL MODEL ONLY, deliberately not a Firestore rule evaluator. It
// checks that the actual matrix makes the promised calls and owns cleanup.
function callModel({collision=false,unexpectedCreate=false,readFailure=false,closeFailure=false,allowUpdatePath=null}={}){
  const docs=new Map(),calls=[],markers=[];let closed=0,created=0,removed=0;
  const foreign='projects/p8-browser-owned-project/fieldForms/legacy-existing';
  if(collision)docs.set(foreign,{fixtureOwner:'foreign-owner',private:'preserve'});
  const denied=()=>Promise.reject(Object.assign(Error('fixed synthetic denial'),{code:'permission-denied'}));
  const snapshot=path=>({exists:()=>docs.has(path),data:()=>structuredClone(docs.get(path))});
  const environment={
    withSecurityRulesDisabled:async callback=>callback({firestore:()=>({role:'rules-disabled'})}),
    authenticatedContext:(uid,claims)=>{calls.push(['context',uid,claims]);return {firestore:()=>({role:uid.slice('p8-browser-'.length)})};},
    unauthenticatedContext:()=>({firestore:()=>({role:'anonymous'})}),cleanup:async()=>{closed++;if(closeFailure)throw Error('sensitive synthetic close failure');}
  };
  const api={
    initializeTestEnvironment:async config=>{assert.equal(config.projectId,BROWSER_PROJECT);assert.equal(config.firestore.host,'127.0.0.1');
      assert.equal(config.firestore.port,8096);calls.push(['initialize']);return environment;},
    doc:(db,path)=>({db,path}),collection:(db,path)=>({db,path}),deleteField:()=>({syntheticDelete:true}),
    assertFails:promise=>assert.rejects(promise,error=>error.code==='permission-denied'),assertSucceeds:promise=>promise,
    getDoc:ref=>{calls.push(['get',ref.db.role,ref.path]);if(ref.db.role==='rules-disabled'){
      if(readFailure)return Promise.reject(Error('sensitive synthetic read failure'));return Promise.resolve(snapshot(ref.path));}
      return ref.db.role!=='anonymous'&&ref.path.endsWith('/legacy-existing')?Promise.resolve(snapshot(ref.path)):denied();},
    getDocs:ref=>{calls.push(['list',ref.db.role,ref.path]);return denied();},
    setDoc:async(ref,data)=>{
      calls.push(['set',ref.db.role,ref.path]);
      if(ref.db.role!=='anonymous'&&ref.path.includes('/legacy-new-')){docs.set(ref.path,structuredClone(data));created++;return;}
      if(unexpectedCreate&&ref.path.endsWith('/partial-new-0')){docs.set(ref.path,structuredClone(data));created++;return;}
      return denied();
    },
    updateDoc:async(ref,data)=>{calls.push(['update',ref.db.role,ref.path,structuredClone(data)]);
      if(ref.db.role==='admin'&&ref.path===allowUpdatePath)return;
      if(ref.db.role!=='anonymous'&&ref.path.endsWith('/legacy-existing')&&Object.keys(data).join(',')==='documentData'){
        docs.set(ref.path,{...docs.get(ref.path),...structuredClone(data)});return;
      }return denied();},
    deleteDoc:async ref=>{calls.push(['delete',ref.db.role,ref.path]);if(ref.db.role==='rules-disabled'){docs.delete(ref.path);removed++;return;}return denied();},
    runTransaction:async(db,callback)=>{
      const pending=[];let writing=false;const result=await callback({get:async ref=>{
        assert.equal(writing,false);calls.push(['preflight',ref.path]);return snapshot(ref.path);},
        set:(ref,data)=>{writing=true;pending.push([ref.path,structuredClone(data)]);}});
      for(const [p,d] of pending){docs.set(p,d);created++;}return result;
    }
  };
  return {docs,calls,markers,api,stats:()=>({closed,created,removed}),emit:marker=>markers.push(marker)};
}

test('fixture contract is exactly 42 bounded paths with25 owned seeds and17 absent targets, all roles and five namespaces',()=>{
  const f=createBrowserOwnershipFixture('synthetic-owner-123');
  assert.equal(f.manifest.length,42);assert.equal(new Set(f.manifest).size,42);assert.equal(f.seeded.length,25);
  assert.equal(f.manifest.filter(p=>!f.seeded.some(([s])=>s===p)).length,17);
  assert.deepEqual(f.actors.map(a=>a.role),['employee','foreman','office','admin']);
  assert.equal(f.partial.length,7);assert.equal(f.namespaceRows.length,5);assert.equal(f.deniedCreates.length,8);
  assert.deepEqual(f.namespaceRows.map(r=>r.namespace),SERVER_NAMESPACES);
  assert.ok(Object.isFrozen(f)&&Object.isFrozen(f.seeded[0][1])&&Object.isFrozen(f.manifest));
  for(const [,row] of f.seeded)assert.equal(row.fixtureOwner,f.owner);
  assert.ok(f.actors.every(a=>a.claims.email.endsWith('@example.invalid')));
  for(const owner of ['',null,'bad/path','x'.repeat(129)])assert.throws(()=>createBrowserOwnershipFixture(owner),/OWNER_DENIED/);
});

test('wrong host, real project, alternate emulator or credential environment denies before any SDK loader',async()=>{
  requireBrowserDemoScope(scope);
  const variants=[{}, {...scope,GCLOUD_PROJECT:'pal-safety-hub-staging'}, {...scope,FIRESTORE_EMULATOR_HOST:'localhost:8096'},
    {...scope,FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095'},...optional.map(key=>({...scope,[key]:'synthetic-unexpected-value'}))];
  for(const env of variants){let loaded=0;
    await withScope(env,()=>assert.rejects(runBrowserOwnershipMatrix({loadSdk:async()=>{loaded++;}}),/SCOPE_DENIED/));
    assert.equal(loaded,0);
  }
  await withScope(scope,()=>assert.rejects(runBrowserOwnershipMatrix({loadSdk:async()=>{throw Error('private token/path');}}),/^Error: P8_FIELD_BROWSER_SDK_LOAD_FAILED$/));
});

test('source pins inactive candidate and actual cleanup helper; positive controls, stripping/Office denials and no broad cleanup are retained',()=>{
  const rules=fs.readFileSync(new URL('../firestore.linked-field.candidate.rules',import.meta.url));
  assert.equal(createHash('sha256').update(rules).digest('hex'),RULES_SHA256);
  assert.equal(createHash('sha256').update(fs.readFileSync(new URL('./rules-affected-keys-fixture-ownership.mjs',import.meta.url))).digest('hex'),
    '44e2435df69db5abb405718da605f39bc62050f256ba968fd288ca49fe328b1e');
  assert.equal(source.indexOf('requireBrowserDemoScope(process.env)')<source.indexOf('api=await loadSdk()'),true);
  assert.match(source,/cleanupOwnedManifest\(\{manifest:fixture\.manifest,owner:fixture\.owner/);
  assert.match(source,/snapshots\.some\(snapshot=>snapshot\.exists\(\)\)/);
  assert.match(source,/for\(const \[path,data\] of fixture\.seeded\)tx\.set/);
  assert.match(source,/api\.assertSucceeds\(api\.getDoc/);assert.match(source,/api\.assertSucceeds\(api\.setDoc/);
  assert.match(source,/api\.assertSucceeds\(api\.updateDoc/);assert.match(source,/\[SERVER_MARKERS\[i\]\]:api\.deleteField\(\)/);
  assert.match(source,/api\.updateDoc\(document\(db,fixture\.legacy\),\{payload:\{\}\}\)/);
  for(const key of SERVER_MARKERS)assert.ok(rules.toString().includes("'"+key+"'"));
  for(const namespace of SERVER_NAMESPACES)assert.ok(rules.toString().includes('match /'+namespace+'/{document=**}'));
  assert.doesNotMatch(source,/clearFirestore|recursiveDelete|collectionGroup|listDocuments|firebase-admin|fetch\(|https?:\/\//);
  for(const entry of fs.readdirSync(new URL('..',import.meta.url)).filter(s=>/^firebase.*\.json$/.test(s)))
    assert.doesNotMatch(fs.readFileSync(new URL('../'+entry,import.meta.url),'utf8'),/firestore\.linked-field\.candidate\.rules/);
});

test('actual matrix SDK-port call model covers all five audiences and meaningful positives, then exact owned cleanup and SDK close',async()=>{
  const m=callModel();await withScope(scope,()=>runBrowserOwnershipMatrix({loadSdk:async()=>m.api,emit:m.emit}));
  assert.deepEqual(m.markers,['P8_FIELD_BROWSER_GUARD_PASS','P8_FIELD_BROWSER_SEEDED','P8_FIELD_BROWSER_ANONYMOUS_PASS',
    ...BROWSER_ROLES.map(r=>'P8_FIELD_BROWSER_'+r.toUpperCase()+'_PASS'),'P8_FIELD_BROWSER_MATRIX_PASS','P8_FIELD_BROWSER_FIXTURE_CLEANUP_PASS']);
  assert.deepEqual(m.stats(),{closed:1,created:29,removed:29});assert.equal(m.docs.size,0);
  assert.equal(m.calls.filter(c=>c[0]==='preflight').length,42);
  for(const role of ['anonymous',...BROWSER_ROLES]){
    assert.equal(m.calls.filter(c=>c[0]==='list'&&c[1]===role).length,6);
    for(const namespace of SERVER_NAMESPACES)assert.ok(m.calls.some(c=>c[0]==='delete'&&c[1]===role&&c[2]===namespace+'/owned'));
  }
});

test('all marker stripping and nested namespace mutations are asserted for every audience; an allowed Admin mutation fails closed',async()=>{
  const f=createBrowserOwnershipFixture('synthetic-owner-789'),m=callModel();
  await withScope(scope,()=>runBrowserOwnershipMatrix({loadSdk:async()=>m.api,emit:m.emit}));
  for(const role of ['anonymous',...BROWSER_ROLES]){
    for(let i=0;i<SERVER_MARKERS.length;i++){
      const rows=m.calls.filter(c=>c[0]==='update'&&c[1]===role&&c[2]===f.partial[i]);
      assert.equal(rows.length,1);assert.deepEqual(rows[0][3],{[SERVER_MARKERS[i]]:{syntheticDelete:true}});
    }
    for(const row of f.namespaceRows)for(const operation of ['set','update','delete'])
      assert.equal(m.calls.filter(c=>c[0]===operation&&c[1]===role&&c[2]===row.nested).length,1);
  }
  // Call-model faults prove assertions are reached, not that real rules deny.
  for(const path of [...f.partial,...f.namespaceRows.map(row=>row.nested)]){
    const fault=callModel({allowUpdatePath:path});
    await withScope(scope,()=>assert.rejects(runBrowserOwnershipMatrix({loadSdk:async()=>fault.api,emit:fault.emit}),
      /^Error: P8_FIELD_BROWSER_MATRIX_FAILED$/));
    assert.equal(fault.markers.includes('P8_FIELD_BROWSER_MATRIX_PASS'),false);
    assert.equal(fault.docs.size,0);assert.equal(fault.stats().closed,1);
    assert.equal(fault.markers.at(-1),'P8_FIELD_BROWSER_FIXTURE_CLEANUP_PASS');
  }
});

test('model collision preserves foreign record with zero deletion; unexpected browser write fails matrix but cleans only owned paths',async()=>{
  const collision=callModel({collision:true});
  await withScope(scope,()=>assert.rejects(runBrowserOwnershipMatrix({loadSdk:async()=>collision.api,emit:collision.emit}),/CLEANUP_FAILED/));
  assert.deepEqual(collision.stats(),{closed:1,created:0,removed:0});assert.equal(collision.docs.size,1);
  assert.equal(collision.markers.includes('P8_FIELD_BROWSER_MATRIX_PASS'),false);
  const surprise=callModel({unexpectedCreate:true});
  await withScope(scope,()=>assert.rejects(runBrowserOwnershipMatrix({loadSdk:async()=>surprise.api,emit:surprise.emit}),/MATRIX_FAILED/));
  assert.equal(surprise.docs.size,0);assert.equal(surprise.stats().closed,1);
  assert.equal(surprise.markers.includes('P8_FIELD_BROWSER_MATRIX_PASS'),false);
  assert.equal(surprise.markers.at(-1),'P8_FIELD_BROWSER_FIXTURE_CLEANUP_PASS');
});

test('actual existing ownership helper validates every path before first model removal and retains data on unreadable/unowned entries',async()=>{
  const f=createBrowserOwnershipFixture('synthetic-owner-456'),rows=new Map(f.seeded),removed=[];
  rows.set(f.deniedCreates[0],{fixtureOwner:'different-owner'});
  await assert.rejects(cleanupOwnedManifest({manifest:f.manifest,owner:f.owner,read:async p=>rows.get(p)??null,
    remove:async p=>removed.push(p)}),/OWNER_MISMATCH/);assert.equal(removed.length,0);
  rows.delete(f.deniedCreates[0]);let reads=0;
  await cleanupOwnedManifest({manifest:f.manifest,owner:f.owner,read:async p=>{reads++;return rows.get(p)??null;},
    remove:async p=>{assert.ok(reads>=42);rows.delete(p);removed.push(p);}});
  assert.equal(rows.size,0);assert.equal(removed.length,25);assert.ok(removed.every(p=>f.manifest.includes(p)));
});

test('cleanup-read and SDK-close model failures remain terminal fixed errors, even after earlier matrix markers',async()=>{
  const unreadable=callModel({readFailure:true});
  await withScope(scope,()=>assert.rejects(runBrowserOwnershipMatrix({loadSdk:async()=>unreadable.api,emit:unreadable.emit}),
    /^Error: P8_FIELD_BROWSER_CLEANUP_FAILED$/));
  assert.deepEqual(unreadable.stats(),{closed:1,created:29,removed:0});assert.equal(unreadable.docs.size,29);
  assert.equal(unreadable.markers.includes('P8_FIELD_BROWSER_FIXTURE_CLEANUP_PASS'),false);
  const close=callModel({closeFailure:true});
  await withScope(scope,()=>assert.rejects(runBrowserOwnershipMatrix({loadSdk:async()=>close.api,emit:close.emit}),
    /^Error: P8_FIELD_BROWSER_SDK_CLOSE_FAILED$/));
  assert.equal(close.docs.size,0);assert.equal(close.stats().closed,1);
  // A future classifier must require normal exit, never markers alone.
  assert.equal(close.markers.at(-1),'P8_FIELD_BROWSER_FIXTURE_CLEANUP_PASS');
});

test('SDK port shape rejects getters and proxy traps with fixed error; copied methods survive post-initialization loader mutation',async()=>{
  const m=callModel();let invoked=false;
  const hostile={...m.api};Object.defineProperty(hostile,'doc',{enumerable:true,get(){invoked=true;throw Error('private');}});
  for(const bad of [hostile,new Proxy(m.api,{getOwnPropertyDescriptor(){throw Error('private');}}),{...m.api,extra:()=>{}}])
    await withScope(scope,()=>assert.rejects(runBrowserOwnershipMatrix({loadSdk:async()=>bad}),/^Error: P8_FIELD_BROWSER_SDK_SHAPE_DENIED$/));
  assert.equal(invoked,false);assert.equal(m.calls.length,0);
  const stable=callModel(),initialize=stable.api.initializeTestEnvironment;
  stable.api.initializeTestEnvironment=async config=>{const environment=await initialize(config);
    stable.api.doc=()=>{throw Error('mutated loader method');};return environment;};
  await withScope(scope,()=>runBrowserOwnershipMatrix({loadSdk:async()=>stable.api,emit:stable.emit}));
  assert.equal(stable.docs.size,0);assert.equal(stable.stats().closed,1);
});
