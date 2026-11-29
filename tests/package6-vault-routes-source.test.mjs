import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import * as crypto from 'node:crypto';
import * as util from 'node:util';
import {buildVaultRoutesSource} from '../tools/package6-vault-routes-source.mjs';
import {payrollReviewFixture} from './helpers/sensitive-payroll-review-fixture.mjs';
const bundle=buildVaultRoutesSource();
function load(){
  const cache=new Map();
  function moduleAt(name){
    if(cache.has(name))return cache.get(name).exports;
    assert.ok(Object.hasOwn(bundle.files,name),name);const module={exports:{}};cache.set(name,module);
    if(name.endsWith('.json'))module.exports=JSON.parse(bundle.files[name]);
    else new Function('require','module','exports',bundle.files[name])(spec=>{
      if(['crypto','node:crypto'].includes(spec))return crypto;if(spec==='node:util')return util;
      assert.ok(spec.startsWith('.'));let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
      if(!path.posix.extname(target))target+='.js';return moduleAt(target);
    },module,module.exports);
    return module.exports;
  }
  return moduleAt(bundle.manifest.entry).createSensitiveVaultRoutesCandidate;
}
function fixture(){
  let mode='disabled',project='pal-safety-hub-staging',calls=0,bodyReads=0;
  class HttpsError extends Error {constructor(code,message){super(message);this.code=code;}}
  const forbidden=()=>{calls++;throw Error('PRIVATE_PROVIDER_CONTENT');};
  const options={db:{collection:forbidden,runTransaction:forbidden},authApi:{getUser:forbidden},
    bucket:{name:'synthetic-quarantine',file:forbidden},rescanBucket:{name:'synthetic-scan',file:forbidden},
    FieldValue:{serverTimestamp:forbidden},Timestamp:{fromDate:forbidden,fromMillis:forbidden},HttpsError,
    readActivationMode:()=>mode,readProjectId:()=>project,readScannerPrincipal:()=> 'synthetic-scanner@example.invalid'};
  const request={auth:null,get data(){bodyReads++;throw Error('PRIVATE_BODY');}};
  return {options,request,enable:()=>mode='enabled',project:value=>project=value,calls:()=>calls,bodyReads:()=>bodyReads};
}
test('six-route closure has exact pinned transitive sources and no configured entry or SDK imports',()=>{
  assert.equal(bundle.manifest.routes.length,6);assert.equal(bundle.manifest.executionReady,false);
  assert.ok(bundle.manifest.files.length>6);
  assert.ok(!Object.hasOwn(bundle.files,'functions-public-intake/index.js'));
  assert.match(bundle.files[bundle.manifest.entry],/createSensitiveVaultActorCandidate/);
  for(const row of bundle.manifest.files){assert.equal(row.sha256,crypto.createHash('sha256').update(bundle.files[row.path]).digest('hex'));assert.equal(row.bytes,Buffer.byteLength(bundle.files[row.path]));}
  assert.doesNotMatch(bundle.files[bundle.manifest.entry],/initializeApp|require\(['"]firebase|onRequest\(|onSchedule\(/);
});
test('construction is inert and every disabled route rejects before body or provider access',async()=>{
  const f=fixture(),routes=load()(f.options);assert.deepEqual(Object.keys(routes),bundle.manifest.routes);
  assert.equal(f.calls(),0);
  for(const route of Object.values(routes))await assert.rejects(route(f.request),{code:'failed-precondition'});
  assert.equal(f.calls(),0);assert.equal(f.bodyReads(),0);
});
test('wrong project and unauthenticated requests cannot obtain data or invoke providers',async()=>{
  const f=fixture(),routes=load()(f.options);f.enable();f.project('production');
  for(const route of Object.values(routes))await assert.rejects(route(f.request),{code:'failed-precondition'});
  f.project('pal-safety-hub-staging');
  for(const route of Object.values(routes))await assert.rejects(route(f.request),{code:'permission-denied',message:'Protected vault access is unavailable.'});
  assert.equal(f.calls(),0);assert.equal(f.bodyReads(),0);
});
test('changed actor bytes, unknown ports and accessor ports deny without evaluation',()=>{
  assert.throws(()=>buildVaultRoutesSource(()=>Buffer.from('changed')),/P6_VAULT_ROUTES_SOURCE_DENIED/);
  const f=fixture();assert.throws(()=>load()({...f.options,extra:true}),/P6_VAULT_ROUTES_PORTS_DENIED/);
  Object.defineProperty(f.options,'authApi',{get(){throw Error('must not read');},enumerable:true});
  assert.throws(()=>load()(f.options),/P6_VAULT_ROUTES_PORTS_DENIED/);assert.equal(f.calls(),0);
});
test('assembled vault read uses current MFA policy and audit; post-audit revocation withholds private reply',async()=>{
  for(const revoke of [false,true]){
    const f=fixture(),identity=payrollReviewFixture(),rows=new Map(),audits=[];
    const epoch=Math.floor(Date.now()/1000);identity.auth.token.auth_time=epoch-10;identity.auth.token.iat=epoch-10;identity.auth.token.exp=epoch+600;
    rows.set('users/'+identity.uid,identity.profile);rows.set('sensitiveIntakeVaults/intake-1',{payrollIdFiles:[],syntheticPrivateMarker:true});
    const snapshot=p=>({exists:rows.has(p),data:()=>structuredClone(rows.get(p))});
    const ref=p=>({path:p,get:async()=>snapshot(p)});
    f.options.db={collection:name=>({doc:id=>ref(name+'/'+id)}),runTransaction:async fn=>{
      const pending=[];const result=await fn({get:async r=>snapshot(r.path),create:(r,v)=>pending.push([r.path,v]),set:(r,v)=>pending.push([r.path,v])});
      for(const [p,v]of pending){rows.set(p,v);if(p.startsWith('sensitiveVaultAuditEvents/'))audits.push(v);}
      if(revoke)identity.profile.sensitiveVaultAccess=false;return result;
    }};
    f.options.authApi={getUser:async()=>structuredClone(identity.user)};
    const timestamp=date=>({toMillis:()=>date.getTime()});
    f.options.Timestamp={fromDate:timestamp,fromMillis:n=>timestamp(new Date(n))};f.options.FieldValue={serverTimestamp:()=>({synthetic:true})};
    f.enable();const routes=load()(f.options),request={auth:identity.auth,data:{intakeId:'intake-1',purpose:'Synthetic protected payroll review'}};
    if(revoke)await assert.rejects(routes.getSensitiveIntakeVaultV1(request),{code:'permission-denied',message:'Protected vault access is unavailable.'});
    else assert.equal((await routes.getSensitiveIntakeVaultV1(request)).vault.syntheticPrivateMarker,true);
    assert.equal(audits.length,1);assert.equal(audits[0].action,'vault-read');
  }
});
