// Only generated-source composition with memory providers. No SDK or backend IO.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import * as crypto from 'node:crypto';
import {buildTargetedUploadCorrectionSource,TARGETED_UPLOAD_BINDING,TARGETED_UPLOAD_INPUT_PINS} from '../tools/package6-targeted-upload-correction-source.mjs';
import {createDocumentServerFixture} from './helpers/package6-document-server-fixture.mjs';

const built=buildTargetedUploadCorrectionSource(),binding=TARGETED_UPLOAD_BINDING;
const original=fs.readFileSync(new URL('../functions-public-intake/index.js',import.meta.url),'utf8');
function fixture({source=built.files['index.js'],env={GCLOUD_PROJECT:binding.project}}={}){
  const f=createDocumentServerFixture(),registered=[],params=[],storageCalls=[],sessions=[],cache=new Map();
  let onSession;
  const admin={initializeApp(){return f.options.app;},app(){return f.options.app;},storage(){
    storageCalls.push('storage');return {bucket(name){storageCalls.push(name);return {name,file(path){return {
      async createResumableUpload(spec){sessions.push({path,spec});return onSession?onSession():['https://upload.example.invalid/synthetic-session'];}
    };}};}};
  }};
  const register=(kind)=>(config,handler)=>{registered.push({kind,config,handler});return handler;};
  const modules={
    'firebase-admin':admin,'crypto':crypto,'node:crypto':crypto,
    'firebase-admin/firestore':{getFirestore:()=>f.db,Timestamp:f.options.Timestamp,FieldValue:f.options.FieldValue},
    'firebase-functions/v2/https':{onCall:register('callable'),onRequest:register('http'),HttpsError:f.options.HttpsError},
    'firebase-functions/v2/scheduler':{onSchedule:register('scheduled')},
    'firebase-functions/params':{defineString(name,options={}){const value={name,default:options.default,value:()=>env[name]??options.default};params.push(value);return value;}}
  };
  function load(name){
    if(cache.has(name))return cache.get(name).exports;
    assert.ok(Object.hasOwn(built.files,name),name);const module={exports:{}};cache.set(name,module);
    new Function('require','module','exports','process',name==='index.js'?source:built.files[name])(
      spec=>{if(Object.hasOwn(modules,spec))return modules[spec];assert.match(spec,/^\.\/[a-z0-9-]+$/);return load(spec.slice(2)+'.js');},
      module,module.exports,{env});return module.exports;
  }
  const exported=load('index.js');
  return {...f,exported,registered,params,storageCalls,sessions,env,
    allow:()=>env[binding.activationVariable]='enabled',sign:fn=>onSession=fn,
    upload:{data:{...f.request.data,folder:'certUploads',name:'synthetic.pdf',type:'Other Certification',contentType:'application/pdf',size:16}}};
}

test('one route replacement preserves other source bytes and keeps locked dependency policy with exact manager',()=>{
  const {start,end}=built.manifest.replacement,after=built.files['index.js'];
  const next=after.indexOf('exports.finalizePublicIntakeUploadV2 =',start);
  assert.equal(after.slice(0,start),original.slice(0,start));assert.equal(after.slice(next),original.slice(end));
  assert.equal(built.manifest.routes.length,17);assert.equal(built.manifest.files.length,11);
  for(const name of ['upload-cleanup.js','sensitive-vault-policy.js','sensitive-vault-retention.js','initial-scan-policy.js','initial-scan-retry.js','office-actor-policy.js','pnpm-lock.yaml','pnpm-workspace.yaml'])
    assert.equal(built.files[name],fs.readFileSync(new URL('../functions-public-intake/'+name,import.meta.url),'utf8'));
  const packageAfter=JSON.parse(built.files['package.json']);
  assert.equal(packageAfter.engines.node,'22');assert.equal(packageAfter.engines.pnpm,'11.19.0');
  assert.deepEqual(packageAfter.scripts,{start:'functions-framework --source=. --target=createPublicIntakeUploadV2 --signature-type=http'});
  assert.equal(built.manifest.buildPolicy.launch.command,packageAfter.scripts.start);
  assert.equal(built.manifest.buildPolicy.launch.runtimeQualified,false);
  delete packageAfter.engines.pnpm;delete packageAfter.scripts;
  assert.deepEqual(packageAfter,JSON.parse(fs.readFileSync(new URL('../functions-public-intake/package.json',import.meta.url),'utf8')));
  assert.equal(built.manifest.buildPolicy.frozenInstallQualified,false);
  assert.equal(built.manifest.buildPolicy.lifecycleQualified,false);
  assert.equal(built.manifest.executionReady,false);assert.equal(built.manifest.deploymentReady,false);
  assert.ok(Object.keys(built.files).every(name=>!name.startsWith('.env')));
});

test('changed authoritative input or builder bytes deny candidate preparation without accepting an older archive',()=>{
  for(const changed of ['functions-public-intake/index.js','functions-public-intake/pnpm-lock.yaml','functions-public-intake/pnpm-workspace.yaml','functions-public-intake/initial-scan-policy.js','tools/package6-upload-initiation-source.mjs','tools/package8-legacy-incident-candidate.mjs']){
    assert.throws(()=>buildTargetedUploadCorrectionSource(name=>{
      assert.ok(Object.hasOwn(TARGETED_UPLOAD_INPUT_PINS,name));
      const bytes=fs.readFileSync(new URL('../'+name,import.meta.url));return name===changed?Buffer.concat([bytes,Buffer.from('\n')]):bytes;
    }),/^Error: P6_TARGETED_UPLOAD_SOURCE_DENIED$/);
  }
});

test('actual composed entry retains seventeen registrations and changes only the upload account',()=>{
  const before=fixture({source:original}),after=fixture();
  assert.deepEqual(Object.keys(after.exported),Object.keys(before.exported));assert.equal(after.registered.length,17);
  const index=Object.keys(after.exported).indexOf(binding.target);
  for(let i=0;i<17;i++){
    assert.equal(after.registered[i].kind,before.registered[i].kind);
    // Parameter functions belong to different memory fixtures; compare declared values.
    const prior=JSON.parse(JSON.stringify(before.registered[i].config)),current=JSON.parse(JSON.stringify(after.registered[i].config));
    if(i===index){assert.equal(current.serviceAccount,binding.serviceAccount);delete current.serviceAccount;}
    assert.deepEqual(current,prior);
  }
  for(const name of ['PAL_SENSITIVE_VAULT_RETENTION_MODE','PAL_INITIAL_SCAN_RETRY_MODE'])
    assert.equal(after.params.find(p=>p.name===name).default,'disabled');
  assert.equal(after.storageCalls.length,0);assert.equal(after.mutations.length,0);
});

test('missing activation, wrong project and app mismatch deny before request or Storage access',async()=>{
  for(const change of [()=>{},f=>{f.allow();f.env.GCLOUD_PROJECT='production';},f=>{f.allow();f.options.app.options.projectId='production';}]){
    const f=fixture();change(f);let privateReads=0;
    await assert.rejects(f.exported[binding.target]({get data(){privateReads++;throw Error('PRIVATE');}}),{code:'failed-precondition'});
    assert.equal(privateReads,0);assert.equal(f.storageCalls.length,0);assert.equal(f.mutations.length,0);
  }
});

test('composed issuer uses the explicit bucket and reviewed create-only quarantine flow for both file classes',async()=>{
  for(const [folder,type] of [['certUploads','Other Certification'],['payrollIdUploads','Social Security Card']]){
    const f=fixture();f.allow();Object.assign(f.upload.data,{folder,type});
    const result=await f.exported[binding.target](f.upload);
    assert.deepEqual(f.storageCalls,['storage',binding.bucket]);assert.equal(f.sessions.length,1);
    assert.match(f.sessions[0].path,new RegExp('^quarantine/newHireIntakes/intake-1/'+folder+'/'));
    assert.deepEqual(f.sessions[0].spec.preconditionOpts,{ifGenerationMatch:0});
    assert.equal(f.sessions[0].spec.metadata.metadata.palSecurityStatus,'quarantine');
    const grant=f.rows.get('publicIntakeUploadAuthorizations/'+result.authorizationId);
    assert.equal(grant.state,'issued');assert.equal(grant.usedAt,null);
    assert.equal(f.mutations.find(x=>x.path.endsWith(result.authorizationId)).kind,'create');
    assert.equal(Object.hasOwn(result,'payrollIdFiles'),false);
  }
});

test('wrapper preserves post-await project and activation denials without a second session',async()=>{
  for(const change of [f=>f.env[binding.activationVariable]='disabled',f=>f.options.app.options.projectId='foreign',f=>f.rows.get('newHireIntakes/intake-1').publicAccess.revokedAt=true]){
    const f=fixture();f.allow();f.sign(()=>{change(f);return ['https://upload.example.invalid/already-created'];});
    await assert.rejects(f.exported[binding.target](f.upload));assert.equal(f.sessions.length,1);
    const grant=f.rows.get('publicIntakeUploadAuthorizations/grant-source-01');assert.equal(grant.state,'issued');
    assert.equal(f.mutations.filter(x=>x.path.startsWith('publicIntakeUploadAuthorizations/')).length,1);
  }
});

test('composed wrapper keeps provider errors private and does not retry or delete',async()=>{
  const f=fixture();f.allow();f.sign(()=>{throw Error('PRIVATE provider token');});
  await assert.rejects(f.exported[binding.target](f.upload),e=>e.code==='unavailable'&&!e.message.includes('PRIVATE')&&e.message.includes('unconfirmed'));
  assert.equal(f.sessions.length,1);assert.equal(f.rows.get('publicIntakeUploadAuthorizations/grant-source-01').state,'failed');
  assert.ok(f.mutations.every(x=>['create','update'].includes(x.kind)));
});
