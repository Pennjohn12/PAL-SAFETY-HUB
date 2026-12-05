import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const {createSmsPreparationFacade}=require('../functions/sms-preparation-facade.js');
const denial={code:'permission-denied'};
const client={requestId:'0123456789abcdef0123456789abcdef',feature:'orientation-only',intakeId:'intake_123',
  intakeUrl:'https://staging.example.com/?intake=intake_123&access=synthetic'};
const authority={actorUid:'office-1',role:'office',profileActive:true,emailVerified:true};
const message={to:'+12125550123',intakeUrl:client.intakeUrl,employeeName:'Employee',
  projectName:'Project',messageBody:'Complete the orientation.',templateVersion:'sms-v1'};
const config={providerAccountSid:'AC'+'1'.repeat(32),callbackBaseUrl:'https://api.example.com/status'};
function fixture(overrides={}){const calls=[];const store={reserve:async value=>{calls.push(value);return {decision:'CREATE_PREPARED'};}};
  const facade=createSmsPreparationFacade({store,authorize:async()=>authority,
    normalizeAndRender:async()=>message,getProviderConfig:async()=>config,
    getCurrentUsageMonth:async()=> 'pal-2026-09',...overrides});return {facade,calls};}

test('browser supplies only request identity and named intent; server adapters supply every trusted field',async()=>{
  const f=fixture();assert.equal((await f.facade.prepare(client,{uid:'untrusted-context'})).decision,'CREATE_PREPARED');
  assert.deepEqual(f.calls[0],{actorUid:'office-1',requestId:client.requestId,feature:'orientation-only',
    intakeId:'intake_123',...message,...config,usageId:'pal-2026-09'});
  for(const extra of ['actorUid','usageId','messageBody','providerAccountSid','callbackBaseUrl'])
    await assert.rejects(f.facade.prepare({...client,[extra]:'attacker'},{}),denial);
});

test('authority, renderer, provider config and server month drift deny before persistence',async()=>{
  const cases=[{authorize:async()=>({...authority,role:'employee'})},
    {authorize:async()=>({...authority,profileActive:false})},{authorize:async()=>({...authority,emailVerified:false})},
    {normalizeAndRender:async()=>({...message,extra:true})},{getProviderConfig:async()=>({...config,extra:true})},
    {getCurrentUsageMonth:async()=> 'pal-2026-00'},{getCurrentUsageMonth:async()=> 'pal-2026-99'}];
  for(const patch of cases){const f=fixture(patch);await assert.rejects(f.facade.prepare(client,{}),denial);assert.equal(f.calls.length,0);}
});

test('array and non-string client or authority identities deny before trusted downstream reads',async()=>{
  for(const patch of [{requestId:[client.requestId]},{feature:['orientation-only']},{intakeId:['intake_123']},{intakeUrl:['x']}]){
    let reads=0;const f=fixture({authorize:async()=>{reads++;return authority;}});
    await assert.rejects(f.facade.prepare({...client,...patch},{}),denial);assert.equal(reads,0);
  }
  for(const bad of [{...authority,actorUid:['office-1']},{...authority,role:['office']}]){
    let renders=0;const f=fixture({authorize:async()=>bad,normalizeAndRender:async()=>{renders++;return message;}});
    await assert.rejects(f.facade.prepare(client,{}),denial);assert.equal(renders,0);
  }
});

test('replay after authoritative content or provider drift reaches the store as changed trusted evidence',async()=>{
  const seen=[];const store={reserve:async value=>{seen.push(value);return {decision:'OBSERVE_ONLY'};}};
  const one=createSmsPreparationFacade({store,authorize:async()=>authority,normalizeAndRender:async()=>message,
    getProviderConfig:async()=>config,getCurrentUsageMonth:async()=> 'pal-2026-09'});
  const two=createSmsPreparationFacade({store,authorize:async()=>authority,
    normalizeAndRender:async()=>({...message,messageBody:'Changed authoritative template'}),
    getProviderConfig:async()=>({...config,providerAccountSid:'AC'+'2'.repeat(32)}),
    getCurrentUsageMonth:async()=> 'pal-2026-09'});
  await one.prepare(client,{});await two.prepare(client,{});
  assert.notEqual(seen[0].messageBody,seen[1].messageBody);assert.notEqual(seen[0].providerAccountSid,seen[1].providerAccountSid);
});

test('facade remains unwired and does not duplicate URL phone template or Office authorization policy',()=>{
  const source=fs.readFileSync(new URL('../functions/sms-preparation-facade.js',import.meta.url),'utf8');
  const index=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
  assert.equal(index.includes('sms-preparation-facade'),false);
  for(const forbidden of ['new URL(','https:','\\+1\\d','assertOfficeAccess','twilio','firebase-admin','onCall','onRequest'])
    assert.equal(source.includes(forbidden),false);
});
