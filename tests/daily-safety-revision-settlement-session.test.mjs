import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {fixture} from './helpers/linked-field-submission-fixture.mjs';
import {buildLegacyIncidentCandidates} from '../tools/package8-legacy-incident-candidate.mjs';
const require=createRequire(import.meta.url);
const {createDailySafetyRevisionService}=require('../functions/daily-safety-revision-service.js');
const policy={exports:{}};
new Function('module','exports',buildLegacyIncidentCandidates().policy)(policy,policy.exports);
// Local injected-provider regression only. No SDK, network or real Auth.
for (const method of ['getBase','createRevision','reconcile'])
for (const change of ['disabled','expired','revoked','unchanged']) test(`revision ${method} checks ${change} session after provider settlement`,async()=>{
 const f=fixture();let clock=1000;
 Object.assign(f.auth,{tokensValidAfterTime:new Date(900000).toISOString()});
 Object.assign(f.docs.get('users/auth-1'),{role:'foreman',accessLevel:'foreman'});
 f.docs.get('projects/project-1').foremanUids=['auth-1'];
 f.docs.set('projects/project-1/fieldForms/sheet-1',{formKey:'daily-safety-meeting',documentData:{items_discussed:'Original',supervisor_signature:'Supervisor',supervisor_date:'2026-10-31',signIns:[{row:1,printName:'Synthetic',signature:'Employee'}]}});
 const auth={uid:'auth-1',token:{email:f.auth.email,email_verified:true,auth_time:990,iat:995,exp:1200}};
 const options={...f.options,now:()=>clock,readActivationMode:()=> 'enabled',canUseLegacyFieldForm:policy.exports.canUseLegacyFieldForm};
 const base=await createDailySafetyRevisionService(options).getBase({auth,data:{projectId:'project-1',parentId:'sheet-1'}});
 const request={auth,data:{projectId:'project-1',parentId:'sheet-1',expectedParentFingerprint:base.parentFingerprint,changes:{items_discussed:'Revised'},correlationId:'correlation-123',idempotencyKey:'idempotency-123'}};
 if(method==='reconcile')await createDailySafetyRevisionService(options).createRevision(request);
 const db={...f.options.db,runTransaction:async(...args)=>{const result=await f.options.db.runTransaction(...args);if(change==='disabled')f.auth.disabled=true;if(change==='expired')clock=1201;if(change==='revoked')f.auth.tokensValidAfterTime=new Date(999000).toISOString();return result;}};
 const invoke=()=>createDailySafetyRevisionService({...options,db})[method](method==='getBase'?{auth,data:{projectId:'project-1',parentId:'sheet-1'}}:request);
 if(change==='unchanged')assert.ok(await invoke());else await assert.rejects(invoke(),{code:'permission-denied'});
 assert.equal(f.counts().commits,method==='getBase'?0:1,'commit retained; never retry or pretend rollback');
});
