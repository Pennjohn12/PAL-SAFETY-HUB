// Dependency-free preparation for a future separately approved emulator run.
import assert from 'node:assert/strict';
import {cleanupOwnedManifest} from '../rules-affected-keys-fixture-ownership.mjs';
export const ORDINARY_DEMO_PROJECT='demo-pal-package8-field-read-transactions';
export const ORDINARY_DEMO_HOST='127.0.0.1:8095';
export const ORDINARY_RUNTIME_TYPES=Object.freeze(['harness-checklist','scissor-lift-inspection','scaffold-checklist',
  'decon-setup-checklist','ppe-inspection-checklist','respirator-checklist','demolition-safety-checklist',
  'daily-safety-meeting','ai-daily-safety','weekly-toolbox-talk','jha-fireproofing','jha-uploaded']);
export function requireOrdinaryDemoScope(env){
  if(env.GCLOUD_PROJECT!==ORDINARY_DEMO_PROJECT||env.GOOGLE_CLOUD_PROJECT!==ORDINARY_DEMO_PROJECT
    ||env.FIRESTORE_EMULATOR_HOST!==ORDINARY_DEMO_HOST||env.PAL_APPROVED_ORDINARY_HISTORY!=='CONTROL_ROOM_ONE_RUN')throw Error('P8_ORDINARY_DEMO_GUARD_DENIED');
  for(const name of ['GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN',
    'FIREBASE_AUTH_EMULATOR_HOST','STORAGE_EMULATOR_HOST','PAL_ORDINARY_HISTORY_CURSOR_KEY','NODE_OPTIONS','NODE_PATH'])
    if(env[name])throw Error('P8_ORDINARY_DEMO_GUARD_DENIED');
}
export function ordinaryRuntimeFixture(owner){
  if(typeof owner!=='string'||!/^ordinary-[a-f0-9]{32}$/.test(owner))throw Error('P8_ORDINARY_FIXTURE_OWNER_DENIED');
  const a='p8-ordinary-a',b='p8-ordinary-b',uid=role=>'p8-ordinary-'+role;
  const rows=new Map(),add=(path,value)=>{assert.ok(!rows.has(path));rows.set(path,{...value,fixtureOwner:owner});};
  for(const role of ['employee','foreman','office','admin','outsider'])add('users/'+uid(role),{
    uid:uid(role),role:role==='outsider'?'employee':role,accountState:'active',disabled:false});
  add('projects/'+a,{status:'active',memberUids:[uid('employee')],foremanUids:[uid('foreman')]});
  add('projects/'+b,{status:'complete',memberUids:[uid('outsider')],foremanUids:[]});
  const form={formKey:'harness-checklist',formTitle:'Harness',submittedAt:'2026-10-26T00:00:00.000Z',
    documentData:{notes:'Synthetic ordinary fixture'}};
  for(let n=0;n<25;n++)add(`projects/${a}/fieldForms/r${String(n).padStart(2,'0')}`,{...form,formKey:ORDINARY_RUNTIME_TYPES[n%12],...(
    n===20?{formKey:'incident-report',documentData:{notes:'SYNTHETIC_PRIVATE_INCIDENT'}}:
    n===21?{binding:false}:n===22?{formKey:'daily-payroll'}:n===23?{formKey:'unknown-template'}:{})});
  add(`projects/${b}/fieldForms/ordinary`,form);
  add(`projects/${a}/reports/ordinary`,{createdAt:'2026-10-26',summary:'Synthetic daily report'});
  add(`projects/${a}/reports/incident`,{formTitle:'Accident Incident Report',summary:'SYNTHETIC_PRIVATE_INCIDENT'});
  add(`projects/${a}/reports/payroll`,{formKey:'daily-payroll',summary:'SYNTHETIC_PRIVATE_PAYROLL'});
  assert.equal(rows.size,36);
  return {owner,a,b,uid,rows,manifest:Object.freeze([...rows.keys()])};
}
export async function cleanupOrdinaryFixture(fixture,read,remove){
  // The helper completes all ownership/content reads before the first removal.
  await cleanupOwnedManifest({manifest:fixture.manifest,owner:fixture.owner,read:async path=>{
    const data=await read(path);if(data!==null)assert.deepEqual(data,fixture.rows.get(path));return data;
  },remove});
}
