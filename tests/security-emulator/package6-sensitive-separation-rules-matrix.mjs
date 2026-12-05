// Prepared actual Firestore RULES-client matrix, not a native-browser fixture.
// External SDK loading requires its own approved bounded execution.
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {buildSensitiveSeparationCandidate} from '../../tools/package6-sensitive-separation-candidate.mjs';
import {cleanupOwnedManifest} from '../rules-affected-keys-fixture-ownership.mjs';
export const P6_PROJECT='demo-pal-package6-sensitive-separation';
export const P6_HOST='127.0.0.1:8096';
export function requireP6RulesScope(env){
  if(env.GCLOUD_PROJECT!==P6_PROJECT||env.GOOGLE_CLOUD_PROJECT!==P6_PROJECT||env.FIRESTORE_EMULATOR_HOST!==P6_HOST||env.PAL_APPROVED_P6_RULES!=='CONTROL_ROOM_ONE_RUN')throw Error('P6_RULES_SCOPE_DENIED');
  for(const key of ['GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN','FIREBASE_AUTH_EMULATOR_HOST','STORAGE_EMULATOR_HOST','NODE_OPTIONS','NODE_PATH'])if(env[key])throw Error('P6_RULES_SCOPE_DENIED');
}
export function createSensitiveSeparationRulesFixture(owner){
  assert.match(owner,/^[a-z0-9-]{12,80}$/);const project='p6-'+owner,session='crew-'+owner;
  const roles=['employee','foreman','office','reviewer','admin'];
  const actors=roles.map(role=>({role,uid:'p6-'+role+'-'+owner,claims:{email:role+'@example.invalid',email_verified:true}}));
  const records=actors.map(a=>['users/'+a.uid,{uid:a.uid,email:a.claims.email,name:'Synthetic',role:a.role==='reviewer'?'office':a.role,
    accessLevel:a.role==='reviewer'?'office':a.role,admin:a.role==='admin',isAdmin:a.role==='admin',disabled:false,accountState:'active',sensitiveVaultAccess:a.role==='reviewer'}]);
  const names={project:'projects/'+project,session:'dailyAccessSessions/'+session,attendance:'dailyAccessSessions/'+session+'/submissions/current',
    oldAttendance:'dailyAccessSessions/'+session+'/submissions/legacy',privatePayroll:'sensitivePayrollForms/'+owner,privateCrew:'sensitiveDailyAccessVaults/'+owner,
    intake:'newHireIntakes/safe-'+owner,oldIntake:'newHireIntakes/private-'+owner,employee:'employees/safe-'+owner,oldEmployee:'employees/private-'+owner,
    form:'projects/'+project+'/fieldForms/safe',oldForm:'projects/'+project+'/fieldForms/payroll',audit:'sensitiveVaultAuditEvents/'+owner,head:'sensitiveVaultAuditState/head'};
  records.push([names.project,{name:'Synthetic project',createdBy:'other',status:'active',memberUids:actors.map(a=>a.uid),memberEmails:[],foremanUids:[actors[1].uid],foremanEmails:[]}],
    [names.session,{token:session,status:'Closed',createdBy:actors[1].uid,projectId:project}],
    [names.attendance,{employeeName:'Synthetic',projectId:project,status:'Checked In'}],[names.oldAttendance,{employeeName:'Synthetic',last4Ssn:'0000'}],
    [names.privatePayroll,{formKey:'daily-payroll',documentData:{rows:[{ssnLast4:'0000'}]}}],[names.privateCrew,{last4Ssn:'0000'}],
    [names.intake,{name:'Synthetic ordinary intake',w4Completed:true}],[names.oldIntake,{name:'Synthetic private intake',w4Form:{ssn:'000-00-0000'}}],
    [names.employee,{name:'Synthetic ordinary employee'}],[names.oldEmployee,{name:'Synthetic private employee',bankAccountNumber:'SYNTHETIC-NOT-A-BANK'}],
    [names.form,{formKey:'daily-safety-meeting',documentData:{notes:'Synthetic ordinary content'}}],
    [names.oldForm,{formKey:'daily-payroll',documentData:{rows:[{ssnLast4:'0000'}]}}],[names.audit,{synthetic:true}],[names.head,{synthetic:true}]);
  const seeded=records.map(([p,r])=>[p,{...r,fixtureOwner:owner}]);
  const attempts=[['sensitivePayrollForms/new-'+owner,{fixtureOwner:owner,ssn:'000-00-0000'}],['sensitiveDailyAccessVaults/new-'+owner,{fixtureOwner:owner,last4Ssn:'0000'}],
    ['projects/'+project+'/fieldForms/new',{fixtureOwner:owner,formKey:'harness-checklist',documentData:{nested:{bankAccountNumber:'SYNTHETIC'}}}],
    ['newHireIntakes/new-'+owner,{fixtureOwner:owner,w4Form:{ssn:'000-00-0000'}}],['employees/new-'+owner,{fixtureOwner:owner,routingNumber:'SYNTHETIC'}]];
  const manifest=[...seeded.map(([p])=>p),...attempts.map(([p])=>p)];assert.equal(seeded.length,19);assert.equal(manifest.length,24);assert.equal(new Set(manifest).size,24);
  return {owner,actors,names,seeded,attempts,manifest};
}
export async function cleanupSensitiveRulesFixture(f,api,environment){
  const expected=new Map([...f.seeded,...f.attempts]);
  await environment.withSecurityRulesDisabled(async context=>{
    const db=context.firestore(),read=async p=>{assert.ok(f.manifest.includes(p));const snap=await api.getDoc(api.doc(db,p));return snap.exists()?snap.data():null;};
    const observed=new Map();for(const p of f.manifest){const value=await read(p);if(value!==null)assert.deepEqual(value,expected.get(p));observed.set(p,value);}
    let removing=false;
    await cleanupOwnedManifest({manifest:f.manifest,owner:f.owner,read:async p=>{
      const value=await read(p);if(!removing)assert.deepEqual(value,observed.get(p));return value;
    },remove:async p=>{removing=true;return api.deleteDoc(api.doc(db,p));}});
  });
}
export async function runSensitiveSeparationRulesMatrix({loadSdk,emit=()=>{},owner=randomUUID(),env=process.env}){
  requireP6RulesScope(env);const f=createSensitiveSeparationRulesFixture(owner),candidate=buildSensitiveSeparationCandidate();
  const api=await loadSdk();let environment,seedAttempted=false;
  const doc=(db,p)=>{assert.ok(f.manifest.includes(p));return api.doc(db,p);};
  try{
    environment=await api.initializeTestEnvironment({projectId:P6_PROJECT,firestore:{host:'127.0.0.1',port:8096,rules:candidate.rules}});emit('P6_RULES_GUARD_PASS');
    await environment.withSecurityRulesDisabled(async context=>{const db=context.firestore();
      await api.runTransaction(db,async tx=>{const snaps=await Promise.all(f.manifest.map(p=>tx.get(doc(db,p))));assert.ok(snaps.every(s=>!s.exists()));seedAttempted=true;
        for(const [p,r]of f.seeded)tx.set(doc(db,p),r);});});emit('P6_RULES_SEEDED');
    for(const actor of [null,...f.actors]){
      const db=(actor?environment.authenticatedContext(actor.uid,actor.claims):environment.unauthenticatedContext()).firestore();
      const office=actor&&['office','reviewer','admin'].includes(actor.role);
      if(actor)await api.assertSucceeds(api.getDoc(doc(db,f.names.project)));else await api.assertFails(api.getDoc(doc(db,f.names.project)));
      for(const p of [f.names.privatePayroll,f.names.privateCrew,f.names.oldAttendance,f.names.oldIntake,f.names.oldEmployee,f.names.form,f.names.oldForm,f.names.audit,f.names.head])await api.assertFails(api.getDoc(doc(db,p)));
      for(const collection of ['sensitivePayrollForms','sensitiveDailyAccessVaults','sensitiveVaultAuditEvents'])await api.assertFails(api.getDocs(api.collection(db,collection)));
      for(const [p,r]of f.attempts)await api.assertFails(api.setDoc(doc(db,p),r));
      await api.assertFails(api.updateDoc(doc(db,f.names.oldIntake),{w4Form:api.deleteField()}));
      await api.assertFails(api.updateDoc(doc(db,f.names.oldForm),{documentData:{notes:'strip sensitive markers'}}));
      for(const p of [f.names.intake,f.names.employee])await (office?api.assertSucceeds:api.assertFails)(api.getDoc(doc(db,p)));
      await (actor&&(office||actor.role==='foreman')?api.assertSucceeds:api.assertFails)(api.getDoc(doc(db,f.names.attendance)));
      emit('P6_RULES_'+(actor?actor.role.toUpperCase():'ANONYMOUS')+'_PASS');
    }
    emit('P6_RULES_MATRIX_PASS');
  }catch{throw Error('P6_RULES_MATRIX_FAILED');}
  finally{if(environment){try{if(seedAttempted){await cleanupSensitiveRulesFixture(f,api,environment);emit('P6_RULES_FIXTURE_CLEANUP_PASS');}}
    finally{await environment.cleanup();}}}
}
