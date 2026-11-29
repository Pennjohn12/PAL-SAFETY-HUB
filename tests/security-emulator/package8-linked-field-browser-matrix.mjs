// SOURCE-ONLY preparation. No default SDK loader or approved execution runner.
// A future reviewed loader must establish exact dependency provenance first.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash,randomUUID} from 'node:crypto';
import {cleanupOwnedManifest} from '../rules-affected-keys-fixture-ownership.mjs';

export const BROWSER_PROJECT='demo-pal-linked-field-browser-ownership';
export const BROWSER_HOST='127.0.0.1:8096';
export const RULES_SHA256='54a19796b918d1037da131add0d521168d1251ced9a55b2f175849ef1b00312c';
export const SERVER_MARKERS=Object.freeze(['schemaVersion','operationId','requestFingerprint','binding','completion','payload','attestation']);
export const SERVER_NAMESPACES=Object.freeze(['employeeFieldSubmissionOperations','employeeFieldSubmissionAudits',
  'incidentReviewerGrants','incidentReviewerOperations','incidentReviewerAudits']);
export const BROWSER_ROLES=Object.freeze(['employee','foreman','office','admin']);
const fail=token=>{throw Error(token);};
export function requireBrowserDemoScope(env){
  if(env?.GCLOUD_PROJECT!==BROWSER_PROJECT||env?.FIRESTORE_EMULATOR_HOST!==BROWSER_HOST
    ||(env.GOOGLE_CLOUD_PROJECT&&env.GOOGLE_CLOUD_PROJECT!==BROWSER_PROJECT))return fail('P8_FIELD_BROWSER_SCOPE_DENIED');
  for(const key of ['GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN',
    'FIREBASE_AUTH_EMULATOR_HOST','FIREBASE_DATABASE_EMULATOR_HOST','STORAGE_EMULATOR_HOST'])
    if(env[key])return fail('P8_FIELD_BROWSER_SCOPE_DENIED');
}
function freeze(value){
  if(value&&typeof value==='object'){for(const child of Object.values(value))freeze(child);Object.freeze(value);}return value;
}
export function createBrowserOwnershipFixture(owner){
  if(typeof owner!=='string'||!/^[A-Za-z0-9_-]{12,128}(?![\s\S])/.test(owner))return fail('P8_FIELD_BROWSER_OWNER_DENIED');
  const project='p8-browser-owned-project',forms='projects/'+project+'/fieldForms/';
  const uid=role=>'p8-browser-'+role;
  const records=BROWSER_ROLES.map(role=>['users/'+uid(role),{
    uid:uid(role),email:uid(role)+'@example.invalid',name:'Synthetic browser role',role,accessLevel:role,
    admin:role==='admin',isAdmin:role==='admin',disabled:false,accountState:'active'}]);
  records.push(['projects/'+project,{name:'Synthetic browser ownership project',createdBy:'synthetic-other-creator',
    memberUids:BROWSER_ROLES.map(uid),memberEmails:[],foremanUids:[],foremanEmails:[]}]);
  const legacy=forms+'legacy-existing',legacyNew=BROWSER_ROLES.map(role=>forms+'legacy-new-'+role);
  records.push([legacy,{documentData:{notes:'Synthetic legacy positive control'}}]);
  const reserved=forms+'s_'+'a'.repeat(64),server=forms+'s_'+'b'.repeat(64);
  records.push([reserved,{}],[server,{schemaVersion:'linked-field-submission-v1',operationId:'b'.repeat(64),
    requestFingerprint:'c'.repeat(64),binding:{authUid:uid('employee'),projectId:project},
    completion:{state:'needs-review'},payload:{incident_description:'Synthetic confidential fixture'}}]);
  const partial=SERVER_MARKERS.map((key,index)=>{const path=forms+'partial-'+index;records.push([path,{[key]:false}]);return path;});
  const deniedCreates=[forms+'s_'+'d'.repeat(64),...SERVER_MARKERS.map((_,index)=>forms+'partial-new-'+index)];
  const namespaceRows=SERVER_NAMESPACES.map(namespace=>{
    const root=namespace+'/owned',nested=root+'/nested/owned',create=namespace+'/new';
    records.push([root,{synthetic:true}],[nested,{synthetic:true}]);return {namespace,root,nested,create};
  });
  const seeded=records.map(([path,data])=>[path,{...data,fixtureOwner:owner}]);
  const manifest=[...seeded.map(([path])=>path),...legacyNew,...deniedCreates,...namespaceRows.map(r=>r.create)];
  assert.equal(seeded.length,25);assert.equal(manifest.length,42);assert.equal(new Set(manifest).size,42);
  return freeze({owner,project,forms,legacy,legacyNew,reserved,server,partial,deniedCreates,namespaceRows,
    actors:BROWSER_ROLES.map(role=>({role,uid:uid(role),claims:{email:uid(role)+'@example.invalid',email_verified:true}})),
    seeded,manifest});
}

// The future executor supplies the reviewed actual rules/client SDK only after
// source/tool/lock/provenance approval. There is deliberately no SDK resolver,
// package manager, environment fallback, CLI, initialization at import or runner.
export async function runBrowserOwnershipMatrix({loadSdk,emit=()=>{}}={}){
  requireBrowserDemoScope(process.env); // Must precede ALL external resolution.
  if(typeof loadSdk!=='function'||typeof emit!=='function')return fail('P8_FIELD_BROWSER_LOADER_REQUIRED');
  const rules=fs.readFileSync(new URL('../../firestore.linked-field.candidate.rules',import.meta.url));
  if(createHash('sha256').update(rules).digest('hex')!==RULES_SHA256)return fail('P8_FIELD_BROWSER_RULES_DRIFT');
  const fixture=createBrowserOwnershipFixture(randomUUID());
  let api;try{api=await loadSdk();}catch{return fail('P8_FIELD_BROWSER_SDK_LOAD_FAILED');}
  try{
    const names=['initializeTestEnvironment','assertFails','assertSucceeds','doc','getDoc','setDoc','updateDoc',
      'deleteDoc','collection','getDocs','runTransaction','deleteField'];
    if(!api||![Object.prototype,null].includes(Object.getPrototypeOf(api))||Reflect.ownKeys(api).length!==names.length)throw Error();
    const copy={};for(const name of names){const d=Object.getOwnPropertyDescriptor(api,name);
      if(!d?.enumerable||!Object.hasOwn(d,'value')||typeof d.value!=='function')throw Error();copy[name]=d.value;}
    api=Object.freeze(copy); // Do not retain mutable loader-owned method slots.
  }catch{return fail('P8_FIELD_BROWSER_SDK_SHAPE_DENIED');}
  let environment=null,seedAttempted=false;
  const document=(db,path)=>{if(!fixture.manifest.includes(path))return fail('P8_FIELD_BROWSER_PATH_DENIED');return api.doc(db,path);};
  try{
    environment=await api.initializeTestEnvironment({projectId:BROWSER_PROJECT,
      firestore:{host:'127.0.0.1',port:8096,rules:rules.toString('utf8')}});
    emit('P8_FIELD_BROWSER_GUARD_PASS');
    seedAttempted=true;
    await environment.withSecurityRulesDisabled(async context=>{
      const db=context.firestore();
      await api.runTransaction(db,async tx=>{
        const snapshots=await Promise.all(fixture.manifest.map(path=>tx.get(document(db,path))));
        if(snapshots.some(snapshot=>snapshot.exists()))return fail('P8_FIELD_BROWSER_PREFLIGHT_COLLISION');
        for(const [path,data] of fixture.seeded)tx.set(document(db,path),data);
      });
    });
    emit('P8_FIELD_BROWSER_SEEDED');
    for(const actor of [null,...fixture.actors]){
      const db=(actor?environment.authenticatedContext(actor.uid,actor.claims):environment.unauthenticatedContext()).firestore();
      if(actor){
        const index=BROWSER_ROLES.indexOf(actor.role);
        await api.assertSucceeds(api.getDoc(document(db,fixture.legacy)));
        await api.assertSucceeds(api.setDoc(document(db,fixture.legacyNew[index]),{
          documentData:{notes:'Synthetic created legacy'},fixtureOwner:fixture.owner}));
        await api.assertSucceeds(api.updateDoc(document(db,fixture.legacy),{documentData:{notes:'Synthetic allowed legacy edit'}}));
      }else{
        await api.assertFails(api.getDoc(document(db,fixture.legacy)));
        await api.assertFails(api.setDoc(document(db,fixture.legacyNew[0]),{fixtureOwner:fixture.owner,documentData:{}}));
      }
      for(const path of [fixture.reserved,fixture.server,...fixture.partial])await api.assertFails(api.getDoc(document(db,path)));
      await api.assertFails(api.getDocs(api.collection(db,fixture.forms.slice(0,-1))));
      for(let i=0;i<fixture.deniedCreates.length;i++){
        const data={fixtureOwner:fixture.owner};if(i>0)data[SERVER_MARKERS[i-1]]=false;
        await api.assertFails(api.setDoc(document(db,fixture.deniedCreates[i]),data));
      }
      await api.assertFails(api.setDoc(document(db,fixture.server),{fixtureOwner:fixture.owner,documentData:{notes:'Synthetic strip attempt'}}));
      for(let i=0;i<SERVER_MARKERS.length;i++)
        await api.assertFails(api.updateDoc(document(db,fixture.partial[i]),{[SERVER_MARKERS[i]]:api.deleteField()}));
      await api.assertFails(api.updateDoc(document(db,fixture.legacy),{payload:{}}));
      await api.assertFails(api.deleteDoc(document(db,fixture.server)));
      await api.assertFails(api.deleteDoc(document(db,fixture.legacy)));
      for(const row of fixture.namespaceRows){
        await api.assertFails(api.getDoc(document(db,row.root)));
        await api.assertFails(api.getDoc(document(db,row.nested)));
        await api.assertFails(api.getDocs(api.collection(db,row.namespace)));
        await api.assertFails(api.setDoc(document(db,row.create),{fixtureOwner:fixture.owner,synthetic:true}));
        await api.assertFails(api.updateDoc(document(db,row.root),{attempted:true}));
        await api.assertFails(api.deleteDoc(document(db,row.root)));
        await api.assertFails(api.setDoc(document(db,row.nested),{fixtureOwner:fixture.owner,synthetic:true}));
        await api.assertFails(api.updateDoc(document(db,row.nested),{attempted:true}));
        await api.assertFails(api.deleteDoc(document(db,row.nested)));
      }
      emit(actor?'P8_FIELD_BROWSER_'+actor.role.toUpperCase()+'_PASS':'P8_FIELD_BROWSER_ANONYMOUS_PASS');
    }
    emit('P8_FIELD_BROWSER_MATRIX_PASS');
  }catch{return fail('P8_FIELD_BROWSER_MATRIX_FAILED');}
  finally{
    if(environment){
      try{
        if(seedAttempted){
          await environment.withSecurityRulesDisabled(async context=>{
            const db=context.firestore();
            await cleanupOwnedManifest({manifest:fixture.manifest,owner:fixture.owner,
              read:async path=>{const row=await api.getDoc(document(db,path));return row.exists()?row.data():null;},
              remove:path=>api.deleteDoc(document(db,path))});
          });
          emit('P8_FIELD_BROWSER_FIXTURE_CLEANUP_PASS');
        }
      }catch{return fail('P8_FIELD_BROWSER_CLEANUP_FAILED');}
      finally{try{await environment.cleanup();}catch{return fail('P8_FIELD_BROWSER_SDK_CLOSE_FAILED');}}
    }
  }
}
