import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {hostFailureLine,buildDocumentFirestoreRecoverySource,qualifyDocumentFirestoreHostBindings} from '../tools/package6-document-firestore-host-recovery-source.mjs';
const source='file:///C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB/tools/package6-document-flow-runtime-firestore-host-source.mjs';
test('failure diagnostics admit only the pinned host location and bounded line, never arbitrary text',()=>{
  const make=(path,line)=>Object.assign(Error('PRIVATE_MUST_NOT_PRINT'),{stack:'Error: PRIVATE\n    at prepareDocumentFlowFirestoreHost ('+path+':'+line+':7)'});
  assert.equal(hostFailureLine(make(source,117)),117);
  for(const error of [make(source,0),make(source,241),make(source.replace('host-source','foreign'),117),{},new Proxy(Error(),{})])assert.equal(hostFailureLine(error),0);
  let touched=false;const accessor=Error();Object.defineProperty(accessor,'stack',{get(){touched=true;throw Error('private');}});
  assert.equal(hostFailureLine(accessor),0);assert.equal(touched,false);
});
test('new capsule retains every security guard and changes only successor paths, diagnostic import and fixed failure envelope',()=>{
  const built=buildDocumentFirestoreRecoverySource(),old=fs.readFileSync(new URL('../tools/package6-document-firestore-host-r02-check.mjs',import.meta.url),'utf8');
  const start="export function createProviderCoveredLoadGuard(",end='export function providerFailureOutput(';
  assert.equal(built.child.slice(built.child.indexOf(start),built.child.indexOf(end)),old.slice(old.indexOf(start),old.indexOf(end)));
  assert.equal(new vm.SourceTextModule(built.child).status,'unlinked');
  assert.ok(built.runner.includes('Require-Absent $root'));assert.ok(built.runner.includes('FileMode]::CreateNew'));
  assert.ok(built.proof.includes("$limit=if($Phase -ceq 'SOURCE'){120000}else{30000}"));
  assert.ok(built.runner.includes('6fdd621c5a08c4097b65e6aced63b45bea0d73822ce99c3224725da7824fcf3e'));
  assert.equal(built.root,'C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-firestore-host-r04');
  assert.ok(built.child.includes('JOURNEY_UNQUALIFIED'));assert.ok(built.runner.includes(built.manifest.child.sha256));
  for(const value of [built.child,built.proof,built.runner])assert.ok(!value.includes('pal-p6-document-firestore-host-r02'));
});
test('host failure keeps primary and closure failures while exposing only fixed location',async()=>{
  let closed=false,terminated=false;
  class Firestore{constructor(settings){this._projectId=settings.projectId;this._databaseId=settings.databaseId;this._settings=settings;}async terminate(){terminated=true;}}
  const modules={'index.js':{Firestore}};for(let n=0;n<14;n++)modules['fake'+n]={};
  const loader={install(){},collect(){return modules;},assertCurrent(){},prepareHost(){throw Object.assign(Error('DO_NOT_LEAK'),{stack:'Error\n    at prepareDocumentFlowFirestoreHost ('+source+':117:9)'});},
    close(){closed=true;},diagnostic:()=>({phase:closed?'CLOSED':'COLLECTED',unsafe:false,pending:0,requiredExports:15,ownedHookCount:4,restoredHookCount:closed?4:0})};
  const credential=Object.freeze({client_email:'synthetic-firestore-host@example.invalid',private_key:'-----BEGIN PRIVATE KEY-----\nMODEL\n-----END PRIVATE KEY-----\n'});
  await assert.rejects(qualifyDocumentFirestoreHostBindings({loader,credential}),error=>error.message==='P6_FIRESTORE_HOST_PRIMARY_HOST|CLOSURE_PASS|HOST_SOURCE_LINE_117');
  assert.ok(closed&&terminated);
});
