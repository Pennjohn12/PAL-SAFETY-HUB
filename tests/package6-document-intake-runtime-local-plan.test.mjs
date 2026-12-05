// Source preparation only: existing bytes may be read; no SDK graph is linked,
// native host invoked, runtime root created, listener or process started.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {buildDocumentIntakeLocalPlan,captureIntakeSourceReads,collectIntakeLocalImports} from '../tools/package6-document-intake-runtime-local-plan.mjs';
import {INTAKE_LOCAL as C,requireIntakeLocalPlan,digest} from '../tools/package6-document-intake-runtime-local-scope.mjs';

test('current whole intake plan includes exact server inventory client reads generated helpers and runtime pins without native credit',()=>{
 const absent=fs.existsSync(C.root);assert.equal(absent,false);
 const p=buildDocumentIntakeLocalPlan(),paths=new Set(p.files.map(r=>r.path));
 assert.equal(p.sourceEvidence.retainedServerFiles,3112);assert.equal(p.sourceEvidence.clientClosure.length,10);
 assert.equal(p.sourceEvidence.generatedFiles.count,13);
 for(const row of p.sourceEvidence.clientClosure)assert.ok(paths.has(row.path));
 for(const name of [...p.sourceEvidence.observedSourceReadPaths,...p.sourceEvidence.generatedFiles.externalHelpers])assert.ok(paths.has(name));
 for(const name of [p.node,p.java,p.powershell,p.firestoreJar,p.consoleHelper.path])assert.ok(paths.has(name));
 assert.equal(p.rules.storage,undefined);assert.equal(p.cleanup,'NONE_RETAIN_ALL_EVIDENCE');
 assert.deepEqual(p.fixture,{records:3,creates:3,updates:1,commits:2,cases:8,journalLines:5,objects:0,deletes:0});
 assert.equal(digest(p.rules.firestore),C.firestoreRules);assert.equal(p.executionStatus,'NOT_RUN');
 assert.equal(p.executionReady,false);assert.equal(p.nativeQualified,false);assert.equal(p.ownershipCredit,false);
 assert.equal(fs.existsSync(C.root),false);assert.ok(Buffer.byteLength(JSON.stringify(p))<8388608);
 assert.equal(requireIntakeLocalPlan(JSON.parse(JSON.stringify(p))).files.length,p.files.length);
 for(const change of [{cleanup:'DELETE_OWNED'},{fixture:{...p.fixture,objects:1}},{version:'0'.repeat(64)}]){
  assert.throws(()=>requireIntakeLocalPlan({...p,...change}));
 }
});
test('source-read observation restores the captured reader after failure and never accepts an asynchronous capture',()=>{
 const original=Object.getOwnPropertyDescriptor(fs,'readFileSync');
 assert.throws(()=>captureIntakeSourceReads(()=>{fs.readFileSync(new URL('../tools/package6-document-intake-runtime-local-scope.mjs',import.meta.url));throw Error('fixture');}),/fixture/);
 assert.deepEqual(Object.getOwnPropertyDescriptor(fs,'readFileSync'),original);
 assert.throws(()=>captureIntakeSourceReads(()=>Promise.resolve()),/ASYNC_CAPTURE/);
 assert.deepEqual(Object.getOwnPropertyDescriptor(fs,'readFileSync'),original);
});
test('engine parse follows actual static imports without treating generated template imports as live modules',()=>{
 const rows=collectIntakeLocalImports([C.repo+'/tools/package6-document-intake-runtime-factory-source.mjs']);
 assert.ok(rows.some(r=>r.path.endsWith('/package6-document-intake-runtime-transaction-source.mjs')));
 assert.equal(rows.some(r=>r.path.endsWith('.generated.mjs')),false);
 assert.equal(rows.some(r=>r.path.includes('/node_modules/')),false);
});
test('repeated source read drift cannot be silently repinned as the input used by a builder',()=>{
 const original=Object.getOwnPropertyDescriptor(fs,'readFileSync');let reads=0;
 const fake=()=>Buffer.from(++reads===1?'first':'second');
 Object.defineProperty(fs,'readFileSync',{...original,value:fake});
 try{
  assert.throws(()=>captureIntakeSourceReads(()=>{
   const file=new URL('../tools/package6-document-intake-runtime-local-scope.mjs',import.meta.url);
   fs.readFileSync(file,'utf8');fs.readFileSync(file,'utf8');
  }),/SOURCE_CHANGED_DURING_CAPTURE/);
  assert.equal(fs.readFileSync,fake);
 }finally{Object.defineProperty(fs,'readFileSync',original);}
});
