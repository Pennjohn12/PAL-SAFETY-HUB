// Reuses the existing complete native-shaped MODEL host without importing or
// rerunning its suites. Real SDK constructors/backend are never evaluated.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {buildDocumentIntakeTransactionSource} from '../tools/package6-document-intake-runtime-transaction-source.mjs';
import {reviewDocumentIntakeRollbackSources} from '../tools/package6-document-intake-runtime-rollback.mjs';
const root=fileURLToPath(new URL('../',import.meta.url));
assert.equal(path.resolve(process.env.PAL_REPO_ROOT??''),path.resolve(root));
const built=buildDocumentIntakeTransactionSource(),url=s=>'data:text/javascript;base64,'+Buffer.from(s).toString('base64');
const local=s=>s.replace(/from '\.\/(package6-[^']+)'/g,(_,name)=>`from '${pathToFileURL(path.join(root,'tools',name))}'`);
const hookUrl=url(local(built.hookSource));
const entryUrl=url(local(built.entrySource.replace("'./package6-document-intake-runtime-transaction-hook.generated.mjs'",JSON.stringify(hookUrl))));
const hostSource=local(built.hostSource.replace("'./package6-document-intake-runtime-transaction-hook.generated.mjs'",JSON.stringify(hookUrl))
  .replace("'./package6-document-intake-runtime-firestore-entry.generated.mjs'",JSON.stringify(entryUrl)));
const parent=path.join(root,'tests/package6-document-flow-runtime-firestore-host-source.test.mjs'),text=fs.readFileSync(parent,'utf8');
assert.equal(createHash('sha256').update(text).digest('hex'),'5fb9843a7d1ccb1ea9ce5c58cbea00a023bea720cafe1cdf38d61cc72f29aa8a');
const cutoff=text.indexOf('\nconst {createDocumentHookHostFixture:fixture}=await import(');assert.ok(cutoff>0);
let prefix=text.slice(0,cutoff).replace(/(?<!['"])import\.meta\.url/g,JSON.stringify(pathToFileURL(parent).href));
prefix=prefix.replace(/let hostSource=fs\.readFileSync\([^;]+;/,()=>`let hostSource=${JSON.stringify(hostSource)};`)
  .replaceAll('prepareDocumentFlowFirestoreHost','prepareDocumentIntakeFirestoreHost');
const prepared=await import(url(prefix+'\nexport{source};'));
const once=(s,a,b)=>{assert.equal(s.split(a).length,2,'unique model adaptation '+a.slice(0,60));return s.replace(a,()=>b);};
let source=prepared.source;
source=once(source,'const witnessSource=buildDocumentFlowWitnessSource().source;',`const witnessSource=${JSON.stringify(built.witnessSource.replace(/^import .*;\n/gm,''))};`);
source="import {createDocumentIntakeRollbackWitnessPort} from '"+pathToFileURL(path.join(root,'tools/package6-document-intake-runtime-rollback.mjs'))+"';\n"+source;
source=once(source,"new Function('assert','captureDocumentCommitRequest','captureDocumentCommitResponse','documentCommitJournalReturn',",
  "new Function('assert','captureDocumentCommitRequest','captureDocumentCommitResponse','documentCommitJournalReturn','createDocumentIntakeRollbackWitnessPort',");
source=once(source,'(assert,captureDocumentCommitRequest,captureDocumentCommitResponse,documentCommitJournalReturn);',
  '(assert,captureDocumentCommitRequest,captureDocumentCommitResponse,documentCommitJournalReturn,createDocumentIntakeRollbackWitnessPort);');
source=once(source,'qualificationMaxAttempts:1});values=assembly.valueContract;','qualificationMaxAttempts:1,HttpsError:f.options.HttpsError});values=assembly.valueContract;');
source=once(source,'moduleChange=()=>{},txChange=()=>{}','moduleChange=()=>{},txChange=()=>{},rollbackPort=async()=>({})');
source=once(source,'this.id=++txSequence;txOwned.add(this);txChange(this);','this.id=++txSequence;this._requestTag="synthetic-"+this.id;txOwned.add(this);txChange(this);');
source=once(source,'this.reads++;return snap(ref.path);','this.reads++;this._transactionIdPromise??=Promise.resolve(Buffer.from([1,this.id]));return snap(ref.path);');
source=once(source,'this._databaseId=undefined;','this._databaseId=undefined;this.formattedName=database;this._traceUtil={startActiveSpan:(name,fn)=>fn()};');
source=once(source,"      assert.equal(method,'commit');", "      if(method==='rollback'){events.push('model-rollback-request');return rollbackPort();}\n      assert.equal(method,'commit');");
const retained='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/@google-cloud+firestore@9.3.1/node_modules/@google-cloud/firestore/build/src/';
const rollback=reviewDocumentIntakeRollbackSources({transaction:fs.readFileSync(retained+'transaction.js'),index:fs.readFileSync(retained+'index.js')}).rollbackSource;
source=once(source,"async rollback(){events.push('model-rollback');}",rollback.trim());
source="const trace_util_1={SPAN_NAME_TRANSACTION_ROLLBACK:'synthetic'},logger_1={logger(){}};\n"+source;
const {createDocumentHookHostFixture:fixture}=await import(url(source));
async function first(x){return x.db.runTransaction(async tx=>{const ref=x.db.doc(x.plan.intakePath);await tx.get(ref);tx.update(ref,{source:'synthetic-intake'});return 'original-result';});}
function denied(x,message='This PAL link is invalid.'){return new x.f.options.HttpsError('permission-denied',message);}
async function reject(x,error){return x.db.runTransaction(async tx=>{await tx.get(x.db.doc(x.plan.intakePath));throw error;});}

test('finite derivation pins original canonical source and keeps native/cleanup readiness false',()=>{
  for(const name of Object.keys(built.manifest.inputs))assert.throws(()=>buildDocumentIntakeTransactionSource(p=>p===name?Buffer.from('drift'):fs.readFileSync(new URL('../'+p,import.meta.url))));
  assert.equal(built.manifest.transactionCount,3);for(const key of ['executionReady','nativeQualified','ownershipCredit','cleanupReady'])assert.equal(built.manifest[key],false);
});

test('derived actual host preserves one witnessed update and two exact drained zero-write denials',async()=>{
  const x=await fixture();assert.equal(await first(x),'original-result');const before=x.counters().rpcs,lines=x.lines.length;
  for(const message of ['This PAL link is invalid.','This PAL packet is complete or closed.']){
    const error=denied(x,message);await assert.rejects(reject(x,error),actual=>actual===error);
    assert.equal(x.assembly.diagnostic().unsafe,false,JSON.stringify(x.assembly.diagnostic()));assert.equal(x.entry.diagnostic().unsafe,false,JSON.stringify(x.entry.diagnostic()));
  }
  assert.equal(x.counters().rpcs,before);assert.equal(x.lines.length,lines);assert.equal(x.events.filter(v=>v==='model-rollback-request').length,2);
  assert.equal(x.entry.diagnostic().completed,3);await x.ledger.validate();x.close();assert.equal(x.assembly.diagnostic().unsafe,false);
  const y=await fixture();await first(y);await assert.rejects(reject(y,denied(y)));await assert.rejects(reject(y,denied(y,'This PAL packet is complete or closed.')));
  const beforeFourth=y.counters().rpcs;await assert.rejects(first(y));assert.equal(y.counters().rpcs,beforeFourth);assert.equal(y.entry.diagnostic().unsafe,true);
});

test('wrong error identity message ordinal or staged write remains terminal',async()=>{
  for(const kind of ['identity','message','ordinal','write']){
    const x=await fixture();if(kind!=='ordinal')await first(x);
    const error=kind==='identity'?Object.assign(Error('This PAL link is invalid.'),{code:'permission-denied'}):denied(x,kind==='message'?'different':'This PAL link is invalid.');
    await assert.rejects(x.db.runTransaction(async tx=>{const ref=x.db.doc(x.plan.intakePath);await tx.get(ref);if(kind==='write')tx.update(ref,{marker:'must-not-commit'});throw error;}),actual=>actual===error);
    assert.equal(x.entry.diagnostic().unsafe,true);assert.throws(()=>x.close());
  }
});

test('public denial waits for rollback request and remains terminal when that request fails',async()=>{
  let resolve,started;const waiting=new Promise(r=>resolve=r),ready=new Promise(r=>started=r);
  const x=await fixture({rollbackPort:()=>{started();return waiting;}});await first(x);const error=denied(x);let finished=false;
  const operation=reject(x,error).catch(e=>{finished=true;assert.equal(e,error);});await ready;await Promise.resolve();await Promise.resolve();assert.equal(finished,false);
  resolve({});await operation;assert.equal(x.entry.diagnostic().unsafe,false);x.close();
  const y=await fixture({rollbackPort:async()=>{throw Error('SYNTHETIC_PRIVATE_ROLLBACK');}});await first(y);const original=denied(y);
  await assert.rejects(reject(y,original),e=>e===original);assert.equal(y.entry.diagnostic().unsafe,true);
  assert.doesNotMatch(JSON.stringify(y.assembly.diagnostic()),/SYNTHETIC_PRIVATE/);assert.throws(()=>y.close());
  let z;z=await fixture({rollbackPort:async()=>{Object.defineProperty(z.f.options.HttpsError.prototype,'unexpected',{value:true});return{};}});await first(z);
  const unchanged=denied(z);await assert.rejects(reject(z,unchanged),e=>e===unchanged);assert.equal(z.entry.diagnostic().unsafe,true);assert.throws(()=>z.close());
});
