// One complete finite intake MODEL, reusing all actual source derivatives and
// the established native-shaped memory backend. No SDK graph/process/real IO.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {buildDocumentIntakeRuntimeLedgerSource} from '../tools/package6-document-intake-runtime-ledger-source.mjs';
import {buildDocumentIntakeRuntimeBindingSource} from '../tools/package6-document-intake-runtime-binding-source.mjs';
const root=fileURLToPath(new URL('../',import.meta.url));
const parent=path.join(root,'tests/package6-document-intake-runtime-transaction-source.test.mjs'),text=fs.readFileSync(parent,'utf8');
assert.equal(createHash('sha256').update(text).digest('hex'),'69980d65e58b4a43e279d9777cc4b4beec8f63d942edca534141275f4f2eaa3f');
const cut=text.indexOf('\nconst {createDocumentHookHostFixture:fixture}=await import(');assert.ok(cut>0);
let prefix=text.slice(0,cut).replace(/(?<!['"])import\.meta\.url/g,JSON.stringify(pathToFileURL(parent).href));
prefix=prefix.replace(/from '\.\.\/tools\/([^']+)'/g,(_,name)=>`from '${pathToFileURL(path.join(root,'tools',name))}'`);
const dataUrl=s=>'data:text/javascript;base64,'+Buffer.from(s).toString('base64');
const prepared=await import(dataUrl(prefix+'\nexport{source};'));
const once=(s,a,b)=>{assert.equal(s.split(a).length,2,'unique composition '+a.slice(0,60));return s.replace(a,()=>b);};
let source=prepared.source;
source=once(source,'rollbackPort=async()=>({})','rollbackPort=async()=>({}),onController=()=>{}');
const bindingBuild=buildDocumentIntakeRuntimeBindingSource(),ledgerBuild=buildDocumentIntakeRuntimeLedgerSource();
const strip=s=>s.replace(/^import .*;\n/gm,'').replace(/^export /gm,'');
source="import {createDocumentIntakeRuntimeController} from '"+pathToFileURL(path.join(root,'tools/package6-document-intake-runtime-controller.mjs'))+"';\n"+source;
source="import {createDocumentServerClientIntakeFixture} from '"+pathToFileURL(path.join(root,'tools/package6-document-server-client-intake-fixture.mjs'))+"';\n"+source;
source="import {withPayrollWitness} from '"+pathToFileURL(path.join(root,'tests/security-emulator/package6-payroll-commit-witness.mjs'))+"';\n"+source;
source=once(source,"const {createDocumentFlowOperationBinding}=await load('tools/package6-document-flow-runtime-operation-binding.mjs');",
  `const createDocumentFlowOperationBinding=new Function('types','withPayrollWitness',${JSON.stringify(strip(bindingBuild.bindingSource)+';return createDocumentIntakeOperationBinding;')})(types,withPayrollWitness);`);
source=once(source,'const ledgerSource=buildDocumentFlowLedgerAdaptationSource().source;',`const ledgerSource=${JSON.stringify(ledgerBuild.source)};`);
source=once(source,"'requireDocumentFlowJourneyPlan','exactDocumentFlowRecord'","'createDocumentServerClientIntakeFixture','exactDocumentFlowRecord'");
source=once(source,'return createDocumentFlowRuntimeLedger;','return createDocumentIntakeRuntimeLedger;');
source=once(source,'(assert,isDeepStrictEqual,types,requireDocumentFlowJourneyPlan,exactDocumentFlowRecord,planUploadFlowExpectedRecord);',
  '(assert,isDeepStrictEqual,types,createDocumentServerClientIntakeFixture,exactDocumentFlowRecord,planUploadFlowExpectedRecord);');
source=once(source,'  const plan=prepareDocumentFlowJourneyPlan(', '  const startedAtMs=Date.now(),contract=createDocumentServerClientIntakeFixture({startedAtMs});\n  const plan=prepareDocumentFlowJourneyPlan(');
source=once(source,'static fromDate(date){return this.fromMillis(date.getTime());}', 'static fromDate(date){return this.fromMillis(date.getTime());}static fromProto(value){return new Timestamp(Number(value.seconds??0),value.nanos??0);}');
source=once(source,'records.delete(plan.vaultPath);','records.delete(plan.vaultPath);records.clear();');
source=once(source,'const epoch=Math.floor(Date.now()/1000),time=()=>new Timestamp(epoch,revision++);',
  'const time=()=>{const t=Timestamp.fromMillis(startedAtMs);t._nanoseconds+=revision++;return t;};');
source=once(source,"  const journal=createDocumentFlowJourneyJournal(plan,{openSync:()=>7,writeSync(fd,bytes){assert.equal(fd,7);lines.push(bytes.toString());events.push('journal-write');return bytes.length;},fsyncSync(){events.push('journal-fsync');},closeSync(){}});",'  let journal,factory,witness;let descriptorCloses=0;');
source=once(source,'class WriteBatch{constructor(firestore){this._firestore=firestore;this._serializer=new Serializer(firestore);this._ops=[];this._committed=false;}}',
  `class WriteBatch{constructor(firestore){this._firestore=firestore;this._serializer=new Serializer(firestore);this._ops=[];this._committed=false;}
    create(ref,value){this._ops.push({kind:'create',path:ref.path,value,merge:false});return this;}
    commit(){this._committed=true;return db.request('commit',requestFor(this._ops));}}`);
source=once(source,'const assembly=prepareDocumentIntakeFirestoreHost({db,modules,qualificationMaxAttempts:1,HttpsError:f.options.HttpsError});values=assembly.valueContract;', 'let assembly;');
const start=source.indexOf('  ledger=createLedger({plan,db,'),end=source.indexOf('  f.options.getFirestore=',start);assert.ok(start>0&&end>start);
source=source.slice(0,start)+`
  const createWriter=new Function(${JSON.stringify(strip(bindingBuild.writerSource)+';return createDocumentIntakeJournalWriter;')})();
  const env={GCLOUD_PROJECT:plan.project,GOOGLE_CLOUD_PROJECT:plan.project,FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095',METADATA_SERVER_DETECTION:'none',PAL_APPROVED_P6_UPLOAD_FLOW:'CONTROL_ROOM_ONE_RUN'};
  const controller=createDocumentIntakeRuntimeController({startedAtMs,db,modules,HttpsError:f.options.HttpsError,env,now:Date.now,assertScope:()=>true,
    io:{openSync(file,flags,mode){assert.equal(file,${JSON.stringify(bindingBuild.manifest.file)});assert.equal(flags,'wx');assert.equal(mode,0o600);return 7;},
      writeSync(fd,bytes){assert.equal(fd,7);lines.push(bytes.toString());events.push('journal-write');return bytes.length;},fsyncSync(){events.push('journal-fsync');},closeSync(){descriptorCloses++;}},
    factories:{prepareHost(input){assembly=prepareDocumentIntakeFirestoreHost(input);values=assembly.valueContract;return assembly;},
      createLedger(input){ledger=createLedger(input);return ledger;},createBinding(input){binding=createDocumentFlowOperationBinding(input);return binding;},
      createWriter:input=>createWriter({...input,file:${JSON.stringify(bindingBuild.manifest.file)}}),installWitness(...args){witness=installWitness(...args);return witness;}}});
  onController(controller,()=>descriptorCloses);await controller.prepare();
`+source.slice(end);
source=once(source,'  return {assembly,modules,classes:', '  return {controller,contract,Timestamp,descriptorCloses:()=>descriptorCloses,assembly,modules,classes:');
source=once(source,'assembly.close();binding.close();ledger.close();journal.close();','controller.close();');
const {createDocumentHookHostFixture:fixture}=await import(dataUrl(source));
async function run(x,row){try{return{data:await x.f.routes[row.route]({data:row.data})};}catch(error){return{code:'functions/'+error.code};}}

test('complete current eight-case intake uses one source controller and exact seed/write/denial accounting',async()=>{
  const x=await fixture();x.f.enable();assert.equal(x.controller.database(),x.db);
  for(const row of x.contract.cases)x.contract.assertOutcome(row.id,await run(x,row));
  const final=await x.controller.validate();assert.deepEqual([final.seedWrites,final.applicationWrites,final.commits,final.transactions],[3,1,2,3]);
  x.contract.assertFinalSnapshots([...x.records].map(([path,data])=>({path,data})),v=>v instanceof x.Timestamp);
  assert.equal(x.records.size,3);assert.equal(x.lines.length,5);assert.equal(x.events.filter(v=>v==='model-rollback-request').length,2);
  assert.equal(x.assembly.diagnostic().claimedTransactions,3);assert.equal(x.assembly.diagnostic().allocatedBatches,4);
  assert.equal(x.controller.diagnostic().executionReady,false);x.close();assert.equal(x.descriptorCloses(),1);
  assert.equal(x.controller.diagnostic().unsafe,false);assert.throws(()=>x.controller.database());
});

test('a failed native-shaped rollback prevents final acceptance and leaves closure uncertainty explicit',async()=>{
  const x=await fixture({rollbackPort:async()=>{throw Error('SYNTHETIC_ROLLBACK_UNCERTAIN');}});x.f.enable();
  for(const row of x.contract.cases.slice(0,5))x.contract.assertOutcome(row.id,await run(x,row));
  assert.throws(()=>x.controller.assertReady());await assert.rejects(x.controller.validate());
  assert.equal(x.counters().rpcs,2);assert.equal(x.records.size,3);assert.equal(x.lines.length,5);
  assert.throws(()=>x.close());assert.equal(x.descriptorCloses(),1);assert.equal(x.controller.diagnostic().cleanupReady,false);
});

test('reentrant preparation cannot clear the first pending operation or close its journal early',async()=>{
  let controller,closes,release,reached;
  const begun=new Promise(resolve=>{reached=resolve;}),gate=new Promise(resolve=>{release=resolve;});
  const operation=fixture({onController(c,count){controller=c;closes=count;},moduleChange(modules){
    const prototype=modules['reference/document-reference.js'].DocumentReference.prototype,original=prototype.get;
    prototype.get=async function(...args){reached();await gate;return Reflect.apply(original,this,args);};
  }});
  await begun;await assert.rejects(controller.prepare());
  assert.equal(controller.diagnostic().busy,true);assert.throws(()=>controller.close());assert.equal(closes(),0);
  release();await assert.rejects(operation);assert.equal(controller.diagnostic().busy,false);
  assert.throws(()=>controller.close());assert.equal(closes(),1);
});
