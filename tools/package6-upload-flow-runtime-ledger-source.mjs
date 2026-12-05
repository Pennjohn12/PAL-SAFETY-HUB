// SOURCE preparation only. Never imports an SDK, constructs a client, writes a
// journal/record/object or authorizes cleanup. Native qualification is UNRUN.
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
const PIN='e43a1ca4c3c6bf3b76c032daf7d0c759f588d0e01c5ef5e56b734cdecf1a8525';
const fail=()=>{throw Error('P6_UPLOAD_LEDGER_SOURCE_DENIED');};
const once=(source,before,after)=>{if(source.split(before).length!==2)return fail();return source.replace(before,()=>after);};
export function buildUploadFlowLedgerSource(read=()=>fs.readFileSync(new URL('../tests/security-emulator/package6-payroll-runtime-fixture.mjs',import.meta.url))){
  const bytes=read();if(!Buffer.isBuffer(bytes)||bytes.length!==16919||createHash('sha256').update(bytes).digest('hex')!==PIN)return fail();
  const original=bytes.toString('utf8').replace(/\r\n/g,'\n'),start=original.indexOf('export function createPayrollRuntimeLedger(');
  if(start<0)return fail();
  let source=original.slice(start);
  source=once(source,'export function createPayrollRuntimeLedger({fixture:f,db,witness,isServerTimestamp,isIncrement,isTimestamp,readTimestamp,earliestMillis,onAdmitPath=()=>{}}){',
    'function createUnderlyingUploadRuntimeLedger({fixture:f,db,witness,isServerTimestamp,isIncrement,isTimestamp,readTimestamp,isDelete,earliestMillis,onAdmitPath,assertCleanupOpen}){');
  source=once(source,"assert.match(path,/^sensitiveVaultAuditEvents\\/[a-f0-9-]{36}$/);assert.ok(auditPaths.size<f.maxAuditPaths);",
    'uploadFlowDocumentPaths(f.plan,path);assert.ok(auditPaths.size<f.maxAuditPaths);');
  source=once(source,'onAdmitPath(path);auditPaths.add(path);',
    'assert.equal(onAdmitPath(path),true);auditPaths.add(path);');
  source=once(source,'const auditPaths=new Set();','let seeded=false,seedStarted=false;const auditPaths=new Set();');
  source=once(source,"  const ref=path=>{allow(path);const native=db.doc(path);return {path,id:native.id,get:()=>native.get(),collection:name=>({doc:id=>ref(path+'/'+name+'/'+id)})};};\n  function actualRef(r){assert.ok(allowed.has(r.path));return db.doc(r.path);}",`
  const references=new WeakMap();
  const ref=path=>{
    // A merely constructed replay UUID is proposed, not admitted or owned.
    if(!allowed.has(path))uploadFlowDocumentPaths(f.plan,path);
    const native=db.doc(path),result={path,id:native.id,
      get:()=>{assert.equal(seeded,true);assert.ok(allowed.has(path));return native.get();},
      update:async value=>{
        assert.equal(seeded,true);assert.ok(allowed.has(path));
        planUploadFlowExpectedRecord({previous:baseline.get(path),kind:'update',value,merge:false},{isDelete,isServerTimestamp,isTimestamp});
        const settled=await scoped(()=>native.update(value));
        await bind([{kind:'update',path,value,merge:false}],settled.receipt);
        return settled.result;
      },collection:name=>({doc:id=>ref(path+'/'+name+'/'+id)})};
    references.set(result,{path,native});return Object.freeze(result);
  };
  function actualRef(r){const bound=references.get(r);assert.ok(bound&&allowed.has(bound.path));return bound.native;}
`);
  source=once(source,'for(const [i,{kind,path,value}]of staged.entries())',
    'for(const [i,{kind,path,value,merge=false}]of staged.entries())');
  source=once(source,"const previous=baseline.get(path),expected=kind==='update'?{...previous,...value}:value;",
    "const previous=baseline.get(path),expected=planUploadFlowExpectedRecord({previous,kind,value,merge},{isDelete,isServerTimestamp,isTimestamp});");
  source=once(source,"if(kind==='update'&&!Object.hasOwn(value,k))",
    "if((kind==='update'||merge)&&!Object.hasOwn(value,k))");
  source=once(source,"const stage=(kind,r,value)=>{assert.ok(allowed.has(r.path));writing=true;if(interrupt&&attempt.length+1===interrupt)throw Error('P6_SYNTHETIC_INTERRUPTION');attempt.push({kind,path:r.path,value});tx[kind](actualRef(r),value);};",`
      const stage=(kind,r,value,options)=>{
        const bound=references.get(r);assert.ok(bound);const path=bound.path;
        assert.ok(attempt.length<3&&!attempt.some(row=>row.path===path));
        const merge=options!==undefined;
        if(merge){assert.equal(kind,'set');assert.deepEqual(options,{merge:true});}
        const previous=baseline.has(path)?baseline.get(path):null;
        planUploadFlowExpectedRecord({previous,kind,value,merge},{isDelete,isServerTimestamp,isTimestamp});
        // A dynamic event must be create-only, durably planned BEFORE dispatch.
        if(!allowed.has(path)){assert.equal(kind,'create');allow(path);}
        writing=true;if(interrupt&&attempt.length+1===interrupt)throw Error('P6_SYNTHETIC_INTERRUPTION');
        attempt.push({kind,path,value,merge});
        if(merge)tx.set(actualRef(r),value,{merge:true});else tx[kind](actualRef(r),value);
      };
`);
  source=once(source,"set:(r,v)=>stage('set',r,v)","set:(r,v,options)=>stage('set',r,v,options)");
  source=once(source,'const capture={doc:ref,','const capture={projectId:f.plan.project,doc:ref,');
  source=once(source,'runTransaction:async(callback,settings)=>{','runTransaction:async(callback,settings)=>{assert.equal(seeded,true);');
  source=once(source,'async seed(){const snapshots=',
    'async seed(){assert.equal(seedStarted,false);seedStarted=true;const snapshots=');
  source=once(source,"await bind([...f.seed].map(([path,value])=>({kind:'create',path,value})),settled.receipt);},",
    "await bind([...f.seed].map(([path,value])=>({kind:'create',path,value})),settled.receipt);seeded=true;},");
  source=once(source,'async changeSeed(path,row){assert.ok(f.seed.has(path));',
    'async changeSeed(path,row){assert.equal(seeded,true);assert.ok(f.seed.has(path));');
  source=once(source,'async validate(){assert.equal(witnessUnsafe,false);',
    'async validate(){assert.equal(seeded,true);assert.equal(witnessUnsafe,false);');
  source=once(source,'async cleanup(){',`async cleanup(){
      const cleanupRead=async path=>{assertCleanupOpen();const result=await db.doc(path).get();assertCleanupOpen();return result;};`);
  source=once(source,'for(let i=0;i<2;i++)for(const path of allowed){const s=await db.doc(path).get();',
    'for(let i=0;i<2;i++)for(const path of allowed){const s=await cleanupRead(path);');
  source=once(source,'read:async p=>{assert.ok(allowed.has(p));const s=await db.doc(p).get();',
    'read:async p=>{assert.ok(allowed.has(p));const s=await cleanupRead(p);');
  source=once(source,'remove:p=>{assert.ok(allowed.has(p));return db.doc(p).delete({lastUpdateTime:versions.get(p)});}',
    'remove:async p=>{assertCleanupOpen();assert.ok(allowed.has(p));const result=await db.doc(p).delete({lastUpdateTime:versions.get(p)});assertCleanupOpen();return result;}');
  // Cleanup is still gated by full manifest/content/version and witness closure.
  // A failed seed is not silently retried or promoted to a seeded fixture.
  source=`import assert from 'node:assert/strict';
import {isDeepStrictEqual} from 'node:util';
import {cleanupOwnedManifest} from '../tests/rules-affected-keys-fixture-ownership.mjs';
import {withPayrollWitness,safePayrollErrorCode,safePayrollErrorFrame} from '../tests/security-emulator/package6-payroll-commit-witness.mjs';
import {validateUploadFlowWritePaths,uploadFlowDocumentPaths,planUploadFlowExpectedRecord} from './package6-upload-flow-runtime-plan.mjs';
${source}
// The native observer/transport and journal durability must be independently
// qualified. Supplying synthetic ports never establishes deletion authority.
export function createUploadFlowRuntimeLedger({plan,db,witness,isServerTimestamp,isIncrement,isTimestamp,readTimestamp,isDelete,earliestMillis,journal,assertCleanupOpen=()=>{}}){
  validateUploadFlowWritePaths(plan,[]);
  assert.equal(db.projectId,plan.project);
  assert.ok(journal&&typeof journal.reserveAuditWrite==='function');
  assert.ok([isServerTimestamp,isIncrement,isTimestamp,readTimestamp,isDelete,assertCleanupOpen].every(fn=>typeof fn==='function'));
  assert.ok(Number.isSafeInteger(earliestMillis)&&earliestMillis>=0);
  const fixture={plan,owner:plan.owner,fixedPaths:[...plan.fixedPaths],seed:new Map(plan.seeds.map(row=>[row.path,row.data])),maxAuditPaths:plan.maxWrittenAuditPaths};
  return createUnderlyingUploadRuntimeLedger({fixture,db,witness,isServerTimestamp,isIncrement,isTimestamp,readTimestamp,isDelete,earliestMillis,
    onAdmitPath:path=>journal.reserveAuditWrite(path),assertCleanupOpen});
}
`;
  new vm.Script(source.replace(/^import .*;\r?\n/gm,'').replace(/^export /gm,''));
  return Object.freeze({source,manifest:Object.freeze({baseSha256:PIN,sha256:createHash('sha256').update(source).digest('hex'),
    nativeQualified:false,executionReady:false,cleanupReady:false,maxDocumentPaths:5,maxRequestWrites:3,
    remaining:'NATIVE_HOST_OBJECT_WITNESS_DURABLE_JOURNAL_AND_INDEPENDENT_SHUTDOWN_UNQUALIFIED'})});
}
