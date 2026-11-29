// SOURCE ONLY. Specializes the existing reviewed content/version ledger for
// JR's exact three-record intake fixture. No SDK, transport, seed or cleanup.
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildDocumentFlowLedgerAdaptationSource} from './package6-document-flow-runtime-ledger-adaptation.mjs';
const pins=Object.freeze({
  'tools/package6-document-flow-runtime-ledger-adaptation.mjs':'d23703d0bbf14fd043a3a8828935596eb347c17e7612002c304a0e845b0e129b',
  'tools/package6-document-server-client-intake-fixture.mjs':'9980864854814af94fe57b286d375a121370fc423a09be3ee4434b9e3f2d0496',
  'tools/package6-upload-flow-runtime-plan.mjs':'b48254c894219a85b6b7d85fc5682240412eae796472319d0ff916bf6a48980e',
  'tests/security-emulator/package6-payroll-runtime-fixture.mjs':'e43a1ca4c3c6bf3b76c032daf7d0c759f588d0e01c5ef5e56b734cdecf1a8525'
});
const hash=v=>createHash('sha256').update(v).digest('hex');
const deny=()=>{throw Error('P6_INTAKE_LEDGER_SOURCE_DENIED');};
const once=(s,a,b)=>{if(s.split(a).length!==2)deny();return s.replace(a,()=>b);};
export function buildDocumentIntakeRuntimeLedgerSource(read=name=>fs.readFileSync(new URL('../'+name,import.meta.url))){
  const inputs=new Map();
  for(const [name,pin]of Object.entries(pins)){
    const bytes=read(name);if(!Buffer.isBuffer(bytes)||bytes.length>1048576||hash(bytes)!==pin)deny();inputs.set(name,bytes);
  }
  const base=buildDocumentFlowLedgerAdaptationSource(()=>inputs.get('tests/security-emulator/package6-payroll-runtime-fixture.mjs'));
  let source=base.source;
  source=once(source,"import {requireDocumentFlowJourneyPlan,exactDocumentFlowRecord} from './package6-document-flow-runtime-plan.mjs';",
    "import {exactDocumentFlowRecord} from './package6-document-flow-runtime-plan.mjs';\nimport {createDocumentServerClientIntakeFixture} from './package6-document-server-client-intake-fixture.mjs';");
  source=once(source,'export function createDocumentFlowRuntimeLedger({plan,db,isServerTimestamp:serverPort,isTimestamp:timePort,readTimestamp:readTimePort,isDelete:deletePort,earliestMillis}) {\n  requireDocumentFlowJourneyPlan(plan);',
`export function createDocumentIntakeRuntimeLedger({startedAtMs,db,Timestamp,serverTimestamp,isTimestamp:timePort,readTimestamp:readTimePort}) {
  const fixture=createDocumentServerClientIntakeFixture({startedAtMs}),plan=fixture.manifest,earliestMillis=startedAtMs;
  if(!serverTimestamp||typeof serverTimestamp!=='object'||types.isProxy(serverTimestamp))throw Error('P6_INTAKE_LEDGER_DENIED');
  const serverPort=value=>value===serverTimestamp,deletePort=()=>false;
  let absentChecked=false,absenceStarted=false;`);
  source=source.replaceAll('P6_DOCUMENT_LEDGER_DENIED','P6_INTAKE_LEDGER_DENIED');
  const first='  function admission(staged,seed){',last='  function begin(input){';
  if(source.split(first).length!==2||source.split(last).length!==2)deny();
  const old=first+source.split(first)[1].split(last)[0];
  source=once(source,old,`  // The expected records come from the same finite fixture as the client.
  const expectedSeeds=new Map(fixture.seedEntries(Timestamp).map(row=>[row.path,copyValue(row.data,false)]));
  const expectedUpdate=copyValue({...fixture.cases[1].data.payload,source:'public-guided-intake',updatedAt:serverTimestamp});
  function admission(staged,seed){
    if(seed){
      if(!absentChecked||staged.length!==3)return fail();
      for(const [i,row]of staged.entries()){
        if(row.path!==plan.seedPaths[i]||row.kind!=='create'||row.merge)return fail();
        assert.deepEqual(canonical(row.value),canonical(expectedSeeds.get(row.path)));
      }
    }else{
      if(applicationWrites||staged.length!==1)return fail();
      const row=staged[0];
      if(row.path!==plan.applicationWritePath||row.kind!=='update'||row.merge)return fail();
      // A server-time sentinel is accepted only by identity; a timestamp value
      // or lookalike object cannot substitute for the intended native transform.
      if(!isServerTimestamp(row.value.updatedAt))return fail();
      assert.deepEqual(canonical(row.value),canonical(expectedUpdate));
    }
    if(unsafe||closed)return fail();
    for(const row of staged)if(!allowed.has(row.path)){allowed.add(row.path);baseline.set(row.path,null);}
  }
`);
  source=once(source,'array(inputWrites,seed?1:plan.maxJourneyWritesPerCommit)','array(inputWrites,3)');
  source=once(source,'applicationWrites+staged.length>plan.maxApplicationWrites','applicationWrites+staged.length>1');
  source=once(source,'const commitTime=stamp(receipt.commitTime);',`const commitTime=stamp(receipt.commitTime);
      const bound=millis=>({seconds:Math.floor(millis/1000),nanoseconds:(millis%1000)*1000000});
      if(compare(commitTime,bound(startedAtMs))<0||compare(commitTime,bound(plan.notAfterMs))>0)return fail();`);
  source=once(source,'return Object.freeze({begin,observe,',`return Object.freeze({begin,observe,
    async verifyAbsent(){
      try{
        current();if(absenceStarted||seedStarted)return fail();absenceStarted=true;busy=true;
        for(const path of plan.seedPaths){const snap=await db.doc(path).get();
          if(unsafe||closed||snap.exists!==false)return fail();}
        absentChecked=true;
      }catch(error){unsafe=true;throw error;}finally{busy=false;}
    },`);
  source=once(source,'seeded,seedWrites,applicationWrites,operations,trackedPaths:',
    'seeded,seedWrites,applicationWrites,operations,absentChecked,trackedPaths:');
  new vm.Script(source.replace(/^import .*;\n/gm,'').replace(/^export /gm,''));
  return Object.freeze({source,manifest:Object.freeze({scope:'EXACT_THREE_INTAKE_RECORDS_ONE_ORDINARY_UPDATE_SOURCE_ONLY',
    inputs:pins,parentSourceSha256:base.manifest.sha256,sha256:hash(source),bundleSha256:base.manifest.bundleSha256,
    maxDocumentPaths:3,seedWrites:3,applicationWrites:1,maxCommitWrites:3,maxAuditPaths:0,storageObjects:0,
    nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false,
    missing:Object.freeze(['NATIVE_CREATE_IF_ABSENT_AND_UPDATE_DISPATCH','EXCLUSIVE_COMMIT_REQUEST_RESPONSE_WITNESS',
      'DURABLE_PREWRITE_JOURNAL','ISOLATED_BACKEND_AND_EXACT_SOURCE_PROVENANCE','APPROVED_VERSION_BOUND_CLEANUP_AND_SHUTDOWN'])})});
}
