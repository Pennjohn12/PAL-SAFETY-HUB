import test from 'node:test';
import assert from 'node:assert/strict';
import {receiveP6StorageMetadataResult as receive} from '../tools/package6-storage-metadata-result-receiver.mjs';

const prefix='P6_STORAGE_TARGET_METADATA_R01|',suffix='|DONE';
const fixture=()=>({status:'OBSERVED_METADATA_ONLY',phase:'POSTFLIGHT',primary:null,closure:null,postflight:null,evidence:null,diagnostic:{exitCode:0,stage:'COMPLETE'},
  processGroupAbsent:true,rootOwned:true,result:{project:'pal-safety-hub-staging',projectNumber:'123',metadataReads:2,
    buckets:[{name:'synthetic-bucket',projectNumber:'123',location:'US',retentionPolicy:{retentionPeriod:'100',isLocked:false}}],
    incomplete:false,targetSelected:false,writeAuthorized:false,cleanupAuthorized:false,deadlineEnforced:false,
    cancellationBounded:false,independentClosureVerified:false,executionReady:false,
    scope:'PROJECT_AND_BUCKET_METADATA_ONLY_NOT_CONTENTS_IAM_GRANTS_OR_WORKFLOW_ACCEPTANCE'},
  runtimeQualified:false,workflowAccepted:false,receiptState:'REQUIRES_MATCHING_TERMINAL_NO_EVIDENCE_ERROR'});
const frame=report=>prefix+JSON.stringify(report)+suffix+'\n';
const denied=value=>assert.throws(()=>receive(value),/^Error: P6_METADATA_RECEIVER_DENIED$/);

test('complete terminal report is validated and frozen without promoting authenticity or runtime authority',()=>{
  const report=fixture(),result=receive({terminal:frame(report)});
  assert.deepEqual(result.report,report);assert.equal(result.persistedReportMatched,false);
  for(const key of ['sourceAuthenticated','promptVerified','diskReadbackVerified','runtimeQualified','workflowAccepted'])assert.equal(result[key],false);
  for(const object of [result,result.report,result.report.result,result.report.diagnostic,result.report.result.buckets,result.report.result.buckets[0],result.report.result.buckets[0].retentionPolicy])assert.ok(Object.isFrozen(object));
  assert.throws(()=>{result.report.result.buckets[0].name='other';},TypeError);
  assert.deepEqual(receive({terminal:frame(report).slice(0,-1)}).report,report);
});

test('terminal evidence is mandatory and optional persisted text must match structured content',()=>{
  const report=fixture(),persisted=JSON.stringify(report)+'\n',terminal=frame(report);
  denied({persisted});denied({terminal:undefined,persisted});denied({terminal:'',persisted});denied({terminal:terminal.slice(0,-7),persisted});
  const result=receive({terminal,persisted});assert.equal(result.persistedReportMatched,true);assert.equal(result.diskReadbackVerified,false);
  // Equivalent field ordering is a structured match, not a byte-match claim.
  const reordered=Object.fromEntries(Object.entries(report).reverse());
  reordered.result=Object.fromEntries(Object.entries(report.result).reverse());
  assert.equal(receive({terminal,persisted:JSON.stringify(reordered)}).persistedReportMatched,true);
  const changed=fixture();changed.result.incomplete=true;denied({terminal,persisted:JSON.stringify(changed)});
  denied({terminal,persisted:undefined});denied({terminal,persisted:'{}'});
});

test('a final STOP or incomplete closure overrides any earlier success-shaped saved receipt',()=>{
  const old=fixture(),persisted=JSON.stringify(old);
  for(const delta of [{status:'STOP',evidence:'RESULT_WRITE',result:null},{status:'STOP',postflight:'POSTFLIGHT',result:null},
    {primary:'WORKER_DEADLINE'},{closure:'PIPE_EXIT_UNVERIFIED'},{processGroupAbsent:false},{rootOwned:false},
    {phase:'RUN'},{evidence:'RESULT_WRITE'}])denied({terminal:frame({...fixture(),...delta}),persisted});
  for(const terminal of [prefix+'STOP|BOOTSTRAP'+suffix,prefix+'STOP|OUTPUT_CAP'+suffix])denied({terminal,persisted});
});

test('framing, size, duplicate keys, extra fields and false success flags fail closed',()=>{
  const good=frame(fixture());
  for(const terminal of [' '+good,good+'\n',good.replace(/\n$/,'\r\n'),good+good,good+'prompt',good.slice(1),'x'.repeat(32769),
    prefix+JSON.stringify({...fixture(),extra:'SYNTHETIC_RAW_TOKEN'})+suffix,
    good.replace('{"status":','{"discarded":"SYNTHETIC_RAW_TOKEN","status":'),
    good.replace('{"status":','{"status":"SYNTHETIC_RAW_TOKEN","status":'),
    good.replace('"metadataReads":2','"metadataReads":2.0'),
    good.replace('"status":','"sta\\u0074us":'),good.replace('{"status":','{ "status":')])denied({terminal});
  for(const delta of [{runtimeQualified:true},{workflowAccepted:true},{receiptState:'COMPLETE'},{processGroupAbsent:'true'},{primary:false}])denied({terminal:frame({...fixture(),...delta})});
  const unknown=fixture();unknown.result.extra='SYNTHETIC_RAW_TOKEN';denied({terminal:frame(unknown)});
  const authority=fixture();authority.result.executionReady=true;denied({terminal:frame(authority)});
  // UTF-8 cap is measured in bytes, not only JavaScript character count.
  const wide=prefix+JSON.stringify({...fixture(),extra:'é'.repeat(16000)})+suffix;
  assert.ok(wide.length<32768);assert.ok(Buffer.byteLength(wide)>32768);denied({terminal:wide});
  denied({terminal:good,persisted:'x'.repeat(32769)});
});

test('invalid inputs and provider-like getters produce only a fixed error without reading raw properties',()=>{
  let reads=0;const raw={get message(){reads++;throw Error('SYNTHETIC_RAW_TOKEN');}};
  const accessor={get terminal(){reads++;throw raw;}};
  for(const value of [null,[],{},accessor,{terminal:Buffer.from(frame(fixture()))},{terminal:frame(fixture()),extra:true},
    new Proxy({},{getPrototypeOf(){throw raw;}})])denied(value);
  assert.equal(reads,0);
});

 test('missing or unsuccessful diagnostic cannot be accepted as observed metadata',()=>{
  const absent=fixture();delete absent.diagnostic;denied({terminal:frame(absent)});
  for(const diagnostic of [null,{}, {exitCode:1,stage:'COMPLETE'}, {exitCode:0,stage:'NOT_OBSERVED'}, {exitCode:'0',stage:'COMPLETE'}, {exitCode:0,stage:'COMPLETE',extra:'PRIVATE'}, {exitCode:0}, {stage:'COMPLETE'}])denied({terminal:frame({...fixture(),diagnostic})});
 });
