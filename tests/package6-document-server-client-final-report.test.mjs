// Actual generated entry report with the existing memory-only composition.
// No pipe, file write, SDK, native hook, subprocess or network execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {createDocumentServerClientFinalDecoder as decoder} from '../tools/package6-document-server-client-final-report.mjs';
const file=new URL('./package6-document-server-client-entry-source.test.mjs',import.meta.url),raw=fs.readFileSync(file);
assert.equal(createHash('sha256').update(raw).digest('hex'),'d829904713627a00313e87eb9e921732cefb06221d33cde9a08e12dfb810b22f');
let prefix=raw.toString().split('\ntest(')[0].replaceAll('import.meta.url',JSON.stringify(file.href));
prefix=prefix.replace(/from '\.\.\/tools\/([^']+)'/g,(_,name)=>`from '${new URL('../tools/'+name,import.meta.url).href}'`);
const {setup}=await import('data:text/javascript;base64,'+Buffer.from(prefix+'\nexport {setup};').toString('base64'));
const success=setup(),report=await success.run(success.input),encoded=Buffer.from(JSON.stringify(report)+'\n');
const expected={nonce:report.nonce,processId:report.processId,startedAtMs:report.startedAtMs};
const read=row=>{const d=decoder(expected);d.push(Buffer.from(JSON.stringify(row)+'\n'));return d.finish();};
test('actual generated entry report binds expected association and one fragmented bounded EOF',()=>{
  const d=decoder(expected);d.push(encoded.subarray(0,17));d.push(encoded.subarray(17,101));d.push(encoded.subarray(101));
  const result=d.finish();assert.equal(result.sourceContractComplete,true);assert.equal(result.matchedCases,8);
  assert.equal(result.nativeQualified,false);assert.equal(result.ownershipCredit,false);assert.equal(result.processShutdownProven,false);
  for(const key of ['nonce','processId','startedAtMs','raw','report'])assert.equal(Object.hasOwn(result,key),false);
  assert.throws(d.finish,/DENIED/);assert.throws(()=>d.push(Buffer.from('x')),/DENIED/);
});
test('partial duplicate trailing noncanonical UTF8 or excessive stdout cannot be accepted',()=>{
  for(const bytes of [encoded.subarray(0,encoded.length-1),Buffer.concat([encoded,encoded]),Buffer.concat([encoded,Buffer.from('x')]),
    Buffer.from(JSON.stringify(report)+' \n'),Buffer.from('{"version":1,'+JSON.stringify(report).slice(1)+'\n'),
    Buffer.from([0xff,10]),Buffer.alloc(2049,32)]){
    assert.throws(()=>{const d=decoder(expected);d.push(bytes);d.finish();},/DENIED/);
  }
  const d=decoder(expected);d.push(encoded);assert.throws(()=>d.push(Buffer.from('\n')),/DENIED/);assert.throws(d.finish,/DENIED/);
  const p=decoder(expected);assert.throws(()=>p.push(new Proxy(encoded,{get(){throw Error('proxy trap must not run');}})),/DENIED/);
});
test('unknown fields wrong association invented native credit and failure-as-success reject',()=>{
  for(const change of [{nonce:'0'.repeat(32)},{processId:report.processId+1},{startedAtMs:report.startedAtMs+1},
    {unknown:true},{nativeQualified:true},{ownershipCredit:true},{processShutdownProven:true},{pairedReceipts:7},
    {phase:'WORKER'},{networkRestored:false},{closureFailures:['IPC_CLOSE']},{state:'FAILED'}])
    assert.throws(()=>read({...report,...change}),/DENIED/);
});
test('actual worker failure remains a sanitized failure and never becomes native acceptance',async()=>{
  const failed=setup({extraComponent:true});await assert.rejects(failed.run(failed.input),/ENTRY_FAILED/);
  const row=failed.reports[0],d=decoder({nonce:row.nonce,processId:row.processId,startedAtMs:row.startedAtMs});
  d.push(Buffer.from(JSON.stringify(row)+'\n'));const result=d.finish();
  assert.equal(result.sourceContractComplete,false);assert.equal(result.matchedCases,0);assert.equal(result.failurePhase,'WORKER');
  assert.equal(result.ipcClosed,true);assert.equal(result.networkRestored,true);assert.equal(result.nativeQualified,false);
  const late=read({...report,state:'FAILED',networkRestored:false,closureFailures:['NETWORK_CLOSE']});
  assert.equal(late.matchedCases,8);assert.equal(late.sourceContractComplete,false);assert.equal(late.nativeQualified,false);
});
