// Source/GO model only. No native process, ACL, C#, hooks, timers or SDK run.
import test from 'node:test';import assert from 'node:assert/strict';import vm from 'node:vm';import {EventEmitter} from 'node:events';import {createHash} from 'node:crypto';
import {buildDocumentSessionCollectionSupervisorSource as build} from '../tools/package6-document-session-collection-supervisor-source.mjs';
const built=build(),hash=b=>createHash('sha256').update(b).digest('hex'),nonce='1'.repeat(64);
async function fixture(options={}){
 const text=Buffer.from(built.plan.files.find(f=>f.path==='package6-document-session-collection-runner.generated.mjs').base64,'base64').toString();
 const bootstrap=text.slice(text.indexOf('// Future child bootstrap:'));
 const plan=JSON.parse(JSON.stringify(built.plan));if(options.badScope)plan.network='ALLOW';
 const bytes=Buffer.from(JSON.stringify(plan)),calls=[],writes=new Map(),handles=new Map();let next=1;
 const stdin=new EventEmitter();stdin.setEncoding=()=>{};stdin.pause=()=>{};
 const process={pid:101,ppid:100,execPath:built.plan.node,stdin,exitCode:undefined,exit(code){calls.push(['exit',code]);},stdout:{write(text,done){calls.push(['stdout',text]);done?.(options.flushFailure?Error('private'):undefined);}},stderr:{write(text){calls.push(['stderr',text]);}}};
 const fs={lstatSync:()=>({isFile:()=>true,isSymbolicLink:()=>!!options.alias,size:bytes.length}),realpathSync:p=>p,readFileSync:()=>bytes,
  openSync(path,mode){assert.equal(mode,'wx');if(options.receiptFailure)throw Error('private path');assert.ok(!writes.has(path));handles.set(next,path);return next++;},
  writeFileSync(fd,value){writes.set(handles.get(fd),String(value));},fsyncSync(){},closeSync(){}};
 const timers={setTimeout(fn,ms){assert.equal(ms,2000);calls.push(['schedule']);return 1;},clearTimeout(token){assert.equal(token,1);calls.push(['cancel']);}};
 const context=vm.createContext({Buffer,createHash,Date:{parse:Date.parse,now:()=>options.late?Date.parse(built.plan.stopUtc):Date.parse('2026-11-17T09:00:00Z')},collectDocumentSessionClasses:async input=>{calls.push(['collect',input]);if(options.collectionFailure)throw Error('private SDK');return {scope:'COLLECTION_ONLY',dataOperations:0};}});
 const helperRow=built.plan.files.find(f=>f.path==='package6-document-session-collection-exit.generated.mjs');
 const helper=new vm.SourceTextModule(Buffer.from(helperRow.base64,'base64').toString(),{context});await helper.link(()=>{throw Error('unexpected');});await helper.evaluate();
 const m=new vm.SourceTextModule(bootstrap,{context});await m.link(spec=>{
  if(spec.endsWith('collection-exit.generated.mjs'))return helper;
  const values=spec==='node:fs'?{default:fs}:spec==='node:process'?{default:process}:spec==='node:timers'?timers:null;assert.ok(values,spec);
  return new vm.SyntheticModule(Object.keys(values),function(){for(const [k,v]of Object.entries(values))this.setExport(k,v);},{context});
 });const evaluation=m.evaluate();
 return {calls,writes,process,async go(line){stdin.emit('data',line??`GO ${hash(bytes)} ${nonce}\n`);await evaluation;},hash:hash(bytes)};
}
test('actual LF GO gates receipt collection result and qualified two-second flush model',async()=>{
 const f=await fixture();assert.equal(f.calls.length,0);assert.equal(f.writes.size,0);await f.go();
 const collect=f.calls.find(x=>x[0]==='collect');assert.ok(collect);assert.equal(collect[1].runnerSha256,built.plan.files.find(x=>x.path.includes('collection-runner.generated')).sha256);
 const receipt=JSON.parse([...f.writes].find(([path])=>path.endsWith('child.pid.json'))[1]);assert.equal(receipt.nonce,nonce);assert.equal(receipt.planSha256,f.hash);assert.equal(receipt.pid,101);assert.equal(f.writes.size,2);
 assert.deepEqual(f.calls.filter(x=>x[0]==='exit'),[['exit',0]]);assert.equal(f.calls.find(x=>x[0]==='stdout')[1],'P6_COLLECTION_PASS|COLLECTION_ONLY|NO_DATA\n');
});
for(const option of ['badScope','alias','late','receiptFailure'])test('bootstrap denies '+option+' before collection',async()=>{const f=await fixture({[option]:true});await f.go();assert.equal(f.calls.some(x=>x[0]==='collect'),false);assert.equal(f.process.exitCode,1);assert.equal(f.calls.find(x=>x[0]==='stderr')[1],'P6_COLLECTION_FAILED|EVIDENCE_RETAINED\n');});
test('wrong GO hash and malformed GO cannot dispatch collection',async()=>{for(const line of [`GO ${'0'.repeat(64)} ${nonce}\n`,'bad\n']){const f=await fixture();await f.go(line);assert.equal(f.calls.some(x=>x[0]==='collect'),false);assert.equal(f.process.exitCode,1);}});
test('collection failure does not emit a success marker or result file',async()=>{const f=await fixture({collectionFailure:true});await f.go();assert.equal(f.writes.size,1);assert.equal(f.calls.some(x=>x[0]==='stdout'),false);assert.equal(f.process.exitCode,1);});
test('flush failure preserves nonzero modeled process exit',async()=>{const f=await fixture({flushFailure:true});await f.go();assert.deepEqual(f.calls.filter(x=>x[0]==='exit'),[['exit',1]]);});
test('all exact candidate payload pins match and every module parses without linking',()=>{assert.equal(built.plan.files.length,36);for(const row of built.plan.files){const bytes=Buffer.from(row.base64,'base64');assert.equal(bytes.length,row.bytes);assert.equal(hash(bytes),row.sha256);new vm.SourceTextModule(bytes.toString());}assert.equal(hash(JSON.stringify(built.plan)),built.manifest.planSha256);assert.equal(built.manifest.executionReady,false);});
test('supervisor binds captured plan bytes, total-process accounting and deadlines before GO',()=>{
 const s=built.supervisor;assert.ok(s.includes('$planStream.ReadExactly($planBytes)'));assert.ok(!s.includes('[IO.File]::ReadAllText($PlanFile)'));assert.ok(s.includes('public uint TotalStarted()'));assert.ok(s.includes('return Marshal.PtrToStructure<Accounting>(p).Total;'));assert.ok(!s.includes('2160000'));assert.ok(s.indexOf('$job.Assign($process.Handle)')<s.indexOf('$process.StandardInput.Write('));assert.ok(s.includes('GO_DEADLINE_OR_DESCENDANT'));assert.ok(s.includes('DESCENDANT_REMAINS_OR_EXISTED'));assert.ok(s.includes('RUN_STARTED'));assert.ok(s.includes('FileMode]::CreateNew'));assert.ok(!s.includes('Remove-Item'));
});
