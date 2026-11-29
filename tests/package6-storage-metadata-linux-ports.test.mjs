import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {parseP6LinuxProcIdentity,parseP6LinuxProcStart,canP6ObserveAbsentGroup,disposeP6OwnedPipes,P6_METADATA_LINUX_NODE} from '../tools/package6-storage-metadata-linux-ports.mjs';
function stat({pid=123,group=123,session=123,start='999',name='node (worker)'}={}){
  const fields=Array(20).fill('0');fields[0]='S';fields[1]='100';fields[2]=String(group);fields[3]=String(session);fields[19]=start;
  return pid+' ('+name+') '+fields.join(' ');
}
test('proc identity codec binds exact PID process group session start ticks and UID',()=>{
  assert.deepEqual(parseP6LinuxProcIdentity(stat(),123,1000),{pid:123,uid:1000,pgrp:123,session:123,start:'999'});
  for(const text of [stat({pid:124}),stat({group:124}),stat({session:124}),stat({start:'bad'}),'123 (node) S',stat()+'x'])assert.throws(()=>parseP6LinuxProcIdentity(text,123,1000));
  assert.throws(()=>parseP6LinuxProcIdentity(stat(),123,-1));
});
test('pre-exec start observation is not signal authority until private group/session is established',()=>{
  const text=stat({group:100,session:100});assert.equal(parseP6LinuxProcStart(text,123,1000).start,'999');
  assert.throws(()=>parseP6LinuxProcIdentity(text,123,1000));
  assert.equal(parseP6LinuxProcIdentity(stat(),123,1000).start,'999');
});
test('negative group ESRCH cannot prove an uncaptured live or pre-setsid child absent',()=>{
  assert.equal(canP6ObserveAbsentGroup(true,true,true,true),true);
  for(let index=0;index<4;index++){const values=[true,true,true,true];values[index]=false;assert.equal(canP6ObserveAbsentGroup(...values),false);}
  assert.equal(canP6ObserveAbsentGroup(false,false,false,true),false);
});
test('pipe disposal attempts both owned pipes even when either destroy throws',()=>{
  for(const failure of [-1,0,1]){const attempts=[];const pipes=[0,1].map(index=>({destroy(){attempts.push(index);if(index===failure)throw Error('PRIVATE');}}));
    if(failure<0)disposeP6OwnedPipes(...pipes);else assert.throws(()=>disposeP6OwnedPipes(...pipes),/P6_METADATA_NATIVE_GUARD/);
    assert.deepEqual(attempts,[0,1]);}
});
test('adapter source has fixed executable root no shell or inherited credential environment; no native port invoked',()=>{
  const source=fs.readFileSync(new URL('../tools/package6-storage-metadata-linux-ports.mjs',import.meta.url),'utf8');
  assert.equal(P6_METADATA_LINUX_NODE.adopted,false);assert.equal(P6_METADATA_LINUX_NODE.bytes,150319296);
  assert.match(source,/detached:true/);assert.match(source,/stdio:\['ignore','pipe','pipe'\]/);
  assert.match(source,/requireOwned\(handle\);groupEstablished=true;process.kill\(-handle.pid,signal\)/);
  assert.ok(source.indexOf('events.owned(ownedHandle)')<source.indexOf("child.stdout.on('data'"));
  assert.match(source,/if\(!identity\)deny\(\)/);assert.match(source,/if\(!leaderExited\)return false/);
  assert.match(source,/child.stdout.closed===true&&child.stderr.closed===true/);
  assert.match(source,/current.start!==identity.start/);assert.match(source,/current.uid!==uid/);
  assert.match(source,/fs.openSync\(path,'wx',0o600\)/);assert.match(source,/fs.fsyncSync\(fd\)/);
  assert.match(source,/ATTEMPT_CONSUMED.json/);assert.match(source,/supervisor-receipt.json/);
  assert.doesNotMatch(source,/shell:true|\.\.\.process.env|execSync|gcloud\s+auth|fetch\(/);
});
