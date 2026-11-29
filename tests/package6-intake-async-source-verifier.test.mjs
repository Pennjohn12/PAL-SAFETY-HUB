// Injected asynchronous metadata/bytes only; no filesystem or native execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {verifyIntakeSourcePins} from '../tools/package6-intake-async-source-verifier.mjs';
const data=Buffer.from('synthetic pinned bytes');
const sha256=createHash('sha256').update(data).digest('hex');
const pins=n=>Array.from({length:n},(_,i)=>({path:path.resolve('model-source',`file-${i}.mjs`),bytes:data.length,sha256}));
const defer=()=>{let resolve;const promise=new Promise(r=>{resolve=r;});return {promise,resolve};};
const tick=()=>new Promise(resolve=>setImmediate(resolve));
function stat({link=false,file=true,size=data.length}={}){return {isSymbolicLink:()=>link,isFile:()=>file,size};}
test('all pins keep exact ancestor, second-leaf, read order without caching',async()=>{
  const rows=pins(3),events=[];
  const io={async lstat(name){events.push(['stat',name]);return stat();},async readFile(name){events.push(['read',name]);return data;}};
  assert.deepEqual(await verifyIntakeSourcePins(rows,io),{verified:3});
  for(const row of rows){
    assert.equal(events.filter(([kind,name])=>kind==='stat'&&name===row.path).length,2);
    assert.equal(events.filter(([kind,name])=>kind==='read'&&name===row.path).length,1);
  }
  // One pin makes the complete per-pin sequence unambiguous.
  events.length=0;await verifyIntakeSourcePins(rows.slice(0,1),io);
  const expected=[];for(let part=rows[0].path;;part=path.dirname(part)){expected.push(['stat',part]);if(path.dirname(part)===part)break;}
  expected.push(['stat',rows[0].path],['read',rows[0].path]);assert.deepEqual(events,expected);
  const root=path.parse(rows[0].path).root;
  events.length=0;await verifyIntakeSourcePins(rows,io);
  assert.equal(events.filter(([kind,name])=>kind==='stat'&&name===root).length,3);
});
test('at most eight operations run concurrently and acceptance awaits every worker',async()=>{
  const rows=pins(19),gate=defer();let live=0,maximum=0,reads=0,settled=false;
  const io={async lstat(){live++;maximum=Math.max(maximum,live);await gate.promise;live--;return stat();},async readFile(){live++;maximum=Math.max(maximum,live);await tick();reads++;live--;return data;}};
  const pending=verifyIntakeSourcePins(rows,io).then(result=>{settled=true;return result;});
  await tick();assert.equal(maximum,8);assert.equal(settled,false);assert.equal(reads,0);
  gate.resolve();assert.deepEqual(await pending,{verified:19});assert.equal(maximum,8);assert.equal(live,0);assert.equal(reads,19);
});
test('a failure still scans later pins and drains every pending worker before rejection',async()=>{
  const rows=pins(12),gate=defer(),seen=new Set();let live=0,settled=false;
  const io={async lstat(name){seen.add(name);if(name===rows[0].path)throw Error('MODEL_FAIL');live++;await gate.promise;live--;return stat();},async readFile(){live++;await tick();live--;return data;}};
  const pending=verifyIntakeSourcePins(rows,io).then(()=>{settled=true;throw Error('UNEXPECTED_PASS');},error=>{settled=true;return error;});
  await tick();assert.equal(settled,false);assert.ok(live>0);gate.resolve();assert.match((await pending).message,/ASYNC_SOURCE_DENIED/);
  assert.equal(live,0);for(const row of rows)assert.ok(seen.has(row.path));
  const count=seen.size;await tick();assert.equal(seen.size,count);
});
test('ancestor and leaf links, nonfiles, second-leaf size drift and changed read bytes reject',async()=>{
  for(const mode of ['ancestor','leaf','nonfile','size','bytes','read-error']){
    const [row]=pins(1);let leafCalls=0;
    const io={async lstat(name){if(name===row.path)leafCalls++;return stat({link:mode==='ancestor'&&name===path.dirname(row.path)||mode==='leaf'&&name===row.path,file:mode!=='nonfile',size:mode==='size'&&leafCalls===2?data.length+1:data.length});},
      async readFile(){if(mode==='read-error')throw Error('MODEL_READ');return mode==='bytes'?Buffer.from('changed'):data;}};
    await assert.rejects(verifyIntakeSourcePins([row],io),/ASYNC_SOURCE_DENIED/);
  }
});
test('invalid pins/getters and missing ports reject before any asynchronous IO',async()=>{
  let calls=0;const io={async lstat(){calls++;return stat();},async readFile(){calls++;return data;}};
  const getter={get path(){throw Error('GETTER_MUST_NOT_RUN');},bytes:data.length,sha256};
  for(const rows of [[],[getter],[{...pins(1)[0],sha256:'invalid'}]])await assert.rejects(verifyIntakeSourcePins(rows,io),/ASYNC_SOURCE_DENIED/);
  await assert.rejects(verifyIntakeSourcePins(pins(1),{}),/ASYNC_SOURCE_DENIED/);assert.equal(calls,0);
});
