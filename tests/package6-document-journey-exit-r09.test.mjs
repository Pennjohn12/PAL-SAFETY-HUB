// New terminal boundary only. No SDK, emulator, cloud, data or evidence-root IO.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {flushSuccessfulCompletion,SUCCESS_MARKER} from '../tools/package6-document-journey-exit-r09-helper.mjs';
const read=name=>fs.readFileSync(new URL('../tools/'+name,import.meta.url),'utf8');
const hash=b=>createHash('sha256').update(b).digest('hex');
function ports(){const events=[];let callback,timeout;return {events,get callback(){return callback;},get timeout(){return timeout;},
 p:{write:(text,cb)=>{events.push(['write',text]);callback=cb;},exit:code=>events.push(['exit',code]),schedule:(fn,ms)=>{timeout=fn;events.push(['timer',ms]);return 7;},cancel:id=>events.push(['cancel',id])}};}
test('P6 terminal primitive preserves pinned proven P8 logic with only its exact marker/error names',()=>{
 const old=read('package8-current-exit-r01-helper.mjs'),current=read('package6-document-journey-exit-r09-helper.mjs');
 assert.equal(hash(old),'bc42122df8f0bb65a4bef29ed0cea23fcaeb7eb354a4721b49ca69de52a5822d');
 const start=s=>s.slice(s.indexOf('export const SUCCESS_MARKER')).trim();
 assert.equal(start(current).replaceAll('P6_JOURNEY_HOST_PASS','P8_CURRENT_RECOVERY_HOST_PASS').replaceAll('P6_JOURNEY_EXIT_ARGUMENTS','P8_EXIT_ARGUMENTS'),start(old));
 assert.equal(SUCCESS_MARKER,'P6_JOURNEY_HOST_PASS|SYNTHETIC_ONLY|NO_CLEANUP\n');
});
test('P6 completion waits for the exact output callback and settles once under late duplicate callbacks',()=>{
 const f=ports();flushSuccessfulCompletion(f.p);assert.deepEqual(f.events,[['timer',2000],['write',SUCCESS_MARKER]]);
 f.callback();assert.deepEqual(f.events.slice(-2),[['cancel',7],['exit',0]]);
 f.callback(Error('late'));f.timeout();assert.equal(f.events.filter(e=>e[0]==='exit').length,1);
});
test('P6 failed writes, missing flush, late success and wrong marker never produce success',()=>{
 for(const mode of ['callback','throw','timeout']){const f=ports();if(mode==='throw')f.p.write=()=>{throw Error('write');};
  flushSuccessfulCompletion(f.p);if(mode==='callback')f.callback(Error('write'));if(mode==='timeout'){f.timeout();f.callback();}
  assert.deepEqual(f.events.filter(e=>e[0]==='exit'),[['exit',1]]);
 }
 const f=ports();assert.throws(()=>flushSuccessfulCompletion(f.p,'P8_CURRENT_RECOVERY_HOST_PASS\n'));
 assert.throws(()=>flushSuccessfulCompletion({...f.p,exit:null}));assert.deepEqual(f.events,[]);
});
test('actual P6 host terminal tail requires lifecycle success and written evidence before flush/exit',async()=>{
 const source=read('package6-document-journey-runtime-local-host-r09.mjs');
 const tail=source.slice(source.indexOf(' const result=await deadline(Promise.race([fatal,lifecycle.run()])'));
 assert.ok(tail.startsWith(' const result='));
 for(const mode of ['ok','lifecycleFailure','jobStop','evidenceFailure','rejection']){
  const f=ports(),events=f.events,result={ok:mode!=='lifecycleFailure',jobStopRequired:mode==='jobStop'};
  const p={argv:['node','/host.mjs'],stdout:{write:f.p.write},stderr:{write:text=>events.push(['stderr',text])},exit:f.p.exit};
  const context=vm.createContext({process:p,path:{resolve:s=>s},fileURLToPath:()=>'/host.mjs',flushSuccessfulCompletion,
   setTimeout:f.p.schedule,clearTimeout:f.p.cancel,deadline:async x=>x,fatal:new Promise(()=>{}),
   lifecycle:{run:async()=>{events.push(['lifecycle']);if(mode==='rejection')throw Error('failure');return result;},diagnostic:()=>({})},
   projectJourneyLifecycleEvidence:x=>x,C:{root:'/synthetic',hostMs:2100000},journalReadback:{},sourceBudget:{},
   native:{diagnostic:()=>({})},network:{diagnostic:()=>({})},metrics:{diagnostic:()=>({})},
   writeNew:()=>{events.push(['evidence']);if(mode==='evidenceFailure')throw Error('write');},fail:()=>{throw Error('lifecycle');}});
  // Execute only the real host's terminal tail, never its SDK/IO graph.
  vm.runInContext('async function main(){\n'+tail.replace('fileURLToPath(import.meta.url)',"fileURLToPath('unused')"),context);
  for(let n=0;n<12;n++)await Promise.resolve();
  if(mode==='ok'){
   assert.deepEqual(events.slice(0,2),[['lifecycle'],['evidence']]);
   assert.equal(events.some(e=>e[0]==='exit'),false);assert.deepEqual(events.at(-1),['write',SUCCESS_MARKER]);
   f.callback();assert.deepEqual(events.at(-1),['exit',0]);
  }else{
   assert.equal(events.some(e=>e[0]==='write'||e[0]==='exit'),false,mode);
   assert.equal(p.exitCode,1,mode);assert.deepEqual(events.at(-1),['stderr','P6_JOURNEY_HOST_FAILED|EVIDENCE_RETAINED\n']);
  }
 }
});
test('real local Node flushes the P6 marker and exits despite referenced work without SDK/network/files',()=>{
 const helper=new URL('../tools/package6-document-journey-exit-r09-helper.mjs',import.meta.url);
 const code=`
 import net from 'node:net';import tls from 'node:tls';import dns from 'node:dns';import dgram from 'node:dgram';
 import cp from 'node:child_process';import workers from 'node:worker_threads';import {syncBuiltinESMExports} from 'node:module';
 import {flushSuccessfulCompletion} from ${JSON.stringify(helper.href)};
 const deny=()=>{throw Error('P6_EXIT_TEST_FORBIDDEN');};
 net.Socket.prototype.connect=deny;net.Server.prototype.listen=deny;tls.connect=deny;tls.createServer=deny;dgram.createSocket=deny;
 for(const api of [dns,dns.promises])for(const key of Object.keys(api))if(typeof api[key]==='function')api[key]=deny;
 for(const key of ['spawn','exec','execFile','spawnSync','execSync','execFileSync','fork'])cp[key]=deny;
 workers.Worker=class{constructor(){deny();}};globalThis.fetch=deny;syncBuiltinESMExports();
 const retained=setInterval(()=>{},1000);if(!retained.hasRef())throw Error('MISSING_REF');
 flushSuccessfulCompletion({write:process.stdout.write.bind(process.stdout),exit:process.exit.bind(process),schedule:setTimeout,cancel:clearTimeout});`;
 const result=spawnSync(process.execPath,['--input-type=module','--eval',code],{timeout:5000,encoding:'utf8',maxBuffer:65536,windowsHide:true,
  env:{SystemRoot:process.env.SystemRoot||'C:\\Windows',NODE_OPTIONS:''}});
 assert.equal(result.error,undefined);assert.equal(result.signal,null);assert.equal(result.status,0);assert.equal(result.stderr,'');assert.equal(result.stdout,SUCCESS_MARKER);
});
