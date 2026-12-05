// Fixed stdin shutdown witness only. No SDK, emulator, network or file writes.
import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import vm from 'node:vm';import {spawn} from 'node:child_process';
import {buildStartupSupervisor} from '../tools/package6-document-intake-startup-plan-r05.mjs';
const host=fs.readFileSync(new URL('../tools/package6-document-intake-startup-host-r05.mjs',import.meta.url),'utf8');
test('owned paused input pipe closes naturally after the final handshake, without process.exit or forced stop',async()=>{
 const match=host.match(/export function closeOwnedSupervisorInput\(input\)\{input.destroy\(\);\}/);assert.ok(match);
 const source=match[0].replace('export ','')+";let data='';const onData=chunk=>{data+=chunk;if(data.includes('\\n')){process.stdin.off('data',onData);process.stdin.pause();closeOwnedSupervisorInput(process.stdin);process.stdout.write('CLOSED\\n');}};process.stdin.setEncoding('utf8');process.stdin.on('data',onData);process.stdin.resume();";
 const child=spawn(process.execPath,['--input-type=module','-e',source],{shell:false,windowsHide:true,stdio:['pipe','pipe','pipe'],env:{SystemRoot:process.env.SystemRoot}});let output='',error='',forced=false;
 child.stdout.on('data',b=>{output+=b;if(output.length>1024)child.kill();});child.stderr.on('data',b=>{error+=b;if(error.length>1024)child.kill();});
 const timer=setTimeout(()=>{forced=true;child.kill();},3000);const result=await new Promise((resolve,reject)=>{child.once('error',reject);child.once('close',(code,signal)=>resolve({code,signal}));child.stdin.write('GO\n');});clearTimeout(timer);
 assert.equal(forced,false);assert.deepEqual(result,{code:0,signal:null});assert.equal(error,'');assert.equal(output,'CLOSED\n');
});
test('R05 preserves durable results and all bounded lifecycle checks before closing only its input channel',()=>{
 new vm.SourceTextModule(host);const position=host.indexOf('  closeOwnedSupervisorInput(process.stdin);');assert.ok(position>host.indexOf("writeNew(C.root+'/host-result.json'"));assert.ok(position<host.indexOf("  if(!result.passed){"));assert.equal(host.includes('process.exit('),false);
 const r=buildStartupSupervisor();assert.ok(r.includes('HOST_REPORTED_FAILURE'));assert.ok(r.includes('Assert-P6StoppedListenerSet'));assert.ok(r.includes('$plan.hostMs -ne 180000'));assert.ok(r.includes('$plan.fixture.creates -ne 3'));assert.equal(r.includes('CLIENT_NODE'),false);
});
