// Focused source/injected regressions for the failures actually observed in R02.
// No SDK, native listener, emulator, child process or live data.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import {inspectAliasRows} from '../tools/package6-document-intake-dependency-aliases.mjs';
import {buildStartupSupervisor} from '../tools/package6-document-intake-startup-plan-r03.mjs';

test('alias preflight distinguishes missing or redirected dependency links from intact ordinary file contents',()=>{
 const root=path.resolve('C:/retained'),alias=path.resolve(root,'a'),target=path.resolve(root,'package');let state='missing';
 const io={lstatSync(p){if(p===alias){if(state==='missing')throw Object.assign(Error(),{code:'ENOENT'});return {isSymbolicLink:()=>state==='valid',isDirectory:()=>true};}
  return {isDirectory:()=>true,isSymbolicLink:()=>false};},realpathSync:p=>p===alias?target:p};
 const rows=[{path:'a',target:'package'}];assert.equal(inspectAliasRows(root,rows,io)[0].present,false);
 state='plain';assert.equal(inspectAliasRows(root,rows,io)[0].valid,false);
 state='valid';assert.equal(inspectAliasRows(root,rows,io)[0].valid,true);
 assert.throws(()=>inspectAliasRows(root,[{path:'../escape',target:'package'}],io));
 assert.throws(()=>inspectAliasRows(root,[{path:'a',target:'../escape'}],io));
});

test('failure result is durable before a fixed signal and supervisor stops immediately on that signal',()=>{
 const host=fs.readFileSync(new URL('../tools/package6-document-intake-startup-host-r03.mjs',import.meta.url),'utf8');
 new vm.SourceTextModule(host);assert.ok(host.indexOf("writeNew(C.root+'/host-result.json'")<host.indexOf("writeNew(C.root+'/host-failed'"));
 assert.ok(host.indexOf('verifyIntakeDependencyAliases();active();')<host.indexOf('startBackend:async'));
 const supervisor=buildStartupSupervisor(),signal=supervisor.indexOf("$failureSignal=Join-Path $root 'host-failed'");
 assert.ok(signal>0&&signal<supervisor.indexOf('$jobIds=@($job.Pids())'));
 assert.ok(supervisor.includes("throw 'HOST_REPORTED_FAILURE'"));assert.ok(supervisor.includes('Length -ne 65'));
 assert.ok(supervisor.includes('Assert-P6StoppedListenerSet'));assert.ok(supervisor.includes('if($job.Active() -ne 0){$job.Stop();'));
 assert.equal(supervisor.includes('CLIENT_NODE'),false);assert.equal(supervisor.includes('Remove-Item'),false);
});

test('bootstrap preserves a fixed source-binding failure without leaking error text or bypassing closure',async()=>{
 const file=new URL('./package6-document-intake-runtime-server-bootstrap.test.mjs',import.meta.url);
 let source=fs.readFileSync(file,'utf8').split('\ntest(')[0].replace(/(?<!['"])import\.meta\.url/g,JSON.stringify(file.href));
 source=source.replace(/from '\.\.\/tools\/([^']+)'/g,(_,name)=>`from '${new URL('../tools/'+name,import.meta.url).href}'`);
 const anchor='createServerSourceBinding({moduleApi:actual}){assert.equal(actual,moduleApi);return{loader:input.loader};}';
 assert.equal(source.split(anchor).length,2);source=source.replace(anchor,"createServerSourceBinding(){throw Object.assign(Error('SECRET PATH MUST NOT ESCAPE'),{code:'ENOENT'});}");
 const finish='const {setup:prepare}=await import(url(composite));export {prepare};';assert.equal(source.split(finish).length,2);
 source=source.replace(finish,"composite=once(composite,'  await server.start();','  try{await server.start();}catch{};');"+finish);
 const {prepare}=await import('data:text/javascript;base64,'+Buffer.from(source+'\nexport {prepare};').toString('base64'));
 const s=await prepare(),d=s.bootstrap.diagnostic();assert.deepEqual(d.startFailure,{stage:'SOURCE_BIND',code:'ENOENT'});
 assert.equal(d.native,null);assert.equal(JSON.stringify(d).includes('SECRET'),false);await assert.rejects(s.server.close());
 assert.equal(s.bootstrap.diagnostic().network.restored,true);
});
