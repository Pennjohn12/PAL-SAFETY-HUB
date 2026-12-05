// Only the changed metadata adapter and source composition are exercised here.
// No SDK or runtime process is loaded, and no filesystem data is modified.
import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import vm from 'node:vm';
import {createIntakeNativeSourceIo,intakeSourceIo,verifyStartupAliases} from '../tools/package6-document-intake-startup-source-io-r04.mjs';
import {inspectAliasRows} from '../tools/package6-document-intake-dependency-aliases.mjs';
import {buildStartupSupervisor} from '../tools/package6-document-intake-startup-plan-r04.mjs';
import path from 'node:path';
test('native metadata adapter captures data functions without getters, fallback or result caching',()=>{
 let calls=0;const ordinary=()=>{throw Error('SLOW_FALLBACK_FORBIDDEN');};ordinary.native=p=>{calls++;return p;};
 const p={realpathSync:ordinary,readFileSync:()=>Buffer.from('x'),lstatSync:()=>({})};const io=createIntakeNativeSourceIo(p);
 assert.equal(Object.isFrozen(io),true);assert.equal(io.realpathSync('x'),'x');assert.equal(io.realpathSync('x'),'x');assert.equal(calls,2);
 assert.equal(intakeSourceIo.realpathSync,fs.realpathSync.native);
 const bad={...p};Object.defineProperty(bad,'realpathSync',{get(){throw Error('GETTER_CALLED');}});assert.throws(()=>createIntakeNativeSourceIo(bad),/SOURCE_IO_DENIED/);
 const missing={...p,realpathSync:()=>{}};assert.throws(()=>createIntakeNativeSourceIo(missing));
});
test('alias and parent drift is still freshly denied with the native canonical path port',()=>{
 const root=path.resolve('C:/retained'),alias=path.resolve(root,'a'),target=path.resolve(root,'package');let redirected=false,reads=0;
 const realpathSync=()=>{};realpathSync.native=p=>{reads++;return p===alias?(redirected?root:target):p;};
 const io=createIntakeNativeSourceIo({realpathSync,readFileSync:()=>{},lstatSync:p=>({isDirectory:()=>true,isSymbolicLink:()=>p===alias})});
 const rows=[{path:'a',target:'package'}];assert.equal(inspectAliasRows(root,rows,io)[0].valid,true);const prior=reads;
 redirected=true;assert.equal(inspectAliasRows(root,rows,io)[0].valid,false);assert.ok(reads>prior);
 assert.throws(()=>inspectAliasRows(root,[{path:'a',target:'../escape'}],io));
});
test('R04 retains all startup limits and guards while changing only metadata IO wiring',()=>{
 const h=fs.readFileSync(new URL('../tools/package6-document-intake-startup-host-r04.mjs',import.meta.url),'utf8');new vm.SourceTextModule(h);
 assert.ok(h.includes('for(const pin of plan.files){active();verifyFile(pin);}verifyStartupAliases();active();'));
 assert.ok(h.includes('sourceIo:intakeSourceIo'));assert.ok(h.indexOf("writeNew(C.root+'/host-result.json'")<h.indexOf("writeNew(C.root+'/host-failed'"));
 const r=buildStartupSupervisor();assert.ok(r.includes('HOST_REPORTED_FAILURE'));assert.ok(r.includes('Assert-P6StoppedListenerSet'));assert.ok(r.includes('$plan.hostMs -ne 180000'));
 assert.ok(r.includes('$plan.fixture.creates -ne 3'));assert.equal(r.includes('CLIENT_NODE'),false);assert.equal(r.includes('Remove-Item'),false);
});
