import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {buildDocumentJourneyR02ControllerSource} from '../tools/package6-document-journey-r02-controller-source.mjs';
import {buildDocumentJourneyTransportSource} from '../tools/package6-document-journey-transport-source.mjs';
import {buildDocumentJourneyR02OwnedSource} from '../tools/package6-document-journey-r02-owned-source.mjs';
const original=fs.readFileSync(new URL('../tools/package6-document-journey-native-controller.mjs',import.meta.url)),built=buildDocumentJourneyR02ControllerSource();
const {createDocumentJourneyTransportGuard}=await import('data:text/javascript;base64,'+Buffer.from(buildDocumentJourneyTransportSource().source).toString('base64'));
function healthSource(source){const a=source.indexOf('function health(){'),b=source.indexOf('\n function encode(',a);assert.ok(a>=0&&b>a);return source.slice(a,b).trim();}
function fixture(source,{transportPresent=true,diagnostic=()=>({unsafe:false,closed:false})}={}){
 let authorityCalls=0,current=true;
 const scope=()=>{authorityCalls++;if(!current)throw Error('REVOKED');return true;};
 class Db{constructor(){this._settings={grpcOptions:{'grpc.enable_retries':0}};}createCallOptions(){return {otherArgs:{}};}async _retry(n,t,fn){return fn();}async requestStream(){throw Error('NO_IO_PERMITTED');}}
 const db=new Db();
 const backendGuard=Object.freeze({assertCurrent:()=>scope(),assertRequest(){throw Error('NO_IO_PERMITTED');}});
 const transport=transportPresent?createDocumentJourneyTransportGuard({db,startedAtMs:1000,now:()=>1000,assertScope:scope,backendGuard}):null;
 transport?.install();
 const health=new Function('scope','transport','host','ledger','journal','seedJournal','binding','fail',healthSource(source)+';return health;')(scope,transport,{diagnostic},null,null,null,null,reason=>{throw Error(reason);});
 authorityCalls=0;
 return {health,scope,revoke(){current=false;},calls:()=>authorityCalls};
}
test('exact R01 bytes produce only one health change, preserving exported API and native source semantics',()=>{
 const old=original.toString('utf8');assert.equal(built.source.replace(healthSource(built.source),healthSource(old)),old);
 assert.ok(built.source.includes('export function createDocumentJourneyNativeController('));assert.equal(built.manifest.loaderSourceChanged,false);assert.equal(built.manifest.nativeQualified,false);
 assert.throws(()=>buildDocumentJourneyR02ControllerSource(()=>Buffer.concat([original,Buffer.from('\n')])));
});
test('actual retained transport state with injected authority counters proves health four to three',()=>{
 const old=fixture(original.toString('utf8')),next=fixture(built.source);old.health();next.health();assert.equal(old.calls(),4);assert.equal(next.calls(),3);
 // Each invocation still performs fresh checks: no shared verdict is cached.
 next.health();assert.equal(next.calls(),6);
});
test('pre-transport health retains entry and exit authority checks',()=>{
 const x=fixture(built.source,{transportPresent:false});x.health();assert.equal(x.calls(),2);x.revoke();assert.throws(x.health,/REVOKED/);
});
test('revocation in component diagnostic is rejected by unchanged final scope',()=>{
 let x;x=fixture(built.source,{diagnostic(){x.revoke();return {unsafe:false,closed:false};}});assert.throws(x.health,/REVOKED/);assert.equal(x.calls(),3);
});
test('authority loss before health stops before component callback',()=>{
 let calls=0;const x=fixture(built.source,{diagnostic(){calls++;return {unsafe:false,closed:false};}});x.revoke();assert.throws(x.health);assert.equal(calls,0);
});
test('no authority verdict crosses an await boundary',async()=>{
 let calls=0;const x=fixture(built.source,{diagnostic(){calls++;return {unsafe:false,closed:false};}});x.health();assert.equal(calls,1);await Promise.resolve();x.revoke();assert.throws(x.health);assert.equal(calls,1);
});
test('component mutation status remains denied rather than being cached',()=>{
 let unsafe=false;const x=fixture(built.source,{diagnostic:()=>({unsafe,closed:false})});x.health();unsafe=true;assert.throws(x.health,/COMPONENT/);
});

const oldOwned=fs.readFileSync(new URL('../tools/package6-document-journey-native-owned.mjs',import.meta.url)),nextOwned=buildDocumentJourneyR02OwnedSource();
function forwarders(source,x,phase='READY'){
 const found=source.match(/database\(\)\{[^}]+\},assertReady\(\)\{[^}]+\}/);assert.ok(found);
 const db=Object.freeze({synthetic:true}),canonical=Object.freeze({database(){x.health();return db;},assertReady(){x.health();return true;}});
 return new Function('scope','canonical','phase','fail','return ({'+found[0]+'});')(x.scope,canonical,phase,code=>{throw Error(code);});
}
test('owned successor changes only two forwarding entry scopes with original API retained',()=>{
 let restored=nextOwned.source;for(const name of ['database','assertReady'])restored=restored.replace(`${name}(){if(phase!=='READY')`,`${name}(){scope();if(phase!=='READY')`);
 assert.equal(restored,oldOwned.toString('utf8'));assert.equal(nextOwned.manifest.nativeQualified,false);assert.throws(()=>buildDocumentJourneyR02OwnedSource(()=>Buffer.concat([oldOwned,Buffer.from('\n')])));
});
test('both actual forwarding bodies composed with health and actual transport reduce five checks to three',()=>{
 for(const name of ['database','assertReady']){
  const old=fixture(original.toString('utf8')),next=fixture(built.source);
  const a=forwarders(oldOwned.toString('utf8'),old)[name](),b=forwarders(nextOwned.source,next)[name]();assert.deepEqual(a,b);assert.equal(old.calls(),5);assert.equal(next.calls(),3);
 }
});
test('forwarders never return access for wrong phase or revoked owner, including after await',async()=>{
 for(const name of ['database','assertReady']){
  const x=fixture(built.source);for(const phase of ['PREPARED','FAILED','CLOSED'])assert.throws(()=>forwarders(nextOwned.source,x,phase)[name](),/READY/);
  const ports=forwarders(nextOwned.source,x);ports[name]();await Promise.resolve();x.revoke();assert.throws(()=>ports[name]());
 }
});
test('forwarding still checks authority after component callback mutation',()=>{
 for(const name of ['database','assertReady']){let x;x=fixture(built.source,{diagnostic(){x.revoke();return {unsafe:false,closed:false};}});assert.throws(()=>forwarders(nextOwned.source,x)[name](),/REVOKED/);}
});
