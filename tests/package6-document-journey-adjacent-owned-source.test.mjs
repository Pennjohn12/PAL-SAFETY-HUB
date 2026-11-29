import test from 'node:test';
import assert from 'node:assert/strict';
import {types,isDeepStrictEqual} from 'node:util';
import fs from 'node:fs';
import {buildDocumentJourneyR02OwnedSource} from '../tools/package6-document-journey-r02-owned-source.mjs';
import {buildDocumentJourneyR02ControllerSource} from '../tools/package6-document-journey-r02-controller-source.mjs';
import {buildDocumentJourneyAdjacentOwnedSource} from '../tools/package6-document-journey-adjacent-owned-source.mjs';
const old=buildDocumentJourneyR02OwnedSource().source,next=buildDocumentJourneyAdjacentOwnedSource();
function fixture(source,fault=''){
 let calls=0,revoked=false,drift=false,gets=0,creates=0;
 const scope=()=>{calls++;if(revoked||drift)throw Error('SCOPE');return true;};
 const fail=reason=>{throw Error(reason);};
 const own=(o,k)=>Object.getOwnPropertyDescriptor(o,k).value;
 const db={},refProto={},snapProto={},querySnapProto={};
 const getters={path(){return this.path;},exists(){return false;}};
 function doc(path){if(fault==='reference-revoke')revoked=true;if(fault==='method-drift')drift=true;return Object.assign(Object.create(refProto),{_firestore:db,path});}
 async function get(){gets++;await Promise.resolve();if(fault==='await-revoke')revoked=true;return Object.assign(Object.create(snapProto),{_ref:this});}
 const officeUid='synthetic-office-1',adminUid='synthetic-admin-2',employeeUid='synthetic-employee-3';
 const paths=[officeUid,adminUid,employeeUid].map(u=>'users/'+u);
 const actor=Object.freeze({rows:Object.freeze(paths.map(path=>Object.freeze({path,data:Object.freeze({})}))) }),write={};
 function create(){creates++;return write;}
 const reference=source.slice(source.indexOf(' function reference('),source.indexOf('\n function stamp('));
 const rows=source.slice(source.indexOf(' async function readRows('),source.indexOf('\n async function prepare('));
 const loop=source.match(/for\(const row of actor.rows\)\{[^\n]+/)[0];
 const deps={scope,fail,own,types,isDeepStrictEqual,db,refProto,snapProto,querySnapProto,getters,doc,get,officeUid,adminUid,employeeUid,actor,write,create};
 const api=new Function(...Object.keys(deps),'let actorReadPasses=0,actorReads=0;'+reference+rows+';return {readRows,seed(){'+loop+'}};')(...Object.values(deps));
 return {read:()=>api.readRows(paths),seed:api.seed,calls:()=>calls,gets:()=>gets,creates:()=>creates,revoke(){revoked=true;}};
}
test('only two exact caller entry checks change; input drift rejected',()=>{
 let restored=next.source.replace('const ref=reference(path),snap=await','scope();const ref=reference(path),snap=await').replace('for(const row of actor.rows){if(Reflect.apply(create','for(const row of actor.rows){scope();if(Reflect.apply(create');
 assert.equal(restored,old);assert.throws(()=>buildDocumentJourneyAdjacentOwnedSource(()=>old+'\n'));
 assert.equal(next.manifest.savedWalksCompleteJourney,12);assert.equal(next.manifest.deadlineChanged,false);
});
test('actual readRows/reference bodies save exactly three walks per absence pass',async()=>{
 const a=fixture(old),b=fixture(next.source);assert.deepEqual(await a.read(),await b.read());
 assert.equal(a.calls(),14);assert.equal(b.calls(),11);assert.equal(b.gets(),3);
});
test('actual frozen actor create loop saves exactly three walks',()=>{
 const a=fixture(old),b=fixture(next.source);a.seed();b.seed();assert.equal(a.calls(),9);assert.equal(b.calls(),6);assert.equal(b.creates(),3);
});
for(const fault of ['reference-revoke','method-drift'])test(fault+' blocked by unchanged reference exit before native get/create',async()=>{
 for(const source of [old,next.source]){const a=fixture(source,fault);await assert.rejects(a.read(),/SCOPE/);assert.equal(a.gets(),0);const b=fixture(source,fault);assert.throws(b.seed,/SCOPE/);assert.equal(b.creates(),0);}
});
test('post-await revocation rejects without next read; no verdict reused',async()=>{
 for(const source of [old,next.source]){const a=fixture(source,'await-revoke');await assert.rejects(a.read(),/SCOPE/);assert.equal(a.gets(),1);}
});
test('already poisoned/revoked owner cannot obtain reference or seed',async()=>{
 for(const source of [old,next.source]){const a=fixture(source);a.revoke();await assert.rejects(a.read(),/SCOPE/);assert.throws(a.seed,/SCOPE/);assert.equal(a.gets(),0);assert.equal(a.creates(),0);}
});
test('actual owned prepare composed with actor ledger/binding and canonical seed counts all authority checks',async()=>{
 const base=new URL('./package6-document-journey-native-owned.test.mjs',import.meta.url);
 let template=fs.readFileSync(base,'utf8').split("\ntest('actor native-shaped")[0];
 template=template.replace('function setup(change={}){','export function setup(change={}){let authorityCalls=0;')
  .replace('assertScope:()=>true,seedData','assertScope:()=>{authorityCalls++;return true;},seedData')
  .replace('return {owner,events,db,records,versions,commits:()=>commits};','return {owner,events,db,records,versions,commits:()=>commits,calls:()=>authorityCalls};')
  .replaceAll('import.meta.url',JSON.stringify(base.href));
 const encode=s=>'data:text/javascript;base64,'+Buffer.from(s).toString('base64');
 const controller=encode(buildDocumentJourneyR02ControllerSource().source.replace(/from '(\.\/[^']+)'/g,(_,p)=>`from '${new URL('../tools/'+p,base).href}'`));
 const values=[];
 for(const source of [old,next.source]){
  const owned=encode(source.replace(/from '(\.\/[^']+)'/g,(_,p)=>`from '${p.endsWith('/package6-document-journey-native-controller.mjs')?controller:new URL('../tools/'+p,base).href}'`));
  const text=template.replace(/from '(\.\.\/[^']+)'/g,(_,p)=>`from '${p.endsWith('/package6-document-journey-native-owned.mjs')?owned:new URL(p,base).href}'`);
  const {setup}=await import(encode(text)),x=setup();await x.owner.prepare();const prepared=x.calls();
  // Actor final validation executes, but canonical31-write flow is intentionally absent.
  await assert.rejects(x.owner.validate());values.push({prepared,afterFinalActorRead:x.calls()});
 }
 assert.equal(values[0].prepared-values[1].prepared,9);
 assert.equal(values[0].afterFinalActorRead-values[1].afterFinalActorRead,12);
 assert.deepEqual(values,[{prepared:113,afterFinalActorRead:134},{prepared:104,afterFinalActorRead:122}]);
 console.log('MODELED_OWNED_AUTHORITY_COUNTS '+JSON.stringify(values));
});
