import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {serverPendingRuntimeFixture,validateServerPendingRows,cleanupServerPendingFixture} from './security-emulator/server-pending-runtime-fixture.mjs';
const require=createRequire(import.meta.url),source={...require('../functions/linked-field-snapshot-providers.js'),catalog:require('../functions/linked-field-form-catalog.json')};
source.snapshotAuth=source.snapshotLinkedFieldAuth;source.snapshotEmployee=source.snapshotLinkedFieldEmployee;
function model(){
  const f=serverPendingRuntimeFixture('pending-'+'a'.repeat(32),source),planned=new Map(),docs=new Map(f.seed),removed=[];
  for(const p of f.groups.flat()){planned.set(p,{syntheticExactPath:p});docs.set(p,{...planned.get(p),createdAt:{seconds:1000,nanoseconds:123456000}});}
  const readAll=async paths=>paths.map(p=>{const value=structuredClone(docs.get(p));return {exists:docs.has(p),data:()=>structuredClone(value)};});
  const options={fixture:f,planned,readAll,remove:async p=>{removed.push(p);docs.delete(p);},readTimestamp:t=>t,earliestSeconds:999,latestSeconds:1001};
  return {f,planned,docs,removed,options};
}
test('pending journey owns only exact9 linked seeds plus immutable pending pair and submission trio',async()=>{
  const m=model();assert.equal(m.f.manifest.length,14);assert.equal(m.f.pendingId.length,66);
  assert.equal(new Set(m.f.manifest).size,14);
  assert.throws(()=>serverPendingRuntimeFixture('pending-'+'a'.repeat(32)+'\n',source));
  await cleanupServerPendingFixture(m.options);assert.equal(m.docs.size,0);assert.deepEqual(new Set(m.removed),new Set(m.f.manifest));
});
test('wrong seed planned content partial pair/trio or timestamp prevents every synthetic removal',async()=>{
  for(const mutate of [
    m=>m.docs.set([...m.f.seed.keys()][0],{unknown:true}),
    m=>m.docs.get(m.f.groups[0][0]).syntheticExactPath='unexpected',
    m=>m.docs.delete(m.f.groups[0][1]),m=>m.docs.delete(m.f.groups[1][2]),
    m=>m.docs.get(m.f.groups[0][1]).createdAt.nanoseconds+=1000,
    m=>m.docs.get(m.f.groups[1][0]).createdAt.seconds=998,
    m=>m.planned.set('unowned/path',{}),
    m=>m.f={...m.f,manifest:[...m.f.manifest.slice(1),m.f.manifest[0],m.f.manifest[0]]}
  ]){const m=model();mutate(m);m.options.fixture=m.f;await assert.rejects(cleanupServerPendingFixture(m.options));assert.deepEqual(m.removed,[]);}
});
test('fully absent atomic groups are valid and re-read drift refuses cleanup without accepting observed ownership',async()=>{
  const m=model();for(const p of m.f.groups.flat())m.docs.delete(p);
  validateServerPendingRows({...m.options,rows:await m.options.readAll(m.f.manifest)});
  const n=model(),read=n.options.readAll;let calls=0;
  n.options.readAll=async paths=>{if(++calls===2)n.docs.set(paths[0],{changed:true});return read(paths);};
  await assert.rejects(cleanupServerPendingFixture(n.options));assert.deepEqual(n.removed,[]);
});
