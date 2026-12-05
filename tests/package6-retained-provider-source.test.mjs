import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {RETAINED_PROVIDER_ROOT,buildRetainedProviderSourceManifest,verifyRetainedProviderSourceManifest} from '../tools/package6-retained-provider-source.mjs';
const root=path.resolve(RETAINED_PROVIDER_ROOT);
function fixture(){
  const nodes=new Map(),reads=[];let afterRead=()=>{};
  const key=name=>path.resolve(name),absolute=name=>path.resolve(root,name);
  const add=(name,value)=>{const file=absolute(name);for(let p=path.dirname(file);p!==path.dirname(root);p=path.dirname(p)){if(!nodes.has(p))nodes.set(p,{kind:'dir'});if(p===root)break;}nodes.set(file,value);};
  add('firebase-admin/package.json',{kind:'file',bytes:Buffer.from('{"version":"synthetic"}')});add('firebase-admin/lib/index.js',{kind:'file',bytes:Buffer.from('module.exports={};')});
  function resolve(file){const target=key(file),node=nodes.get(target);if(!node)throw Error('missing');return node.kind==='link'?key(node.target):target;}
  const stat=file=>{const node=nodes.get(key(file));if(!node)throw Error('missing');return {size:node.size??node.bytes?.length??0,mtimeMs:node.version??1,ctimeMs:1,dev:1,ino:1,
    isDirectory:()=>node.kind==='dir',isFile:()=>node.kind==='file',isSymbolicLink:()=>node.kind==='link'};};
  const io={realpathSync:resolve,lstatSync:stat,readdirSync:file=>[...nodes.keys()].filter(name=>path.dirname(name)===key(file)).map(name=>path.basename(name)),
    readFileSync:file=>{reads.push(path.relative(root,file).split(path.sep).join('/'));const value=nodes.get(key(file)).bytes;afterRead(file);return value;}};
  return {io,add,nodes,reads,absolute,afterRead:fn=>afterRead=fn};
}
test('fixed retained source inventory is deterministic hashes code only and refuses changed verification',()=>{
  const f=fixture();f.add('firebase-admin/lib/schema.proto',{kind:'file',bytes:Buffer.from('syntax="proto3";')});
  const first=buildRetainedProviderSourceManifest(f.io),second=verifyRetainedProviderSourceManifest(first,f.io);
  assert.deepEqual(first,second);assert.equal(first.totals.files,3);assert.equal(first.coverage.loadedGraph,false);assert.equal(first.coverage.freshAudit,false);assert.equal(first.coverage.aclOwnershipVerified,false);
  f.add('firebase-admin/lib/index.js',{kind:'file',bytes:Buffer.from('changed')});assert.throws(()=>verifyRetainedProviderSourceManifest(first,f.io),/SOURCE_DENIED/);
});
test('credential-like JSON keys certificates fixture directories and unknown resources are not read or certified',()=>{
  const f=fixture();for(const name of ['credentials.json','service-account.json','private.key','public.pem','blob.bin','tests/config.json','fixtures/data.js'])f.add('firebase-admin/'+name,{kind:'file',bytes:Buffer.from('MUST NOT READ')});
  const result=buildRetainedProviderSourceManifest(f.io);assert.equal(result.totals.files,2);assert.equal(result.totals.skippedDirectories,2);
  assert.equal(f.reads.some(name=>/credential|service-account|private.key|public.pem|blob.bin|tests\/|fixtures\//.test(name)),false);
  const cache=fixture();cache.add('.cache/session.json',{kind:'file',bytes:Buffer.from('MUST NOT READ')});
  assert.throws(()=>buildRetainedProviderSourceManifest(cache.io));assert.equal(cache.reads.length,0);
});
test('contained aliases bind exact targets while escaping links and root redirection deny before contents',()=>{
  const f=fixture();f.add('alias',{kind:'link',target:f.absolute('firebase-admin')});const result=buildRetainedProviderSourceManifest(f.io);
  assert.deepEqual(result.links,[{path:'alias',target:'firebase-admin'}]);assert.equal(result.totals.files,2);
  const outside=fixture();outside.add('escape',{kind:'link',target:path.resolve(root,'../outside')});assert.throws(()=>buildRetainedProviderSourceManifest(outside.io));
  const redirected=fixture(),original=redirected.io.realpathSync;redirected.io.realpathSync=file=>path.resolve(file)===root?path.resolve(root,'../outside'):original(file);
  assert.throws(()=>buildRetainedProviderSourceManifest(redirected.io));assert.equal(redirected.reads.length,0);
});
test('oversized sources changed files and non-files deny instead of partial success',()=>{
  const large=fixture();large.add('firebase-admin/large.js',{kind:'file',bytes:Buffer.from('x'),size:4194305});assert.throws(()=>buildRetainedProviderSourceManifest(large.io));
  const changed=fixture();changed.afterRead(file=>changed.nodes.get(file).version=2);assert.throws(()=>buildRetainedProviderSourceManifest(changed.io));
  const unknown=fixture();unknown.add('firebase-admin/socket.js',{kind:'socket'});assert.throws(()=>buildRetainedProviderSourceManifest(unknown.io));
});

test('optional count-only progress preserves manifest bytes and observer failure never becomes a partial pass',()=>{
  const f=fixture(),expected=buildRetainedProviderSourceManifest(f.io),records=[];
  const actual=buildRetainedProviderSourceManifest(f.io,value=>{assert.ok(Object.isFrozen(value));records.push(value);});
  assert.deepEqual(actual,expected);assert.ok(records.length>=2);assert.equal(records[0].entries,0);
  assert.deepEqual(Object.keys(records.at(-1)).sort(),['directories','entries','files','links','sourceBytes']);
  assert.equal(records.at(-1).files,2);assert.doesNotMatch(JSON.stringify(records),/firebase-admin|Users|secret/);
  assert.throws(()=>buildRetainedProviderSourceManifest(f.io,()=>{throw Error('synthetic observation failure');}),/observation failure/);
  assert.throws(()=>buildRetainedProviderSourceManifest(f.io,{}));
});
