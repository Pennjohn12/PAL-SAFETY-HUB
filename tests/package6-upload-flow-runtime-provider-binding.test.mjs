// Synthetic SDK-shaped ports only. Existing mutation/rewrite observers run;
// no SDK, actual Storage, full DB harness, transport or cleanup execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {uploadProviderFixture} from './helpers/package6-upload-provider-fixture.mjs';
const denied={message:'P6_UPLOAD_PROVIDER_BINDING_DENIED'};
const tick=()=>new Promise(resolve=>queueMicrotask(resolve));
const fixture=uploadProviderFixture;
const hashStream=stream=>new Promise((resolve,reject)=>{const hash=createHash('sha256');stream.on('error',reject).on('data',bytes=>hash.update(bytes)).on('end',()=>resolve(hash.digest('hex')));});

test('provider binding construction dispatches nothing and refuses foreign app bucket or path before calls',async()=>{
  const f=fixture(),binding=f.bind();assert.deepEqual(f.calls,[]);
  assert.throws(()=>binding.getStorage({}),denied);assert.deepEqual(f.calls,[]);
  const provider=binding.getStorage(f.app);assert.equal(provider.app,f.app);assert.throws(()=>provider.bucket('other'),denied);
  const bucket=provider.bucket(f.plan.objects[0].bucket);assert.throws(()=>bucket.file('other'),denied);assert.deepEqual(f.calls,[]);
  await binding.createSource();assert.equal(f.calls.filter(x=>x==='save').length,1);assert.equal(f.journal.length,2);
  const file=f.source();assert.deepEqual(Object.keys(file),['getMetadata','download','createReadStream','setMetadata','copy']);
  await assert.rejects(binding.createSource(),denied);assert.equal(f.calls.filter(x=>x==='save').length,1);binding.close();
});

test('provider binding delegates actual observers and derives cleanup handles from the private copy receipt',async()=>{
  const f=fixture(),binding=f.bind();await binding.createSource();const source=f.source();
  const [metadata]=await source.getMetadata();assert.equal(metadata.generation,'123');assert.equal(metadata.metageneration,'1');
  assert.deepEqual(await source.download({start:0,end:31}),[Buffer.from('%PDF-test')]);
  const versioned=binding.getStorage(f.app).bucket(f.plan.objects[0].bucket).file(f.plan.objects[0].path,{generation:metadata.generation});
  assert.equal(await hashStream(versioned.createReadStream({validation:false})),f.plan.expectedBytes.sha256);
  await versioned.setMetadata(structuredClone(f.patch.request.json));const target=f.target();await versioned.copy(target,f.copyOptions());
  assert.equal((await target.getMetadata())[0].generation,'456');assert.equal((await source.getMetadata())[0].metageneration,'2');
  assert.equal(f.journal.length,6);assert.equal(binding.diagnostic().openStreams,0);
  const cleanup=binding.prepareCleanupOptions();assert.equal(cleanup.source.generation,'123');assert.equal(cleanup.source.metageneration,'2');
  assert.equal(cleanup.destination.generation,'456');assert.equal(cleanup.destination.metageneration,'1');assert.equal(cleanup.deletions.length,2);
  assert.equal(cleanup.deletions[1].file.generation,456);assert.equal(cleanup.deletions[1].StorageType,f.options.StorageType);
  assert.equal(f.calls.includes('delete'),false);assert.equal(f.calls.includes('storage.request'),false);
  assert.equal(binding.assertHealthy(),true);assert.throws(()=>binding.getStorage(f.app),denied);
  f.rawStreams[0].emit('error',Error('late after cleanup options'));assert.throws(()=>binding.assertHealthy(),denied);
  for(const key of ['nativeQualified','durabilityQualified','transportVerified','executionReady','ownershipCredit','cleanupReady'])assert.equal(binding.diagnostic()[key],false);
  binding.close();assert.throws(()=>binding.getStorage(f.app),denied);
});

test('provider binding rejects foreign copy targets and altered write options without native dispatch',async()=>{
  for(const mode of ['target','precondition','metadata']){
    const f=fixture(),binding=f.bind();await binding.createSource();const source=f.source();await source.setMetadata(structuredClone(f.patch.request.json));
    const target=f.target(),opts=f.copyOptions();if(mode==='precondition')opts.preconditionOpts.ifGenerationMatch=1;if(mode==='metadata')opts.metadata.foreign='unsafe';
    await assert.rejects(source.copy(mode==='target'?{}:target,opts),denied);assert.equal(f.calls.includes('copy'),false);binding.close();
  }
});

test('provider binding refuses missing or accessor native fields and swapped pinned methods',async()=>{
  for(const mode of ['app','storage','generation','method','getter']){
    let touches=0;const f=fixture({file:value=>{if(mode==='generation')delete value.generation;
      if(mode==='method')value.save=()=>{throw Error('foreign');};if(mode==='getter')Object.defineProperty(value,'storage',{get(){touches++;return f.provider.storageClient;}});}});
    if(mode==='app')f.provider.appInternal={};if(mode==='storage')f.provider.storageClient.projectId='other';
    if(['app','storage'].includes(mode))assert.throws(()=>f.bind(),denied);
    else{const binding=f.bind();await assert.rejects(binding.createSource(),denied);binding.close();}
    assert.equal(touches,0);assert.equal(f.calls.includes('save'),false);
  }
});

test('provider binding requires observed mutation versions rather than a void save or malformed metadata',async()=>{
  for(const mode of ['receipt','save','read']){
    const f=fixture(mode==='save'?{saveReturn:{claimed:true}}:mode==='read'?{metadata:value=>{delete value[0].generation;}}:{}),binding=f.bind();
    if(mode==='receipt')delete f.create.response.generation;
    if(mode==='read'){await binding.createSource();await assert.rejects(f.source().getMetadata(),denied);}
    else await assert.rejects(binding.createSource(),denied);
    assert.equal(binding.diagnostic().unsafe,true);assert.throws(()=>binding.prepareCleanupOptions(),denied);binding.close();
  }
});

test('provider binding bounds stream bytes and refuses short content hash drift and close before end',async()=>{
  for(const bytes of [Buffer.alloc(10),Buffer.from('short'),Buffer.from('wrongdata')]){
    const f=fixture({bytes}),binding=f.bind();await binding.createSource();await assert.rejects(f.source().download({start:0,end:31}),denied);
    assert.equal(binding.diagnostic().unsafe,true);binding.close();
  }
  const f=fixture({holdStream:true}),binding=f.bind();await binding.createSource();const pending=f.source().download({start:0,end:31});
  await tick();f.rawStreams[0].emit('close');await assert.rejects(pending,denied);binding.close();
});

test('provider binding requires end plus close and retains late-error poisoning after consumed streams',async()=>{
  const f=fixture({holdStream:true}),binding=f.bind();await binding.createSource();const source=f.source();let resolved=false;
  const pending=source.download({start:0,end:31}).then(value=>{resolved=true;return value;});await tick();const raw=f.rawStreams[0];
  raw.emit('data',Buffer.from('%PDF-test'));raw.emit('end');await tick();assert.equal(resolved,false);assert.equal(binding.diagnostic().openStreams,1);
  raw.emit('close');await pending;assert.equal(binding.diagnostic().openStreams,0);
  raw.emit('error',Error('private provider error'));assert.equal(binding.diagnostic().unsafe,true);
  await assert.rejects(source.setMetadata(structuredClone(f.patch.request.json)),denied);assert.equal(f.calls.includes('setMetadata'),false);
  binding.close();raw.emit('error',Error('late after provider close'));assert.equal(binding.diagnostic().unsafe,true);
});

test('provider close settles pending reads without stale data and preserves unrelated listeners',async()=>{
  const f=fixture({holdStream:true,noDestroyClose:true}),binding=f.bind();await binding.createSource();const view=f.source().createReadStream({validation:false});
  const events=[];const pending=new Promise(resolve=>view.on('data',()=>events.push('data')).on('end',()=>events.push('end')).on('error',()=>{events.push('error');resolve();}));
  await tick();binding.close();await pending;const raw=f.rawStreams[0];
  assert.equal(raw.listeners('data').includes(raw.externalData),true);assert.equal(raw.destroys,1);assert.equal(binding.diagnostic().openStreams,1);
  raw.emit('data',Buffer.from('%PDF-test'));raw.emit('end');raw.emit('close');await tick();assert.deepEqual(events,['error']);
  const g=fixture({holdMetadata:true}),other=g.bind();await other.createSource();const metadata=g.source().getMetadata();other.close();g.completeMetadata();await assert.rejects(metadata,denied);
});

test('public stream cancel immediately disposes its owned collector without inventing raw close',async()=>{
  const f=fixture({holdStream:true,noDestroyClose:true}),binding=f.bind();await binding.createSource();const view=f.source().createReadStream({validation:false});
  const events=[];view.on('data',()=>events.push('data')).on('end',()=>events.push('end')).on('error',()=>events.push('error'));
  await tick();view.destroy();await tick();await tick();
  assert.equal(f.rawStreams[0].destroys,1);assert.equal(binding.diagnostic().pending,0);assert.equal(binding.diagnostic().openStreams,1);
  assert.deepEqual(events,['error']);binding.close();assert.equal(f.rawStreams[0].destroys,1);
});

test('provider facade sanitizes reflection errors and consumer callback failures',async()=>{
  const f=fixture(),binding=f.bind();await binding.createSource();const source=f.source();
  const hostile=new Proxy({},{getPrototypeOf(){throw Error('private reflection detail');}});
  assert.throws(()=>source.createReadStream(hostile),denied);
  assert.throws(()=>binding.getStorage(f.app).bucket(f.plan.objects[0].bucket).file(f.plan.objects[0].path,hostile),denied);
  const stream=source.createReadStream({validation:false});let ends=0;
  await new Promise(resolve=>stream.on('data',()=>{throw Error('private consumer detail');}).on('end',()=>{ends++;}).on('error',resolve));
  assert.equal(ends,0);assert.equal(binding.diagnostic().unsafe,true);binding.close();
});

test('provider live health gate does not impersonate the cleanup owner native seam checks',async()=>{
  const f=fixture(),binding=f.bind();await binding.createSource();const source=f.source();await source.setMetadata(structuredClone(f.patch.request.json));
  await source.copy(f.target(),f.copyOptions());binding.prepareCleanupOptions();
  // Existing owned-delete binding installs this own seam while calling its
  // assertOpen gate. This test gives no credit to the interceptor's ownership.
  Object.defineProperty(f.provider.storageClient,'request',{value:()=>{},configurable:true});
  assert.equal(binding.assertHealthy(),true);assert.throws(()=>binding.getStorage(f.app),denied);
  assert.equal(f.calls.includes('delete'),false);binding.close();assert.throws(()=>binding.assertHealthy(),denied);
});
