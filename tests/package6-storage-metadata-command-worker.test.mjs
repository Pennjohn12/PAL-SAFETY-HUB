import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {createP6StorageMetadataCommandWorker as create} from '../tools/package6-storage-metadata-command-worker.mjs';
import {validateP6MetadataWorkerResult} from '../tools/package6-storage-metadata-supervisor.mjs';
const secret='SYNTHETIC_PRIVATE_TOKEN';
function fixture(mode){
  const controller=new AbortController(),children=[],requests=[],writes=[];
  const fail=()=>children[0].emit('error',Error('PRIVATE'));
  const spawn=()=>{
    const n=children.length,child=new EventEmitter();child.stdout=new EventEmitter();child.stderr=new EventEmitter();children.push(child);
    const on=child.on.bind(child);child.on=(event,fn)=>{on(event,fn);if(event==='close'){
      const text=["jvpanettiere@gmail.com\n","pal-safety-hub-staging\n",secret+'\n'][n];
      child.stdout.emit('data',Buffer.from(text));child.emit('exit',0,null);child.emit('close');
    }return child;};return child;
  };
  const start=create({spawn,signal:controller.signal,
    fetch:async(url,options)=>{
      requests.push({url,options});if(mode==='fetch')fail();let done=false;
      const data=requests.length===1?{name:'projects/123',projectId:'pal-safety-hub-staging',state:'ACTIVE'}:{items:[]};
      return {status:200,body:{getReader:()=>({read:async()=>{
        if(mode==='body')fail();return done?{done:true}:(done=true,{done:false,value:Buffer.from(JSON.stringify(data))});
      },cancel:async()=>{},releaseLock(){}})}};
    },write:bytes=>{writes.push(Buffer.from(bytes));if(mode==='write'||mode==='asyncwrite')fail();return mode==='asyncwrite'?Promise.reject(Error('PRIVATE')):bytes.length;}
  });return {controller,children,requests,writes,start};
}
test('full actual command executor/port/entry/HTTP guard/projection compose with synthetic child events only',async()=>{
  const f=fixture();assert.equal(f.children.length,0);assert.equal(f.requests.length,0);assert.equal(f.writes.length,0);
  const result=await f.start();assert.equal(result.status,'OUTPUT_WRITTEN');assert.equal(f.children.length,3);assert.equal(f.requests.length,2);assert.equal(f.writes.length,1);
  assert.equal(validateP6MetadataWorkerResult(f.writes[0]).metadataReads,2);assert.equal(f.writes[0].includes(secret),false);
});
test('old child fault during HTTP or body consumption prevents final output and extra requests',async()=>{
  for(const kind of ['fetch','body']){const f=fixture(kind);await assert.rejects(f.start(),e=>e.message==='P6_METADATA_ENTRY_DENIED'&&e.publicationAttempted===false);
    assert.equal(f.requests.length,1);assert.equal(f.writes.length,0);assert.equal(f.children.length,3);
  }
});
test('old child fault during synchronous publication denies with ambiguity preserved and never writes twice',async()=>{
  const f=fixture('write');await assert.rejects(f.start(),e=>e.message==='P6_METADATA_ENTRY_DENIED'&&e.publicationAttempted===true);
  assert.equal(f.writes.length,1);await assert.rejects(f.start());assert.equal(f.writes.length,1);
});
test('late health failure cannot hide an invalid async writer rejection from observation',async()=>{
  const f=fixture('asyncwrite');await assert.rejects(f.start(),e=>e.message==='P6_METADATA_ENTRY_DENIED'&&e.publicationAttempted===true);
  assert.equal(f.writes.length,1);for(let i=0;i<5;i++)await Promise.resolve();
});
