import test from 'node:test';
import assert from 'node:assert/strict';
import {createSensitiveIntakeUploadConfirmation as create,createSensitiveIntakeUploadConfirmationSdkPort as sdk} from '../assets/js/security/sensitive-intake-upload-confirmation.js';
function fixture() {
  let current=true,selected={},lost=true,hook=()=>{},reply;
  const calls=[],request={intakeId:'intake-1',token:'synthetic-token',authorizationId:'grant-001',grantToken:'synthetic-grant',expirationDate:'',notes:'Original notes'};
  const path='quarantine/newHireIntakes/intake-1/payrollIdUploads/grant-001.pdf';
  const receipt={status:'quarantined',scanQueueStatus:'check-current-status',replayed:true,totalCount:1,record:{path,securityStatus:'quarantined',malwareScanStatus:'pending',downloadable:false}};
  const input={inputId:'input-1',file:selected,path,request};
  const c=create({captureContext:()=>({intakeId:request.intakeId,token:request.token,current:()=>current}),readFile:()=>selected,
    finalize:async r=>{calls.push(['finalize',r]);if(lost)throw Error('PRIVATE');return receipt;},
    confirm:async r=>{calls.push(['confirm',r]);await hook();return reply??receipt;}});
  return {c,calls,input,receipt,change:()=>{selected={};},revoke:()=>{current=false;},known:()=>{lost=false;},hook:fn=>{hook=fn;},reply:v=>{reply=v;}};
}
test('uncertainty permits only explicit readonly confirmation with original bounded request',async()=>{
  const f=fixture();await assert.rejects(f.c.finalizeOnce(f.input),/unconfirmed/);
  assert.equal(f.calls.length,1);f.input.request.notes='Changed after dispatch';
  await assert.rejects(f.c.finalizeOnce(f.input));assert.equal(f.calls.length,1);
  const result=await f.c.confirm('input-1');assert.deepEqual(result,f.receipt);
  assert.equal(f.calls[1][1].notes,'Original notes');assert.ok(Object.isFrozen(f.calls[1][1]));
  assert.equal(await f.c.confirm('input-1'),result);assert.equal(f.calls.length,2);
  assert.ok(Object.isFrozen(result.record));assert.doesNotMatch(JSON.stringify(result),/synthetic-token|synthetic-grant|Original notes/);
});
test('known first receipt needs no readback and never finalizes twice',async()=>{
  const f=fixture();f.known();const r=await f.c.finalizeOnce(f.input);
  assert.equal(r.record.downloadable,false);await assert.rejects(f.c.finalizeOnce(f.input));
  assert.equal(await f.c.confirm('input-1'),r);assert.equal(f.calls.length,1);
});
test('replacement File revoked context and invalidation prevent stale confirmation dispatch and settlement',async()=>{
  for(const method of ['change','revoke','invalidate'])for(const delayed of [false,true]){
    const f=fixture();await assert.rejects(f.c.finalizeOnce(f.input));
    let release,ready;const entered=new Promise(r=>ready=r);
    if(delayed)f.hook(()=>{ready();return new Promise(r=>release=r);});
    const pending=delayed?f.c.confirm('input-1'):null;if(delayed)await entered;
    if(method==='invalidate')f.c.invalidate();else f[method]();
    if(delayed){release();await assert.rejects(pending);}else await assert.rejects(f.c.confirm('input-1'));
    assert.equal(f.calls.length,delayed?2:1);
  }
});
test('concurrent explicit confirmation cannot dispatch a second read or finalize',async()=>{
  const f=fixture();await assert.rejects(f.c.finalizeOnce(f.input));let release,ready;
  const entered=new Promise(r=>ready=r);f.hook(()=>{ready();return new Promise(r=>release=r);});
  const pending=f.c.confirm('input-1');await entered;
  await assert.rejects(f.c.confirm('input-1'));await assert.rejects(f.c.finalizeOnce(f.input));
  release();await pending;assert.deepEqual(f.calls.map(c=>c[0]),['finalize','confirm']);
});
test('malformed unsafe or mismatched historical receipts never resolve uncertainty or trigger retry',async()=>{
  for(const mutate of [r=>({...r,replayed:false}),r=>({...r,totalCount:13}),r=>({...r,extra:'private'}),r=>({...r,record:{...r.record,downloadable:true}}),r=>({...r,record:{...r.record,path:'other'}})]){
    const f=fixture();await assert.rejects(f.c.finalizeOnce(f.input));f.reply(mutate(f.receipt));
    await assert.rejects(f.c.confirm('input-1'));assert.equal(f.calls.length,2);await assert.rejects(f.c.finalizeOnce(f.input));
  }
});
test('SDK construction inert; gate surrounds construction and awaited response',async()=>{
  for(const stop of ['disabled','construction','reply']){
    let live=true,count=0;
    const port=sdk({app:{options:{projectId:'pal-safety-hub-staging'}},readActivationMode:()=>stop==='disabled'?'disabled':'enabled',
      getFunctions:()=>{count++;if(stop==='construction')live=false;return {};},httpsCallable:(_,name)=>{assert.equal(name,'confirmPublicIntakeUploadV2');return async()=>{live=false;return {data:{}};};}});
    assert.equal(count,0);await assert.rejects(port({},()=>live));assert.equal(count,stop==='disabled'?0:1);
  }
});

test('reentrant invalidation at predispatch and settlement cannot dispatch or publish',async()=>{
  for(const boundary of [2,3,4])for(const port of ['context','file']){
    let c,n=0,dispatches=0;const file={};const base=fixture(),input=base.input;input.file=file;
    const hit=()=>{if(++n===boundary)c.invalidate();};
    c=create({captureContext:()=>({intakeId:input.request.intakeId,token:input.request.token,current:()=>{if(port==='context')hit();return true;}}),
      readFile:()=>{if(port==='file')hit();return file;},finalize:async()=>{dispatches++;return base.receipt;},confirm:async()=>assert.fail('no readback')});
    await assert.rejects(c.finalizeOnce(input),/unconfirmed/);assert.equal(dispatches,boundary===2?0:1);
  }
});
test('preparation traps and first receipt accessors fail generically without executing getters',async()=>{
  const f=fixture();let getter=0;
  await assert.rejects(f.c.finalizeOnce(new Proxy({}, {ownKeys(){throw Error('PRIVATE');}})),error=>!error.message.includes('PRIVATE'));
  const base=fixture(),file=base.input.file;
  const raw={...base.receipt};Object.defineProperty(raw,'status',{enumerable:true,get(){getter++;throw Error('PRIVATE');}});
  const c=create({captureContext:()=>({intakeId:base.input.request.intakeId,token:base.input.request.token,current:()=>true}),readFile:()=>file,finalize:async()=>raw,confirm:async()=>raw});
  await assert.rejects(c.finalizeOnce(base.input),/unconfirmed/);assert.equal(getter,0);
});

test('only known-complete same-context record accepts distinct File and grant',async()=>{
  for(const lost of [false,true]){
    let selected={},calls=0;
    const request={intakeId:'intake-1',token:'token',authorizationId:'grant-001',grantToken:'secret',expirationDate:'',notes:''};
    const path=id=>'quarantine/newHireIntakes/intake-1/payrollIdUploads/'+id+'.pdf';
    const c=create({captureContext:()=>({intakeId:'intake-1',token:'token',current:()=>true}),readFile:()=>selected,
      finalize:async r=>{calls++;if(lost)throw Error();return {status:'quarantined',totalCount:1,record:{path:path(r.authorizationId),securityStatus:'quarantined',malwareScanStatus:'pending',downloadable:false}};},confirm:async()=>assert.fail()});
    const first=c.finalizeOnce({inputId:'input-1',file:selected,path:path('grant-001'),request});if(lost)await assert.rejects(first);else await first;
    selected={};const next=c.finalizeOnce({inputId:'input-1',file:selected,path:path('grant-002'),request:{...request,authorizationId:'grant-002'}});
    if(lost)await assert.rejects(next);else await next;assert.equal(calls,lost?1:2);
  }
});

const {createSensitiveUploadBatchRecovery: batch}=await import('../assets/js/security/sensitive-upload-batch-recovery.js');
test('batch reconciliation consumes associated reader only and retires original File without upload',async()=>{
  const f=fixture();let selected=f.input.file,uploads=0,reads=0;
  const b=batch({captureContext:()=>({current:()=>true}),readFile:()=>selected,clearFile:()=>{selected=undefined;},
    upload:async(...args)=>{uploads++;return f.c.finalizeOnce(f.input,args[6]);},reconcile:async(id,attempt)=>{reads++;return f.c.confirm(id,attempt);}});
  await assert.rejects(b.run([['input-1','ID']]));await assert.rejects(b.run([['input-1','ID']]));
  const result=await b.reconcile({forged:'ignored'});assert.equal(result.replayed,true);assert.equal(selected,undefined);
  assert.deepEqual(await b.run([['input-1','ID']]),[]);assert.equal(uploads,1);assert.equal(reads,1);
  await assert.rejects(b.reconcile());assert.equal(reads,1);
});
test('batch changed File or context never calls associated reader or unlocks uncertainty',async()=>{
  for(const change of ['file','context']){
    const f=fixture();let selected=f.input.file,live=true,reads=0;
    const b=batch({captureContext:()=>({current:()=>live}),readFile:()=>selected,clearFile:()=>assert.fail(),
      upload:(...args)=>f.c.finalizeOnce(f.input,args[6]),reconcile:async(id,attempt)=>{reads++;return f.c.confirm(id,attempt);}});
    await assert.rejects(b.run([['input-1','ID']]));if(change==='file')selected={};else live=false;
    await assert.rejects(b.reconcile());assert.equal(reads,0);await assert.rejects(b.run([['input-1','ID']]));
  }
});

test('same File reselected after confirmed retirement cannot reconcile a new batch using cached old receipt',async()=>{
  const f=fixture();f.known();let selected=f.input.file,retired=0;
  const b=batch({captureContext:()=>({current:()=>true}),readFile:()=>selected,clearFile:()=>{selected=undefined;retired++;},
    upload:(...args)=>f.c.finalizeOnce(f.input,args[6]),reconcile:(id,attempt)=>f.c.confirm(id,attempt)});
  await b.run([['input-1','ID']]);selected=f.input.file;
  await assert.rejects(b.run([['input-1','ID']]));await assert.rejects(b.reconcile());
  assert.equal(retired,1);assert.equal(f.calls.length,1);assert.equal(selected,f.input.file);
});
test('known-success A B A grant reuse with distinct Files remains denied',async()=>{
  let file={},calls=0;const request={intakeId:'intake-1',token:'token',authorizationId:'grant-001',grantToken:'secret',expirationDate:'',notes:''};
  const path=id=>'quarantine/newHireIntakes/intake-1/payrollIdUploads/'+id+'.pdf';
  const c=create({captureContext:()=>({intakeId:'intake-1',token:'token',current:()=>true}),readFile:()=>file,confirm:async()=>assert.fail(),
    finalize:async r=>{calls++;return {status:'quarantined',totalCount:1,record:{path:path(r.authorizationId),securityStatus:'quarantined',malwareScanStatus:'pending',downloadable:false}};}});
  for(const id of ['grant-001','grant-002']){file={};await c.finalizeOnce({inputId:'input-1',file,path:path(id),request:{...request,authorizationId:id}});}
  file={};await assert.rejects(c.finalizeOnce({inputId:'input-1',file,path:path('grant-001'),request}));assert.equal(calls,2);
});
test('SDK response descriptor trap invalidating context is rejected after extraction',async()=>{
  let live=true;const response=new Proxy({data:{}},{getOwnPropertyDescriptor(target,key){live=false;return Object.getOwnPropertyDescriptor(target,key);}});
  const port=sdk({app:{options:{projectId:'pal-safety-hub-staging'}},getFunctions:()=>({}),httpsCallable:()=>async()=>response,readActivationMode:()=> 'enabled'});
  await assert.rejects(port({},()=>live));
});
